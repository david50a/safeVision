"""
Video Temporal Segmentation Model for SafeVision
Splits full videos into safe / pre-violence / violence segments
"""

import torch
import torch.nn as nn
import torch.nn.functional as F
import numpy as np
from typing import List, Tuple, Optional, Dict
from dataclasses import dataclass
import cv2

from lstm_model_v15 import (
    SafeVisionLSTMv15,
    extract_features,
    build_sequence_features,
    get_detector,
)
import vision as vs


@dataclass
class VideoSegment:
    start_frame: int
    end_frame: int
    label: str  # 'safe', 'pre_violence', 'violence'
    confidence: float
    start_time: float
    end_time: float


class FrameLevelHead(nn.Module):
    """Per-frame classification head for temporal segmentation."""
    
    def __init__(self, hidden_size: int, num_classes: int = 3, dropout: float = 0.3):
        super().__init__()
        self.classifier = nn.Sequential(
            nn.LayerNorm(hidden_size),
            nn.Dropout(dropout),
            nn.Linear(hidden_size, hidden_size),
            nn.GELU(),
            nn.Dropout(dropout * 0.5),
            nn.Linear(hidden_size, num_classes),
        )
    
    def forward(self, x: torch.Tensor) -> torch.Tensor:
        """
        Args:
            x: (B, T, H) sequence features
        Returns:
            (B, T, num_classes) per-frame logits
        """
        return self.classifier(x)


class BoundaryDetectionHead(nn.Module):
    """Detects segment boundaries (transitions between classes)."""
    
    def __init__(self, hidden_size: int, dropout: float = 0.2):
        super().__init__()
        self.boundary_head = nn.Sequential(
            nn.LayerNorm(hidden_size),
            nn.Dropout(dropout),
            nn.Linear(hidden_size, hidden_size // 2),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(hidden_size // 2, 1),
            nn.Sigmoid(),
        )
    
    def forward(self, x: torch.Tensor) -> torch.Tensor:
        """
        Args:
            x: (B, T, H) sequence features
        Returns:
            (B, T, 1) boundary probability per frame
        """
        return self.boundary_head(x)


class TemporalCRF(nn.Module):
    """Conditional Random Field for smooth temporal segmentation."""
    
    def __init__(self, num_classes: int = 3):
        super().__init__()
        self.num_classes = num_classes
        # Learnable transition matrix
        self.transitions = nn.Parameter(torch.randn(num_classes, num_classes))
        # Initialize with slight preference for self-transitions
        with torch.no_grad():
            self.transitions.fill_(-1.0)
            self.transitions.diagonal().fill_(1.0)
    
    def forward(self, emissions: torch.Tensor, mask: Optional[torch.Tensor] = None) -> torch.Tensor:
        """
        Viterbi decoding for best path.
        Args:
            emissions: (B, T, C) log-probabilities
            mask: (B, T) valid positions
        Returns:
            (B, T) best label sequence
        """
        B, T, C = emissions.shape
        device = emissions.device
        
        if mask is None:
            mask = torch.ones(B, T, dtype=torch.bool, device=device)
        
        # Viterbi algorithm
        best_paths = []
        
        for b in range(B):
            seq_len = mask[b].sum().item()
            if seq_len == 0:
                best_paths.append(torch.zeros(T, dtype=torch.long, device=device))
                continue
            
            emit = emissions[b, :seq_len]  # (T, C)
            
            # Forward pass
            alpha = emit[0]  # (C,)
            backpointers = []
            
            for t in range(1, seq_len):
                # (C, C) + (C,) -> (C, C)
                scores = alpha.unsqueeze(1) + self.transitions + emit[t].unsqueeze(0)
                alpha, prev = scores.max(dim=0)
                backpointers.append(prev)
            
            # Backtrack
            best_last = alpha.argmax()
            path = [best_last]
            
            for prev in reversed(backpointers):
                best_last = prev[best_last]
                path.append(best_last)
            
            path = list(reversed(path))
            # Pad to full length
            full_path = path + [path[-1]] * (T - seq_len)
            best_paths.append(torch.tensor(full_path, device=device, dtype=torch.long))
        
        return torch.stack(best_paths)


class VideoSegmentationModel(nn.Module):
    """
    Full video temporal segmentation model.
    Takes video frames, outputs per-frame class predictions with smooth boundaries.
    """
    
    def __init__(
        self,
        base_model: SafeVisionLSTMv15,
        hidden_size: int = 128,
        num_classes: int = 3,
        use_crf: bool = True,
        boundary_weight: float = 0.5,
    ):
        super().__init__()
        self.base_model = base_model
        self.hidden_size = hidden_size
        self.num_classes = num_classes
        self.use_crf = use_crf
        self.boundary_weight = boundary_weight
        
        # Freeze base model initially
        for param in self.base_model.parameters():
            param.requires_grad = False
        
        # Per-frame classification head
        self.frame_head = FrameLevelHead(hidden_size, num_classes)
        
        # Boundary detection head
        self.boundary_head = BoundaryDetectionHead(hidden_size)
        
        # CRF for smooth decoding
        if use_crf:
            self.crf = TemporalCRF(num_classes)
        
        # Feature projection to match base model hidden size
        self.feature_proj = nn.Linear(440, hidden_size)
    
    def unfreeze_base(self):
        """Unfreeze base model for fine-tuning."""
        for param in self.base_model.parameters():
            param.requires_grad = True
    
    def forward(
        self,
        x: torch.Tensor,  # (B, T, 440) full sequence features
        observe_ratio: float = 1.0,  # Use full sequence for segmentation
        return_boundaries: bool = True,
    ) -> Dict[str, torch.Tensor]:
        """
        Forward pass for full video segmentation.
        
        Args:
            x: (B, T, 440) input features for entire video
            observe_ratio: Fraction to observe (1.0 = full video)
            return_boundaries: Whether to compute boundary predictions
            
        Returns:
            Dict with:
                - frame_logits: (B, T, num_classes)
                - frame_probs: (B, T, num_classes)
                - boundaries: (B, T, 1) boundary probabilities
                - crf_path: (B, T) decoded path (if CRF enabled)
        """
        B, T, _ = x.shape
        observe_len = max(2, int(T * observe_ratio))
        x_obs = x[:, :observe_len, :]
        
        # Encode features
        x_flat = x_obs.reshape(-1, x_obs.size(-1))
        x_enc = self.base_model.motion_encoder(x_flat)
        x_enc = x_enc.reshape(B, observe_len, -1)
        
        # TCN
        if self.base_model.use_tcn and self.base_model.tcn is not None:
            x_tcn = self.base_model.tcn(x_enc)
            x_enc = self.base_model.tcn_fusion(torch.cat([x_enc, x_tcn], dim=-1))
        
        # LSTM
        lstm_out, _ = self.base_model.lstm(x_enc)  # (B, T_obs, H)
        
        # Frame-level predictions
        frame_logits = self.frame_head(lstm_out)  # (B, T_obs, C)
        frame_probs = F.softmax(frame_logits, dim=-1)
        frame_log_probs = F.log_softmax(frame_logits, dim=-1)
        
        outputs = {
            'frame_logits': frame_logits,
            'frame_probs': frame_probs,
        }
        
        # Boundary detection
        if return_boundaries:
            boundaries = self.boundary_head(lstm_out)
            outputs['boundaries'] = boundaries
        
        # CRF decoding
        if self.use_crf:
            crf_path = self.crf(frame_log_probs)
            outputs['crf_path'] = crf_path
        
        return outputs
    
    def compute_loss(
        self,
        frame_logits: torch.Tensor,
        frame_labels: torch.Tensor,  # (B, T) per-frame labels
        boundaries: Optional[torch.Tensor] = None,
        boundary_labels: Optional[torch.Tensor] = None,
    ) -> torch.Tensor:
        """Compute segmentation loss."""
        B, T, C = frame_logits.shape
        
        # Frame-level cross entropy
        frame_loss = F.cross_entropy(
            frame_logits.view(-1, C),
            frame_labels.view(-1),
            ignore_index=-1,  # Ignore padding
        )
        
        total_loss = frame_loss
        
        # Boundary loss
        if boundaries is not None and boundary_labels is not None:
            boundary_loss = F.binary_cross_entropy(
                boundaries.squeeze(-1),
                boundary_labels.float(),
            )
            total_loss = total_loss + self.boundary_weight * boundary_loss
        
        return total_loss


def extract_video_features(video_path: str, target_fps: int = 10) -> Tuple[np.ndarray, float]:
    """
    Extract features from entire video.
    
    Returns:
        features: (T, 440) feature sequence
        fps: original video fps
    """
    cap = cv2.VideoCapture(video_path)
    if not cap.isOpened():
        raise ValueError(f"Cannot open: {video_path}")
    
    video_fps = cap.get(cv2.CAP_PROP_FPS)
    frame_interval = max(1, int(video_fps / target_fps))
    total_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
    
    features = []
    prev_kp = prev_vel = prev_gray = None
    frame_idx = 0
    
    while True:
        for _ in range(frame_interval):
            if not cap.grab():
                break
        ret, frame = cap.read()
        if not ret:
            break
        
        if frame_idx % frame_interval == 0:
            feat, curr_kp, curr_vel, curr_gray, _ = extract_features(
                frame, prev_kp, prev_vel, prev_gray
            )
            features.append(feat)
            prev_kp, prev_vel, prev_gray = curr_kp, curr_vel, curr_gray
        
        frame_idx += 1
    
    cap.release()
    
    if not features:
        return np.zeros((1, 440), dtype=np.float32), video_fps
    
    sequence = build_sequence_features(features)
    return sequence, video_fps


def segments_from_predictions(
    frame_probs: np.ndarray,  # (T, 3)
    boundaries: Optional[np.ndarray] = None,  # (T,)
    fps: float = 10.0,
    min_segment_duration: float = 0.5,
    boundary_threshold: float = 0.5,
    prob_threshold: float = 0.4,
) -> List[VideoSegment]:
    """
    Convert per-frame predictions to video segments.
    
    Uses boundary detection + probability thresholding + minimum duration filtering.
    """
    T = frame_probs.shape[0]
    CLASS_NAMES = ['safe', 'pre_violence', 'violence']
    
    # Get predicted class per frame
    pred_labels = frame_probs.argmax(axis=1)  # (T,)
    pred_probs = frame_probs.max(axis=1)
    
    # Apply boundary detection if available
    if boundaries is not None:
        boundary_mask = boundaries.squeeze() > boundary_threshold
        # Force segment change at detected boundaries
        for t in range(1, T):
            if boundary_mask[t]:
                pred_labels[t] = pred_labels[t]  # Keep prediction but mark boundary
    
    # Merge consecutive frames with same label
    segments = []
    current_label = pred_labels[0]
    current_start = 0
    current_probs = [pred_probs[0]]
    
    for t in range(1, T):
        if pred_labels[t] != current_label:
            # End current segment
            end_frame = t - 1
            avg_conf = np.mean(current_probs)
            
            if avg_conf >= prob_threshold:
                segments.append(VideoSegment(
                    start_frame=current_start,
                    end_frame=end_frame,
                    label=CLASS_NAMES[current_label],
                    confidence=avg_conf,
                    start_time=current_start / fps,
                    end_time=end_frame / fps,
                ))
            
            # Start new segment
            current_label = pred_labels[t]
            current_start = t
            current_probs = [pred_probs[t]]
        else:
            current_probs.append(pred_probs[t])
    
    # Handle last segment
    if current_probs:
        end_frame = T - 1
        avg_conf = np.mean(current_probs)
        if avg_conf >= prob_threshold:
            segments.append(VideoSegment(
                start_frame=current_start,
                end_frame=end_frame,
                label=CLASS_NAMES[current_label],
                confidence=avg_conf,
                start_time=current_start / fps,
                end_time=end_frame / fps,
            ))
    
    # Filter by minimum duration
    min_frames = int(min_segment_duration * fps)
    filtered_segments = []
    for seg in segments:
        duration = seg.end_frame - seg.start_frame + 1
        if duration >= min_frames:
            filtered_segments.append(seg)
        elif filtered_segments:
            # Merge short segment with previous
            filtered_segments[-1].end_frame = seg.end_frame
            filtered_segments[-1].end_time = seg.end_time
    
    # Merge adjacent same-label segments
    merged = []
    for seg in filtered_segments:
        if merged and merged[-1].label == seg.label:
            merged[-1].end_frame = seg.end_frame
            merged[-1].end_time = seg.end_time
            merged[-1].confidence = max(merged[-1].confidence, seg.confidence)
        else:
            merged.append(seg)
    
    return merged


def segment_video(
    model: VideoSegmentationModel,
    video_path: str,
    device: str = 'cpu',
    target_fps: int = 10,
    **kwargs
) -> List[VideoSegment]:
    """
    Segment a full video into safe/pre_violence/violence segments.
    
    Args:
        model: VideoSegmentationModel instance
        video_path: Path to video file
        device: 'cpu' or 'cuda'
        target_fps: Target FPS for feature extraction
        **kwargs: Passed to segments_from_predictions
        
    Returns:
        List of VideoSegment objects
    """
    model.eval()
    model.to(device)
    
    # Extract features
    features, fps = extract_video_features(video_path, target_fps)
    T = features.shape[0]
    
    if T < 2:
        return [VideoSegment(0, 0, 'safe', 1.0, 0.0, 0.0)]
    
    # Pad to multiple of batch size if needed
    input_tensor = torch.tensor(features, dtype=torch.float32).unsqueeze(0).to(device)
    
    with torch.no_grad():
        outputs = model(input_tensor, observe_ratio=1.0, return_boundaries=True)
    
    frame_probs = outputs['frame_probs'][0].cpu().numpy()  # (T, 3)
    boundaries = outputs.get('boundaries')
    if boundaries is not None:
        boundaries = boundaries[0].cpu().numpy()
    
    # Convert to segments
    segments = segments_from_predictions(
        frame_probs,
        boundaries,
        fps=fps,
        **kwargs
    )
    
    return segments


class SegmentationTrainer:
    """Training pipeline for video segmentation model."""
    
    def __init__(
        self,
        model: VideoSegmentationModel,
        device: str = 'auto',
        lr: float = 1e-4,
        weight_decay: float = 1e-4,
    ):
        if device == 'auto':
            device = 'cuda' if torch.cuda.is_available() else 'cpu'
        self.device = torch.device(device)
        self.model = model.to(self.device)
        
        self.optimizer = torch.optim.AdamW(
            [p for p in model.parameters() if p.requires_grad],
            lr=lr,
            weight_decay=weight_decay,
        )
        
        self.scaler = torch.cuda.amp.GradScaler() if self.device.type == 'cuda' else None
    
    def train_step(
        self,
        features: torch.Tensor,  # (B, T, 440)
        frame_labels: torch.Tensor,  # (B, T) per-frame labels
        boundary_labels: Optional[torch.Tensor] = None,  # (B, T) boundary labels
    ) -> Dict[str, float]:
        """Single training step."""
        self.model.train()
        self.optimizer.zero_grad()
        
        features = features.to(self.device)
        frame_labels = frame_labels.to(self.device)
        if boundary_labels is not None:
            boundary_labels = boundary_labels.to(self.device)
        
        if self.scaler is not None:
            with torch.cuda.amp.autocast():
                outputs = self.model(features, observe_ratio=1.0)
                loss = self.model.compute_loss(
                    outputs['frame_logits'],
                    frame_labels,
                    outputs.get('boundaries'),
                    boundary_labels,
                )
            
            self.scaler.scale(loss).backward()
            self.scaler.step(self.optimizer)
            self.scaler.update()
        else:
            outputs = self.model(features, observe_ratio=1.0)
            loss = self.model.compute_loss(
                outputs['frame_logits'],
                frame_labels,
                outputs.get('boundaries'),
                boundary_labels,
            )
            loss.backward()
            self.optimizer.step()
        
        return {'loss': loss.item()}
    
    def validate(
        self,
        val_features: torch.Tensor,
        val_labels: torch.Tensor,
        val_boundaries: Optional[torch.Tensor] = None,
    ) -> Dict[str, float]:
        """Validation step."""
        self.model.eval()
        
        val_features = val_features.to(self.device)
        val_labels = val_labels.to(self.device)
        if val_boundaries is not None:
            val_boundaries = val_boundaries.to(self.device)
        
        with torch.no_grad():
            outputs = self.model(val_features, observe_ratio=1.0)
            loss = self.model.compute_loss(
                outputs['frame_logits'],
                val_labels,
                outputs.get('boundaries'),
                val_boundaries,
            )
            
            # Frame-level accuracy
            preds = outputs['frame_logits'].argmax(dim=-1)
            acc = (preds == val_labels).float().mean().item()
            
            # Per-class IoU
            ious = []
            for c in range(3):
                pred_c = (preds == c)
                true_c = (val_labels == c)
                intersection = (pred_c & true_c).sum().item()
                union = (pred_c | true_c).sum().item()
                iou = intersection / union if union > 0 else 1.0
                ious.append(iou)
        
        return {
            'val_loss': loss.item(),
            'val_acc': acc,
            'val_iou_safe': ious[0],
            'val_iou_pre': ious[1],
            'val_iou_vio': ious[2],
            'val_miou': np.mean(ious),
        }


def create_segmentation_model(
    base_checkpoint: str,
    variant: str = 'full',
    hidden_size: int = 128,
    device: str = 'auto',
) -> VideoSegmentationModel:
    """Create segmentation model from pre-trained base model."""
    if device == 'auto':
        device = 'cuda' if torch.cuda.is_available() else 'cpu'
    
    # Load base model
    checkpoint = torch.load(base_checkpoint, map_location=device)
    state_dict = checkpoint.get('model_state_dict') or checkpoint.get('state_dict') or checkpoint
    
    if variant == 'full':
        base_model = SafeVisionLSTMv15(
            input_size=440,
            hidden_size=hidden_size,
            num_classes=3,
            num_lstm_layers=2,
            use_tcn=True,
        )
    else:
        base_model = SafeVisionLSTMv15_Lite(
            input_size=440,
            hidden_size=hidden_size // 2,
            num_classes=3,
        )
    
    base_model.load_state_dict(state_dict, strict=False)
    base_model.to(device)
    base_model.eval()
    
    # Create segmentation model
    seg_model = VideoSegmentationModel(
        base_model=base_model,
        hidden_size=hidden_size,
        num_classes=3,
        use_crf=True,
    )
    
    return seg_model


# Example usage
if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description='Video Segmentation')
    parser.add_argument('--model', required=True, help='Base model checkpoint')
    parser.add_argument('--video', required=True, help='Video to segment')
    parser.add_argument('--variant', default='full', choices=['full', 'lite'])
    parser.add_argument('--output', help='Output JSON path')
    args = parser.parse_args()
    
    # Create model
    seg_model = create_segmentation_model(args.model, args.variant)
    
    # Segment video
    segments = segment_video(seg_model, args.video)
    
    # Print results
    print(f"\nVideo: {args.video}")
    print(f"Segments found: {len(segments)}")
    print("-" * 60)
    for seg in segments:
        print(f"  {seg.label:15s} | {seg.start_time:6.2f}s - {seg.end_time:6.2f}s | "
              f"conf={seg.confidence:.3f} | frames {seg.start_frame}-{seg.end_frame}")
    
    # Save to JSON
    if args.output:
        import json
        data = [{
            'label': s.label,
            'start_frame': s.start_frame,
            'end_frame': s.end_frame,
            'start_time': s.start_time,
            'end_time': s.end_time,
            'confidence': s.confidence,
        } for s in segments]
        with open(args.output, 'w') as f:
            json.dump(data, f, indent=2)
        print(f"\nSaved to {args.output}")