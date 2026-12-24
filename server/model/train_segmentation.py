"""
Generate frame-level labels for segmentation training from existing clip-level dataset.
"""

import numpy as np
import json
from pathlib import Path
from typing import List, Tuple, Dict
import torch
from torch.utils.data import Dataset, DataLoader

from lstm_model_v15 import load_dataset


class SegmentationDataset(Dataset):
    """
    Dataset for temporal segmentation training.
    Converts clip-level labels to frame-level labels using temporal structure.
    """
    
    def __init__(
        self,
        features_path: str,
        sequence_length: int = 150,  # Longer sequences for full video context
        stride: int = 30,
        label_smoothing: float = 0.1,
    ):
        self.features, self.labels, self.ids = load_dataset(features_path)
        self.sequence_length = sequence_length
        self.stride = stride
        self.label_smoothing = label_smoothing
        
        # Create frame-level labels from clip-level labels
        # Assumption: each clip is 30 frames at 10fps = 3 seconds
        # We expand each clip label to frame-level
        self.frame_labels = self._expand_to_frame_labels()
        
        # Create sliding windows over the full sequence
        self.windows = self._create_windows()
        
        print(f"Loaded {len(self.features)} clips")
        print(f"Created {len(self.windows)} training windows of {sequence_length} frames")
    
    def _expand_to_frame_labels(self) -> np.ndarray:
        """Expand clip-level labels to frame-level."""
        # Each clip = 30 frames (sequence_length in original dataset)
        frames_per_clip = 30
        
        frame_labels = []
        for label in self.labels:
            frame_labels.extend([label] * frames_per_clip)
        
        return np.array(frame_labels, dtype=np.int64)
    
    def _create_windows(self) -> List[Tuple[int, int]]:
        """Create sliding windows over the concatenated sequence."""
        total_frames = len(self.frame_labels)
        windows = []
        
        for start in range(0, total_frames - self.sequence_length + 1, self.stride):
            end = start + self.sequence_length
            windows.append((start, end))
        
        return windows
    
    def __len__(self) -> int:
        return len(self.windows)
    
    def __getitem__(self, idx: int) -> Tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
        start, end = self.windows[idx]
        
        # Get features for this window
        # Need to map frame indices back to clip indices
        clip_start = start // 30
        clip_end = (end + 29) // 30  # Ceiling division
        
        window_features = self.features[clip_start:clip_end]
        
        # Concatenate and slice to exact window
        if len(window_features) > 1:
            concat_features = np.concatenate(window_features, axis=0)
        else:
            concat_features = window_features[0]
        
        # Slice to exact frame range
        frame_offset = start - clip_start * 30
        window_features = concat_features[frame_offset:frame_offset + self.sequence_length]
        
        # Pad if needed
        if len(window_features) < self.sequence_length:
            pad_len = self.sequence_length - len(window_features)
            window_features = np.pad(window_features, ((0, pad_len), (0, 0)), mode='edge')
        
        # Get frame labels
        window_labels = self.frame_labels[start:end]
        if len(window_labels) < self.sequence_length:
            pad_len = self.sequence_length - len(window_labels)
            window_labels = np.pad(window_labels, (0, pad_len), mode='edge')
        
        # Generate boundary labels (1 at class transitions)
        boundaries = np.zeros(self.sequence_length, dtype=np.float32)
        for t in range(1, self.sequence_length):
            if window_labels[t] != window_labels[t-1]:
                boundaries[t] = 1.0
        
        return (
            torch.tensor(window_features, dtype=torch.float32),
            torch.tensor(window_labels, dtype=torch.long),
            torch.tensor(boundaries, dtype=torch.float32),
        )


def create_boundary_labels_from_annotations(
    video_path: str,
    annotations: List[Dict],  # [{'start': sec, 'end': sec, 'label': str}, ...]
    fps: float = 10.0,
    total_frames: int = None,
) -> Tuple[np.ndarray, np.ndarray]:
    """
    Create frame-level labels and boundary labels from temporal annotations.
    
    Args:
        video_path: Path to video
        annotations: List of segments with start/end times and labels
        fps: Target FPS
        total_frames: Total frames (if known)
    
    Returns:
        frame_labels: (T,) per-frame class indices
        boundary_labels: (T,) boundary indicators
    """
    CLASS_MAP = {'safe': 0, 'pre_violence': 1, 'violence': 2}
    
    if total_frames is None:
        cap = cv2.VideoCapture(video_path)
        total_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT) / (cap.get(cv2.CAP_PROP_FPS) / fps))
        cap.release()
    
    frame_labels = np.zeros(total_frames, dtype=np.int64)
    boundary_labels = np.zeros(total_frames, dtype=np.float32)
    
    # Fill frame labels
    for ann in annotations:
        start_frame = int(ann['start'] * fps)
        end_frame = min(int(ann['end'] * fps), total_frames - 1)
        label_idx = CLASS_MAP.get(ann['label'], 0)
        frame_labels[start_frame:end_frame+1] = label_idx
    
    # Compute boundaries
    for t in range(1, total_frames):
        if frame_labels[t] != frame_labels[t-1]:
            boundary_labels[t] = 1.0
    
    return frame_labels, boundary_labels


def train_segmentation_model(
    train_data_path: str,
    val_data_path: str,
    base_checkpoint: str,
    output_dir: str,
    sequence_length: int = 150,
    batch_size: int = 8,
    num_epochs: int = 50,
    lr: float = 1e-4,
    device: str = 'auto',
):
    """Train the video segmentation model."""
    from video_segmentation import (
        VideoSegmentationModel,
        SegmentationTrainer,
        create_segmentation_model,
    )
    
    if device == 'auto':
        device = 'cuda' if torch.cuda.is_available() else 'cpu'
    
    # Create datasets
    train_dataset = SegmentationDataset(train_data_path, sequence_length=sequence_length)
    val_dataset = SegmentationDataset(val_data_path, sequence_length=sequence_length)
    
    train_loader = DataLoader(train_dataset, batch_size=batch_size, shuffle=True, num_workers=4)
    val_loader = DataLoader(val_dataset, batch_size=batch_size, shuffle=False, num_workers=4)
    
    # Create model
    seg_model = create_segmentation_model(base_checkpoint, variant='full')
    
    # Unfreeze base for fine-tuning
    seg_model.unfreeze_base()
    
    # Trainer
    trainer = SegmentationTrainer(seg_model, device=device, lr=lr)
    
    # Training loop
    best_miou = 0
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    
    for epoch in range(num_epochs):
        # Train
        train_losses = []
        for features, labels, boundaries in train_loader:
            loss_dict = trainer.train_step(features, labels, boundaries)
            train_losses.append(loss_dict['loss'])
        
        # Validate
        val_features, val_labels, val_boundaries = [], [], []
        for features, labels, boundaries in val_loader:
            val_features.append(features)
            val_labels.append(labels)
            val_boundaries.append(boundaries)
        
        val_features = torch.cat(val_features, dim=0)
        val_labels = torch.cat(val_labels, dim=0)
        val_boundaries = torch.cat(val_boundaries, dim=0)
        
        val_metrics = trainer.validate(val_features, val_labels, val_boundaries)
        
        avg_train_loss = np.mean(train_losses)
        print(f"Epoch {epoch+1}/{num_epochs} | "
              f"Train Loss: {avg_train_loss:.4f} | "
              f"Val Loss: {val_metrics['val_loss']:.4f} | "
              f"Val Acc: {val_metrics['val_acc']:.4f} | "
              f"Val mIoU: {val_metrics['val_miou']:.4f}")
        
        # Save best
        if val_metrics['val_miou'] > best_miou:
            best_miou = val_metrics['val_miou']
            torch.save({
                'model_state_dict': seg_model.state_dict(),
                'epoch': epoch,
                'miou': best_miou,
            }, output_path / 'best_segmentation.pt')
            print(f"  -> Saved best model (mIoU: {best_miou:.4f})")
    
    print(f"Training complete. Best mIoU: {best_miou:.4f}")


if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description='Train Video Segmentation Model')
    parser.add_argument('--train_data', required=True)
    parser.add_argument('--val_data', required=True)
    parser.add_argument('--base_model', required=True)
    parser.add_argument('--output_dir', required=True)
    parser.add_argument('--seq_len', type=int, default=150)
    parser.add_argument('--batch_size', type=int, default=8)
    parser.add_argument('--epochs', type=int, default=50)
    parser.add_argument('--lr', type=float, default=1e-4)
    
    args = parser.parse_args()
    
    train_segmentation_model(
        args.train_data,
        args.val_data,
        args.base_model,
        args.output_dir,
        sequence_length=args.seq_len,
        batch_size=args.batch_size,
        num_epochs=args.epochs,
        lr=args.lr,
    )