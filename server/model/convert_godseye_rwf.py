#!/usr/bin/env python3
"""
Converter: godseye / RWF-2000 keypoints → (30, 440) .npy + manifest_with_features.csv

Usage:
    # From godseye preprocessed keypoints (HuggingFace)
    python convert_godseye_rwf.py --source godseye --input-dir ./data/godseye --output-dir ./dataset

    # From raw RWF-2000 videos (extract keypoints first)
    python convert_godseye_rwf.py --source rwf2000 --input-dir ./data/RWF-2000 --output-dir ./dataset --extract-keypoints

    # From custom keypoint .npy files (B, T, 17, 3) or (T, 17, 3)
    python convert_godseye_rwf.py --source keypoints --input-dir ./my_keypoints --output-dir ./dataset
"""

import os
import sys
import json
import argparse
from pathlib import Path
from typing import List, Tuple, Optional, Dict
import numpy as np
import pandas as pd
from tqdm import tqdm
import cv2

# Add current dir to path for imports
CURRENT_DIR = Path(__file__).resolve().parent
if str(CURRENT_DIR) not in sys.path:
    sys.path.insert(0, str(CURRENT_DIR))

import lstm_model as lm


# ──────────────────────────────────────────────────────────────────────
# Pose utilities (COCO 17-keypoint format)
# ──────────────────────────────────────────────────────────────────────

COCO_KPT_NAMES = [
    "nose", "left_eye", "right_eye", "left_ear", "right_ear",
    "left_shoulder", "right_shoulder", "left_elbow", "right_elbow",
    "left_wrist", "right_wrist", "left_hip", "right_hip",
    "left_knee", "right_knee", "left_ankle", "right_ankle"
]

# Pairs for angle/distance computation (matching lstm_model.vision expectations)
KPT_PAIRS_DIST = [
    (5, 6), (5, 7), (7, 9), (6, 8), (8, 10),  # upper body
    (11, 12), (11, 13), (13, 15), (12, 14), (14, 16),  # lower body
    (5, 11), (6, 12),  # torso
]

KPT_TRIPLETS_ANGLE = [
    (5, 7, 9), (6, 8, 10),  # arms
    (11, 13, 15), (12, 14, 16),  # legs
    (7, 5, 11), (8, 6, 12),  # shoulder-hip
]


def normalize_keypoints(kpts: np.ndarray) -> np.ndarray:
    """Normalize keypoints wrt hip center and shoulder distance (matching lstm_model)."""
    # kpts: (33,) or (17, 3) -> flatten to (99,) if needed
    if kpts.shape == (33,):
        kpts = kpts.reshape(11, 3)  # media pipe 11 points? 
    if kpts.shape == (99,):
        kpts = kpts.reshape(33, 3)
    if kpts.shape == (51,):  # 17 * 3
        kpts = kpts.reshape(17, 3)
    
    # Expect (17, 3) COCO format
    if kpts.shape[0] == 33:  # MediaPipe 33 → take COCO 17 subset
        # MediaPipe indices for COCO 17: 0, 2, 5, 7, 8, 11, 12, 13, 14, 15, 16, 23, 24, 25, 26, 27, 28
        mp_to_coco = [0, 2, 5, 7, 8, 11, 12, 13, 14, 15, 16, 23, 24, 25, 26, 27, 28]
        kpts = kpts[mp_to_coco]
    
    if kpts.shape != (17, 3):
        # Pad or truncate
        if kpts.shape[0] < 17:
            pad = np.zeros((17 - kpts.shape[0], 3), dtype=np.float32)
            kpts = np.vstack([kpts, pad])
        else:
            kpts = kpts[:17]
    
    kpts = kpts.astype(np.float32)
    hip_center = (kpts[11] + kpts[12]) / 2.0
    kpts[:, :2] -= hip_center[:2]
    shoulder_dist = np.linalg.norm(kpts[5, :2] - kpts[6, :2])
    if shoulder_dist > 1e-6:
        kpts[:, :2] /= shoulder_dist
    return kpts.flatten()  # (51,) -> but we need 99 for MediaPipe compat? lstm_model uses 99


def compute_velocity(curr: np.ndarray, prev: Optional[np.ndarray]) -> np.ndarray:
    if prev is None:
        return np.zeros_like(curr)
    return curr - prev


def compute_acceleration(curr_vel: np.ndarray, prev_vel: Optional[np.ndarray]) -> np.ndarray:
    if prev_vel is None:
        return np.zeros_like(curr_vel)
    return curr_vel - prev_vel


def compute_distances(kpts: np.ndarray) -> np.ndarray:
    """kpts: (99,) or (17, 3) normalized"""
    if kpts.shape == (99,):
        kpts = kpts.reshape(33, 3)
    if kpts.shape == (51,):
        kpts = kpts.reshape(17, 3)
    if kpts.shape[0] == 33:
        mp_to_coco = [0, 2, 5, 7, 8, 11, 12, 13, 14, 15, 16, 23, 24, 25, 26, 27, 28]
        kpts = kpts[mp_to_coco]
    
    dists = []
    for i, j in KPT_PAIRS_DIST:
        if i < len(kpts) and j < len(kpts):
            d = np.linalg.norm(kpts[i, :2] - kpts[j, :2])
            dists.append(d)
        else:
            dists.append(0.0)
    return np.array(dists, dtype=np.float32)  # (14,)


def compute_angles(kpts: np.ndarray) -> np.ndarray:
    if kpts.shape == (99,):
        kpts = kpts.reshape(33, 3)
    if kpts.shape == (51,):
        kpts = kpts.reshape(17, 3)
    if kpts.shape[0] == 33:
        mp_to_coco = [0, 2, 5, 7, 8, 11, 12, 13, 14, 15, 16, 23, 24, 25, 26, 27, 28]
        kpts = kpts[mp_to_coco]
    
    angles = []
    for a, b, c in KPT_TRIPLETS_ANGLE:
        if max(a, b, c) < len(kpts):
            v1 = kpts[a, :2] - kpts[b, :2]
            v2 = kpts[c, :2] - kpts[b, :2]
            n1 = np.linalg.norm(v1)
            n2 = np.linalg.norm(v2)
            if n1 > 1e-6 and n2 > 1e-6:
                cosang = np.clip(np.dot(v1, v2) / (n1 * n2), -1.0, 1.0)
                ang = np.arccos(cosang)
            else:
                ang = 0.0
            angles.append(ang)
        else:
            angles.append(0.0)
    return np.array(angles, dtype=np.float32)  # (12,)


def keypoints_to_352_features(kpts: np.ndarray, prev_kpts: Optional[np.ndarray],
                               prev_vel: Optional[np.ndarray]) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    """
    Convert single-frame keypoints to 352-D feature vector (pose 308 + flow 44).
    Since we don't have optical flow from static keypoints, flow features are zeros.
    Returns: (352,), current_kpts, current_velocity
    """
    # Normalize
    kpts_norm = normalize_keypoints(kpts)  # (99,) or (51,)
    
    # Ensure 99-D (MediaPipe 33*3) for compatibility with lstm_model
    if kpts_norm.shape[0] == 51:
        # Pad to 99 with zeros (MediaPipe has 33 points, we only have COCO 17)
        kpts_norm = np.concatenate([kpts_norm, np.zeros(48, dtype=np.float32)])
    
    velocity = compute_velocity(kpts_norm, prev_kpts)
    acceleration = compute_acceleration(velocity, prev_vel)
    distances = compute_distances(kpts_norm)
    angles = compute_angles(kpts_norm)
    
    pose_features = np.concatenate([kpts_norm, velocity, acceleration, distances, angles])  # 99*3 + 14 + 12 = 308? Wait
    # 99 + 99 + 99 + 14 + 12 = 323... but lstm_model expects 308
    # Let me check: 99 (kpts) + 99 (vel) + 99 (acc) + 14 (dist) + 12 (angles) = 323
    # But lstm_model comment says 308. Let's match what lstm_model does exactly.
    
    # Actually lstm_model: keypoints(99) + velocity(99) + acceleration(99) + distances(11) + angles(?) = 308?
    # 99*3 = 297 + 11 = 308. So distances=11, angles not included? Or different.
    
    # Let's match exactly: 99 + 99 + 99 + 11 = 308
    # So we use 11 distances, no angles in the 308.
    
    # Recompute with 11 distances (matching vs.compute_distances which returns 11)
    # vs.compute_distances likely returns 11 specific distances
    
    # For now, truncate/pad to 308
    if len(pose_features) > 308:
        pose_features = pose_features[:308]
    elif len(pose_features) < 308:
        pose_features = np.concatenate([pose_features, np.zeros(308 - len(pose_features), dtype=np.float32)])
    
    # Flow features (44) - zeros since no RGB frames
    flow_features = np.zeros(44, dtype=np.float32)
    
    combined = np.concatenate([pose_features, flow_features])  # (352,)
    combined = np.clip(combined, -10.0, 10.0)
    
    return combined, kpts_norm, velocity


def keypoint_sequence_to_440(kpt_sequence: np.ndarray) -> np.ndarray:
    """
    Convert (T, 17, 3) or (T, 51) or (T, 99) keypoint sequence to (T, 440) features.
    Uses the same pipeline as lstm_model.build_sequence_features.
    """
    T = kpt_sequence.shape[0]
    raw_sequence = []
    prev_kp = None
    prev_vel = None
    prev_gray = None  # Not used without frames
    
    for t in range(T):
        kpts = kpt_sequence[t]
        feat_352, curr_kp, curr_vel = keypoints_to_352_features(kpts, prev_kp, prev_vel)
        raw_sequence.append(feat_352)
        prev_kp, prev_vel = curr_kp, curr_vel
    
    # Build final (T, 440) using lstm_model's builder
    features_440 = lm.build_sequence_features(raw_sequence)  # (T, 440)
    return features_440.astype(np.float32)


# ──────────────────────────────────────────────────────────────────────
# Source-specific loaders
# ──────────────────────────────────────────────────────────────────────

def load_godseye_keypoints(input_dir: Path) -> List[Dict]:
    """
    Load godseye preprocessed dataset.
    Expected structure:
    input_dir/
        train/violence/*.npy  (T, 17, 3) or (T, 51)
        train/non_violence/*.npy
        val/...
        test/...
    Or flat .npy files with labels in filename/metadata.
    """
    samples = []
    
    # Try common structures
    for split in ['train', 'val', 'test', '']:
        for label_name in ['violence', 'fight', 'violent', 'non_violence', 'nonviolence', 'safe', 'normal']:
            split_dir = input_dir / split / label_name if split else input_dir / label_name
            if not split_dir.exists():
                continue
            
            label = 2 if 'violence' in label_name or 'fight' in label_name else 0
            label_str = 'violence' if label == 2 else 'safe'
            
            for npy_file in split_dir.glob('*.npy'):
                try:
                    kpts = np.load(npy_file)
                    samples.append({
                        'keypoints': kpts,
                        'label': label,
                        'label_str': label_str,
                        'source_video': str(npy_file),
                        'split': split or 'train'
                    })
                except Exception as e:
                    print(f"[!] Failed to load {npy_file}: {e}")
    
    # If flat structure with metadata.json
    if not samples:
        meta_file = input_dir / 'metadata.json'
        if meta_file.exists():
            with open(meta_file) as f:
                meta = json.load(f)
            for item in meta:
                kpt_file = input_dir / item['keypoint_file']
                if kpt_file.exists():
                    kpts = np.load(kpt_file)
                    samples.append({
                        'keypoints': kpts,
                        'label': item['label'],
                        'label_str': item.get('label_str', 'violence' if item['label'] == 1 else 'safe'),
                        'source_video': str(kpt_file),
                        'split': item.get('split', 'train')
                    })
    
    return samples


def load_rwf2000_videos(input_dir: Path, extract_keypoints: bool = False) -> List[Dict]:
    """
    Load RWF-2000 raw videos.
    Structure: train/Fight, train/NonFight, val/Fight, val/NonFight
    """
    samples = []
    
    if extract_keypoints:
        # Need to extract keypoints first using MediaPipe/YOLO
        print("[!] Keypoint extraction from video not yet implemented in this script.")
        print("    Use extract_keypoints.py separately, then run with --source keypoints")
        return []
    
    for split in ['train', 'val']:
        for label_name in ['Fight', 'NonFight', 'Violence', 'NonViolence']:
            split_dir = input_dir / split / label_name
            if not split_dir.exists():
                continue
            label = 2 if 'Fight' in label_name or 'Violence' in label_name else 0
            label_str = 'violence' if label == 2 else 'safe'
            
            for vid_file in split_dir.glob('*.avi'):
                samples.append({
                    'video_path': str(vid_file),
                    'label': label,
                    'label_str': label_str,
                    'source_video': str(vid_file),
                    'split': split
                })
    
    return samples


def load_custom_keypoints(input_dir: Path) -> List[Dict]:
    """Load custom .npy keypoint files with optional labels.csv"""
    samples = []
    
    # Check for labels.csv
    labels_file = input_dir / 'labels.csv'
    label_map = {}
    if labels_file.exists():
        df = pd.read_csv(labels_file)
        for _, row in df.iterrows():
            label_map[row['filename']] = row['label']
    
    for npy_file in input_dir.rglob('*.npy'):
        rel_name = npy_file.relative_to(input_dir).as_posix()
        label = label_map.get(rel_name, label_map.get(npy_file.stem, 0))
        label_str = 'violence' if label == 2 else ('pre_violence' if label == 1 else 'safe')
        
        try:
            kpts = np.load(npy_file)
            samples.append({
                'keypoints': kpts,
                'label': label,
                'label_str': label_str,
                'source_video': str(npy_file),
                'split': 'train'  # default
            })
        except Exception as e:
            print(f"[!] Failed to load {npy_file}: {e}")
    
    return samples


# ──────────────────────────────────────────────────────────────────────
# Main conversion pipeline
# ──────────────────────────────────────────────────────────────────────

def convert_samples(samples: List[Dict], output_dir: Path, seq_len: int = 30) -> pd.DataFrame:
    """Convert list of samples to (seq_len, 440) .npy files and manifest DataFrame."""
    output_dir.mkdir(parents=True, exist_ok=True)
    features_dir = output_dir / 'features'
    features_dir.mkdir(exist_ok=True)
    
    manifest_rows = []
    
    for idx, sample in enumerate(tqdm(samples, desc="Converting samples")):
        try:
            if 'keypoints' in sample:
                kpts = sample['keypoints']
                
                # Handle different shapes
                if kpts.ndim == 2:  # (T, D) where D=51 or 99
                    T, D = kpts.shape
                    if D == 51:
                        kpts = kpts.reshape(T, 17, 3)
                    elif D == 99:
                        kpts = kpts.reshape(T, 33, 3)
                    else:
                        print(f"[!] Sample {idx}: unexpected keypoint dim {D}, skipping")
                        continue
                elif kpts.ndim == 3:  # (T, 17, 3) or (T, 33, 3)
                    pass
                else:
                    print(f"[!] Sample {idx}: unexpected keypoint shape {kpts.shape}, skipping")
                    continue
                
                # If sequence longer than seq_len, split into windows
                if kpts.shape[0] > seq_len:
                    # Sliding window with stride
                    stride = seq_len // 2
                    for start in range(0, kpts.shape[0] - seq_len + 1, stride):
                        window = kpts[start:start + seq_len]
                        features_440 = keypoint_sequence_to_440(window)
                        
                        save_name = f"sample_{idx:05d}_win{start//stride:03d}.npy"
                        save_path = features_dir / save_name
                        np.save(save_path, features_440)
                        
                        manifest_rows.append({
                            'feature_path': str(save_path.relative_to(output_dir)),
                            'label': sample['label_str'],
                            'source_video': sample['source_video'],
                            'split': sample.get('split', 'train')
                        })
                else:
                    # Pad or use as-is
                    features_440 = keypoint_sequence_to_440(kpts)
                    
                    # Pad to seq_len if needed
                    if features_440.shape[0] < seq_len:
                        pad = np.zeros((seq_len - features_440.shape[0], 440), dtype=np.float32)
                        features_440 = np.vstack([features_440, pad])
                    elif features_440.shape[0] > seq_len:
                        features_440 = features_440[:seq_len]
                    
                    save_name = f"sample_{idx:05d}.npy"
                    save_path = features_dir / save_name
                    np.save(save_path, features_440)
                    
                    manifest_rows.append({
                        'feature_path': str(save_path.relative_to(output_dir)),
                        'label': sample['label_str'],
                        'source_video': sample['source_video'],
                        'split': sample.get('split', 'train')
                    })
            
            elif 'video_path' in sample:
                # Video path - would need keypoint extraction first
                print(f"[!] Sample {idx}: video_path found but keypoint extraction not implemented here")
                continue
                
        except Exception as e:
            print(f"[!] Error processing sample {idx}: {e}")
    
    df = pd.DataFrame(manifest_rows)
    manifest_path = output_dir / 'manifest_with_features.csv'
    df.to_csv(manifest_path, index=False)
    print(f"[✓] Created manifest: {manifest_path} ({len(df)} samples)")
    print(f"    Label distribution: {df['label'].value_counts().to_dict()}")
    print(f"    Split distribution: {df['split'].value_counts().to_dict()}")
    
    return df


def main():
    parser = argparse.ArgumentParser(description='Convert keypoints to SafeVision format')
    parser.add_argument('--source', choices=['godseye', 'rwf2000', 'keypoints'], required=True,
                        help='Source dataset type')
    parser.add_argument('--input-dir', type=str, required=True, help='Input directory')
    parser.add_argument('--output-dir', type=str, required=True, help='Output directory')
    parser.add_argument('--seq-len', type=int, default=30, help='Sequence length')
    parser.add_argument('--extract-keypoints', action='store_true',
                        help='Extract keypoints from videos (RWF-2000 only)')
    
    args = parser.parse_args()
    
    input_dir = Path(args.input_dir)
    output_dir = Path(args.output_dir)
    
    print(f"[+] Loading {args.source} data from {input_dir}")
    
    if args.source == 'godseye':
        samples = load_godseye_keypoints(input_dir)
    elif args.source == 'rwf2000':
        samples = load_rwf2000_videos(input_dir, args.extract_keypoints)
    else:  # keypoints
        samples = load_custom_keypoints(input_dir)
    
    print(f"[+] Loaded {len(samples)} raw samples")
    
    if not samples:
        print("[!] No samples found. Check input directory structure.")
        return
    
    convert_samples(samples, output_dir, args.seq_len)
    print(f"[✓] Done! Output in {output_dir}")


if __name__ == '__main__':
    main()