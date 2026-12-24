#!/usr/bin/env python3
"""
XD-Violence Dataset Downloader + Temporal Splitter
Creates safe / pre_violence / violence windows from frame-level annotations.

XD-Violence has untrimmed videos with temporal annotations marking violence onset.
We create:
- safe: frames well before violence onset
- pre_violence: frames immediately before onset (configurable window)
- violence: frames at/after onset

Usage:
    python download_xd_violence.py --output-dir ./data/xd_violence --pre-window-seconds 3 --safe-margin-seconds 5
"""

import os
import sys
import json
import argparse
import subprocess
import zipfile
import shutil
from pathlib import Path
from typing import List, Dict, Tuple, Optional
import pandas as pd
import numpy as np
from tqdm import tqdm
import cv2

# Add current dir to path
CURRENT_DIR = Path(__file__).resolve().parent
if str(CURRENT_DIR) not in sys.path:
    sys.path.insert(0, str(CURRENT_DIR))

import lstm_model as lm


# ──────────────────────────────────────────────────────────────────────
# Configuration
# ──────────────────────────────────────────────────────────────────────

XD_VIOLENCE_URLS = {
    'videos': 'https://roc-ng.github.io/XD-Violence/',  # Main page with links
    'annotations': 'https://github.com/roc-ng/XD-Violence/raw/master/annotations/annotations.txt',
    # Video download requires running their script or manual download
}

# Expected structure after download:
# xd_violence/
#   videos/
#     train/
#     test/
#   annotations.txt  (format: video_name, start_frame, end_frame, label)


def download_xd_violence(output_dir: Path, use_gdown: bool = True) -> bool:
    """
    Download XD-Violence dataset.
    Note: XD-Violence is ~4.7 GB. The official way is via their GitHub script.
    """
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    
    videos_dir = output_dir / 'videos'
    annotations_file = output_dir / 'annotations.txt'
    
    print(f"[+] Downloading XD-Violence to {output_dir}")
    
    # Download annotations
    if not annotations_file.exists():
        print("[+] Downloading annotations...")
        try:
            import urllib.request
            urllib.request.urlretrieve(XD_VIOLENCE_URLS['annotations'], annotations_file)
            print(f"[✓] Annotations saved to {annotations_file}")
        except Exception as e:
            print(f"[!] Failed to download annotations: {e}")
            return False
    
    # Videos - XD-Violence provides a download script
    download_script = output_dir / 'download_xd.sh'
    if not download_script.exists():
        script_content = '''#!/bin/bash
# XD-Violence download script (from official repo)
cd videos
wget -c http://roc-ng.github.io/XD-Violence/XD_Violence.zip
unzip XD_Violence.zip
rm XD_Violence.zip
'''
        download_script.write_text(script_content)
        os.chmod(download_script, 0o755)
    
    # Check if videos already exist
    if videos_dir.exists() and any(videos_dir.rglob('*.mp4')):
        print("[✓] Videos already present")
        return True
    
    print("[!] XD-Violence videos require manual download (~4.7 GB)")
    print("    Options:")
    print("    1. Run the download script: bash download_xd.sh (in output_dir)")
    print("    2. Download from: https://roc-ng.github.io/XD-Violence/")
    print("    3. Use gdown if you have the Google Drive link")
    print("")
    print("    After download, ensure structure:")
    print("      {output_dir}/videos/train/*.mp4")
    print("      {output_dir}/videos/test/*.mp4")
    
    return False


def parse_annotations(annotations_file: Path) -> pd.DataFrame:
    """Parse XD-Violence annotations.txt"""
    # Format: video_name, start_frame, end_frame, label
    # label: A=abnormal (violence), N=normal
    rows = []
    with open(annotations_file) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) >= 4:
                video_name = parts[0]
                start_frame = int(parts[1])
                end_frame = int(parts[2])
                label = parts[3]
                rows.append({
                    'video_name': video_name,
                    'start_frame': start_frame,
                    'end_frame': end_frame,
                    'label': label,
                    'is_violence': label == 'A'
                })
    return pd.DataFrame(rows)


def find_video_file(videos_dir: Path, video_name: str) -> Optional[Path]:
    """Find video file in train/test subdirs."""
    for split in ['train', 'test']:
        for ext in ['.mp4', '.avi', '.MP4', '.AVI']:
            candidate = videos_dir / split / f"{video_name}{ext}"
            if candidate.exists():
                return candidate
            # Also try without extension if video_name already has it
            candidate = videos_dir / split / video_name
            if candidate.exists():
                return candidate
    return None


def extract_features_from_video_segment(
    video_path: Path,
    start_frame: int,
    end_frame: int,
    seq_len: int = 30,
    target_fps: int = 10
) -> np.ndarray:
    """Extract (seq_len, 440) features from a video segment."""
    cap = cv2.VideoCapture(str(video_path))
    if not cap.isOpened():
        return np.zeros((seq_len, 440), dtype=np.float32)
    
    video_fps = cap.get(cv2.CAP_PROP_FPS) or 30.0
    frame_interval = max(1, int(video_fps / target_fps))
    
    # We need to sample seq_len frames uniformly from [start_frame, end_frame]
    total_frames_in_segment = end_frame - start_frame
    if total_frames_in_segment <= 0:
        cap.release()
        return np.zeros((seq_len, 440), dtype=np.float32)
    
    sampled_indices = set(np.linspace(0, total_frames_in_segment - 1, seq_len, dtype=int))
    
    raw_sequence = []
    prev_kp, prev_vel, prev_gray = None, None, None
    curr_rel_idx = 0
    
    cap.set(cv2.CAP_PROP_POS_FRAMES, start_frame)
    
    while cap.isOpened() and len(raw_sequence) < seq_len:
        ret, frame = cap.read()
        if not ret:
            break
        abs_frame_idx = start_frame + curr_rel_idx
        if abs_frame_idx > end_frame:
            break
        
        if curr_rel_idx in sampled_indices:
            feat_352, prev_kp, prev_vel, prev_gray, _ = lm.extract_features(
                frame, prev_kp, prev_vel, prev_gray
            )
            raw_sequence.append(feat_352)
        
        curr_rel_idx += 1
    
    cap.release()
    
    # Pad if needed
    while len(raw_sequence) < seq_len:
        raw_sequence.append(np.zeros(352, dtype=np.float32))
    
    # Convert to (seq_len, 440)
    features_440 = lm.build_sequence_features(raw_sequence[:seq_len])
    return features_440.astype(np.float32)


def create_windows_from_annotations(
    annotations_df: pd.DataFrame,
    videos_dir: Path,
    output_dir: Path,
    seq_len: int = 30,
    pre_window_seconds: float = 3.0,
    safe_margin_seconds: float = 5.0,
    target_fps: int = 10
) -> pd.DataFrame:
    """
    Create safe / pre_violence / violence windows from annotations.
    
    For each violence video (label A):
    - violence: windows covering [onset_frame, onset_frame + window]
    - pre_violence: windows covering [onset_frame - pre_window, onset_frame]
    - safe: windows from normal videos (label N) OR far before onset in violence videos
    
    For normal videos (label N):
    - safe: random windows throughout
    """
    output_dir = Path(output_dir)
    features_dir = output_dir / 'features'
    features_dir.mkdir(parents=True, exist_ok=True)
    
    manifest_rows = []
    sample_idx = 0
    
    # Group by video
    for video_name, group in tqdm(annotations_df.groupby('video_name'), desc="Processing videos"):
        video_path = find_video_file(videos_dir, video_name)
        if video_path is None:
            print(f"[!] Video not found: {video_name}")
            continue
        
        # Get video properties
        cap = cv2.VideoCapture(str(video_path))
        fps = cap.get(cv2.CAP_PROP_FPS) or 30.0
        total_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
        cap.release()
        
        # Find violence segments
        violence_segments = group[group['is_violence']]
        
        if len(violence_segments) > 0:
            # Has violence - create all three classes
            for _, seg in violence_segments.iterrows():
                onset_frame = seg['start_frame']
                end_frame = seg['end_frame']
                
                # 1. VIOLENCE windows: at and after onset
                violence_start = onset_frame
                violence_end = min(end_frame, onset_frame + int(5 * fps))  # 5 seconds of violence
                
                for win_start in range(violence_start, violence_end, seq_len // 2):
                    win_end = min(win_start + seq_len, violence_end)
                    if win_end - win_start < seq_len // 2:
                        break
                    
                    features = extract_features_from_video_segment(
                        video_path, win_start, win_end, seq_len, target_fps
                    )
                    
                    save_name = f"sample_{sample_idx:06d}.npy"
                    save_path = features_dir / save_name
                    np.save(save_path, features)
                    
                    manifest_rows.append({
                        'feature_path': str(save_path.relative_to(output_dir)),
                        'label': 'violence',
                        'source_video': str(video_path.relative_to(output_dir)),
                        'split': 'train' if 'train' in str(video_path) else 'test'
                    })
                    sample_idx += 1
                
                # 2. PRE_VIOLENCE windows: before onset
                pre_start = max(0, onset_frame - int(pre_window_seconds * fps))
                pre_end = onset_frame
                
                for win_start in range(pre_start, pre_end, seq_len // 2):
                    win_end = min(win_start + seq_len, pre_end)
                    if win_end - win_start < seq_len // 2:
                        break
                    
                    features = extract_features_from_video_segment(
                        video_path, win_start, win_end, seq_len, target_fps
                    )
                    
                    save_name = f"sample_{sample_idx:06d}.npy"
                    save_path = features_dir / save_name
                    np.save(save_path, features)
                    
                    manifest_rows.append({
                        'feature_path': str(save_path.relative_to(output_dir)),
                        'label': 'pre_violence',
                        'source_video': str(video_path.relative_to(output_dir)),
                        'split': 'train' if 'train' in str(video_path) else 'test'
                    })
                    sample_idx += 1
                
                # 3. SAFE windows: well before pre_violence window
                safe_end = pre_start - int(safe_margin_seconds * fps)
                if safe_end > seq_len:
                    safe_start = 0
                    for win_start in range(safe_start, safe_end, seq_len):
                        win_end = min(win_start + seq_len, safe_end)
                        if win_end - win_start < seq_len:
                            break
                        
                        features = extract_features_from_video_segment(
                            video_path, win_start, win_end, seq_len, target_fps
                        )
                        
                        save_name = f"sample_{sample_idx:06d}.npy"
                        save_path = features_dir / save_name
                        np.save(save_path, features)
                        
                        manifest_rows.append({
                            'feature_path': str(save_path.relative_to(output_dir)),
                            'label': 'safe',
                            'source_video': str(video_path.relative_to(output_dir)),
                            'split': 'train' if 'train' in str(video_path) else 'test'
                        })
                        sample_idx += 1
        else:
            # Normal video (label N) - all safe
            # Sample windows throughout the video
            for win_start in range(0, total_frames - seq_len, seq_len * 3):  # stride 3x seq_len
                win_end = win_start + seq_len
                if win_end > total_frames:
                    break
                
                features = extract_features_from_video_segment(
                    video_path, win_start, win_end, seq_len, target_fps
                )
                
                save_name = f"sample_{sample_idx:06d}.npy"
                save_path = features_dir / save_name
                np.save(save_path, features)
                
                manifest_rows.append({
                    'feature_path': str(save_path.relative_to(output_dir)),
                    'label': 'safe',
                    'source_video': str(video_path.relative_to(output_dir)),
                    'split': 'train' if 'train' in str(video_path) else 'test'
                })
                sample_idx += 1
    
    df = pd.DataFrame(manifest_rows)
    manifest_path = output_dir / 'manifest_with_features.csv'
    df.to_csv(manifest_path, index=False)
    print(f"[✓] Created manifest: {manifest_path} ({len(df)} samples)")
    print(f"    Label distribution: {df['label'].value_counts().to_dict()}")
    print(f"    Split distribution: {df['split'].value_counts().to_dict()}")
    
    return df


def main():
    parser = argparse.ArgumentParser(description='Download and process XD-Violence for SafeVision')
    parser.add_argument('--output-dir', type=str, required=True, help='Output directory')
    parser.add_argument('--seq-len', type=int, default=30, help='Sequence length')
    parser.add_argument('--pre-window-seconds', type=float, default=3.0,
                        help='Seconds before onset for pre_violence')
    parser.add_argument('--safe-margin-seconds', type=float, default=5.0,
                        help='Seconds before pre_violence for safe')
    parser.add_argument('--target-fps', type=int, default=10, help='Target FPS for sampling')
    parser.add_argument('--download-only', action='store_true', help='Only download, do not process')
    parser.add_argument('--process-only', action='store_true', help='Only process existing download')
    
    args = parser.parse_args()
    
    output_dir = Path(args.output_dir)
    
    if not args.process_only:
        success = download_xd_violence(output_dir)
        if args.download_only or not success:
            return
    
    if not args.download_only:
        annotations_file = output_dir / 'annotations.txt'
        videos_dir = output_dir / 'videos'
        
        if not annotations_file.exists():
            print(f"[!] Annotations not found: {annotations_file}")
            return
        
        if not videos_dir.exists():
            print(f"[!] Videos directory not found: {videos_dir}")
            return
        
        print("[+] Parsing annotations...")
        annotations_df = parse_annotations(annotations_file)
        print(f"[+] Found {len(annotations_df)} annotations across {annotations_df['video_name'].nunique()} videos")
        
        print("[+] Creating windows...")
        create_windows_from_annotations(
            annotations_df,
            videos_dir,
            output_dir,
            seq_len=args.seq_len,
            pre_window_seconds=args.pre_window_seconds,
            safe_margin_seconds=args.safe_margin_seconds,
            target_fps=args.target_fps
        )
        
        print(f"[✓] Done! Ready for training: {output_dir}/manifest_with_features.csv")


if __name__ == '__main__':
    main()