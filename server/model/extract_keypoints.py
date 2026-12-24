#!/usr/bin/env python3
"""
Extract pose keypoints from videos using MediaPipe Pose.

Usage:
    python extract_keypoints.py --input-dir ./data/RWF-2000 --output-dir ./data/keypoints
    python extract_keypoints.py --input-dir ./data/videos --output-dir ./data/keypoints --recursive
"""

import os
import sys
import argparse
from pathlib import Path
from typing import List, Tuple
import cv2
import numpy as np
from tqdm import tqdm

# Add current dir to path
CURRENT_DIR = Path(__file__).resolve().parent
if str(CURRENT_DIR) not in sys.path:
    sys.path.insert(0, str(CURRENT_DIR))

import lstm_model as lm


def extract_keypoints_from_video(
    video_path: Path,
    output_dir: Path,
    target_fps: int = 10,
    max_frames: int = 900,  # 30 seconds at 30fps
) -> bool:
    """Extract MediaPipe pose keypoints from a video and save as .npy"""
    cap = cv2.VideoCapture(str(video_path))
    if not cap.isOpened():
        print(f"[!] Cannot open: {video_path}")
        return False
    
    video_fps = cap.get(cv2.CAP_PROP_FPS) or 30.0
    total_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
    frame_interval = max(1, int(video_fps / target_fps))
    
    # Limit frames
    max_frames = min(max_frames, total_frames)
    
    detector = lm.get_detector()
    
    keypoints_list = []
    frame_idx = 0
    saved_count = 0
    
    with tqdm(total=max_frames // frame_interval, desc=f"  {video_path.name}", leave=False) as pbar:
        while cap.isOpened() and saved_count < max_frames // frame_interval:
            for _ in range(frame_interval):
                if not cap.grab():
                    break
            ret, frame = cap.read()
            if not ret:
                break
            
            if frame_idx % frame_interval == 0:
                # Extract keypoints
                img_rgb = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)
                mp_image = lm.mp.Image(image_format=lm.mp.ImageFormat.SRGB, data=img_rgb)
                results = detector.detect(mp_image)
                
                if results.pose_landmarks and len(results.pose_landmarks) > 0:
                    # Get first person's keypoints
                    kpts = []
                    for lm_kpt in results.pose_landmarks[0]:
                        kpts.extend([lm_kpt.x, lm_kpt.y, lm_kpt.z])
                    keypoints_list.append(np.array(kpts, dtype=np.float32))  # (99,)
                else:
                    keypoints_list.append(np.zeros(99, dtype=np.float32))
                
                saved_count += 1
                pbar.update(1)
            
            frame_idx += 1
    
    cap.release()
    
    if not keypoints_list:
        print(f"[!] No keypoints extracted from {video_path}")
        return False
    
    # Save as (T, 99) array
    keypoints_array = np.stack(keypoints_list)  # (T, 99)
    
    # Create output path preserving directory structure
    rel_path = video_path.relative_to(video_path.parents[2]) if len(video_path.parents) > 2 else video_path.name
    out_path = output_dir / rel_path.with_suffix('.npy')
    out_path.parent.mkdir(parents=True, exist_ok=True)
    
    np.save(out_path, keypoints_array)
    return True


def main():
    parser = argparse.ArgumentParser(description='Extract MediaPipe pose keypoints from videos')
    parser.add_argument('--input-dir', type=str, required=True, help='Input video directory')
    parser.add_argument('--output-dir', type=str, required=True, help='Output keypoints directory')
    parser.add_argument('--target-fps', type=int, default=10, help='Target FPS for extraction')
    parser.add_argument('--max-frames', type=int, default=900, help='Max frames per video')
    parser.add_argument('--recursive', action='store_true', help='Search recursively')
    parser.add_argument('--extensions', nargs='+', default=['.mp4', '.avi', '.mov', '.mkv'],
                        help='Video file extensions')
    
    args = parser.parse_args()
    
    input_dir = Path(args.input_dir)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    
    # Find video files
    video_files = []
    if args.recursive:
        for ext in args.extensions:
            video_files.extend(input_dir.rglob(f'*{ext}'))
            video_files.extend(input_dir.rglob(f'*{ext.upper()}'))
    else:
        for ext in args.extensions:
            video_files.extend(input_dir.glob(f'*{ext}'))
            video_files.extend(input_dir.glob(f'*{ext.upper()}'))
    
    if not video_files:
        print(f"[!] No videos found in {input_dir}")
        return 1
    
    print(f"[+] Found {len(video_files)} videos")
    print(f"[+] Output: {output_dir}")
    
    success_count = 0
    for video_path in tqdm(video_files, desc="Processing videos"):
        try:
            if extract_keypoints_from_video(video_path, output_dir, args.target_fps, args.max_frames):
                success_count += 1
        except Exception as e:
            print(f"[!] Error processing {video_path}: {e}")
    
    print(f"\n[✓] Done: {success_count}/{len(video_files)} videos processed")
    print(f"[+] Keypoints saved to: {output_dir}")
    
    # Create labels.csv for convert_godseye_rwf.py
    labels_rows = []
    for npy_file in output_dir.rglob('*.npy'):
        rel = npy_file.relative_to(output_dir)
        # Infer label from path (Fight/Violence -> 2, NonFight/Normal -> 0)
        parts = rel.parts
        label = 0
        for part in parts:
            if any(x in part.lower() for x in ['fight', 'violence', 'violent']):
                label = 2
                break
            elif any(x in part.lower() for x in ['nonfight', 'nonviolent', 'normal', 'safe']):
                label = 0
                break
        labels_rows.append({'filename': str(rel), 'label': label})
    
    if labels_rows:
        labels_df = pd.DataFrame(labels_rows)
        labels_path = output_dir / 'labels.csv'
        labels_df.to_csv(labels_path, index=False)
        print(f"[+] Created labels.csv: {labels_path}")
        print(f"    Label distribution: {labels_df['label'].value_counts().to_dict()}")
    
    return 0


if __name__ == '__main__':
    try:
        import pandas as pd
    except ImportError:
        import subprocess
        subprocess.check_call([sys.executable, '-m', 'pip', 'install', 'pandas'])
        import pandas as pd
    
    sys.exit(main())