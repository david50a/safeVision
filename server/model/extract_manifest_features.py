import os
import sys
from pathlib import Path

# Ensure UTF-8 output on Windows console
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')

CURRENT_DIR = Path(__file__).resolve().parent
if str(CURRENT_DIR) not in sys.path:
    sys.path.insert(0, str(CURRENT_DIR))


import cv2
import torch
import numpy as np
import pandas as pd
from tqdm import tqdm

# Import the feature extractor directly from lstm_model
import lstm_model as lm


def extract_clip_features(video_path: str, start_s: float = None, end_s: float = None, seq_len: int = 30) -> np.ndarray:
    cap = cv2.VideoCapture(video_path)
    fps = cap.get(cv2.CAP_PROP_FPS) or 30.0

    if start_s is not None and end_s is not None:
        start_frame = int(start_s * fps)
        end_frame = int(end_s * fps)
        cap.set(cv2.CAP_PROP_POS_FRAMES, start_frame)
        total_frames = max(1, end_frame - start_frame)
    else:
        start_frame = 0
        total_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))

    if total_frames <= 0:
        cap.release()
        return np.zeros((seq_len, 440), dtype=np.float32)

    # Sample uniformly across the clip duration
    sampled_indices = set(np.linspace(0, total_frames - 1, seq_len, dtype=int))
    
    raw_sequence = []
    prev_kp, prev_vel, prev_gray = None, None, None
    curr_rel_idx = 0

    while cap.isOpened() and len(raw_sequence) < seq_len:
        ret, frame = cap.read()
        if not ret or (end_s is not None and (start_frame + curr_rel_idx) > end_frame):
            break

        if curr_rel_idx in sampled_indices:
            feat_352, prev_kp, prev_vel, prev_gray, _ = lm.extract_features(
                frame, prev_kp, prev_vel, prev_gray
            )
            raw_sequence.append(feat_352)

        curr_rel_idx += 1

    cap.release()

    # Zero-pad if video had fewer frames than seq_len
    while len(raw_sequence) < seq_len:
        raw_sequence.append(np.zeros(352, dtype=np.float32))

    # Convert (T, 352) -> (T, 440) using lstm_model's sequence builder
    features_440 = lm.build_sequence_features(raw_sequence[:seq_len])
    return features_440.astype(np.float32)


def resolve_video_path(path_str: str, base_dir: Path) -> Path:
    if not path_str or pd.isna(path_str):
        return None
    p = Path(path_str)
    if p.is_absolute():
        return p if p.exists() else None
    
    # Check relative to manifest directory
    candidate = base_dir / p
    if candidate.exists():
        return candidate
    
    # Check relative to current working directory
    if p.exists():
        return p
    return None


def process_manifest(manifest_csv: str, output_dir: str = "features_cache"):
    os.makedirs(output_dir, exist_ok=True)
    manifest_path = Path(manifest_csv).resolve()
    manifest_dir = manifest_path.parent

    df = pd.read_csv(manifest_path)
    feature_paths = []

    print(f"[+] Manifest directory: {manifest_dir}")
    print(f"[+] Processing {len(df)} samples from manifest...")

    for idx, row in tqdm(df.iterrows(), total=len(df)):
        save_path = os.path.join(output_dir, f"sample_{idx:05d}.npy")
        
        # Check if already extracted valid non-zero features
        needs_extraction = True
        if os.path.exists(save_path):
            try:
                cached = np.load(save_path)
                # If cached file is not all zeros and correct shape, keep it
                if cached.shape == (30, 440) and np.any(cached != 0):
                    needs_extraction = False
            except Exception:
                needs_extraction = True

        if needs_extraction:
            # Resolve clip_path or source_video relative to manifest_dir
            clip_file = resolve_video_path(row.get('clip_path'), manifest_dir)
            source_file = resolve_video_path(row.get('source_video'), manifest_dir)

            if clip_file:
                feat = extract_clip_features(str(clip_file))
            elif source_file:
                feat = extract_clip_features(
                    str(source_file), 
                    start_s=float(row['start_s']) if pd.notna(row.get('start_s')) else None, 
                    end_s=float(row['end_s']) if pd.notna(row.get('end_s')) else None
                )
            else:
                safe_clip = str(row.get('clip_path', '')).encode('ascii', errors='replace').decode('ascii')
                print(f"[!] Warning: missing video for row {idx} (clip: {safe_clip})")
                feat = np.zeros((30, 440), dtype=np.float32)


            np.save(save_path, feat)

        feature_paths.append(save_path)

    df['feature_path'] = feature_paths
    output_csv = "manifest_with_features.csv"
    df.to_csv(output_csv, index=False)
    print(f"[✓] Done! Updated manifest saved to {output_csv}")

if __name__ == "__main__":
    process_manifest(r"C:\Users\meir\Documents\pyhton\dataset\manifest.csv")

