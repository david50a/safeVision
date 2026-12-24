#!/usr/bin/env python3
"""
Convert the existing combined_training_set .npz files to manifest_with_features.csv format
for use with train_safevision.py
"""

import os
import sys
import numpy as np
import pandas as pd
from pathlib import Path

# Add current dir to path
CURRENT_DIR = Path(__file__).resolve().parent
if str(CURRENT_DIR) not in sys.path:
    sys.path.insert(0, str(CURRENT_DIR))


def convert_npz_to_manifest(npz_path: str, output_dir: Path, split: str):
    """Convert a single .npz file to .npy features + manifest rows."""
    from tqdm import tqdm
    
    data = np.load(npz_path)
    features = data['features']  # (N, 30, 440)
    labels = data['labels']      # (N,)
    video_ids = data['video_ids']  # (N,)
    
    label_map = {0: 'safe', 1: 'pre_violence', 2: 'violence'}
    
    features_dir = output_dir / 'features'
    features_dir.mkdir(parents=True, exist_ok=True)
    
    manifest_rows = []
    
    print(f"[+] Converting {split}: {len(features)} samples")
    
    for i in tqdm(range(len(features)), desc=f"  {split}"):
        feat = features[i].astype(np.float32)
        label = int(labels[i])
        video_id = str(video_ids[i])
        
        # Save individual feature file
        save_name = f"{split}_{i:06d}.npy"
        save_path = features_dir / save_name
        np.save(save_path, feat)
        
        manifest_rows.append({
            'feature_path': str(save_path.relative_to(output_dir)),
            'label': label_map.get(label, 'safe'),
            'source_video': video_id,
            'split': split
        })
    
    return manifest_rows


def main():
    import argparse
    from tqdm import tqdm
    
    parser = argparse.ArgumentParser(description='Convert .npz to manifest format')
    parser.add_argument('--input-dir', type=str, 
                        default='C:/safeVision/server/model/dataset/dataset/combined_training_set',
                        help='Directory containing train.npz, val.npz, test.npz')
    parser.add_argument('--output-dir', type=str,
                        default='C:/safeVision/server/model/dataset',
                        help='Output directory for manifest and features')
    
    args = parser.parse_args()
    
    input_dir = Path(args.input_dir)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    
    all_rows = []
    
    for split in ['train', 'val', 'test']:
        npz_path = input_dir / f'{split}.npz'
        if not npz_path.exists():
            print(f"[!] Missing {npz_path}")
            continue
        
        rows = convert_npz_to_manifest(str(npz_path), output_dir, split)
        all_rows.extend(rows)
        print(f"  {split}: {len(rows)} samples")
    
    # Create final manifest
    df = pd.DataFrame(all_rows)
    manifest_path = output_dir / 'manifest_with_features.csv'
    df.to_csv(manifest_path, index=False)
    
    print(f"\n[✓] Manifest created: {manifest_path}")
    print(f"    Total samples: {len(df)}")
    print(f"    Label distribution: {df['label'].value_counts().to_dict()}")
    print(f"    Split distribution: {df['split'].value_counts().to_dict()}")
    
    return 0


if __name__ == '__main__':
    sys.exit(main())