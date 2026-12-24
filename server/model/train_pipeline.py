#!/usr/bin/env python3
"""
End-to-End SafeVision Training Pipeline

This script orchestrates the complete pipeline:
1. Download/convert datasets (godseye, RWF-2000, XD-Violence)
2. Mine 3-class samples (safe / pre_violence / violence) using a seed model
3. Extract features and create manifest_with_features.csv
4. Train SafeVisionLSTMv15 with proper validation
5. Export best model to ONNX for deployment

Usage:
    # Full pipeline from scratch
    python train_pipeline.py --full --data-dir ./data --output-dir ./runs/exp001

    # Resume from existing manifest
    python train_pipeline.py --manifest ./dataset/manifest_with_features.csv --output-dir ./runs/exp001

    # Just train with existing manifest
    python train_pipeline.py --train-only --manifest ./dataset/manifest_with_features.csv --output-dir ./runs/exp001
"""

import os
import sys
import argparse
import subprocess
import json
from pathlib import Path
from typing import Optional
import pandas as pd

# Add current dir to path
CURRENT_DIR = Path(__file__).resolve().parent
if str(CURRENT_DIR) not in sys.path:
    sys.path.insert(0, str(CURRENT_DIR))


def run_cmd(cmd: list, cwd: Optional[Path] = None, env: Optional[dict] = None) -> bool:
    """Run command and return success."""
    print(f"[+] Running: {' '.join(cmd)}")
    try:
        result = subprocess.run(cmd, cwd=cwd, env=env, check=True, capture_output=False)
        return True
    except subprocess.CalledProcessError as e:
        print(f"[!] Command failed with exit code {e.returncode}")
        return False


def step_convert_godseye(data_dir: Path, output_dir: Path) -> bool:
    """Convert godseye/RWF-2000 keypoints to SafeVision format."""
    print("\n" + "="*60)
    print("STEP 1: Convert godseye/RWF-2000 keypoints")
    print("="*60)
    
    # Check for godseye data
    godseye_dir = data_dir / 'godseye'
    rwf_dir = data_dir / 'RWF-2000'
    keypoints_dir = data_dir / 'keypoints'
    
    if godseye_dir.exists():
        print(f"[+] Found godseye data at {godseye_dir}")
        cmd = [
            sys.executable, 'convert_godseye_rwf.py',
            '--source', 'godseye',
            '--input-dir', str(godseye_dir),
            '--output-dir', str(output_dir),
            '--seq-len', '30'
        ]
        return run_cmd(cmd)
    elif rwf_dir.exists():
        print(f"[+] Found RWF-2000 data at {rwf_dir}")
        print("[!] RWF-2000 requires keypoint extraction first")
        print("    Run: python extract_keypoints.py --input-dir ./data/RWF-2000 --output-dir ./data/keypoints")
        return False
    elif keypoints_dir.exists():
        print(f"[+] Found custom keypoints at {keypoints_dir}")
        cmd = [
            sys.executable, 'convert_godseye_rwf.py',
            '--source', 'keypoints',
            '--input-dir', str(keypoints_dir),
            '--output-dir', str(output_dir),
            '--seq-len', '30'
        ]
        return run_cmd(cmd)
    else:
        print("[!] No godseye/RWF-2000/keypoints data found")
        print(f"    Expected one of: {godseye_dir}, {rwf_dir}, {keypoints_dir}")
        return False


def step_download_xd_violence(data_dir: Path, output_dir: Path) -> bool:
    """Download and process XD-Violence dataset."""
    print("\n" + "="*60)
    print("STEP 2: Download/Process XD-Violence")
    print("="*60)
    
    xd_dir = data_dir / 'xd_violence'
    
    # Check if already processed
    manifest = xd_dir / 'manifest_with_features.csv'
    if manifest.exists():
        print(f"[✓] XD-Violence already processed: {manifest}")
        # Copy to output_dir
        import shutil
        shutil.copy(manifest, output_dir / 'manifest_xd.csv')
        features_src = xd_dir / 'features'
        features_dst = output_dir / 'features_xd'
        if features_src.exists():
            shutil.copytree(features_src, features_dst, dirs_exist_ok=True)
        return True
    
    print("[+] Downloading XD-Violence...")
    cmd = [
        sys.executable, 'download_xd_violence.py',
        '--output-dir', str(xd_dir),
        '--seq-len', '30',
        '--pre-window-seconds', '3.0',
        '--safe-margin-seconds', '5.0',
        '--target-fps', '10'
    ]
    
    # This will prompt for manual download if needed
    success = run_cmd(cmd)
    
    if success and (xd_dir / 'manifest_with_features.csv').exists():
        import shutil
        shutil.copy(xd_dir / 'manifest_with_features.csv', output_dir / 'manifest_xd.csv')
        features_src = xd_dir / 'features'
        features_dst = output_dir / 'features_xd'
        if features_src.exists():
            shutil.copytree(features_src, features_dst, dirs_exist_ok=True)
        return True
    
    return False


def step_mine_previolence(data_dir: Path, output_dir: Path, seed_model: Path) -> bool:
    """Mine 3-class samples from violence videos using seed model."""
    print("\n" + "="*60)
    print("STEP 3: Mine 3-class samples (safe/pre_violence/violence)")
    print("="*60)
    
    # Look for violence videos
    violence_dirs = [
        data_dir / 'RWF-2000' / 'train' / 'Fight',
        data_dir / 'RWF-2000' / 'val' / 'Fight',
        data_dir / 'RWF-2000' / 'train' / 'Violence',
        data_dir / 'RWF-2000' / 'val' / 'Violence',
        data_dir / 'RLVS' / 'violence',
        data_dir / 'videos' / 'violence',
        output_dir / 'violence_videos',  # User can place videos here
    ]
    
    dataset_path = None
    for d in violence_dirs:
        if d.exists() and any(d.glob('*.mp4')):
            dataset_path = d.parent
            break
    
    if dataset_path is None:
        print("[!] No violence videos found for mining")
        print(f"    Checked: {[str(d) for d in violence_dirs]}")
        print("    Place violence videos in ./data/RWF-2000/train/Fight or similar")
        return False
    
    print(f"[+] Found violence videos in {dataset_path}")
    
    cmd = [
        sys.executable, 'build_previolence_dataset.py',
        '--dataset', str(dataset_path),
        '--model', str(seed_model),
        '--output', str(output_dir / 'mined'),
        '--mode', 'mine',
        '--threshold', '0.50',
        '--target-fps', '10',
        '--max-samples', '500',
        '--split', 'violence'
    ]
    
    return run_cmd(cmd)


def step_merge_manifests(output_dir: Path) -> bool:
    """Merge all manifests into final manifest_with_features.csv."""
    print("\n" + "="*60)
    print("STEP 4: Merge manifests")
    print("="*60)
    
    manifests = []
    
    # Check for various manifest files
    candidates = [
        output_dir / 'manifest_with_features.csv',  # from convert_godseye_rwf
        output_dir / 'manifest_xd.csv',  # from XD-Violence
        output_dir / 'mined' / 'manifest_with_features.csv',  # from mining
    ]
    
    for m in candidates:
        if m.exists():
            df = pd.read_csv(m)
            # Ensure feature_path is relative to output_dir
            if 'feature_path' in df.columns:
                df['feature_path'] = df['feature_path'].apply(
                    lambda p: str(Path(m.parent / p).relative_to(output_dir))
                )
            manifests.append(df)
            print(f"[+] Loaded {len(df)} samples from {m}")
    
    if not manifests:
        print("[!] No manifests found to merge")
        return False
    
    merged = pd.concat(manifests, ignore_index=True)
    
    # Verify feature files exist
    valid_rows = []
    for _, row in merged.iterrows():
        feat_path = output_dir / row['feature_path']
        if feat_path.exists():
            valid_rows.append(row)
        else:
            print(f"[!] Missing feature file: {feat_path}")
    
    if not valid_rows:
        print("[!] No valid feature files found")
        return False
    
    final_df = pd.DataFrame(valid_rows)
    final_path = output_dir / 'manifest_with_features.csv'
    final_df.to_csv(final_path, index=False)
    
    print(f"[✓] Merged manifest: {final_path} ({len(final_df)} samples)")
    print(f"    Label distribution: {final_df['label'].value_counts().to_dict()}")
    print(f"    Split distribution: {final_df['split'].value_counts().to_dict() if 'split' in final_df.columns else 'N/A'}")
    
    return True


def step_train(output_dir: Path, manifest_path: Path, epochs: int = 50, batch_size: int = 16, 
               lr: float = 3e-4, use_lite: bool = False) -> bool:
    """Train the model using train_safevision.py."""
    print("\n" + "="*60)
    print("STEP 5: Train SafeVisionLSTMv15")
    print("="*60)
    
    cmd = [
        sys.executable, 'train_safevision.py',
        '--manifest', str(manifest_path),
        '--epochs', str(epochs),
        '--batch-size', str(batch_size),
        '--lr', str(lr),
    ]
    
    if use_lite:
        cmd.append('--use-lite')
    
    return run_cmd(cmd, cwd=CURRENT_DIR)


def step_export_onnx(output_dir: Path) -> bool:
    """Export best model to ONNX."""
    print("\n" + "="*60)
    print("STEP 6: Export to ONNX")
    print("="*60)
    
    best_model = output_dir / 'checkpoints' / 'best_lstm_v15.pt'
    if not best_model.exists():
        print(f"[!] Best model not found: {best_model}")
        return False
    
    cmd = [
        sys.executable, 'export_onnx.py',
        '--model', str(best_model),
        '--output', str(output_dir / 'safevision.onnx'),
        '--input-size', '440',
        '--hidden-size', '128',
        '--num-classes', '3',
    ]
    
    return run_cmd(cmd, cwd=CURRENT_DIR)


def main():
    parser = argparse.ArgumentParser(description='End-to-End SafeVision Training Pipeline')
    
    # Pipeline modes
    parser.add_argument('--full', action='store_true',
                        help='Run full pipeline: convert + mine + train + export')
    parser.add_argument('--train-only', action='store_true',
                        help='Only run training (requires --manifest)')
    parser.add_argument('--manifest', type=str,
                        help='Path to existing manifest_with_features.csv')
    
    # Data directories
    parser.add_argument('--data-dir', type=str, default='./data',
                        help='Root directory for raw datasets')
    parser.add_argument('--output-dir', type=str, default='./runs/exp001',
                        help='Output directory for manifests, features, checkpoints')
    
    # Training hyperparameters
    parser.add_argument('--epochs', type=int, default=50)
    parser.add_argument('--batch-size', type=int, default=16)
    parser.add_argument('--lr', type=float, default=3e-4)
    parser.add_argument('--use-lite', action='store_true',
                        help='Train SafeVisionLSTMv15_Lite instead of full model')
    
    # Seed model for mining (optional)
    parser.add_argument('--seed-model', type=str,
                        help='Path to seed model checkpoint for mining (optional)')
    
    # Skip steps
    parser.add_argument('--skip-convert', action='store_true')
    parser.add_argument('--skip-xd', action='store_true')
    parser.add_argument('--skip-mine', action='store_true')
    parser.add_argument('--skip-merge', action='store_true')
    parser.add_argument('--skip-train', action='store_true')
    parser.add_argument('--skip-export', action='store_true')
    
    args = parser.parse_args()
    
    data_dir = Path(args.data_dir).resolve()
    output_dir = Path(args.output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    
    print(f"[+] Data directory: {data_dir}")
    print(f"[+] Output directory: {output_dir}")
    
    # Determine seed model for mining
    seed_model = None
    if args.seed_model:
        seed_model = Path(args.seed_model)
    else:
        # Look for existing checkpoints
        for ckpt in [
            output_dir / 'checkpoints' / 'best_lstm_v15.pt',
            CURRENT_DIR / 'checkpoints' / 'best_lstm_v15.pt',
            CURRENT_DIR / 'model.pt.enc',
        ]:
            if ckpt.exists():
                seed_model = ckpt
                break
    
    if not args.train_only:
        # Full pipeline or partial
        success = True
        
        if not args.skip_convert:
            success &= step_convert_godseye(data_dir, output_dir)
        
        if not args.skip_xd:
            success &= step_download_xd_violence(data_dir, output_dir)
        
        if not args.skip_mine and seed_model:
            success &= step_mine_previolence(data_dir, output_dir, seed_model)
        elif not args.skip_mine:
            print("[!] Skipping mining: no seed model found (use --seed-model)")
        
        if not args.skip_merge:
            success &= step_merge_manifests(output_dir)
        
        if not success:
            print("[!] Pipeline stopped due to errors")
            return 1
    
    # Training
    manifest_path = Path(args.manifest) if args.manifest else output_dir / 'manifest_with_features.csv'
    
    if not manifest_path.exists():
        print(f"[!] Manifest not found: {manifest_path}")
        return 1
    
    if not args.skip_train:
        success = step_train(output_dir, manifest_path, args.epochs, args.batch_size, args.lr, args.use_lite)
        if not success:
            print("[!] Training failed")
            return 1
    
    # Export
    if not args.skip_export:
        step_export_onnx(output_dir)
    
    print("\n" + "="*60)
    print("PIPELINE COMPLETE!")
    print("="*60)
    print(f"[+] Output directory: {output_dir}")
    print(f"[+] Manifest: {manifest_path}")
    print(f"[+] Checkpoints: {output_dir / 'checkpoints'}")
    print(f"[+] ONNX model: {output_dir / 'safevision.onnx'}")
    
    return 0


if __name__ == '__main__':
    sys.exit(main())