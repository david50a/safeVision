#!/usr/bin/env python3
"""
Quick validation script to test the pipeline components.
Run this after setting up data to verify everything works.
"""

import sys
from pathlib import Path
import numpy as np
import torch

# Add current dir to path
CURRENT_DIR = Path(__file__).resolve().parent
if str(CURRENT_DIR) not in sys.path:
    sys.path.insert(0, str(CURRENT_DIR))

import lstm_model as lm


def test_model_creation():
    """Test that SafeVisionLSTMv15 can be created and run forward pass."""
    print("[+] Testing model creation...")
    
    model = lm.SafeVisionLSTMv15(
        input_size=440,
        hidden_size=128,
        num_classes=3,
        num_lstm_layers=2,
        use_tcn=True,
    )
    
    print(f"    Total params: {model.count_total():,}")
    print(f"    Trainable params: {model.count_trainable():,}")
    
    # Test forward pass
    x = torch.randn(2, 30, 440)
    logits, aux_loss = model(x, observe_ratio=0.6, return_aux_loss=True, labels=torch.tensor([0, 1]))
    
    print(f"    Input shape: {x.shape}")
    print(f"    Logits shape: {logits.shape}")
    print(f"    Aux loss: {aux_loss.item():.4f}")
    
    loss = model.compute_loss(logits, torch.tensor([0, 1]), aux_loss)
    print(f"    Total loss: {loss.item():.4f}")
    
    # Test Lite model
    lite = lm.SafeVisionLSTMv15_Lite(hidden_size=64)
    logits_lite, _ = lite(x)
    print(f"    Lite model params: {sum(p.numel() for p in lite.parameters()):,}")
    print(f"    Lite logits shape: {logits_lite.shape}")
    
    print("[✓] Model creation test passed")
    return True


def test_feature_pipeline():
    """Test feature extraction pipeline with dummy data."""
    print("\n[+] Testing feature pipeline...")
    
    # Create dummy video frames
    frames = [np.random.randint(0, 255, (480, 640, 3), dtype=np.uint8) for _ in range(30)]
    
    raw_sequence = []
    prev_kp = prev_vel = prev_gray = None
    
    for frame in frames:
        feat_352, prev_kp, prev_vel, prev_gray, _ = lm.extract_features(
            frame, prev_kp, prev_vel, prev_gray
        )
        raw_sequence.append(feat_352)
    
    features_440 = lm.build_sequence_features(raw_sequence)
    print(f"    Raw sequence: {len(raw_sequence)} frames x 352")
    print(f"    Features 440: {features_440.shape}")
    
    assert features_440.shape == (30, 440), f"Expected (30, 440), got {features_440.shape}"
    print("[✓] Feature pipeline test passed")
    return True


def test_keypoint_to_features():
    """Test converting keypoints to 440 features."""
    print("\n[+] Testing keypoint -> feature conversion...")
    
    # Create dummy keypoint sequence (T, 17, 3) - COCO format
    T = 30
    kpts = np.random.randn(T, 17, 3).astype(np.float32) * 0.1
    
    # Normalize first frame to test normalization
    kpts[0, 11:13] = 0  # hips at origin
    kpts[0, 5] = [-0.2, 0.1, 0]  # left shoulder
    kpts[0, 6] = [0.2, 0.1, 0]   # right shoulder
    
    features = lm.keypoint_sequence_to_440(kpts) if hasattr(lm, 'keypoint_sequence_to_440') else None
    
    if features is not None:
        print(f"    Output shape: {features.shape}")
        assert features.shape == (T, 440)
        print("[✓] Keypoint conversion test passed")
    else:
        print("[!] keypoint_sequence_to_440 not in lstm_model (expected, using custom convert script)")
    
    return True


def test_training_step():
    """Test a single training step."""
    print("\n[+] Testing training step...")
    
    model = lm.SafeVisionLSTMv15(
        input_size=440,
        hidden_size=128,
        num_classes=3,
        num_lstm_layers=2,
        use_tcn=True,
        use_focal_loss=True,
        focal_gamma=2.0,
        label_smoothing=0.1,
        class_weights=[1.2, 1.5, 1.0],
    )
    
    optimizer = torch.optim.AdamW(model.parameters(), lr=3e-4, weight_decay=1e-2)
    
    # Dummy batch
    x = torch.randn(4, 30, 440)
    y = torch.randint(0, 3, (4,))
    
    model.train()
    optimizer.zero_grad()
    
    logits, aux_loss = model(x, observe_ratio=0.6, return_aux_loss=True, labels=y)
    loss = model.compute_loss(logits, y, aux_loss)
    
    loss.backward()
    torch.nn.utils.clip_grad_norm_(model.parameters(), max_norm=1.0)
    optimizer.step()
    
    print(f"    Loss: {loss.item():.4f}")
    print("[✓] Training step test passed")
    return True


def test_manifest_format(manifest_path: Path):
    """Validate manifest CSV format."""
    print(f"\n[+] Validating manifest: {manifest_path}")
    
    if not manifest_path.exists():
        print(f"[!] Manifest not found: {manifest_path}")
        return False
    
    import pandas as pd
    df = pd.read_csv(manifest_path)
    
    print(f"    Samples: {len(df)}")
    print(f"    Columns: {list(df.columns)}")
    print(f"    Labels: {df['label'].value_counts().to_dict()}")
    
    if 'feature_path' not in df.columns:
        print("[!] Missing 'feature_path' column")
        return False
    
    if 'label' not in df.columns:
        print("[!] Missing 'label' column")
        return False
    
    # Check feature files exist
    missing = 0
    for _, row in df.iterrows():
        feat_path = manifest_path.parent / row['feature_path']
        if not feat_path.exists():
            missing += 1
            if missing <= 5:
                print(f"[!] Missing: {feat_path}")
    
    if missing > 0:
        print(f"[!] {missing} feature files missing")
        return False
    
    print("[✓] Manifest validation passed")
    return True


def main():
    import argparse
    
    parser = argparse.ArgumentParser(description='Validate SafeVision pipeline components')
    parser.add_argument('--manifest', type=str, help='Path to manifest_with_features.csv to validate')
    args = parser.parse_args()
    
    print("="*60)
    print("SAFEVISION PIPELINE VALIDATION")
    print("="*60)
    
    all_passed = True
    
    try:
        all_passed &= test_model_creation()
        all_passed &= test_feature_pipeline()
        all_passed &= test_keypoint_to_features()
        all_passed &= test_training_step()
        
        if args.manifest:
            all_passed &= test_manifest_format(Path(args.manifest))
    
    except Exception as e:
        print(f"\n[!] Test failed with error: {e}")
        import traceback
        traceback.print_exc()
        all_passed = False
    
    print("\n" + "="*60)
    if all_passed:
        print("ALL TESTS PASSED ✓")
    else:
        print("SOME TESTS FAILED ✗")
    print("="*60)
    
    return 0 if all_passed else 1


if __name__ == '__main__':
    sys.exit(main())