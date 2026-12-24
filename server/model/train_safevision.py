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


import torch
import numpy as np
import pandas as pd
from torch.utils.data import Dataset, DataLoader, WeightedRandomSampler
from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import classification_report, f1_score

from lstm_model import SafeVisionLSTMv15, SafeVisionLSTMv15_Lite

LABEL_MAP = {
    'safe': 0,
    'pre_violence': 1,
    'violence': 2
}
REV_LABEL_MAP = {v: k for k, v in LABEL_MAP.items()}


class FeatureSequenceDataset(Dataset):
    """
    Sequence dataset with robust feature augmentation to prevent memorization/overfitting.
    """
    def __init__(self, df: pd.DataFrame, is_train: bool = True):
        self.df = df.reset_index(drop=True)
        self.is_train = is_train

    def __len__(self):
        return len(self.df)

    def __getitem__(self, idx):
        row = self.df.iloc[idx]
        feat = np.load(row['feature_path']).copy()  # Shape: (30, 440)

        # On-the-fly Data Augmentations during training
        if self.is_train:
            # 1. Subtle Gaussian Noise injection
            if np.random.rand() < 0.6:
                noise = np.random.normal(0, 0.02, feat.shape).astype(np.float32)
                feat = feat + noise

            # 2. Random Temporal Frame Masking (zeroing 2 to 5 random frames)
            if np.random.rand() < 0.5:
                num_mask = np.random.randint(2, 6)
                mask_indices = np.random.choice(feat.shape[0], size=num_mask, replace=False)
                feat[mask_indices, :] = 0.0

            # 3. Random Feature Subspace Masking (dropout 10% of features across time)
            if np.random.rand() < 0.4:
                feat_dim = feat.shape[1]
                mask_cols = np.random.choice(feat_dim, size=int(feat_dim * 0.1), replace=False)
                feat[:, mask_cols] = 0.0

            # 4. Temporal shift (slight rolling of frames)
            if np.random.rand() < 0.3:
                shift = np.random.randint(-2, 3)
                feat = np.roll(feat, shift, axis=0)

        label_id = LABEL_MAP[row['label']]
        return torch.tensor(feat, dtype=torch.float32), torch.tensor(label_id, dtype=torch.long)


def train(
    manifest_csv="manifest_with_features.csv",
    epochs=50,
    batch_size=16,
    lr=3e-4,
    weight_decay=1e-2,
    patience=12,
    use_lite: bool = False
):
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print(f"[+] Using device: {device}")

    # Load and clean manifest
    df = pd.read_csv(manifest_csv)
    manifest_dir = Path(manifest_csv).parent

    # Resolve feature paths relative to manifest directory
    def resolve_feature_path(p):
        p = Path(p)
        if p.is_absolute():
            return p.exists()
        return (manifest_dir / p).exists()

    df = df[df['feature_path'].apply(resolve_feature_path)].reset_index(drop=True)

    # Convert feature_path to absolute paths for loading
    def to_absolute_path(p):
        p = Path(p)
        if p.is_absolute():
            return str(p)
        return str(manifest_dir / p)

    df['feature_path'] = df['feature_path'].apply(to_absolute_path)

    # 1. Group split by source_video to prevent scene data leakage
    gss = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
    train_idx, val_idx = next(gss.split(df, groups=df['source_video']))

    train_df = df.iloc[train_idx].copy()
    val_df = df.iloc[val_idx].copy()

    print(f"[+] Dataset Split: {len(train_df)} train samples | {len(val_df)} val samples")
    print(f"    Train distribution: {train_df['label'].value_counts().to_dict()}")
    print(f"    Val distribution:   {val_df['label'].value_counts().to_dict()}")

    # 2. Balanced Mini-Batch Sampling (solves 67% violence imbalance)
    class_counts = train_df['label'].value_counts()
    class_weights_dict = {cls: 1.0 / count for cls, count in class_counts.items()}
    sample_weights = [class_weights_dict[lbl] for lbl in train_df['label']]

    sampler = WeightedRandomSampler(
        weights=sample_weights,
        num_samples=len(sample_weights),
        replacement=True
    )

    train_loader = DataLoader(
        FeatureSequenceDataset(train_df, is_train=True),
        batch_size=batch_size,
        sampler=sampler,
        num_workers=0
    )
    val_loader = DataLoader(
        FeatureSequenceDataset(val_df, is_train=False),
        batch_size=batch_size,
        shuffle=False,
        num_workers=0
    )

    # 3. Model Initialization
    if use_lite:
        print("[+] Initializing SafeVisionLSTMv15_Lite...")
        model = SafeVisionLSTMv15_Lite(
            input_size=440,
            hidden_size=64,
            num_classes=3,
            num_lstm_layers=2
        ).to(device)
    else:
        print("[+] Initializing SafeVisionLSTMv15 (Regularized)...")
        model = SafeVisionLSTMv15(
            input_size=440,
            hidden_size=128,
            num_classes=3,
            num_lstm_layers=2,
            lstm_dropout=0.4,
            tcn_dropout=0.3,
            encoder_dropout=0.3,
            stochastic_depth_prob=0.15,
            use_focal_loss=True,
            focal_gamma=2.0,
            label_smoothing=0.1,
            class_weights=[1.2, 1.5, 1.0],  # Give higher weight to pre_violence and safe
            use_tcn=True
        ).to(device)

    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=weight_decay)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=epochs, eta_min=1e-6)

    best_val_f1 = 0.0
    best_val_acc = 0.0
    epochs_no_improve = 0
    os.makedirs("checkpoints", exist_ok=True)

    print("\n[+] Starting Training...")
    print("-" * 75)

    for epoch in range(1, epochs + 1):
        model.train()
        total_loss, correct, total = 0.0, 0, 0

        for X, y in train_loader:
            X, y = X.to(device), y.to(device)

            optimizer.zero_grad()
            logits, aux_loss = model(X, observe_ratio=0.6, return_aux_loss=True, labels=y)
            loss = model.compute_loss(logits, y, aux_loss)
            loss.backward()

            torch.nn.utils.clip_grad_norm_(model.parameters(), max_norm=1.0)
            optimizer.step()

            total_loss += loss.item() * X.size(0)
            correct += (logits.argmax(dim=1) == y).sum().item()
            total += y.size(0)

        scheduler.step()
        train_acc = correct / total
        train_loss = total_loss / total

        # Validation pass
        model.eval()
        val_preds, val_targets = [], []
        with torch.no_grad():
            for X, y in val_loader:
                X, y = X.to(device), y.to(device)
                logits, _ = model(X, observe_ratio=0.6, return_aux_loss=False)
                preds = logits.argmax(dim=1).cpu().numpy()
                val_preds.extend(preds)
                val_targets.extend(y.cpu().numpy())

        val_acc = (np.array(val_preds) == np.array(val_targets)).mean()
        val_f1_macro = f1_score(val_targets, val_preds, average='macro', zero_division=0)

        print(f"Epoch {epoch:02d}/{epochs:02d} | Train Loss: {train_loss:.4f} Acc: {train_acc:.2%} | Val Acc: {val_acc:.2%} Macro-F1: {val_f1_macro:.4f}")

        # Save Best Model based on Macro F1 (better metric for imbalanced classes)
        if val_f1_macro > best_val_f1:
            best_val_f1 = val_f1_macro
            best_val_acc = val_acc
            epochs_no_improve = 0
            save_path = "checkpoints/best_lstm_v15.pt"
            torch.save(model.state_dict(), save_path)
            print(f"  --> [* Best Model Saved] Val Acc: {val_acc:.2%} | Macro-F1: {val_f1_macro:.4f}")
        else:
            epochs_no_improve += 1

        # Periodic Detailed Classification Report
        if epoch % 10 == 0 or epoch == epochs:
            print("\n[Validation Classification Report]")
            target_names = [REV_LABEL_MAP[i] for i in range(3)]
            print(classification_report(val_targets, val_preds, target_names=target_names, zero_division=0))
            print("-" * 75)

        # Early Stopping
        if epochs_no_improve >= patience:
            print(f"\n[!] Early stopping triggered: No improvement in Macro-F1 for {patience} epochs.")
            break

    print(f"\n[OK] Training complete! Best Val Acc: {best_val_acc:.2%}, Best Macro-F1: {best_val_f1:.4f}")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description='Train SafeVision LSTM model')
    parser.add_argument('--manifest', type=str, default='manifest_with_features.csv',
                        help='Path to manifest_with_features.csv')
    parser.add_argument('--epochs', type=int, default=50)
    parser.add_argument('--batch-size', type=int, default=16)
    parser.add_argument('--lr', type=float, default=3e-4)
    parser.add_argument('--weight-decay', type=float, default=1e-2)
    parser.add_argument('--patience', type=int, default=12)
    parser.add_argument('--use-lite', action='store_true', help='Use Lite model variant')

    args = parser.parse_args()

    train(
        manifest_csv=args.manifest,
        epochs=args.epochs,
        batch_size=args.batch_size,
        lr=args.lr,
        weight_decay=args.weight_decay,
        patience=args.patience,
        use_lite=args.use_lite
    )