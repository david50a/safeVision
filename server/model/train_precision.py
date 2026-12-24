#!/usr/bin/env python3
"""
Precision-Focused Training for SafeVisionLSTMv15

Optimized hyperparameters for better precision on pre_violence and violence classes.
"""

import os
import sys
from pathlib import Path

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

LABEL_MAP = {'safe': 0, 'pre_violence': 1, 'violence': 2}
REV_LABEL_MAP = {v: k for k, v in LABEL_MAP.items()}


class FeatureSequenceDataset(Dataset):
    def __init__(self, df: pd.DataFrame, is_train: bool = True):
        self.df = df.reset_index(drop=True)
        self.is_train = is_train

    def __len__(self):
        return len(self.df)

    def __getitem__(self, idx):
        row = self.df.iloc[idx]
        feat = np.load(row['feature_path']).copy()  # (30, 440)

        if self.is_train:
            # Gentler augmentations for precision
            if np.random.rand() < 0.4:  # Reduced from 0.6
                noise = np.random.normal(0, 0.01, feat.shape).astype(np.float32)  # Reduced noise
                feat = feat + noise

            if np.random.rand() < 0.3:  # Reduced from 0.5
                num_mask = np.random.randint(1, 4)  # Fewer masked frames
                mask_indices = np.random.choice(feat.shape[0], size=num_mask, replace=False)
                feat[mask_indices, :] = 0.0

            if np.random.rand() < 0.2:  # Reduced from 0.4
                feat_dim = feat.shape[1]
                mask_cols = np.random.choice(feat_dim, size=int(feat_dim * 0.05), replace=False)  # 5% not 10%
                feat[:, mask_cols] = 0.0

            if np.random.rand() < 0.2:  # Reduced from 0.3
                shift = np.random.randint(-1, 2)  # Smaller shift
                feat = np.roll(feat, shift, axis=0)

        label_id = LABEL_MAP[row['label']]
        return torch.tensor(feat, dtype=torch.float32), torch.tensor(label_id, dtype=torch.long)


def train_precision_focused(
    manifest_csv="manifest_with_features.csv",
    epochs=60,
    batch_size=24,  # Larger batch for more stable gradients
    lr=2e-4,  # Lower LR for fine-tuning
    weight_decay=5e-3,  # More regularization
    patience=15,
    use_lite=False,
    output_dir="checkpoints_precision",
):
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print(f"[+] Using device: {device}")

    os.makedirs(output_dir, exist_ok=True)

    # Load and clean manifest
    df = pd.read_csv(manifest_csv)
    manifest_dir = Path(manifest_csv).parent

    def resolve_feature_path(p):
        p = Path(p)
        if p.is_absolute():
            return p.exists()
        return (manifest_dir / p).exists()

    df = df[df['feature_path'].apply(resolve_feature_path)].reset_index(drop=True)

    def to_absolute_path(p):
        p = Path(p)
        if p.is_absolute():
            return str(p)
        return str(manifest_dir / p)

    df['feature_path'] = df['feature_path'].apply(to_absolute_path)

    # Group split by source_video
    gss = GroupShuffleSplit(n_splits=1, test_size=0.15, random_state=42)  # Smaller val for more train
    train_idx, val_idx = next(gss.split(df, groups=df['source_video']))

    train_df = df.iloc[train_idx].copy()
    val_df = df.iloc[val_idx].copy()

    print(f"[+] Dataset Split: {len(train_df)} train | {len(val_df)} val")
    print(f"    Train: {train_df['label'].value_counts().to_dict()}")
    print(f"    Val:   {val_df['label'].value_counts().to_dict()}")

    # Class weights: UPWEIGHT violence and pre_violence MORE for precision
    # We want to reduce false positives, so we make the model more conservative
    # by increasing the cost of predicting these classes incorrectly
    class_counts = train_df['label'].value_counts()
    total = len(train_df)
    
    # Inverse frequency with extra boost for minority classes
    class_weights = {}
    for cls in ['safe', 'pre_violence', 'violence']:
        count = class_counts.get(cls, 1)
        # Use sqrt of inverse frequency for less aggressive weighting
        class_weights[cls] = np.sqrt(total / count)
    
    # Normalize so safe=1.0
    safe_weight = class_weights['safe']
    class_weights = {k: v/safe_weight for k, v in class_weights.items()}
    
    # Additional boost for precision-critical classes
    class_weights['pre_violence'] *= 1.8  # Extra penalty for false pre_violence
    class_weights['violence'] *= 1.5
    
    class_weights_list = [class_weights['safe'], class_weights['pre_violence'], class_weights['violence']]
    print(f"[+] Class weights: {class_weights_list}")

    # Weighted sampler
    sample_weights = [class_weights[lbl] for lbl in train_df['label']]
    sampler = WeightedRandomSampler(weights=sample_weights, num_samples=len(sample_weights), replacement=True)

    train_loader = DataLoader(FeatureSequenceDataset(train_df, True), batch_size=batch_size, sampler=sampler, num_workers=0, pin_memory=True)
    val_loader = DataLoader(FeatureSequenceDataset(val_df, False), batch_size=batch_size, shuffle=False, num_workers=0, pin_memory=True)

    # Model with precision-focused settings
    if use_lite:
        model = SafeVisionLSTMv15_Lite(input_size=440, hidden_size=64, num_classes=3, dropout=0.4).to(device)
    else:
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
            focal_gamma=3.0,  # Higher gamma = more focus on hard examples
            label_smoothing=0.15,  # More smoothing for better calibration
            class_weights=class_weights_list,
            use_tcn=True
        ).to(device)

    print(f"[+] Model params: {sum(p.numel() for p in model.parameters()):,}")

    # Optimizer with separated weight decay
    decay_params, no_decay_params = [], []
    for name, param in model.named_parameters():
        if not param.requires_grad: continue
        if 'bias' in name or 'norm' in name.lower() or 'ln' in name:
            no_decay_params.append(param)
        else:
            decay_params.append(param)

    optimizer = torch.optim.AdamW([
        {'params': decay_params, 'weight_decay': weight_decay},
        {'params': no_decay_params, 'weight_decay': 0.0}
    ], lr=lr, betas=(0.9, 0.999), eps=1e-8)

    # Warmup + Cosine LR schedule
    warmup_epochs = 5
    def lr_lambda(epoch):
        if epoch < warmup_epochs:
            return (epoch + 1) / warmup_epochs * 0.1 + 0.9 * (epoch + 1) / warmup_epochs
        progress = (epoch - warmup_epochs) / (epochs - warmup_epochs)
        return 0.5 * (1 + np.cos(np.pi * progress)) * 0.99 + 0.01

    scheduler = torch.optim.lr_scheduler.LambdaLR(optimizer, lr_lambda)

    best_val_f1 = 0.0
    epochs_no_improve = 0

    print("\n[+] Starting Precision-Focused Training...")
    print("-" * 80)

    for epoch in range(1, epochs + 1):
        model.train()
        total_loss, correct, total = 0.0, 0, 0

        for X, y in train_loader:
            X, y = X.to(device), y.to(device)
            optimizer.zero_grad()
            logits, aux_loss = model(X, observe_ratio=0.6, return_aux_loss=True, labels=y)
            loss = model.compute_loss(logits, y, aux_loss)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), max_norm=0.5)  # Tighter clipping
            optimizer.step()
            total_loss += loss.item() * X.size(0)
            correct += (logits.argmax(dim=1) == y).sum().item()
            total += y.size(0)

        scheduler.step()
        train_acc = correct / total
        train_loss = total_loss / total

        # Validation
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
        val_f1_per_class = f1_score(val_targets, val_preds, average=None, zero_division=0)

        print(f"Epoch {epoch:02d}/{epochs} | LR: {optimizer.param_groups[0]['lr']:.2e} | "
              f"Train Loss: {train_loss:.4f} Acc: {train_acc:.2%} | "
              f"Val Acc: {val_acc:.2%} Macro-F1: {val_f1_macro:.4f} "
              f"[safe:{val_f1_per_class[0]:.3f} pre:{val_f1_per_class[1]:.3f} vio:{val_f1_per_class[2]:.3f}]")

        # Save best on Macro-F1
        if val_f1_macro > best_val_f1:
            best_val_f1 = val_f1_macro
            epochs_no_improve = 0
            save_path = Path(output_dir) / "best_precision.pt"
            torch.save({
                'epoch': epoch,
                'model_state_dict': model.state_dict(),
                'optimizer_state_dict': optimizer.state_dict(),
                'val_f1_macro': val_f1_macro,
                'val_acc': val_acc,
                'class_weights': class_weights_list,
            }, save_path)
            print(f"  --> [* Best Model Saved] Val Acc: {val_acc:.2%} | Macro-F1: {val_f1_macro:.4f}")
        else:
            epochs_no_improve += 1

        if epoch % 5 == 0 or epoch == epochs:
            print("\n[Validation Classification Report]")
            target_names = [REV_LABEL_MAP[i] for i in range(3)]
            print(classification_report(val_targets, val_preds, target_names=target_names, zero_division=0))
            print("-" * 80)

        if epochs_no_improve >= patience:
            print(f"\n[!] Early stopping: No Macro-F1 improvement for {patience} epochs")
            break

    print(f"\n[OK] Best Val Acc: {val_acc:.2%}, Best Macro-F1: {best_val_f1:.4f}")
    return best_val_f1


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description='Precision-focused SafeVision training')
    parser.add_argument('--manifest', type=str, default='manifest_with_features.csv')
    parser.add_argument('--epochs', type=int, default=60)
    parser.add_argument('--batch-size', type=int, default=24)
    parser.add_argument('--lr', type=float, default=2e-4)
    parser.add_argument('--weight-decay', type=float, default=5e-3)
    parser.add_argument('--patience', type=int, default=15)
    parser.add_argument('--use-lite', action='store_true')
    parser.add_argument('--output-dir', type=str, default='checkpoints_precision')
    args = parser.parse_args()

    train_precision_focused(
        manifest_csv=args.manifest,
        epochs=args.epochs,
        batch_size=args.batch_size,
        lr=args.lr,
        weight_decay=args.weight_decay,
        patience=args.patience,
        use_lite=args.use_lite,
        output_dir=args.output_dir,
    )