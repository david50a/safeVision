SAFEVISION LSTM VIOLENCE ANTICIPATION TRAINING

SKILL TRIGGER: Use when training SafeVisionLSTMv15 models for violence anticipation tasks.
<one-line behavior>: Train SafeVisionLSTMv15/Lite models on 3-class (safe/pre_violence/violence) video datasets with proper temporal splitting and class balancing.

## SKILL OVERVIEW

This skill covers the complete workflow for training SafeVisionLSTMv15 models for violence anticipation. It encompasses data preparation, model training, and evaluation with proper handling of class imbalance and temporal anticipation windows.

## SKILL CORE PROCEDURE

### 1. DATA PREPARATION

**Step 1: Load and clean manifest**
```python
df = pd.read_csv("manifest_with_features.csv")
df = df[df['feature_path'].apply(lambda p: pd.notna(p) and os.path.exists(str(p)))].reset_index(drop=True)
```

**Step 2: Group split by source_video** (CRITICAL - prevents scene data leakage)
```python
gss = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
train_idx, val_idx = next(gss.split(df, groups=df['source_video']))
train_df = df.iloc[train_idx].copy()
val_df = df.iloc[val_idx].copy()
```

**Step 3: Weighted sampling for class imbalance** (typical distribution: safe(64%), pre_violence(19%), violence(64%))
```python
class_counts = train_df['label'].value_counts()
class_weights_dict = {cls: 1.0 / count for cls, count in class_counts.items()}
sample_weights = [class_weights_dict[lbl] for lbl in train_df['label']]
sampler = WeightedRandomSampler(weights=sample_weights, num_samples=len(sample_weights), replacement=True)
train_loader = DataLoader(train_dataset, batch_size=batch_size, sampler=sampler, num_workers=0, pin_memory=True)
val_loader = DataLoader(val_dataset, batch_size=batch_size, shuffle=False, num_workers=0, pin_memory=True)
```

### 2. Model Initialization

```python
if use_lite:
    model = SafeVisionLSTMv15_Lite(
        input_size=440,
        hidden_size=64,
        num_classes=3,
    )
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
        focal_gamma=2.0,
        label_smoothing=0.1,
        class_weights=[1.2, 1.5, 1.0],
        use_tcn=True
    ).to(device)
```

### 3. Training Loop

```python
optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=weight_decay)
scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=epochs, eta_min=1e-6)

best_val_f1 = 0.0
best_val_acc = 0.0
epochs_no_improve = 0
os.makedirs("checkpoints", exist_ok=True)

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
    
    # Early Stopping
    if epochs_no_improve >= patience:
        print(f"\n[!] Early stopping triggered: No improvement in Macro-F1 for {patience} epochs.")
        break
    
    # Periodic Detailed Classification Report
    if epoch % 10 == 0 or epoch == epochs:
        print("\n[Validation Classification Report]")
        target_names = ['safe', 'pre_violence', 'violence']
        print(classification_report(val_targets, val_preds, target_names=target_names, zero_division=0))
        print("-" * 75)
```

### 4. Best Model Summary
```
print(f"[OK] Training complete! Best Val Acc: {best_val_acc:.2%}, Best Macro-F1: {best_val_f1:.4f}")
```

## SKILL KEY INSIGHTS

### Class Imbalance Handling
- Typical distribution: safe(64%), pre_violence(19%), violence(64%)
- Weighted RandomSampler solves the 67% violence imbalance
- Macro-F1 is the preferred metric (better than accuracy for imbalanced classes)
- Class weights in loss function: [1.2, 1.5, 1.0] gives higher weight to pre_violence and safe

### Temporal Anticipation
- observe_ratio=0.6 means model sees 60% of frames (18 of 30) and must anticipate the rest
- This enables anticipation of violence/pre-violence before the event occurs
- The aux_loss optimizes per-frame danger regression

### Key Metrics
- **Macro-F1**: Primary optimization metric (handles class imbalance)
- **Per-class F1**: Safe, pre_violence, violence
- **Val Acc**: Overall accuracy
- **Confusion Matrix**: Understanding misclassifications

### Common Pitfalls
1. **NOT using GroupShuffleSplit** — leads to data leakage from same videos in train/val
2. **Using accuracy alone** — misleading with imbalanced classes (safe dominates)
3. **Not using weighted sampling** — training becomes biased toward majority class
4. **Not using focal loss or label smoothing** — model overfits to majority class
5. **Not using gradient clipping** — gradients explode with LSTM networks

### Expected Results
- Typical accuracy: 85-90% on validation set
- Macro-F1: 0.80-0.85 with proper class weighting
- Violence F1: 0.75-0.85 (challenging but achievable)
- Pre-violence F1: 0.70-0.80 (more challenging due to ambiguous labels)

## SUPPORT FILES

### References
- `references/dataset_structure.md` — Expected dataset structure and file formats
- `references/evaluation_metrics.md` — Detailed explanation of metrics and when to use each
- `references/troubleshooting.md` — Common errors and how to fix them

### Templates
- `templates/training_config.yaml` — Default training configuration template
- `templates/evaluation_report.md` — Template for evaluation reports

### Scripts
- `scripts/validate_dataset.py` — Validates dataset structure and feature paths
- `scripts/generate_dataset.py` — Generates manifest from video files

## VERSION HISTORY

- **1.0.0**: Initial skill creation with full training pipeline
- **1.1.0**: Added weighted sampling and class weight handling
- **1.2.0**: Added temporal anticipation with observe_ratio
- **1.3.0**: Added early stopping and early stopping patience
- **1.4.0**: Added precision-focused training with focal loss and class weights