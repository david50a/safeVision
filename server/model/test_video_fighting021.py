import cv2, torch, numpy as np, sys
from pathlib import Path

# Add model path
MODEL_PATH = Path("C:/safeVision/server/model")
sys.path.insert(0, str(MODEL_PATH))

from lstm_model import SafeVisionLSTMv15, extract_features, build_sequence_features

device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
print(f"Using device: {device}")

# Load model
model = SafeVisionLSTMv15(
    input_size=440, hidden_size=128, num_classes=3,
    num_lstm_layers=2, lstm_dropout=0.4, tcn_dropout=0.3,
    encoder_dropout=0.3, stochastic_depth_prob=0.15,
    use_focal_loss=True, focal_gamma=2.0, label_smoothing=0.1,
    class_weights=[1.2, 1.5, 1.0], use_tcn=True
).to(device)

checkpoint = torch.load('checkpoints/best_lstm_v15.pt', map_location=device, weights_only=False)
model.load_state_dict(checkpoint)
model.eval()

LABEL_NAMES = ['SAFE', 'PRE_VIOLENCE', 'VIOLENCE']

# Load video
video_path = r"C:\Users\meir\Videos\dataset\anomaly\Anomaly_Dataset\Anomaly_Videos\Anomaly-Videos-Part-2\Fighting\Fighting021_x264.mp4"
cap = cv2.VideoCapture(video_path)

if not cap.isOpened():
    print(f"ERROR: Cannot open video: {video_path}")
    sys.exit(1)

fps = cap.get(cv2.CAP_PROP_FPS) or 30
total_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
width = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
height = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))

print(f"Video: {Path(video_path).name}")
print(f"  Resolution: {width}x{height} | FPS: {fps:.1f} | Total frames: {total_frames}")
print(f"  Duration: {total_frames/fps:.1f} seconds")

seq_len = 30
stride = 15  # Overlap for sliding window

# Extract features from all frames
print("\nExtracting features...")
raw_sequence = []
prev_kp, prev_vel, prev_gray = None, None, None
frame_count = 0

while cap.isOpened():
    ret, frame = cap.read()
    if not ret:
        break
    
    feat_352, prev_kp, prev_vel, prev_gray, _ = extract_features(
        frame, prev_kp, prev_vel, prev_gray
    )
    raw_sequence.append(feat_352)
    frame_count += 1
    
    if frame_count % 100 == 0:
        print(f"  Processed {frame_count}/{total_frames} frames...")

cap.release()
print(f"Total frames extracted: {len(raw_sequence)}")

if len(raw_sequence) < 30:
    print("ERROR: Video too short for analysis")
    sys.exit(1)

# Build sequence features (T, 440)
print("\nBuilding sequence features...")
features = build_sequence_features(raw_sequence)  # (T, 440)
print(f"Feature shape: {features.shape}")

# Sliding window predictions
print("\nRunning predictions...")
window_predictions = []
stride = 15

for start in range(0, features.shape[0] - 30 + 1, 15):
    window = features[start:start + 30]
    input_tensor = torch.tensor(window, dtype=torch.float32).unsqueeze(0).to(device)
    
    with torch.no_grad():
        logits, _ = model(input_tensor, observe_ratio=0.6, return_aux_loss=False)
        probs = torch.softmax(logits, dim=1)[0].cpu().numpy()
        pred = probs.argmax()
        window_predictions.append({
            'frame_start': start,
            'frame_end': start + 30,
            'pred': pred,
            'probs': probs,
            'confidence': probs[pred]
        })

print(f"\nTotal windows analyzed: {len(window_predictions)}")

# Per-frame aggregation (majority vote)
frame_votes = {}
for wp in window_predictions:
    for f in range(wp['frame_start'], wp['frame_end']):
        if f not in frame_votes:
            frame_votes[f] = {'safe': 0, 'pre_violence': 0, 'violence': 0}
        frame_votes[f][['safe', 'pre_violence', 'violence'][wp['pred']]] += 1

# Final label per frame
final_labels = {}
for f, votes in frame_votes.items():
    final_labels[f] = max(votes, key=votes.get)

# Summary
from collections import Counter
summary = Counter(final_labels.values())
total_frames_analyzed = len(final_labels)

print(f"\n{'='*60}")
print(f"FINAL PREDICTION SUMMARY")
print(f"{'='*60}")
print(f"Frames analyzed: {total_frames_analyzed}")
print(f"  SAFE:          {summary.get('safe', 0):5d} frames ({summary.get('safe', 0)/total_frames_analyzed*100:.1f}%)")
print(f"  PRE_VIOLENCE:  {summary.get('pre_violence', 0):5d} frames ({summary.get('pre_violence', 0)/total_frames_analyzed*100:.1f}%)")
print(f"  VIOLENCE:      {summary.get('violence', 0):5d} frames ({summary.get('violence', 0)/total_frames_analyzed*100:.1f}%)")

# Overall prediction
overall = max(summary, key=summary.get)
print(f"\n>>> OVERALL PREDICTION: {overall.upper()} ({summary[overall]/total_frames_analyzed*100:.1f}% of frames)")

# Find violence segments
violence_frames = sorted([f for f, l in final_labels.items() if l == 'violence'])
if violence_frames:
    print(f"\n⚠️  VIOLENCE DETECTED!")
    # Group consecutive frames
    segments = []
    seg_start = violence_frames[0]
    prev = violence_frames[0]
    for f in violence_frames[1:]:
        if f != prev + 1:
            segments.append((seg_start, prev))
            seg_start = f
        prev = f
    segments.append((seg_start, prev))
    
    print(f"  Violence segments found: {len(segments)}")
    for i, (start, end) in enumerate(segments):
        start_sec = start / 30  # assuming ~30 fps feature extraction
        end_sec = end / 30
        print(f"  Segment {i+1}: frames {start}-{end} (~{start_sec:.1f}s - {end_sec:.1f}s)")
else:
    print(f"\n✅ No violence detected")

# Pre-violence segments
pre_frames = sorted([f for f, l in final_labels.items() if l == 'pre_violence'])
if pre_frames:
    print(f"\n⚡ PRE-VIOLENCE DETECTED!")
    segments = []
    seg_start = pre_frames[0]
    prev = pre_frames[0]
    for f in pre_frames[1:]:
        if f != prev + 1:
            segments.append((seg_start, prev))
            seg_start = f
        prev = f
    segments.append((seg_start, prev))
    
    print(f"  Pre-violence segments: {len(segments)}")
    for i, (start, end) in enumerate(segments):
        start_sec = start / 30
        end_sec = end / 30
        print(f"  Segment {i+1}: frames {start}-{end} (~{start_sec:.1f}s - {end_sec:.1f}s)")

# Show window-level predictions summary
print(f"\n{'='*60}")
print("WINDOW-LEVEL PREDICTIONS (first 20):")
print(f"{'Frame':>8} | {'Pred':>12} | {'Safe':>6} | {'Pre-Vio':>7} | {'Violence':>8} | {'Conf':>6}")
print("-" * 65)
for wp in window_predictions[:20]:
    print(f"{wp['frame_start']:>8} | {LABEL_NAMES[wp['pred']]:>12} | {wp['probs'][0]:.3f} | {wp['probs'][1]:.3f} | {wp['probs'][2]:.3f} | {wp['confidence']:.3f}")

if len(window_predictions) > 20:
    print(f"... and {len(window_predictions) - 20} more windows")

# Probability statistics
all_probs = np.array([wp['probs'] for wp in window_predictions])
print(f"\n{'='*60}")
print("PROBABILITY STATISTICS:")
print(f"  Safe:        mean={all_probs[:,0].mean():.3f} std={all_probs[:,0].std():.3f} max={all_probs[:,0].max():.3f}")
print(f"  Pre-Violence: mean={all_probs[:,1].mean():.3f} std={all_probs[:,1].std():.3f} max={all_probs[:,1].max():.3f}")
print(f"  Violence:    mean={all_probs[:,2].mean():.3f} std={all_probs[:,2].std():.3f} max={all_probs[:,2].max():.3f}")