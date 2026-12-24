import cv2, torch, numpy as np, sys
from pathlib import Path

MODEL_PATH = Path("C:/safeVision/server/model")
sys.path.insert(0, str(MODEL_PATH))

from lstm_model import SafeVisionLSTMv15, extract_features, build_sequence_features

device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
print(f"Using device: {device}")

# Load model (hidden_size=128 to match checkpoint)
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
COLORS = {
    'SAFE': (0, 255, 0),           # Green
    'PRE_VIOLENCE': (0, 255, 255), # Yellow/Cyan
    'VIOLENCE': (0, 0, 255),       # Red
}

# ─── Configuration ───
video_path = r"C:\Users\meir\Videos\dataset\anomaly\Anomaly_Dataset\Anomaly_Videos\Anomaly-Videos-Part-2\Fighting\Fighting021_x264.mp4"
output_path = "C:/safeVision/server/model/Fighting021_x264_predictions.mp4"

seq_len = 30
stride = 15

# ─── Load video and get properties ───
cap = cv2.VideoCapture(video_path)
if not cap.isOpened():
    print(f"ERROR: Cannot open video")
    sys.exit(1)

fps = cap.get(cv2.CAP_PROP_FPS) or 30
total_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
width = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
height = int(cv2.CAP_PROP_FRAME_HEIGHT)

print(f"Video: {Path(video_path).name} | {width}x{height} @ {fps:.1f} FPS | {total_frames} frames")

# ─── Pass 1: Extract features from all frames ───
print("Pass 1: Extracting features...")
raw_sequence = []
prev_kp, prev_vel, prev_gray = None, None, None
all_frames = []  # Store frames for output video

frame_idx = 0
while cap.isOpened():
    ret, frame = cap.read()
    if not ret:
        break
    
    # Store frame for output video
    all_frames.append(frame.copy())
    
    # Extract features
    feat_352, prev_kp, prev_vel, prev_gray, _ = extract_features(
        frame, prev_kp, prev_vel, prev_gray
    )
    raw_sequence.append(feat_352)

cap.release()
print(f"Extracted {len(raw_sequence)} frames")

if len(raw_sequence) < 30:
    print("ERROR: Video too short")
    sys.exit(1)

# Build sequence features
features = build_sequence_features(raw_sequence)  # (T, 440)
T = features.shape[0]
print(f"Feature shape: {features.shape}")

# ─── Pass 2: Run sliding window predictions ───
print("Running predictions...")
seq_len = 30
stride = 15

# Store prediction per frame
frame_predictions = [None] * len(raw_sequence)
frame_probs = [None] * len(raw_sequence)

for start in range(0, features.shape[0] - seq_len + 1, stride):
    window = features[start:start + seq_len]
    input_tensor = torch.tensor(window, dtype=torch.float32).unsqueeze(0).to(device)
    
    with torch.no_grad():
        logits, _ = model(input_tensor, observe_ratio=0.6, return_aux_loss=False)
        probs = torch.softmax(logits, dim=1)[0].cpu().numpy()
        pred = probs.argmax()
        confidence = probs[pred]
    
    # Assign to frames in this window (majority vote style - each frame gets this window's prediction)
    for f in range(start, min(start + seq_len, len(raw_sequence))):
        if frame_predictions[f] is None:
            frame_predictions[f] = {'pred': pred, 'probs': probs, 'conf': confidence, 'count': 1}
        else:
            # Weighted average by confidence
            frame_predictions[f]['count'] += 1
            # Simple approach: keep highest confidence
            if confidence > frame_predictions[f]['conf']:
                frame_predictions[f] = {'pred': pred, 'probs': probs, 'conf': confidence, 'count': frame_predictions[f]['count']}

# Fill any gaps (first/last frames not covered by windows)
for i in range(len(frame_predictions)):
    if frame_predictions[i] is None:
        # Find nearest prediction
        nearest = None
        min_dist = float('inf')
        for j, p in enumerate(frame_predictions):
            if p is not None:
                dist = abs(j - i)
                if dist < min_dist:
                    min_dist = dist
                    nearest = p
        if nearest:
            frame_predictions[i] = nearest.copy()
        else:
            frame_predictions[i] = {'pred': 0, 'probs': np.array([1.,0.,0.]), 'conf': 1.0, 'count': 1}

print(f"Predictions generated for {len(frame_predictions)} frames")

# ─── Pass 3: Create output video ───
print("Creating output video...")

fourcc = cv2.VideoWriter_fourcc(*'mp4v')
out = cv2.VideoWriter(output_path, fourcc, fps, (width, height))

COLORS = {
    0: (0, 255, 0),       # SAFE - Green
    1: (0, 255, 255),     # PRE_VIOLENCE - Yellow
    2: (0, 0, 255),       # VIOLENCE - Red
}
LABELS = ['SAFE', 'PRE_VIOLENCE', 'VIOLENCE']

# For probability bar chart
BAR_HEIGHT = 60
BAR_WIDTH = 200
BAR_X = 20
BAR_Y = height - BAR_HEIGHT - 20

for frame_idx, frame in enumerate(all_frames):
    pred_data = frame_predictions[frame_idx]
    pred = pred_data['pred']
    probs = pred_data['probs']
    conf = pred_data['conf']
    label = LABELS[pred]
    color = COLORS[pred]
    
    # Draw background overlay for label
    overlay = frame.copy()
    cv2.rectangle(overlay, (0, 0), (width, 120), (0, 0, 0), -1)
    cv2.addWeighted(overlay, 0.7, frame, 0.3, 0, frame)
    
    # Main label
    cv2.putText(frame, f"{label}", (20, 50), 
                cv2.FONT_HERSHEY_SIMPLEX, 1.5, color, 3, cv2.LINE_AA)
    
    # Confidence
    cv2.putText(frame, f"Conf: {conf:.2%}", (20, 90), 
                cv2.FONT_HERSHEY_SIMPLEX, 0.8, (255, 255, 255), 2, cv2.LINE_AA)
    
    # Frame counter
    cv2.putText(frame, f"Frame: {frame_idx}", (width - 200, 40), 
                cv2.FONT_HERSHEY_SIMPLEX, 0.7, (200, 200, 200), 2, cv2.LINE_AA)
    
    # Time
    time_sec = frame_idx / 30.0
    cv2.putText(frame, f"Time: {time_sec:.1f}s", (width - 200, 75), 
                cv2.FONT_HERSHEY_SIMPLEX, 0.7, (200, 200, 200), 2, cv2.LINE_AA)
    
    # ─── Probability Bars ───
    bar_y_start = BAR_Y
    bar_labels = ['SAFE', 'PRE-VIO', 'VIOLENCE']
    probs_vals = pred_data['probs']
    
    for i, (lbl, prob) in enumerate(zip(bar_labels, pred_data['probs'])):
        bar_color = COLORS[i]
        bar_length = int(prob * BAR_WIDTH)
        
        # Background bar
        cv2.rectangle(frame, (BAR_X, bar_y_start + i * 20), 
                      (BAR_X + BAR_WIDTH, bar_y_start + i * 20 + 15), 
                      (50, 50, 50), -1)
        
        # Filled bar
        cv2.rectangle(frame, (BAR_X, bar_y_start + i * 20), 
                      (BAR_X + bar_length, bar_y_start + i * 20 + 15), 
                      bar_color, -1)
        
        # Label
        cv2.putText(frame, f"{lbl}: {prob:.2%}", 
                    (BAR_X + BAR_WIDTH + 10, bar_y_start + i * 20 + 12), 
                    cv2.FONT_HERSHEY_SIMPLEX, 0.5, (255, 255, 255), 1, cv2.LINE_AA)
    
    # ─── Timeline bar at bottom ───
    timeline_y = height - 10
    timeline_height = 8
    # Draw full timeline background
    cv2.rectangle(frame, (0, timeline_y - timeline_height), (width, timeline_y), (30, 30, 30), -1)
    
    # Mark current position
    pos_x = int((frame_idx / len(all_frames)) * width)
    cv2.rectangle(frame, (pos_x - 2, timeline_y - timeline_height), 
                  (pos_x + 2, timeline_y), (255, 255, 255), -1)
    
    # Mark violence segments on timeline
    # We'll add a small indicator for each violence frame
    # (This would need pre-computed violence frames - simplified for now)
    
    # Write frame
    out.write(frame)
    
    if frame_idx % 300 == 0:
        print(f"  Written {frame_idx}/{len(all_frames)} frames...")

out.release()
print(f"\n✅ Output video saved to: {output_path}")
print(f"   Duration: {len(all_frames)/fps:.1f}s | Frames: {len(all_frames)}")