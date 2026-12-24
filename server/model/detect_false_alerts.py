import cv2, torch, numpy as np, sys
from pathlib import Path

MODEL_PATH = Path("C:/safeVision/server/model")
sys.path.insert(0, str(MODEL_PATH))

from lstm_model import SafeVisionLSTMv15, extract_features, build_sequence_features

device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
print(f"Using device: {device}")

# Load model (matching training config)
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
COLORS = {0: (0, 255, 0), 1: (0, 255, 255), 2: (0, 0, 255)}

# ─── FALSE ALERT FILTERING PARAMETERS ───
CONFIDENCE_THRESHOLD = 0.5      # Minimum probability to consider a prediction valid
MIN_SEGMENT_FRAMES = 5          # Minimum frames for a valid segment (15@30fps = 0.5s)
MIN_CONFIDENCE_FOR_ALERT = 0.6  # Higher threshold to reduce false alerts
USE_TEMPORAL_SMOOTHING = True   # Smooth predictions across frames
SMOOTHING_WINDOW = 3            # How many frames to average

video_path = r"C:\Users\meir\Videos\dataset\anomaly\Anomaly_Dataset\Anomaly_Videos\Anomaly-Videos-Part-2\Fighting\Fighting021_x264.mp4"
output_path = "C:/safeVision/server/model/Fighting021_x264_no_false_alerts.mp4"

cap = cv2.VideoCapture(video_path)
if not cap.isOpened():
    print(f"ERROR: Cannot open video")
    sys.exit(1)

fps = cap.get(cv2.CAP_PROP_FPS) or 30
total_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
width = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
height = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))

print(f"Video: {width}x{height} @ {fps:.1f} FPS | {total_frames} frames")

# Pass 1: Extract features
print("Pass 1: Extracting features...")
raw_sequence = []
prev_kp, prev_vel, prev_gray = None, None, None
all_frames = []
frame_idx = 0

while cap.isOpened():
    ret, frame = cap.read()
    if not ret: break
    all_frames.append(frame.copy())
    feat_352, prev_kp, prev_vel, prev_gray, _ = extract_features(frame, prev_kp, prev_vel, prev_gray)
    raw_sequence.append(feat_352)
    frame_idx += 1
cap.release()
print(f"Extracted {len(raw_sequence)} frames")

features = build_sequence_features(raw_sequence)
T = features.shape[0]

# Pass 2: Predict with false alert filtering
print("Pass 2: Running predictions with false alert filtering...")
seq_len = 30
stride = 15

frame_predictions = [None] * len(raw_sequence)

for start in range(0, features.shape[0] - seq_len + 1, stride):
    window = features[start:start + seq_len]
    input_tensor = torch.tensor(window, dtype=torch.float32).unsqueeze(0).to(device)
    
    with torch.no_grad():
        logits, _ = model(input_tensor, observe_ratio=0.6, return_aux_loss=False)
        probs = torch.softmax(logits, dim=1)[0].cpu().numpy()
        pred = probs.argmax()
        confidence = probs[pred]
        
        # ── FALSE ALERT FILTER 1: Confidence threshold ──
        if confidence < CONFIDENCE_THRESHOLD:
            continue  # Skip low-confidence predictions
        
        # ── FALSE ALERT FILTER 2: Minimum segment duration ──
        # Only count if this segment meets minimum frame requirement
        segment_end = min(start + seq_len, len(raw_sequence))
        segment_length = segment_end - start
        
        if segment_length < MIN_SEGMENT_FRAMES:
            continue  # Skip segments too short to be real
        
        # Assign to frames
        for f in range(start, segment_end):
            if frame_predictions[f] is None or confidence > frame_predictions[f]['conf']:
                # Only update if new confidence is significantly higher
                if frame_predictions[f] is None or (confidence - frame_predictions[f]['conf'] > 0.1):
                    frame_predictions[f] = {'pred': pred, 'probs': probs, 'conf': confidence}

# Fill gaps with nearest prediction
for i in range(len(frame_predictions)):
    if frame_predictions[i] is None:
        # Look for nearest non-None prediction
        best = None
        best_dist = float('inf')
        for j in range(max(0, i-5), min(len(frame_predictions), i+5)):
            if frame_predictions[j] is not None:
                dist = abs(j - i)
                if dist < best_dist:
                    best_dist = dist
                    best = frame_predictions[j]
        if best:
            frame_predictions[i] = best.copy()
        else:
            frame_predictions[i] = {'pred': 0, 'probs': np.array([1.,0.,0.]), 'conf': 1.0}

# ── TEMPORAL SMOOTHING ──
if USE_TEMPORAL_SMOOTHING:
    smoothed = [None] * len(frame_predictions)
    for i in range(len(frame_predictions)):
        # Average with neighboring frames
        window_start = max(0, i - SMOOTHING_WINDOW)
        window_end = min(len(frame_predictions), i + SMOOTHING_WINDOW + 1)
        valid_preds = [frame_predictions[j] for j in range(window_start, window_end) if frame_predictions[j] is not None]
        
        if valid_preds:
            # Weight by proximity and confidence
            weighted_pred = 0
            weighted_conf = 0
            for k, p in enumerate(valid_preds):
                dist = abs(k - i)
                weight = 1.0 / (dist + 1) * p['conf']
                weighted_pred += p['pred'] * weight
                weighted_conf += weight
            
            if weighted_conf > 0:
                smoothed[i] = {'pred': int(weighted_pred / weighted_conf), 
                              'probs': valid_preds[0]['probs'], 
                              'conf': weighted_conf / len(valid_preds)}
            else:
                smoothed[i] = frame_predictions[i]
        else:
            smoothed[i] = frame_predictions[i]
    
    # Replace with smoothed versions where available
    for i in range(len(frame_predictions)):
        if smoothed[i] is not None:
            frame_predictions[i] = smoothed[i]

# ── FALSE ALERT FILTER 3: Minimum confidence for final alert ──
# Only mark as violence if confidence exceeds higher threshold
for i in range(len(frame_predictions)):
    if frame_predictions[i] is not None:
        if frame_predictions[i]['conf'] < MIN_CONFIDENCE_FOR_ALERT:
            # Downgrade to safer class if below higher threshold
            if frame_predictions[i]['pred'] == 2:  # Was violence
                frame_predictions[i]['pred'] = 0  # Downgrade to safe
                frame_predictions[i]['conf'] = frame_predictions[i]['conf']  # Keep confidence but lower class

# ── POST-PROCESSING: Merge close segments ──
# Merge violence segments that are close together
violence_segments = []
in_violence = False
seg_start = 0

for i in range(len(frame_predictions)):
    if frame_predictions[i] and frame_predictions[i]['pred'] == 2:  # violence
        if not in_violence:
            in_violence = True
            seg_start = i
    else:
        if in_violence:
            # Only keep if segment has enough frames
            if i - seg_start >= MIN_SEGMENT_FRAMES:
                violence_segments.append((seg_start, i - 1))
            in_violence = False

if in_violence:
    if len(frame_predictions) - seg_start >= MIN_SEGMENT_FRAMES:
        violence_segments.append((seg_start, len(frame_predictions) - 1))

# ── Pass 3: Create output video ───
print("Pass 3: Creating output video...")

fourcc = cv2.VideoWriter_fourcc(*'mp4v')
out = cv2.VideoWriter(output_path, fourcc, fps, (width, height), True)

if not out.isOpened():
    print(f"ERROR: Could not create video writer")
    sys.exit(1)

COLORS = {0: (0, 255, 0), 1: (0, 255, 255), 2: (0, 0, 255)}
LABELS = ['SAFE', 'PRE_VIOLENCE', 'VIOLENCE']

BAR_X, BAR_Y = 20, height - 80
BAR_W, BAR_H = 200, 15

for frame_idx, frame in enumerate(all_frames):
    pred_data = frame_predictions[frame_idx]
    pred = pred_data['pred']
    probs = pred_data['probs']
    conf = pred_data['conf']
    label = LABELS[pred]
    color = COLORS[pred]
    
    # Draw label with background
    overlay = frame.copy()
    cv2.rectangle(overlay, (0, 0), (width, 100), (0, 0, 0), -1)
    cv2.addWeighted(overlay, 0.7, frame, 0.3, 0, frame)
    
    # Main label with confidence
    label_text = f"{label} ({conf:.1%})"
    cv2.putText(frame, label_text, (20, 50), cv2.FONT_HERSHEY_SIMPLEX, 1.2, color, 3, cv2.LINE_AA)
    
    # Smaller confidence text
    cv2.putText(frame, f"Score: {conf:.1%}", (20, 90), cv2.FONT_HERSHEY_SIMPLEX, 0.7, (255, 255, 255), 2, cv2.LINE_AA)
    
    # Frame/time info
    cv2.putText(frame, f"Frame: {frame_idx}", (width - 180, 40), cv2.FONT_HERSHEY_SIMPLEX, 0.6, (200, 200, 200), 1, cv2.LINE_AA)
    cv2.putText(frame, f"Time: {frame_idx/30:.1f}s", (width - 180, 70), cv2.FONT_HERSHEY_SIMPLEX, 0.6, (200, 200, 200), 1, cv2.LINE_AA)
    
    # Probability bars
    for i, (lbl, prob) in enumerate(zip(['SAFE', 'PRE-VIO', 'VIOLENCE'], probs)):
        y = height - 60 + i * 20
        bar_len = int(prob * 180)
        cv2.rectangle(frame, (BAR_X, y), (BAR_X + BAR_W, y + BAR_H), (50, 50, 50), -1)
        cv2.rectangle(frame, (BAR_X, y), (BAR_X + int(prob * BAR_W), y + BAR_H), COLORS[i], -1)
        cv2.putText(frame, f"{['SAFE','PRE-VIO','VIOLENCE'][i]}: {prob:.1%}", (BAR_X + 210, y + 10), 
                    cv2.FONT_HERSHEY_SIMPLEX, 0.45, (255, 255, 255), 1, cv2.LINE_AA)
    
    # Timeline marker
    cv2.rectangle(frame, (0, height - 8), (width, height - 2), (50, 50, 50), -1)
    pos_x = int((frame_idx / len(all_frames)) * width)
    cv2.rectangle(frame, (pos_x - 1, height - 8), (pos_x + 2, height - 2), (255, 255, 255), 1)
    
    out.write(frame)
    
    if frame_idx % 300 == 0:
        print(f"  {frame_idx}/{len(all_frames)}")

out.release()
print(f"\n✅ Output saved to: {output_path}")
size_mb = Path(output_path).stat().st_size / (1024*1024)
print(f"   Size: {size_mb:.1f} MB | Duration: {total_frames/fps:.1f}s | Frames: {len(all_frames)}")
print(f"\n=== FALSE ALERT FILTERING SUMMARY ===")
print(f"  Confidence threshold: {CONFIDENCE_THRESHOLD}")
print(f"  Min segment frames: {MIN_SEGMENT_FRAMES} ({MIN_SEGMENT_FRAMES/fps:.1f}s)")
print(f"  Min alert confidence: {MIN_CONFIDENCE_FOR_ALERT}")
print(f"  Temporal smoothing: {USE_TEMPORAL_SMOOTHING} (window={SMOOTHING_WINDOW})")
print(f"  Violence segments detected: {len(violence_segments)}")
print(f"  Violence segment durations: {[e-s for s,e in violence_segments]}")
print(f"\nOverall prediction will be based on the filtered results above")