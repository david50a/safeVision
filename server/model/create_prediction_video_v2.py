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
COLORS = {0: (0, 255, 0), 1: (0, 255, 255), 2: (0, 0, 255)}
LABELS = ['SAFE', 'PRE_VIOLENCE', 'VIOLENCE']

video_path = r"C:\Users\meir\Videos\dataset\anomaly\Anomaly_Dataset\Anomaly_Videos\Anomaly-Videos-Part-2\Fighting\Fighting021_x264.mp4"
output_path = "C:/safeVision/server/model/Fighting021_x264_predictions.mp4"

seq_len = 30
stride = 15

# Load video
cap = cv2.VideoCapture(video_path)
if not cap.isOpened():
    print(f"ERROR: Cannot open video")
    sys.exit(1)

fps = cap.get(cv2.CAP_PROP_FPS) or 30
total_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
width = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
height = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))

print(f"Video: {Path(video_path).name} | {width}x{height} @ {fps:.1f} FPS | {total_frames} frames")

# Extract features from all frames
print("Pass 1: Extracting features...")
raw_sequence = []
prev_kp, prev_vel, prev_gray = None, None, None
all_frames = []

frame_idx = 0
while cap.isOpened():
    ret, frame = cap.read()
    if not ret:
        break
    
    all_frames.append(frame.copy())
    
    feat_352, prev_kp, prev_vel, prev_gray, _ = extract_features(
        frame, prev_kp, prev_vel, prev_gray
    )
    raw_sequence.append(feat_352)
    frame_idx += 1
    
    if frame_idx % 500 == 0:
        print(f"  Processed {frame_idx}/{total_frames} frames...")

cap.release()
print(f"Extracted {len(raw_sequence)} frames")

if len(raw_sequence) < 30:
    print("ERROR: Video too short")
    sys.exit(1)

# Build sequence features
features = build_sequence_features(raw_sequence)
T = features.shape[0]
print(f"Feature shape: {features.shape}")

# Sliding window predictions
print("Running predictions...")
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
    
    for f in range(start, min(start + seq_len, len(raw_sequence))):
        if frame_predictions[f] is None:
            frame_predictions[f] = {'pred': pred, 'probs': probs, 'conf': confidence}
        else:
            if confidence > frame_predictions[f]['conf']:
                frame_predictions[f] = {'pred': pred, 'probs': probs, 'conf': confidence}

# Fill gaps
for i in range(len(frame_predictions)):
    if frame_predictions[i] is None:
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
            frame_predictions[i] = {'pred': 0, 'probs': np.array([1.,0.,0.]), 'conf': 1.0}

print(f"Predictions generated for {len(frame_predictions)} frames")

# Create output video with proper writer
print("Creating output video...")

# Try different codecs
codecs = [
    ('avc1', 'mp4v'),  # H.264
    ('mp4v', 'mp4v'),  # MPEG-4
    ('XVID', 'avi'),   # XVID
    ('MJPG', 'avi'),   # Motion JPEG
]

out = None
actual_output = output_path
for codec_name, ext in codecs:
    test_path = output_path.replace('.mp4', f'_{codec_name}.{ext}')
    fourcc = cv2.VideoWriter_fourcc(*codec_name)
    out = cv2.VideoWriter(test_path, fourcc, fps, (width, height), True)
    if out.isOpened():
        # Test write
        test_frame = np.zeros((height, width, 3), dtype=np.uint8)
        out.write(test_frame)
        out.release()
        if Path(test_path).stat().st_size > 1000:
            actual_output = test_path
            print(f"Using codec: {codec_name} -> {ext}")
            break
        else:
            Path(test_path).unlink(missing_ok=True)
    else:
        print(f"Codec {codec_name} failed")

if out is None or not out.isOpened():
    print("ERROR: Could not create video writer with any codec")
    sys.exit(1)

# Re-open the working writer
fourcc = cv2.VideoWriter_fourcc(*codec_name)
out = cv2.VideoWriter(actual_output, fourcc, fps, (width, height), True)

COLORS = {0: (0, 255, 0), 1: (0, 255, 255), 2: (0, 0, 255)}
LABELS = ['SAFE', 'PRE_VIOLENCE', 'VIOLENCE']

BAR_HEIGHT = 60
BAR_WIDTH = 200
BAR_X = 20
BAR_Y = height - BAR_HEIGHT - 20

print("Writing frames...")
for frame_idx, frame in enumerate(all_frames):
    pred_data = frame_predictions[frame_idx]
    pred = pred_data['pred']
    probs = pred_data['probs']
    conf = pred_data['conf']
    label = LABELS[pred]
    color = COLORS[pred]
    
    # Draw background overlay
    overlay = frame.copy()
    cv2.rectangle(overlay, (0, 0), (width, 120), (0, 0, 0), -1)
    cv2.addWeighted(overlay, 0.7, frame, 0.3, 0, frame)
    
    # Main label
    cv2.putText(frame, f"{label}", (20, 50), 
                cv2.FONT_HERSHEY_SIMPLEX, 1.5, color, 3, cv2.LINE_AA)
    
    cv2.putText(frame, f"Conf: {conf:.2%}", (20, 90), 
                cv2.FONT_HERSHEY_SIMPLEX, 0.8, (255, 255, 255), 2, cv2.LINE_AA)
    
    cv2.putText(frame, f"Frame: {frame_idx}", (width - 200, 40), 
                cv2.FONT_HERSHEY_SIMPLEX, 0.7, (200, 200, 200), 2, cv2.LINE_AA)
    
    time_sec = frame_idx / 30.0
    cv2.putText(frame, f"Time: {time_sec:.1f}s", (width - 200, 75), 
                cv2.FONT_HERSHEY_SIMPLEX, 0.7, (200, 200, 200), 2, cv2.LINE_AA)
    
    # Probability Bars
    BAR_HEIGHT = 60
    BAR_WIDTH = 200
    BAR_X = 20
    BAR_Y = height - BAR_HEIGHT - 20
    
    for i, (lbl, prob) in enumerate(zip(['SAFE', 'PRE-VIO', 'VIOLENCE'], pred_data['probs'])):
        bar_color = COLORS[i]
        bar_length = int(prob * BAR_WIDTH)
        
        cv2.rectangle(frame, (BAR_X, BAR_Y + i * 20), 
                      (BAR_X + BAR_WIDTH, BAR_Y + i * 20 + 15), 
                      (50, 50, 50), -1)
        
        cv2.rectangle(frame, (BAR_X, BAR_Y + i * 20), 
                      (BAR_X + int(prob * BAR_WIDTH), BAR_Y + i * 20 + 15), 
                      COLORS[i], -1)
        
        cv2.putText(frame, f"{lbl}: {prob:.2%}", 
                    (BAR_X + BAR_WIDTH + 10, BAR_Y + i * 20 + 12), 
                    cv2.FONT_HERSHEY_SIMPLEX, 0.5, (255, 255, 255), 1, cv2.LINE_AA)
    
    # Timeline
    timeline_y = height - 10
    timeline_height = 8
    cv2.rectangle(frame, (0, timeline_y - timeline_height), (width, timeline_y), (30, 30, 30), -1)
    pos_x = int((frame_idx / len(all_frames)) * width)
    cv2.rectangle(frame, (pos_x - 2, timeline_y - timeline_height), 
                  (pos_x + 2, timeline_y), (255, 255, 255), -1)
    
    out.write(frame)
    
    if frame_idx % 500 == 0:
        print(f"  Written {frame_idx}/{len(all_frames)} frames...")

out.release()
print(f"\n✅ Output video saved to: {actual_output}")
size_mb = Path(actual_output).stat().st_size / (1024*1024)
print(f"   Size: {size_mb:.1f} MB | Duration: {len(all_frames)/fps:.1f}s | Frames: {len(all_frames)}")