import cv2, torch, numpy as np, sys
from pathlib import Path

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

LABELS = ['SAFE', 'PRE_VIOLENCE', 'VIOLENCE']
COLORS = {0: (0, 255, 0), 1: (0, 255, 255), 2: (0, 0, 255)}

video_path = r"C:\Users\meir\Videos\dataset\anomaly\Anomaly_Dataset\Anomaly_Videos\Anomaly-Videos-Part-2\Fighting\Fighting021_x264.mp4"
output_path = "C:/safeVision/server/model/Fighting021_x264_predictions.mp4"

seq_len = 30
stride = 15

cap = cv2.VideoCapture(video_path)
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

# Build features
features = build_sequence_features(raw_sequence)
print(f"Feature shape: {features.shape}")

# Predictions
print("Running predictions...")
seq_len = 30
stride = 15
frame_predictions = [None] * len(raw_sequence)

for start in range(0, features.shape[0] - 30 + 1, stride):
    window = features[start:start + 30]
    input_tensor = torch.tensor(window, dtype=torch.float32).unsqueeze(0).to(device)
    with torch.no_grad():
        logits, _ = model(input_tensor, observe_ratio=0.6, return_aux_loss=False)
        probs = torch.softmax(logits, dim=1)[0].cpu().numpy()
        pred = probs.argmax()
        confidence = probs[pred]
    for f in range(start, min(start + 30, len(raw_sequence))):
        if frame_predictions[f] is None or confidence > frame_predictions[f]['conf']:
            frame_predictions[f] = {'pred': pred, 'probs': probs, 'conf': confidence}

# Fill gaps
for i in range(len(frame_predictions)):
    if frame_predictions[i] is None:
        for j in range(max(0, i-10), min(len(frame_predictions), i+10)):
            if frame_predictions[j] is not None:
                frame_predictions[i] = frame_predictions[j].copy()
                break

print(f"Predictions ready for {len(frame_predictions)} frames")

# Create video writer with fallback
fourcc = cv2.VideoWriter_fourcc(*'mp4v')
out = cv2.VideoWriter(output_path, fourcc, fps, (width, height), True)

if not out.isOpened():
    # Try different codecs
    for codec_str in ['mp4v', 'XVID', 'MJPG', 'avc1', 'H264']:
        fourcc = cv2.VideoWriter_fourcc(*codec_str)
        out = cv2.VideoWriter(output_path.replace('.mp4', f'_{codec_str}.mp4'), fourcc, fps, (width, height), True)
        if out.isOpened():
            print(f"Using codec: {codec_str}")
            break
    else:
        print("ERROR: No codec worked")
        sys.exit(1)

print(f"Writing video to: {actual_output if 'actual_output' in locals() else output_path}")

LABELS = ['SAFE', 'PRE_VIOLENCE', 'VIOLENCE']
COLORS = {0: (0, 255, 0), 1: (0, 255, 255), 2: (0, 0, 255)}

BAR_X, BAR_Y = 20, height - 80
BAR_W, BAR_H = 200, 15

for frame_idx, frame in enumerate(all_frames):
    pred_data = frame_predictions[frame_idx]
    pred = pred_data['pred']
    probs = pred_data['probs']
    conf = pred_data['conf']
    label = LABELS[pred]
    color = COLORS[pred]
    
    # Draw label
    cv2.putText(frame, label, (20, 50), cv2.FONT_HERSHEY_SIMPLEX, 1.5, color, 3, cv2.LINE_AA)
    cv2.putText(frame, f"Conf: {conf:.2%}", (20, 90), cv2.FONT_HERSHEY_SIMPLEX, 0.8, (255,255,255), 2)
    cv2.putText(frame, f"Frame: {frame_idx} | Time: {frame_idx/30:.1f}s", (width-250, 40), cv2.FONT_HERSHEY_SIMPLEX, 0.7, (200,200,200), 2)
    
    # Probability bars
    for i, (lbl, prob) in enumerate(zip(['SAFE','PRE-VIO','VIOLENCE'], pred_data['probs'])):
        y = height - 80 + i * 20
        cv2.rectangle(frame, (20, y), (20 + int(prob*200), y+15), COLORS[i], -1)
        cv2.rectangle(frame, (20, y), (220, y+15), (50,50,50), 1)
        cv2.putText(frame, f"{['SAFE','PRE-VIO','VIOLENCE'][i]}: {prob:.2%}", (230, y+12), cv2.FONT_HERSHEY_SIMPLEX, 0.5, (255,255,255), 1)
    
    out.write(frame)
    if frame_idx % 500 == 0:
        print(f"  {frame_idx}/{len(all_frames)}")

out.release()
print(f"\n✅ Done! Output: {output_path}")
size_mb = Path(output_path).stat().st_size / (1024*1024)
print(f"   Size: {size_mb:.1f} MB")