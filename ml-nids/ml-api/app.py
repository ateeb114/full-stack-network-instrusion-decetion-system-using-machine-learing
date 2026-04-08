from flask import Flask, request, jsonify
import pickle
import numpy as np
import requests
import os

app = Flask(__name__)

model_path = os.path.join(os.path.dirname(__file__), 'model.pkl')
try:
    with open(model_path, 'rb') as f:
        models = pickle.load(f)
        rf_model = models.get('classifier')
        iso_model = models.get('anomaly_detector')
    print("Dual Models (RF, IF) loaded successfully.")
except FileNotFoundError:
    print("Warning: model.pkl not found. Please run train_model.py first.")
    rf_model = None
    iso_model = None

NODE_BACKEND_URL = "http://127.0.0.1:3000/api/predict-inbound"

@app.route('/predict', methods=['POST'])
def predict():
    data = request.json
    features = np.array([data['features']])
    metadata = data['metadata']
    
    # Features: [length, protocol, src_port, dst_port, flags, flow_duration, packet_rate]
    proto = features[0][1]
    flags = features[0][4]
    packet_rate = features[0][6]
    
    prediction = 0
    probability = 0.5
    anomaly_score = 0
    threat_type = "Unknown Anomaly"

    if rf_model and iso_model:
        # Classifier Prediction
        prediction = rf_model.predict(features)[0]
        probs = rf_model.predict_proba(features)[0]
        probability = round(max(probs) * 100, 2)
        
        # Anomaly Detection (-1 is anomaly, 1 is normal -> let's convert to 0-100 score)
        # decision_function gives negative values for anomalies, positive for normal
        decision_score = iso_model.decision_function(features)[0]
        # Normalize roughly to 0-100 where higher is more anomalous
        anomaly_score = round(max(0, min(100, (-decision_score + 0.2) * 200)), 2)
    else:
        # Fallback simple heuristics if model missing
        if packet_rate > 500 or features[0][0] > 1500:
            prediction = 1
            probability = 90.0
            anomaly_score = 80.0
    
    if prediction == 1 or anomaly_score > 75:
        prediction = 1 # Force attack if highly anomalous
        # Determine the specific threat heuristic
        if proto == 6 and flags == 2 and packet_rate > 100:
            threat_type = "DDoS SYN Flood"
        elif proto == 17 and packet_rate > 300:
            threat_type = "Massive UDP Flood"
        elif proto == 1:
            threat_type = "ICMP Ping Flood"
        elif proto == 6 and packet_rate > 50 and features[0][3] < 1024:
             threat_type = "Port Scan Probe"
            
        payload = {
            "src_ip": metadata['src_ip'],
            "dst_ip": metadata['dst_ip'],
            "threat_type": threat_type,
            "probability": probability,
            "anomaly_score": anomaly_score,
            "features": {
                "length": features[0][0],
                "protocol": proto,
                "src_port": features[0][2],
                "dst_port": features[0][3],
                "flags": flags,
                "packet_rate": packet_rate
            }
        }
        try:
            # Send to Node.js backend to perform Risk Scoring and auto-response
            requests.post(NODE_BACKEND_URL, json=payload, timeout=2)
            print(f"[!] Threat Sent to SOC: {threat_type} from {metadata['src_ip']}")
        except Exception as e:
            print(f"[Error] Node SOC backend unreachable: {e}")
            
    return jsonify({
        "prediction": "Attack" if prediction == 1 else "Normal", 
        "probability": probability,
        "anomaly_score": anomaly_score
    })

if __name__ == '__main__':
    app.run(port=5000, debug=True)
