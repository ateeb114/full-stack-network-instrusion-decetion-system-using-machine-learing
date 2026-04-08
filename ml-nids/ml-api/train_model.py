import pickle
import numpy as np
import os
import random
from sklearn.ensemble import RandomForestClassifier, IsolationForest

print("Generating realistic synthetic network traffic dataset...")

X_train = []
y_train = []

# 7 Features: length, protocol, src_port, dst_port, flags, flow_duration(ms), packet_rate(pkts/s)

# --- 1. Normal Traffic (Label 0) ---
for _ in range(2500):
    # Standard Web Browsing (TCP 80/443), moderate packet rate, varied flow duration
    X_train.append([
        random.randint(40, 1500), # length
        6, # protocol
        random.randint(1024, 65535), # src_port
        random.choice([80, 443]), # dst_port
        random.choice([2, 16, 24]), # flags (SYN, ACK, PSH+ACK)
        random.randint(50, 5000), # flow_duration ms
        random.randint(1, 50) # packet_rate pkts/s
    ])
    y_train.append(0)

for _ in range(800):
    # Normal DNS queries (UDP 53)
    X_train.append([
        random.randint(40, 300), 
        17, 
        random.randint(1024, 65535), 
        53, 
        0, 
        random.randint(1, 10), 
        random.randint(1, 5)
    ])
    y_train.append(0)

# --- 2. Attack Traffic (Label 1) ---
for _ in range(1200):
    # SYN Flood: Small packets, TCP, to port 80/443, SYN flag (2), high rate, short duration
    X_train.append([
        random.randint(40, 60), 
        6, 
        random.randint(1024, 65535), 
        80, 
        2, 
        random.randint(0, 100), 
        random.randint(500, 5000) # anomalous high rate
    ])
    y_train.append(1)

for _ in range(1000):
    # UDP Flood: Large garbage packets on random weird ports, high rate
    X_train.append([
        random.randint(1000, 1500), 
        17, 
        random.randint(1024, 65535), 
        random.randint(1024, 65535), 
        0, 
        random.randint(10, 500), 
        random.randint(600, 4000) # anomalous high rate
    ])
    y_train.append(1)

for _ in range(800):
    # ICMP Ping Flood: Lots of ICMP pings (proto 1), high rate
    X_train.append([
        random.randint(64, 1000), 
        1, 
        0, 
        0, 
        0, 
        random.randint(10, 200), 
        random.randint(100, 1000)
    ])
    y_train.append(1)

for _ in range(500):
    # Port Scan Probe: TCP, SYN flag, varying dst ports, moderate/high rate
    X_train.append([
        random.randint(40, 64), 
        6, 
        random.randint(1024, 65535), 
        random.randint(20, 1024), 
        2, 
        random.randint(1, 50), 
        random.randint(100, 500)
    ])
    y_train.append(1)

X_train = np.array(X_train)
y_train = np.array(y_train)

print("Training Random Forest Classifier on dataset...")
rf_clf = RandomForestClassifier(n_estimators=100, max_depth=12, random_state=42)
rf_clf.fit(X_train, y_train)

print("Training Isolation Forest Anomaly Detector...")
# Isolation forest learns "normal" patterns. We'll train it on the whole dataset to find extreme outliers
iso_clf = IsolationForest(n_estimators=100, contamination=0.1, random_state=42)
iso_clf.fit(X_train)

models = {
    'classifier': rf_clf,
    'anomaly_detector': iso_clf
}

with open(os.path.join(os.path.dirname(__file__), 'model.pkl'), 'wb') as f:
    pickle.dump(models, f)

print("Dual models (Random Forest, Isolation Forest) trained and saved as model.pkl")
