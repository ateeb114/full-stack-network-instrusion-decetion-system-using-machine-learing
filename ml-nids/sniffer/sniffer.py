import requests
from scapy.all import sniff, IP, TCP, UDP, ICMP
import time
from collections import defaultdict

ML_API_URL = "http://127.0.0.1:5000/predict"

# Simple stateful flow tracking
# Structure: {(src_ip, dst_ip): {"start_time": time.time(), "pkt_count": 0, "last_time": time.time()}}
flow_cache = defaultdict(lambda: {"start_time": time.time(), "pkt_count": 0, "last_time": time.time()})

def extract_features(packet, src_ip, dst_ip):
    protocol = 0
    if hasattr(packet, 'proto'):
        protocol = packet.proto
    elif IP in packet:
        protocol = packet[IP].proto
        
    src_port = 0
    dst_port = 0
    flags = 0

    if TCP in packet:
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
        flags = int(packet[TCP].flags)
    elif UDP in packet:
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
    elif ICMP in packet:
        pass

    # Flow calculations
    flow_key = (src_ip, dst_ip)
    current_time = time.time()
    
    flow_cache[flow_key]["pkt_count"] += 1
    flow_duration_sec = current_time - flow_cache[flow_key]["start_time"]
    flow_duration_ms = flow_duration_sec * 1000
    
    # Simple packet rate estimation: pkt_count / duration
    packet_rate = 0
    if flow_duration_sec > 0:
        packet_rate = flow_cache[flow_key]["pkt_count"] / flow_duration_sec
    else:
        # If it's the very first packet, estimate as 1 pkt / nominal small time
        packet_rate = 1
        
    # Reset stats periodically to avoid memory leak and stale rates (sliding window simulation)
    if current_time - flow_cache[flow_key]["last_time"] > 5: # 5 seconds idle
        flow_cache[flow_key] = {"start_time": current_time, "pkt_count": 1, "last_time": current_time}
    else:
        flow_cache[flow_key]["last_time"] = current_time

    features = {
        "length": len(packet),
        "protocol": protocol,
        "src_port": src_port,
        "dst_port": dst_port,
        "flags": flags,
        "flow_duration": int(flow_duration_ms),
        "packet_rate": int(packet_rate)
    }
    return features

def process_packet(packet):
    if IP in packet:
        # Filter out local traffic on port 3000/5000/5173 to avoid loop
        if packet.haslayer(TCP):
            if packet[TCP].sport in [3000, 5000, 5173] or packet[TCP].dport in [3000, 5000, 5173]:
                return

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        features = extract_features(packet, src_ip, dst_ip)
        target_info = {"src_ip": src_ip, "dst_ip": dst_ip}
        payload = {"features": list(features.values()), "metadata": target_info}
        
        try:
            res = requests.post(ML_API_URL, json=payload, timeout=0.1)
            prediction_data = res.json()
            if prediction_data.get('prediction') == 'Attack':
                 pass # The API will log directly and send to Node, no need to print every packet here and spam console
        except Exception:
            # Silently fail if API is down
            pass

print("Starting intelligent packet sniffer with stateful flow tracking...")
sniff(prn=process_packet, store=0)
