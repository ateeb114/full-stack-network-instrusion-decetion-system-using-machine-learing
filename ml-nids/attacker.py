import socket
import threading
import time
import sys
import random

# Target information
TARGET_IP = "127.0.0.1" 
# Sending via loopback to be picked up by sniffer.
TARGET_PORT = 8080 

print(r"""
     _  _____ _____  _   ___ _  __
    /_\|_   _|_   _|/_\ / __| |/ /
   / _ \ | |   | | / _ \ (__| ' < 
  /_/ \_\|_|   |_|/_/ \_\___|_|\_\
  NIDS Attack Simulation Tool
""")

def flood_simulation():
    print(f"[*] Commencing Flood Simulation against {TARGET_IP}...")
    # Since we can't easily forge raw packets in standard Windows without Npcap complexities,
    # we will spam standard synthetic connections to trigger the simple packet rate sniffer.
    
    def attack():
        for _ in range(500):
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.01) # Ultra low timeout
                s.connect((TARGET_IP, TARGET_PORT))
                s.close()
            except Exception:
                pass

    threads = []
    for _ in range(20): # 20 threads to generate anomalous packet rate
        t = threading.Thread(target=attack)
        t.start()
        threads.append(t)
        
    for t in threads:
        t.join()
        
    print("[+] Flood Simulation Complete.")

def udp_flood():
    print(f"[*] Commencing UDP Flood against {TARGET_IP} on port 53...")
    def attack():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        packet = random.randbytes(1024)
        for _ in range(1000):
            try:
                 s.sendto(packet, (TARGET_IP, 53))
            except Exception:
                pass
    threads = []
    for _ in range(15):
        t = threading.Thread(target=attack)
        t.start()
        threads.append(t)
    for t in threads:
         t.join()
    print("[+] UDP Flood Simulation Complete.")


if __name__ == "__main__":
    print("Running Simulation. Target will detect anomalous flow count.")
    
    choice = "1" 
    if len(sys.argv) > 1:
        choice = sys.argv[1]
        
    if choice == "1":
        flood_simulation()
    elif choice == "2":
        udp_flood()
    else:
        print("Invalid choice. Running SYN Flood by default.")
        flood_simulation()
