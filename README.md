# AI-powered-network-anomaly-detection
AI-powered network anomaly detection using Isolation Forest, Python, Scapy, Pandas, NumPy and Scikit-learn.
AI-Powered Network Anomaly Detection (with Wireshark Verification)
A live SOC-style monitor written in Python that learns what normal network traffic looks like and flags abnormal packets in real time, such as a port scan, without using any attack signatures. Alerts are then verified at packet level in Wireshark.
Why this project
Signature-based tools such as Suricata and Snort only catch attacks that already have rules. New or modified attacks can slip past them. This project shows how unsupervised machine learning can spot unusual behaviour on its own, and how a SOC analyst should confirm every AI alert with raw packet evidence instead of trusting it blindly.
Tools and what each one does
Tool	Use in this project
Python 3	Main language for the monitoring script
Scapy	Sniffs live packets from the network interface and reads their fields
Scikit-learn	Provides the Isolation Forest model and StandardScaler
Pandas	Holds packet features in a table for the model
NumPy	Fast numeric support for Pandas and Scikit-learn
Isolation Forest	Unsupervised anomaly detection algorithm (100 trees)
Wireshark	Deep packet inspection to verify the AI alerts
Nmap	Simulates a SYN port scan as the attack
Kali Linux on VMware Workstation	Isolated lab environment
ping	Generates normal baseline traffic
How it works
1.  Feature extraction. For every IP packet, Scapy reads three values: packet length, protocol number, and destination port.
2.  Baseline training. The script captures the first 100 packets while normal traffic runs (a ping to 8.8.8.8). It scales them with StandardScaler and trains an Isolation Forest with 100 trees and a contamination setting of 0.05.
3.  Live monitoring. Each new packet is scaled and scored. The model returns 1 for normal and -1 for an anomaly, plus a decision score. The more negative the score, the more unusual the packet.
Why Isolation Forest
Anomalies are few and different, so they are isolated in fewer random splits than normal packets. Normal traffic clusters tightly and takes many splits to separate. Rare, extreme packets separate quickly and score lower.
Lab test
1.  Created a Python virtual environment on a Kali VM and installed the libraries.
2.  Started the monitor on eth0 with Wireshark capturing on the same interface.
3.  Trained the baseline by running ping -c 55 8.8.8.8 in a second terminal.
4.  Simulated an attack from the same VM against the lab gateway: nmap -sS -p 1-500 --data-length 1200 192.168.43.2
5.  Watched the alerts and verified them in Wireshark.
All testing was done in my own isolated virtual lab.
Results
• The monitor flagged the oversized scan packets: 1,258-byte TCP probes from the scanner scored about -0.0634, and 60-byte return packets from the target scored about -0.2682.
• Wireshark captured 1,219 packets in total. With the filter ip.addr == 192.168.43.2 && tcp.flags.syn == 1, it showed 501 packets (41.1%), each 1,258 bytes (58 bytes of headers plus 1,200 bytes of added data), hitting many different ports.
• The Nmap scan of 500 ports finished in under a second, and the alerts appeared immediately as it ran.
Limitations
• The baseline is only 100 packets from one traffic type, so some normal traffic (for example NTP and mDNS) was also flagged during the test.
• Only three simple packet features are used. Real SOC tools use far more.
• Tested on one scan scenario in a lab, not on production traffic.
How to run
python3 -m venv venv
source venv/bin/activate
pip install scapy scikit-learn pandas numpy
sudo ./venv/bin/python live_soc_ai.py
In a second terminal, run ping -c 55 8.8.8.8 to train the baseline. Then run your test scan against a machine you own or have permission to test.
Core script (live_soc_ai.py)
import pandas as pd
from scapy.all import sniff, IP, TCP, UDP
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

packet_data = []
INTERFACE = "eth0"

def extract_features(pkt):
    if IP in pkt:
        pkt_len = len(pkt)
        proto = pkt[IP].proto
        dst_port = pkt[TCP].dport if TCP in pkt else (pkt[UDP].dport if UDP in pkt else 0)
        packet_data.append({"pkt_len": pkt_len, "proto": proto, "dst_port": dst_port})

print(f"[*] Capturing 100 baseline packets on {INTERFACE}...")
sniff(iface=INTERFACE, prn=extract_features, count=100, store=0)

df = pd.DataFrame(packet_data)
scaler = StandardScaler()
X_scaled = scaler.fit_transform(df)

model = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
model.fit(X_scaled)
print("[+] Baseline AI model trained! Monitoring live traffic for anomalies...\n")

def monitor_live(pkt):
    if IP in pkt:
        pkt_len = len(pkt)
        proto = pkt[IP].proto
        dst_port = pkt[TCP].dport if TCP in pkt else (pkt[UDP].dport if UDP in pkt else 0)

        sample = pd.DataFrame([[pkt_len, proto, dst_port]], columns=["pkt_len", "proto", "dst_port"])
        sample_scaled = scaler.transform(sample)
        pred = model.predict(sample_scaled)
        score = model.decision_function(sample_scaled)

        if pred == -1:
            print(f"[ALERT] Anomaly! {pkt[IP].src} -> {pkt[IP].dst}:{dst_port} | Size: {pkt_len}B | Score: {score[0]:.4f}")

sniff(iface=INTERFACE, prn=monitor_live, store=0)
Screenshots
Screenshot 1: The monitoring script. live_soc_ai.py in the Kali terminal, showing feature extraction, the Isolation Forest setup, and the live alert logic.
Screenshot 2: Live AI alerts. The terminal flooded with [ALERT] Anomaly! lines during the Nmap scan, with scores of -0.0634 for the 1,258-byte probes and -0.2682 for the 60-byte replies.
Screenshot 3: Wireshark verification. The filter ip.addr == 192.168.43.2 && tcp.flags.syn == 1 showing 501 of 1,219 packets (41.1%), each 1,258 bytes.
Future improvements
• Pair alerts with automated response playbooks (SOAR)
• Add more features such as flow rate and TCP flags
• Reduce false positives with a longer, more varied baseline
• Try deep learning models for payload and timing analysis<img width="1920" height="921" alt="Screenshot (572)" src="https://github.com/user-attachments/assets/b3d83840-da08-4c68-8a36-b62ccb387084" />
<img width="1920" height="956" alt="Screenshot (564)" src="https://github.com/user-attachments/assets/a3d3dac7-e8e3-485d-b373-fa35f21aaccf" />
<img width="1920" height="988" alt="Screenshot (555)" src="https://github.com/user-attachments/assets/a9c2c979-3325-4f00-9e3c-f3b62fb6c2bd" />
