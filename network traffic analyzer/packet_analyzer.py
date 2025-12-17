from scapy.all import rdpcap, TCP, IP
from collections import Counter

packets = rdpcap("traffic_capture.pcap")

ip_counter = Counter()
suspicious_ports = [22, 23, 3389]

for packet in packets:
    if IP in packet:
        src_ip = packet[IP].src
        ip_counter[src_ip] += 1

        if TCP in packet and packet[TCP].dport in suspicious_ports:
            print(f"[!] Suspicious traffic detected from {src_ip} to port {packet[TCP].dport}")

print("\nTop IPs by packet count:")
for ip, count in ip_counter.most_common(5):
    print(f"{ip}: {count} packets")

import matplotlib.pyplot as plt

ips = list(ip_counter.keys())
counts = list(ip_counter.values())

plt.bar(ips[:5], counts[:5])
plt.xlabel("IP Address")
plt.ylabel("Packet Count")
plt.title("Top Network Talkers")
plt.show()
