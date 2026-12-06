
from detector import detect_arp_spoofing

print("===== TEST 1: NORMAL TRAFFIC =====")

detect_arp_spoofing("normal_traffic.pcap")

print("\n=================================\n")

print("===== TEST 2: SUSPICIOUS TRAFFIC =====")

detect_arp_spoofing("suspicious_traffic.pcap")
