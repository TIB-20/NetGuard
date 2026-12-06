
from scapy.utils import rdpcap
from scapy.layers.l2 import ARP


def detect_arp_spoofing(file_name):

    packets = rdpcap(file_name)

    arp_table = {}
    alerts = []
    arp_count = 0

    for number, packet in enumerate(packets, start=1):

        if packet.haslayer(ARP):

            arp_count += 1

            ip = packet[ARP].psrc
            mac = packet[ARP].hwsrc.lower()

            if ip == "0.0.0.0":
                continue

            if ip in arp_table:

                if arp_table[ip] != mac:

                    alerts.append({
                        "packet": number,
                        "ip": ip,
                        "original_mac": arp_table[ip],
                        "new_mac": mac
                    })

            else:
                arp_table[ip] = mac

    return {
        "total_packets": len(packets),
        "arp_packets": arp_count,
        "devices": len(arp_table),
        "alert_count": len(alerts),
        "alerts": alerts,
        "arp_table": arp_table
    }
