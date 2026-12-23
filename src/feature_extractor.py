import time
from collections import defaultdict
from scapy.all import sniff, IP, TCP
from src.detector import IntrusionDetector
from src.blocker import block_ip

WINDOW_SECONDS = 3.0


def main(interface: str | None = None):
    detector = IntrusionDetector()
    flows = defaultdict(lambda: {
        "start_time": time.time(),
        "packet_count": 0,
        "bytes_count": 0,
        "syn_count": 0,
        "ack_count": 0,
        "rst_count": 0,
        "dst_port": 0,
    })

    print(f"[*] Surveillance réseau démarrée (fenêtre: {WINDOW_SECONDS}s)...")
    last_check = time.time()

    def process_packet(pkt):
        nonlocal last_check
        if IP not in pkt or TCP not in pkt:
            return

        src_ip = pkt[IP].src
        dst_port = int(pkt[TCP].dport)
        flags = str(pkt[TCP].flags)
        key = (src_ip, dst_port)

        f = flows[key]
        f["dst_port"] = dst_port
        f["packet_count"] += 1
        f["bytes_count"] += len(pkt)
        if "S" in flags:
            f["syn_count"] += 1
        if "A" in flags:
            f["ack_count"] += 1
        if "R" in flags:
            f["rst_count"] += 1

        now = time.time()
        if now - last_check >= WINDOW_SECONDS:
            for (ip, dport), stats in list(flows.items()):
                duration = max(now - stats["start_time"], 0.001)
                avg_size = stats["bytes_count"] / max(stats["packet_count"], 1)
                features = {
                    "dst_port": dport,
                    "flow_duration": duration,
                    "packet_count": stats["packet_count"],
                    "bytes_count": stats["bytes_count"],
                    "avg_packet_size": avg_size,
                    "syn_count": stats["syn_count"],
                    "ack_count": stats["ack_count"],
                    "rst_count": stats["rst_count"],
                }
                is_attack, proba = detector.predict(features)
                if is_attack:
                    action = block_ip(ip, dport, proba, attack_type="Détection temps réel")
                    print(f"[ALERT] {ip}:{dport} -> confiance={proba:.2%} | action={action}")
            flows.clear()
            last_check = now

    sniff(iface=interface, prn=process_packet, store=False)


if __name__ == "__main__":
    main()
