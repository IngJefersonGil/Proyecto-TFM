class AnomalyDetector:
    def __init__(self, packets, max_packets=30):
        self.packets = packets
        self.max_packets = max_packets

    def analyze(self):
        if not self.packets:
            print("[DETECTOR] No traffic data to analyze")
            return False

        packet_count = len(self.packets)
        print(f"[DETECTOR] Packet count: {packet_count}")

        if packet_count > self.max_packets:
            print("[DETECTOR] High traffic volume detected")
            return "HIGH"

        print("[DETECTOR] Traffic behavior within normal baseline")
        return None

