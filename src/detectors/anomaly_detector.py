class AnomalyDetector:
    def __init__(self, packets, max_packets=30, max_destinations=20):
        self.packets = packets
        self.max_packets = max_packets
        self.max_destinations = max_destinations

    def analyze(self):
        if not self.packets:
            print("[DETECTOR] No traffic data to analyze")
            return None

        packet_count = len(self.packets)
        unique_destinations = len(set(p["dst"] for p in self.packets))

        print(f"[DETECTOR] Packet count: {packet_count}")
        print(f"[DETECTOR] Unique destinations: {unique_destinations}")

        # Heurística 1: volumen
        if packet_count > self.max_packets:
            print("[DETECTOR] High traffic volume detected")
            return "HIGH"

        # Heurística 2: dispersión de destinos
        if unique_destinations > self.max_destinations:
            print("[DETECTOR] Excessive destination spread detected")
            return "HIGH"

        print("[DETECTOR] Traffic behavior within normal baseline")
        return None


