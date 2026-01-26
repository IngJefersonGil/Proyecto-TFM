class AnomalyDetector:
    def __init__(
        self,
        packets,
        max_packets=50,
        max_unique_destinations=20
    ):
        self.packets = packets
        self.max_packets = max_packets
        self.max_unique_destinations = max_unique_destinations

    def analyze(self):
        if not self.packets:
            print("[DETECTOR] No traffic data to analyze")
            return None

        packet_count = len(self.packets)
        destinations = {p["dst"] for p in self.packets}

        # normalizar protocolos (int o str)
        protocols = set()
        for p in self.packets:
            proto = p.get("proto")
            if proto in (6, "TCP"):
                protocols.add("TCP")
            elif proto in (17, "UDP"):
                protocols.add("UDP")
            else:
                protocols.add(str(proto))

        unique_destinations = len(destinations)

        print(f"[DETECTOR] Packet count: {packet_count}")
        print(f"[DETECTOR] Unique destinations: {unique_destinations}")
        print(f"[DETECTOR] Protocols used: {protocols}")

        if packet_count > self.max_packets:
            print("[DETECTOR] High traffic volume detected")
            return "HIGH"

        if unique_destinations > self.max_unique_destinations:
            print("[DETECTOR] Suspicious destination spread detected")
            return "MEDIUM"

        print("[DETECTOR] Traffic behavior within Samsung IoT baseline")
        return None




