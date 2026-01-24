from collections import Counter


class AnomalyDetector:
    def __init__(self, packet_data):
        self.packet_data = packet_data

    def analyze(self):
        if not self.packet_data:
            print("[DETECTOR] No traffic data to analyze")
            return False

        destinations = [p["dst"] for p in self.packet_data]
        protocols = [p["proto"] for p in self.packet_data]

        dst_count = len(set(destinations))
        proto_count = Counter(protocols)

        print(f"[DETECTOR] Unique destinations: {dst_count}")
        print(f"[DETECTOR] Protocol usage: {dict(proto_count)}")

        # Simple baseline rules
        if dst_count > 5:
            print("[DETECTOR][ALERT] High number of destination IPs detected")
            return True

        if len(proto_count) > 2:
            print("[DETECTOR][ALERT] Unexpected protocol diversity detected")
            return True

        print("[DETECTOR] Traffic behavior within normal baseline")
        return False
