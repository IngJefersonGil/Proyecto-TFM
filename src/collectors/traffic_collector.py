from scapy.all import sniff, IP


class TrafficCollector:
    def __init__(self, packet_limit=10):
        self.packet_limit = packet_limit
        self.captured_packets = []

    def _process_packet(self, packet):
        if IP in packet:
            src = packet[IP].src
            dst = packet[IP].dst
            proto = packet[IP].proto

            info = {
                "src": src,
                "dst": dst,
                "proto": proto
            }

            self.captured_packets.append(info)
            print(f"[COLLECTOR] Packet: {info}")

    def start(self):
        print("[COLLECTOR] Starting traffic capture...")
        sniff(
            prn=self._process_packet,
            count=self.packet_limit,
            store=False
        )
        print(f"[COLLECTOR] Capture finished ({len(self.captured_packets)} packets)")

