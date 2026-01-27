from scapy.all import sniff, IP
from ..core.base.base_detector import BaseCollector


class TrafficCollector(BaseCollector):

    def _initialize(self):
        # Leer configuración desde el framework
        self.packet_limit = self.config.get("packet_limit", 10)
        self.interface = self.config.get("interface", "eth0")
        self.use_simulator = self.config.get("use_simulator", False)
        self.captured_packets = []

    def collect(self):
        # Si está en modo simulador, devolver packets ya cargados
        if self.use_simulator:
            self.logger.info(f"Using simulated traffic data ({len(self.captured_packets)} packets)")
            return {
                "timestamp": self.config.get("timestamp"),
                "device_id": self.config.get("device_id", "unknown"),
                "packets": self.captured_packets,
                "metrics": {},
                "metadata": {"simulated": True}
            }
        
        # Captura real
        self.captured_packets = []
        self.logger.info(
            f"Capturing {self.packet_limit} packets on {self.interface}"
        )

        sniff(
            iface=self.interface,
            prn=self._process_packet,
            count=self.packet_limit,
            store=False
        )

        return {
            "timestamp": None,
            "device_id": self.config.get("device_id", "unknown"),
            "packets": self.captured_packets,
            "metrics": {},
            "metadata": {"simulated": False}
        }

    def _process_packet(self, packet):
        if IP in packet:
            info = {
                "src": packet[IP].src,
                "dst": packet[IP].dst,
                "proto": packet[IP].proto
            }
            self.captured_packets.append(info)

    def validate_data(self, data):
        return (
            isinstance(data, dict)
            and "packets" in data
            and isinstance(data["packets"], list)
        )
    
    # AGREGAR ESTE MÉTODO:
    def set_simulated_packets(self, packets):
        """
        Set simulated packet data for testing.
        
        Args:
            packets: List of packet dictionaries
        """
        self.captured_packets = packets
        self.logger.info(f"Loaded {len(packets)} simulated packets")

    def cleanup(self):
        pass