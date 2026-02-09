from scapy.all import sniff, IP, TCP, UDP, Ether
from ..core.base.base_detector import BaseCollector


class TrafficCollector(BaseCollector):

    def _initialize(self):
        # Leer configuración desde el framework
        self.packet_limit = self.config.get("packet_limit", 10)
        self.interface = self.config.get("interface", "eth0")

        # Forzar desactivación del simulador
        self.use_simulator = False

        self.captured_packets = []

    def collect(self):
        # Modo simulador DESACTIVADO (se deja por compatibilidad)
        if self.use_simulator:
            self.logger.info(
                f"Using simulated traffic data ({len(self.captured_packets)} packets)"
            )
            return {
                "timestamp": self.config.get("timestamp"),
                "device_id": self.config.get("device_id", "unknown"),
                "packets": self.captured_packets,
                "metrics": {},
                "metadata": {"simulated": True}
            }

        # Captura real pasiva
        self.captured_packets = []
        self.logger.info(
            f"Capturing {self.packet_limit} packets on {self.interface} (passive mode)"
        )

        sniff(
            iface=self.interface,
            prn=self._process_packet,
            count=self.packet_limit,
            store=False
        )

        return {
            "timestamp": None,
            "device_id": self.config.get("device_id", "network"),
            "packets": self.captured_packets,
            "metrics": {},
            "metadata": {
                "simulated": False,
                "capture_mode": "passive"
            }
        }

    def _process_packet(self, packet):
        """
        Procesamiento pasivo de paquetes.
        No se envía tráfico a la red.
        """
        if IP not in packet:
            return

        info = {
            "src_ip": packet[IP].src,
            "dst_ip": packet[IP].dst,
            "ip_proto": packet[IP].proto
        }

        # MAC addresses (clave para identificar fabricante)
        if Ether in packet:
            info["src_mac"] = packet[Ether].src
            info["dst_mac"] = packet[Ether].dst

        # TCP
        if TCP in packet:
            info.update({
                "transport": "TCP",
                "src_port": packet[TCP].sport,
                "dst_port": packet[TCP].dport,
                "flags": str(packet[TCP].flags)
            })

        # UDP
        elif UDP in packet:
            info.update({
                "transport": "UDP",
                "src_port": packet[UDP].sport,
                "dst_port": packet[UDP].dport
            })

        self.captured_packets.append(info)

    def validate_data(self, data):
        return (
            isinstance(data, dict)
            and "packets" in data
            and isinstance(data["packets"], list)
        )

    # Se mantiene por compatibilidad, aunque ya no se use
    def set_simulated_packets(self, packets):
        """
        Método mantenido por compatibilidad.
        El simulador está deshabilitado por diseño.
        """
        self.captured_packets = packets
        self.logger.warning(
            "Simulated packets loaded, but simulator mode is disabled"
        )

    def cleanup(self):
        pass
