import random
import time
from datetime import datetime, timezone


class SamsungIoTSimulator:
    """
    Simula el comportamiento de red de un dispositivo IoT Samsung
    basado en patrones públicos del ecosistema SmartThings.
    """

    def __init__(self, device_id="samsung-tv-001"):
        self.device_id = device_id
        self.destinations = [
            "smartthings.cloud",
            "time.samsung.com",
            "dns.local"
        ]
        self.protocols = ["TCP", "UDP"]

    def generate_normal_traffic(self, packets=20):
        traffic = []

        for _ in range(packets):
            packet = {
                "device_id": self.device_id,
                "dst": random.choice(self.destinations),
                "proto": random.choice(self.protocols),
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
            traffic.append(packet)
            time.sleep(0.05)  # tráfico periódico, no agresivo

        return traffic


    def generate_bot_traffic(self, packets=200):
        traffic = []

        for _ in range(packets):
            packet = {
                "device_id": self.device_id,
                "dst": f"random-{random.randint(1,500)}.net",
                "proto": "TCP",
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
            traffic.append(packet)

        return traffic

