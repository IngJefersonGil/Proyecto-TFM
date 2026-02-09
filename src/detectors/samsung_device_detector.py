"""
Samsung Device Detector
Detects Samsung IoT devices in a home network using passive traffic analysis.

Identification methods:
- MAC address OUI (Samsung registered prefixes)
- Traffic behavior analysis
"""

from typing import Dict, Any

# IMPORT ABSOLUTO (clave para Pylance + Docker)
from src.core.base.base_detector import (
    BaseDetector,
    DetectionResult,
    ThreatLevel,
    DetectionError
)


class SamsungDeviceDetector(BaseDetector):

    def __init__(self, config: Dict[str, Any] | None = None):
        super().__init__(config)

    def _initialize(self) -> None:
        """
        Initialize Samsung detection rules.
        """

        # Samsung OUI prefixes (partial, extensible)
        self.samsung_ouis = set(self.config.get("samsung_ouis", [
            "00:16:6C",
            "08:EC:A9",
            "14:7D:DA",
            "1C:62:B8",
            "28:6A:BA",
            "3C:5A:B4",
            "4C:66:41",
            "5C:49:7D",
            "70:F9:27",
            "88:32:9B",
            "AC:5F:3E",
            "D0:17:C2",
            "F0:27:65"
        ]))

        # Ports commonly exposed by Samsung IoT / Smart TVs
        self.common_ports = set(self.config.get("common_ports", [
            80,     # HTTP
            443,    # HTTPS
            8001,   # Samsung TV control
            8002,
            1900,   # UPnP
            5357,   # WSD
            7676    # Samsung SmartThings
        ]))

        self.logger.info("SamsungDeviceDetector initialized")

    def detect(self, data: Dict[str, Any]) -> DetectionResult:
        """
        Detect Samsung devices based on MAC OUI and traffic behavior.
        """
        try:
            packets = data.get("packets", [])

            if not packets:
                return DetectionResult(
                    threat_detected=False,
                    threat_level=ThreatLevel.NONE,
                    confidence=0.0,
                    indicators=[],
                    metadata={"reason": "no_packets"},
                    detector_name=self.name
                )

            devices: Dict[str, Dict[str, Any]] = {}
            indicators = []

            for packet in packets:
                mac = packet.get("src_mac")
                ip = packet.get("src_ip")
                port = packet.get("dst_port")

                if not mac:
                    continue

                oui = mac.upper()[0:8]

                if oui in self.samsung_ouis:
                    if mac not in devices:
                        devices[mac] = {
                            "ip": ip,
                            "ports": set()
                        }

                    if port:
                        devices[mac]["ports"].add(port)

            if not devices:
                return DetectionResult(
                    threat_detected=False,
                    threat_level=ThreatLevel.NONE,
                    confidence=0.0,
                    indicators=[],
                    metadata={"samsung_devices": 0},
                    detector_name=self.name
                )

            exposed_ports = set()
            for device in devices.values():
                exposed_ports.update(device["ports"])

            risky_ports = exposed_ports & self.common_ports

            confidence = min(0.5 + (0.1 * len(devices)), 0.9)

            if risky_ports:
                threat_level = ThreatLevel.MEDIUM
                indicators.append(
                    f"Samsung device(s) exposing common services: {sorted(risky_ports)}"
                )
            else:
                threat_level = ThreatLevel.LOW
                indicators.append(
                    "Samsung device(s) detected with no risky ports observed"
                )

            return DetectionResult(
                threat_detected=True,
                threat_level=threat_level,
                confidence=confidence,
                indicators=indicators,
                metadata={
                    "samsung_devices_detected": len(devices),
                    "devices": {
                        mac: {
                            "ip": info["ip"],
                            "observed_ports": sorted(info["ports"])
                        }
                        for mac, info in devices.items()
                    }
                },
                detector_name=self.name
            )

        except Exception as e:
            self.logger.error(
                "Samsung device detection failed",
                exc_info=True
            )
            raise DetectionError(str(e))

    # 🔥 MÉTODO OBLIGATORIO POR BaseDetector (abstract)
    def update_model(self, data: Dict[str, Any]) -> None:
        """
        Update the internal behavior model for Samsung devices.

        This detector currently operates in passive baseline mode.
        Model updating is reserved for future online or incremental learning.
        """
        self.logger.debug(
            "SamsungDeviceDetector.update_model called (baseline / no-op mode)"
        )
        return None
