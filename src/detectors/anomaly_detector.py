"""
Anomaly Detector - Traffic Pattern Analysis
Detects anomalous IoT traffic patterns using rule-based heuristics
"""

from typing import Dict, Any, List, Set
from ..core.base.base_detector import (
    BaseDetector,
    DetectionResult,
    ThreatLevel,
    DetectionError
)


class AnomalyDetector(BaseDetector):

    def __init__(self, config: Dict[str, Any] = None):
        super().__init__(config)

    def _initialize(self) -> None:
        # Traffic thresholds
        self.max_packets = self.config.get("max_packets", 50)
        self.max_unique_destinations = self.config.get("max_unique_destinations", 20)
        self.max_unique_ports = self.config.get("max_unique_ports", 15)

        self.suspicious_ports = set(self.config.get("suspicious_ports", [
            23, 2323, 5555, 7547, 8080, 8081
        ]))

        self.allowed_protocols = set(
            self.config.get("protocol_whitelist", ["TCP", "UDP", "ICMP"])
        )

        self.logger.info(
            f"AnomalyDetector initialized "
            f"(packets={self.max_packets}, destinations={self.max_unique_destinations})"
        )

    def detect(self, data: Dict[str, Any]) -> DetectionResult:
        try:
            packets = data.get("packets", [])
            device_id = data.get("device_id", "unknown")

            if not packets:
                return DetectionResult(
                    threat_detected=False,
                    threat_level=ThreatLevel.NONE,
                    confidence=0.0,
                    indicators=[],
                    metadata={"reason": "no_data"},
                    detector_name=self.name
                )

            indicators = []
            confidence_scores = []
            max_level = ThreatLevel.NONE

            for check in (
                self._check_traffic_volume,
                self._check_destination_spread,
                self._check_port_scanning,
                self._check_protocol_anomalies,
                self._check_suspicious_ports
            ):
                result = check(packets)
                if result.get("anomaly"):
                    indicators.extend(result["indicators"])
                    confidence_scores.append(result["confidence"])
                    max_level = max(max_level, result["threat_level"])

            confidence = (
                sum(confidence_scores) / len(confidence_scores)
                if confidence_scores else 0.0
            )

            return DetectionResult(
                threat_detected=bool(indicators),
                threat_level=max_level,
                confidence=confidence,
                indicators=indicators,
                metadata={
                    "device_id": device_id,
                    "packet_count": len(packets),
                    "anomalies_found": len(indicators)
                },
                detector_name=self.name
            )

        except Exception as e:
            self.logger.error("Detection failed", exc_info=True)
            raise DetectionError(str(e))

    # -------------------- CHECKS --------------------

    def _check_traffic_volume(self, packets: List[Dict[str, Any]]) -> Dict[str, Any]:
        count = len(packets)

        if count > self.max_packets * 2:
            return {
                "anomaly": True,
                "threat_level": ThreatLevel.HIGH,
                "confidence": 0.9,
                "indicators": [f"Extreme traffic volume: {count} packets"]
            }

        if count > self.max_packets:
            return {
                "anomaly": True,
                "threat_level": ThreatLevel.MEDIUM,
                "confidence": 0.7,
                "indicators": [f"High traffic volume: {count} packets"]
            }

        return {"anomaly": False}

    def _check_destination_spread(self, packets: List[Dict[str, Any]]) -> Dict[str, Any]:
        destinations = {p.get("dst_ip") for p in packets if p.get("dst_ip")}
        total = len(destinations)

        if total > self.max_unique_destinations * 2:
            return {
                "anomaly": True,
                "threat_level": ThreatLevel.HIGH,
                "confidence": 0.85,
                "indicators": [
                    f"Extreme destination spread: {total} IPs",
                    "Possible scanning behavior"
                ]
            }

        if total > self.max_unique_destinations:
            return {
                "anomaly": True,
                "threat_level": ThreatLevel.MEDIUM,
                "confidence": 0.65,
                "indicators": [
                    f"High destination spread: {total} IPs"
                ]
            }

        return {"anomaly": False}

    def _check_port_scanning(self, packets: List[Dict[str, Any]]) -> Dict[str, Any]:
        dst_ports: Dict[str, Set[int]] = {}

        for p in packets:
            dst = p.get("dst_ip")
            port = p.get("dst_port")

            if dst and port:
                dst_ports.setdefault(dst, set()).add(port)

        for dst, ports in dst_ports.items():
            if len(ports) > self.max_unique_ports:
                return {
                    "anomaly": True,
                    "threat_level": ThreatLevel.HIGH,
                    "confidence": 0.8,
                    "indicators": [
                        f"Port scanning detected on {dst}",
                        f"Ports scanned: {sorted(list(ports))[:10]}"
                    ]
                }

        return {"anomaly": False}

    def _check_protocol_anomalies(self, packets: List[Dict[str, Any]]) -> Dict[str, Any]:
        protocols = {p.get("transport") for p in packets if p.get("transport")}
        unexpected = protocols - self.allowed_protocols

        if unexpected:
            return {
                "anomaly": True,
                "threat_level": ThreatLevel.MEDIUM,
                "confidence": 0.6,
                "indicators": [
                    f"Unexpected protocols: {unexpected}"
                ]
            }

        return {"anomaly": False}

    def _check_suspicious_ports(self, packets: List[Dict[str, Any]]) -> Dict[str, Any]:
        found = {
            p.get("dst_port")
            for p in packets
            if p.get("dst_port") in self.suspicious_ports
        }

        if not found:
            return {"anomaly": False}

        if 23 in found or 2323 in found:
            level = ThreatLevel.CRITICAL
            confidence = 0.95
        else:
            level = ThreatLevel.HIGH
            confidence = 0.8

        return {
            "anomaly": True,
            "threat_level": level,
            "confidence": confidence,
            "indicators": [
                f"Suspicious ports detected: {sorted(found)}",
                "Known IoT malware vectors"
            ]
        }
