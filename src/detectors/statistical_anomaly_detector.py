from typing import Dict, Any

from .anomaly_detector import AnomalyDetector
from src.core.base.base_detector import (
    DetectionResult,
    ThreatLevel
)


class StatisticalAnomalyDetector(AnomalyDetector):
    """
    Passive statistical anomaly detector for IoT traffic.
    Evaluates traffic volume and dispersion without active learning.
    """

    def detect(self, data: Dict[str, Any]) -> DetectionResult:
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

        score = 0.0
        indicators = []

        packet_count = len(packets)

        if packet_count > self.config.get("max_packets", 100):
            score += 0.4
            indicators.append("High packet volume detected")

        score = min(score, 1.0)

        threat_detected = score >= self.config.get("threshold", 0.7)

        threat_level = (
            ThreatLevel.MEDIUM if threat_detected else ThreatLevel.NONE
        )

        return DetectionResult(
            threat_detected=threat_detected,
            threat_level=threat_level,
            confidence=score,
            indicators=indicators,
            metadata={
                "packet_count": packet_count,
                "score": score
            },
            detector_name=self.name
        )

    def update_model(self, data: Dict[str, Any]) -> None:
        """
        Passive mode: no adaptive model update.
        """
        self.logger.debug(
            "StatisticalAnomalyDetector.update_model called (passive mode)"
        )
        return None
