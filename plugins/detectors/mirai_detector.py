"""
Mirai Botnet Detector - Custom Plugin Example
Detects Mirai botnet signatures and behavior patterns

This is an example of how to create a custom detector plugin
for the IoT Security Framework.
"""
from typing import Dict, Any, List
import logging

# Import base classes from framework
import sys
from pathlib import Path

from core.base import BaseDetector, DetectionResult, ThreatLevel, DetectionError


class MiraiDetector(BaseDetector):
    """
    Specialized detector for Mirai botnet signatures.
    
    Mirai is a notorious IoT botnet that spreads via:
    - Telnet brute force (ports 23, 2323)
    - Default credentials
    - Specific user-agent strings
    - Known command patterns
    
    This detector identifies Mirai-specific indicators.
    """
    
    # Known Mirai telnet ports
    MIRAI_TELNET_PORTS = {23, 2323, 7547}
    
    # Known Mirai user agents
    MIRAI_USER_AGENTS = [
        'Hello, world',
        'TSource Engine Query',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
    ]
    
    # Known Mirai C2 patterns (example - update with real intel)
    MIRAI_C2_PATTERNS = [
        'cnc.changeme.com',
        'report.changeme.com',
    ]
    
    def __init__(self, config: Dict[str, Any] = None):
        """
        Initialize Mirai detector.
        
        Args:
            config: Configuration dictionary:
                - signature_db: Path to signature database (optional)
                - enable_behavioral: Enable behavioral detection
                - threshold: Detection confidence threshold
        """
        super().__init__(config)
    
    def _initialize(self) -> None:
        """Load Mirai signatures and rules"""
        self.signature_db_path = self.config.get('signature_db', None)
        self.enable_behavioral = self.config.get('enable_behavioral', True)
        
        # Load additional signatures from file if provided
        self.custom_signatures = []
        if self.signature_db_path:
            self._load_signature_db()
        
        self.logger.info(f"MiraiDetector initialized with "
                        f"{len(self.custom_signatures)} custom signatures")
    
    def _load_signature_db(self) -> None:
        """Load custom signatures from file"""
        import json
        try:
            with open(self.signature_db_path, 'r') as f:
                self.custom_signatures = json.load(f)
            self.logger.info(f"Loaded {len(self.custom_signatures)} signatures")
        except Exception as e:
            self.logger.warning(f"Failed to load signature DB: {e}")
    
    def detect(self, data: Dict[str, Any]) -> DetectionResult:
        """
        Detect Mirai botnet signatures in traffic data.
        
        Args:
            data: Dictionary containing:
                - packets: List of packet dictionaries
                - device_id: Device identifier
                
        Returns:
            DetectionResult with Mirai-specific findings
        """
        try:
            packets = data.get('packets', [])
            device_id = data.get('device_id', 'unknown')
            
            if not packets:
                return DetectionResult(
                    threat_detected=False,
                    threat_level=ThreatLevel.NONE,
                    confidence=0.0,
                    indicators=[],
                    metadata={'reason': 'no_data'},
                    detector_name=self.name
                )
            
            # Run detection checks
            indicators = []
            confidence_scores = []
            max_threat = ThreatLevel.NONE
            
            # 1. Check for Mirai telnet port scanning
            telnet_result = self._check_telnet_scanning(packets)
            if telnet_result['detected']:
                indicators.extend(telnet_result['indicators'])
                confidence_scores.append(telnet_result['confidence'])
                max_threat = max(max_threat, telnet_result['threat_level'])
            
            # 2. Check for brute force patterns
            bruteforce_result = self._check_bruteforce_pattern(packets)
            if bruteforce_result['detected']:
                indicators.extend(bruteforce_result['indicators'])
                confidence_scores.append(bruteforce_result['confidence'])
                max_threat = max(max_threat, bruteforce_result['threat_level'])
            
            # 3. Check for known C2 communication patterns
            c2_result = self._check_c2_communication(packets)
            if c2_result['detected']:
                indicators.extend(c2_result['indicators'])
                confidence_scores.append(c2_result['confidence'])
                max_threat = max(max_threat, c2_result['threat_level'])
            
            # 4. Behavioral analysis (if enabled)
            if self.enable_behavioral:
                behavioral_result = self._check_behavioral_patterns(packets)
                if behavioral_result['detected']:
                    indicators.extend(behavioral_result['indicators'])
                    confidence_scores.append(behavioral_result['confidence'])
                    max_threat = max(max_threat, behavioral_result['threat_level'])
            
            # Calculate overall confidence
            overall_confidence = (
                sum(confidence_scores) / len(confidence_scores)
                if confidence_scores else 0.0
            )
            
            threat_detected = len(indicators) > 0
            
            if threat_detected:
                self.logger.warning(
                    f"Mirai signatures detected on {device_id}: {indicators}"
                )
            
            return DetectionResult(
                threat_detected=threat_detected,
                threat_level=max_threat,
                confidence=overall_confidence,
                indicators=indicators,
                metadata={
                    'device_id': device_id,
                    'packet_count': len(packets),
                    'checks_performed': 4,
                    'detector_name': self.name,
                    'mirai_variant': self._identify_variant(indicators)
                },
                detector_name=self.name
            )
        
        except Exception as e:
            self.logger.error(f"Mirai detection failed: {e}", exc_info=True)
            raise DetectionError(f"Mirai detection failed: {e}")
    
    def _check_telnet_scanning(
        self, 
        packets: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Check for Mirai telnet port scanning"""
        telnet_connections = [
            p for p in packets
            if p.get('dport') in self.MIRAI_TELNET_PORTS
        ]
        
        if len(telnet_connections) > 5:
            # Multiple telnet connections = strong Mirai indicator
            return {
                'detected': True,
                'threat_level': ThreatLevel.CRITICAL,
                'confidence': 0.95,
                'indicators': [
                    f"Mirai telnet scanning detected: {len(telnet_connections)} connections",
                    f"Targeted ports: {set(p.get('dport') for p in telnet_connections)}"
                ]
            }
        elif len(telnet_connections) > 0:
            return {
                'detected': True,
                'threat_level': ThreatLevel.HIGH,
                'confidence': 0.75,
                'indicators': [
                    f"Suspicious telnet activity: {len(telnet_connections)} connections"
                ]
            }
        
        return {'detected': False}
    
    def _check_bruteforce_pattern(
        self, 
        packets: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        Detect brute force attack patterns.
        Mirai typically attempts multiple connections rapidly.
        """
        # Group connections by destination
        dest_connections = {}
        for packet in packets:
            dst = packet.get('dst')
            if dst:
                dest_connections[dst] = dest_connections.get(dst, 0) + 1
        
        # Check for rapid connections to same destination
        for dst, count in dest_connections.items():
            if count > 20:
                return {
                    'detected': True,
                    'threat_level': ThreatLevel.HIGH,
                    'confidence': 0.85,
                    'indicators': [
                        f"Brute force pattern detected: {count} connections to {dst}",
                        "Characteristic of Mirai credential stuffing"
                    ]
                }
        
        return {'detected': False}
    
    def _check_c2_communication(
        self, 
        packets: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Check for C2 (Command & Control) communication patterns"""
        # This is simplified - in production, use real threat intelligence
        suspicious_destinations = set()
        
        for packet in packets:
            dst = packet.get('dst', '')
            # Check against known C2 patterns
            for pattern in self.MIRAI_C2_PATTERNS:
                if pattern in str(dst):
                    suspicious_destinations.add(dst)
        
        if suspicious_destinations:
            return {
                'detected': True,
                'threat_level': ThreatLevel.CRITICAL,
                'confidence': 0.98,
                'indicators': [
                    f"Mirai C2 communication detected",
                    f"Suspicious destinations: {suspicious_destinations}"
                ]
            }
        
        return {'detected': False}
    
    def _check_behavioral_patterns(
        self, 
        packets: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        Behavioral analysis for Mirai-like activity.
        Looks for rapid scanning behavior.
        """
        unique_destinations = len(set(p.get('dst') for p in packets if p.get('dst')))
        packet_count = len(packets)
        
        # Mirai typically scans many IPs rapidly
        if packet_count > 50 and unique_destinations > 30:
            scanning_ratio = unique_destinations / packet_count
            
            if scanning_ratio > 0.5:  # High destination diversity
                return {
                    'detected': True,
                    'threat_level': ThreatLevel.HIGH,
                    'confidence': 0.8,
                    'indicators': [
                        f"Mirai-like scanning behavior: {unique_destinations} targets",
                        f"High destination diversity ratio: {scanning_ratio:.2f}"
                    ]
                }
        
        return {'detected': False}
    
    def _identify_variant(self, indicators: List[str]) -> str:
        """Attempt to identify specific Mirai variant"""
        indicators_text = ' '.join(indicators).lower()
        
        if 'telnet' in indicators_text and 'port 23' in indicators_text:
            return "Mirai Classic"
        elif 'port 2323' in indicators_text:
            return "Mirai Variant (Alt Telnet)"
        elif 'c2' in indicators_text:
            return "Mirai with Active C2"
        else:
            return "Unknown Mirai Variant"
    
    def update_model(self, training_data: Any) -> None:
        """
        Update Mirai signatures with new intelligence.
        
        Args:
            training_data: New signature data (JSON format)
        """
        if isinstance(training_data, dict):
            if 'signatures' in training_data:
                self.custom_signatures.extend(training_data['signatures'])
                self.logger.info(f"Added {len(training_data['signatures'])} "
                               f"new Mirai signatures")
            
            if 'c2_patterns' in training_data:
                self.MIRAI_C2_PATTERNS.extend(training_data['c2_patterns'])
                self.logger.info(f"Added {len(training_data['c2_patterns'])} "
                               f"new C2 patterns")


# Example usage
if __name__ == "__main__":
    # Test the detector
    detector = MiraiDetector(config={
        'threshold': 0.8,
        'enable_behavioral': True
    })
    
    # Simulate malicious traffic
    test_packets = [
        {'src': '192.168.1.100', 'dst': '10.0.0.1', 'dport': 23, 'proto': 'TCP'},
        {'src': '192.168.1.100', 'dst': '10.0.0.2', 'dport': 23, 'proto': 'TCP'},
        {'src': '192.168.1.100', 'dst': '10.0.0.3', 'dport': 2323, 'proto': 'TCP'},
    ] * 10  # Repeat to simulate scanning
    
    result = detector.detect({
        'packets': test_packets,
        'device_id': 'test-device'
    })
    
    print(f"Threat Detected: {result.threat_detected}")
    print(f"Threat Level: {result.threat_level.name}")
    print(f"Confidence: {result.confidence:.2f}")
    print(f"Indicators: {result.indicators}")