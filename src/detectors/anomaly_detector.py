"""
Anomaly Detector - Traffic Pattern Analysis
Detects anomalous IoT traffic patterns using rule-based heuristics
"""
from typing import Dict, Any, List, Set
import logging

from ..core.base.base_detector import BaseDetector, DetectionResult, ThreatLevel, DetectionError


class AnomalyDetector(BaseDetector):
    """
    Rule-based anomaly detector for IoT traffic.
    Identifies suspicious patterns such as:
    - Excessive traffic volume
    - Unusual destination spread
    - Protocol anomalies
    - Port scanning behavior
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        """
        Initialize anomaly detector.
        
        Args:
            config: Configuration with thresholds:
                - max_packets: Maximum normal packet count
                - max_unique_destinations: Maximum normal destination count
                - suspicious_ports: List of ports to flag
                - protocol_whitelist: Allowed protocols
        """
        super().__init__(config)
    
    def _initialize(self) -> None:
        """Load configuration and rules"""
        # Traffic volume thresholds
        self.max_packets = self.config.get('max_packets', 50)
        self.max_unique_destinations = self.config.get('max_unique_destinations', 20)
        
        # Port scanning detection
        self.max_unique_ports = self.config.get('max_unique_ports', 15)
        self.suspicious_ports = set(self.config.get('suspicious_ports', [
            23,    # Telnet (Mirai)
            2323,  # Telnet alt (Mirai)
            5555,  # Android Debug Bridge
            7547,  # TR-069 (CPE WAN Management)
            8080,  # HTTP alt
            8081,  # HTTP alt
        ]))
        
        # Protocol configuration
        self.allowed_protocols = set(self.config.get('protocol_whitelist', ['TCP', 'UDP', 'ICMP']))
        
        # Rate limiting
        self.max_packets_per_second = self.config.get('max_packets_per_second', 10)
        
        self.logger.info(f"AnomalyDetector initialized with thresholds: "
                        f"packets={self.max_packets}, "
                        f"destinations={self.max_unique_destinations}")
    
    def detect(self, data: Dict[str, Any]) -> DetectionResult:
        """
        Analyze traffic data for anomalies.
        
        Args:
            data: Dictionary containing:
                - packets: List of packet dictionaries
                - device_id: Device identifier
                - timestamp: Collection timestamp
                
        Returns:
            DetectionResult with anomaly findings
        """
        try:
            # Extract packet data
            packets = data.get('packets', [])
            device_id = data.get('device_id', 'unknown')
            
            if not packets:
                self.logger.warning("No packet data to analyze")
                return DetectionResult(
                    threat_detected=False,
                    threat_level=ThreatLevel.NONE,
                    confidence=0.0,
                    indicators=[],
                    metadata={'reason': 'no_data'},
                    detector_name=self.name
                )
            
            # Run analysis checks
            indicators = []
            confidence_factors = []
            max_threat_level = ThreatLevel.NONE
            
            # 1. Check traffic volume
            volume_result = self._check_traffic_volume(packets)
            if volume_result['anomaly']:
                indicators.extend(volume_result['indicators'])
                confidence_factors.append(volume_result['confidence'])
                max_threat_level = max(max_threat_level, volume_result['threat_level'])
            
            # 2. Check destination spread
            destination_result = self._check_destination_spread(packets)
            if destination_result['anomaly']:
                indicators.extend(destination_result['indicators'])
                confidence_factors.append(destination_result['confidence'])
                max_threat_level = max(max_threat_level, destination_result['threat_level'])
            
            # 3. Check port scanning
            port_result = self._check_port_scanning(packets)
            if port_result['anomaly']:
                indicators.extend(port_result['indicators'])
                confidence_factors.append(port_result['confidence'])
                max_threat_level = max(max_threat_level, port_result['threat_level'])
            
            # 4. Check protocol anomalies
            protocol_result = self._check_protocol_anomalies(packets)
            if protocol_result['anomaly']:
                indicators.extend(protocol_result['indicators'])
                confidence_factors.append(protocol_result['confidence'])
                max_threat_level = max(max_threat_level, protocol_result['threat_level'])
            
            # 5. Check suspicious ports
            suspicious_port_result = self._check_suspicious_ports(packets)
            if suspicious_port_result['anomaly']:
                indicators.extend(suspicious_port_result['indicators'])
                confidence_factors.append(suspicious_port_result['confidence'])
                max_threat_level = max(max_threat_level, suspicious_port_result['threat_level'])
            
            # Calculate overall confidence
            overall_confidence = sum(confidence_factors) / len(confidence_factors) if confidence_factors else 0.0
            
            # Determine if threat detected
            threat_detected = len(indicators) > 0
            
            # Build metadata
            metadata = {
                'device_id': device_id,
                'packet_count': len(packets),
                'checks_performed': 5,
                'anomalies_found': len(indicators),
                'detector_name': self.name
            }
            
            if threat_detected:
                self.logger.warning(f"Anomalies detected for device {device_id}: {indicators}")
            else:
                self.logger.info(f"No anomalies detected for device {device_id}")
            
            return DetectionResult(
                threat_detected=threat_detected,
                threat_level=max_threat_level,
                confidence=overall_confidence,
                indicators=indicators,
                metadata=metadata,
                detector_name=self.name
            )
        
        except Exception as e:
            self.logger.error(f"Detection failed: {e}", exc_info=True)
            raise DetectionError(f"Anomaly detection failed: {e}")
    
    def _check_traffic_volume(self, packets: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Check for excessive traffic volume"""
        packet_count = len(packets)
        
        if packet_count > self.max_packets * 2:
            # Extreme volume
            return {
                'anomaly': True,
                'threat_level': ThreatLevel.HIGH,
                'confidence': 0.9,
                'indicators': [
                    f"Extreme traffic volume: {packet_count} packets (threshold: {self.max_packets})"
                ]
            }
        elif packet_count > self.max_packets:
            # Moderate volume
            return {
                'anomaly': True,
                'threat_level': ThreatLevel.MEDIUM,
                'confidence': 0.7,
                'indicators': [
                    f"High traffic volume: {packet_count} packets (threshold: {self.max_packets})"
                ]
            }
        
        return {'anomaly': False}
    
    def _check_destination_spread(self, packets: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Check for unusual destination spread (potential scanning)"""
        destinations = {p.get('dst') for p in packets if p.get('dst')}
        unique_count = len(destinations)
        
        if unique_count > self.max_unique_destinations * 2:
            return {
                'anomaly': True,
                'threat_level': ThreatLevel.HIGH,
                'confidence': 0.85,
                'indicators': [
                    f"Extreme destination spread: {unique_count} unique IPs (threshold: {self.max_unique_destinations})",
                    "Potential network scanning or DDoS preparation"
                ]
            }
        elif unique_count > self.max_unique_destinations:
            return {
                'anomaly': True,
                'threat_level': ThreatLevel.MEDIUM,
                'confidence': 0.65,
                'indicators': [
                    f"High destination spread: {unique_count} unique IPs (threshold: {self.max_unique_destinations})"
                ]
            }
        
        return {'anomaly': False}
    
    def _check_port_scanning(self, packets: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Detect port scanning behavior"""
        # Group by destination IP and count unique ports
        dest_ports: Dict[str, Set[int]] = {}
        
        for packet in packets:
            dst = packet.get('dst')
            dport = packet.get('dport')
            
            if dst and dport:
                if dst not in dest_ports:
                    dest_ports[dst] = set()
                dest_ports[dst].add(dport)
        
        # Check if any destination has too many unique ports
        for dst, ports in dest_ports.items():
            if len(ports) > self.max_unique_ports:
                return {
                    'anomaly': True,
                    'threat_level': ThreatLevel.HIGH,
                    'confidence': 0.8,
                    'indicators': [
                        f"Port scanning detected: {len(ports)} unique ports to {dst}",
                        f"Scanned ports: {sorted(list(ports)[:10])}..."
                    ]
                }
        
        return {'anomaly': False}
    
    def _check_protocol_anomalies(self, packets: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Check for unusual protocol usage"""
        protocols = set()
        
        for packet in packets:
            proto = packet.get('proto')
            
            # Normalize protocol representation
            if proto in (6, 'TCP'):
                protocols.add('TCP')
            elif proto in (17, 'UDP'):
                protocols.add('UDP')
            elif proto in (1, 'ICMP'):
                protocols.add('ICMP')
            elif proto:
                protocols.add(str(proto))
        
        # Check for unexpected protocols
        unexpected = protocols - self.allowed_protocols
        
        if unexpected:
            return {
                'anomaly': True,
                'threat_level': ThreatLevel.MEDIUM,
                'confidence': 0.6,
                'indicators': [
                    f"Unexpected protocols detected: {unexpected}"
                ]
            }
        
        return {'anomaly': False}
    
    def _check_suspicious_ports(self, packets: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Check for connections to known malicious ports"""
        suspicious_found = set()
        
        for packet in packets:
            dport = packet.get('dport')
            if dport in self.suspicious_ports:
                suspicious_found.add(dport)
        
        if suspicious_found:
            # Telnet ports are CRITICAL (Mirai indicator)
            if 23 in suspicious_found or 2323 in suspicious_found:
                threat_level = ThreatLevel.CRITICAL
                confidence = 0.95
            else:
                threat_level = ThreatLevel.HIGH
                confidence = 0.8
            
            return {
                'anomaly': True,
                'threat_level': threat_level,
                'confidence': confidence,
                'indicators': [
                    f"Suspicious port activity detected: {sorted(suspicious_found)}",
                    "Ports associated with known IoT malware (Mirai, etc.)"
                ]
            }
        
        return {'anomaly': False}
    
    def update_model(self, training_data: Any) -> None:
        """
        Update detection thresholds based on observed baseline.
        
        Args:
            training_data: Dictionary with baseline statistics
        """
        if isinstance(training_data, dict):
            if 'avg_packet_count' in training_data:
                self.max_packets = int(training_data['avg_packet_count'] * 1.5)
            
            if 'avg_destinations' in training_data:
                self.max_unique_destinations = int(training_data['avg_destinations'] * 1.5)
            
            self.logger.info(f"Model updated with new thresholds: "
                           f"packets={self.max_packets}, "
                           f"destinations={self.max_unique_destinations}")




