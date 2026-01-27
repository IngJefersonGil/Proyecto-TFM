"""
Risk Engine - Advanced Risk Scoring and Aggregation
Implements sophisticated risk calculation with contextual factors
"""
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta
import logging

from ..base.base_detector import DetectionResult, ThreatLevel


class RiskScore:
    """
    Aggregated risk score for a device.
    Encapsulates all risk-related information.
    """
    
    def __init__(self):
        self.device_id: Optional[str] = None
        self.total_score: float = 0.0
        self.weighted_score: float = 0.0
        self.normalized_score: float = 0.0  # 0-100 scale
        self.risk_level: ThreatLevel = ThreatLevel.NONE
        self.confidence: float = 0.0
        self.contributing_factors: List[Dict[str, Any]] = []
        self.recommendations: List[str] = []
        self.timestamp: datetime = datetime.now()
        self.context_multipliers: Dict[str, float] = {}
    
    @property
    def threat_detected(self) -> bool:
        """Check if any threat was detected"""
        return self.risk_level != ThreatLevel.NONE
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization"""
        return {
            'device_id': self.device_id,
            'total_score': self.total_score,
            'weighted_score': self.weighted_score,
            'normalized_score': self.normalized_score,
            'risk_level': self.risk_level.name,
            'confidence': self.confidence,
            'contributing_factors': self.contributing_factors,
            'recommendations': self.recommendations,
            'context_multipliers': self.context_multipliers,
            'timestamp': self.timestamp.isoformat()
        }
    
    def __repr__(self) -> str:
        return (f"RiskScore(device={self.device_id}, "
                f"level={self.risk_level.name}, "
                f"score={self.normalized_score:.2f})")


class RiskEngine:
    """
    Advanced risk calculation engine.
    Aggregates detections, applies contextual factors, and generates actionable insights.
    """
    
    # Default detector weights (can be overridden via config)
    DEFAULT_WEIGHTS = {
        'AnomalyDetector': 1.0,
        'MiraiDetector': 1.5,
        'BotnetPatternDetector': 1.3,
        'TrafficVolumeDetector': 0.8
    }
    
    # Default risk thresholds
    DEFAULT_THRESHOLDS = {
        'low': 0.2,
        'medium': 0.4,
        'high': 0.6,
        'critical': 0.8
    }
    
    def __init__(self, config: Dict[str, Any] = None):
        """
        Initialize risk engine.
        
        Args:
            config: Configuration dictionary with weights, thresholds, etc.
        """
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        
        # Load configuration
        self.weights = self.config.get('detector_weights', self.DEFAULT_WEIGHTS)
        self.thresholds = self.config.get('risk_thresholds', self.DEFAULT_THRESHOLDS)
        
        # Context configuration
        self.enable_temporal_context = self.config.get('enable_temporal_context', True)
        self.enable_geographic_context = self.config.get('enable_geographic_context', False)
        self.enable_historical_context = self.config.get('enable_historical_context', True)
        
        # Historical data cache (for context calculation)
        self._device_history: Dict[str, List[RiskScore]] = {}
        self._history_window = timedelta(hours=self.config.get('history_window_hours', 24))
        
        self.logger.info("RiskEngine initialized with custom configuration")
    
    def calculate_risk(
        self,
        detection_results: List[DetectionResult],
        device_id: str,
        context: Dict[str, Any] = None
    ) -> RiskScore:
        """
        Calculate aggregated risk score from multiple detection results.
        
        Args:
            detection_results: List of detection results from various detectors
            device_id: Identifier of the IoT device
            context: Additional contextual information (time, location, etc.)
            
        Returns:
            RiskScore with comprehensive risk assessment
        """
        context = context or {}
        risk_score = RiskScore()
        risk_score.device_id = device_id
        
        self.logger.info(f"Calculating risk for device {device_id} "
                        f"with {len(detection_results)} detection results")
        
        # Filter out non-threat detections
        threats = [r for r in detection_results if r.threat_detected]
        
        if not threats:
            self.logger.info(f"No threats detected for device {device_id}")
            return risk_score
        
        # 1. Calculate base score from detections
        total_weight = 0.0
        weighted_confidence_sum = 0.0
        
        for result in threats:
            detector_name = result.detector_name
            weight = self.weights.get(detector_name, 1.0)
            
            # Contribution = confidence × threat_level × detector_weight
            contribution = (
                result.confidence * 
                result.threat_level.value * 
                weight
            )
            
            risk_score.total_score += contribution
            total_weight += weight
            weighted_confidence_sum += result.confidence * weight
            
            # Track contributing factors
            risk_score.contributing_factors.append({
                'detector': detector_name,
                'threat_level': result.threat_level.name,
                'confidence': result.confidence,
                'weight': weight,
                'contribution': contribution,
                'indicators': result.indicators,
                'timestamp': result.timestamp.isoformat()
            })
            
            self.logger.debug(f"  {detector_name}: contribution={contribution:.3f}")
        
        # 2. Normalize base score
        if total_weight > 0:
            risk_score.weighted_score = risk_score.total_score / total_weight
            risk_score.confidence = weighted_confidence_sum / total_weight
        
        # 3. Apply contextual factors
        risk_score.weighted_score = self._apply_contextual_factors(
            risk_score.weighted_score,
            device_id,
            context,
            risk_score
        )
        
        # 4. Normalize to 0-100 scale
        # Max possible score is 4 (CRITICAL level) so normalize accordingly
        risk_score.normalized_score = min((risk_score.weighted_score / 4.0) * 100, 100)
        
        # 5. Determine risk level category
        risk_score.risk_level = self._determine_risk_level(risk_score.weighted_score / 4.0)
        
        # 6. Generate actionable recommendations
        risk_score.recommendations = self._generate_recommendations(risk_score)
        
        # 7. Store in history for future context
        self._update_device_history(device_id, risk_score)
        
        self.logger.info(f"Risk calculated: {risk_score.risk_level.name} "
                        f"(normalized score: {risk_score.normalized_score:.2f})")
        
        return risk_score
    
    def _apply_contextual_factors(
        self,
        base_score: float,
        device_id: str,
        context: Dict[str, Any],
        risk_score: RiskScore
    ) -> float:
        """
        Apply contextual multipliers to base score.
        
        Args:
            base_score: Initial calculated score
            device_id: Device identifier
            context: Contextual information
            risk_score: RiskScore object to store multipliers
            
        Returns:
            Adjusted score with context applied
        """
        adjusted_score = base_score
        
        # Temporal context (time of day)
        if self.enable_temporal_context:
            temporal_mult = self._calculate_temporal_multiplier(context)
            adjusted_score *= temporal_mult
            risk_score.context_multipliers['temporal'] = temporal_mult
            self.logger.debug(f"Temporal multiplier: {temporal_mult:.2f}")
        
        # Historical context (device's past behavior)
        if self.enable_historical_context:
            historical_mult = self._calculate_historical_multiplier(device_id)
            adjusted_score *= historical_mult
            risk_score.context_multipliers['historical'] = historical_mult
            self.logger.debug(f"Historical multiplier: {historical_mult:.2f}")
        
        # Geographic context (region-based risk)
        if self.enable_geographic_context:
            geographic_mult = self._calculate_geographic_multiplier(context)
            adjusted_score *= geographic_mult
            risk_score.context_multipliers['geographic'] = geographic_mult
            self.logger.debug(f"Geographic multiplier: {geographic_mult:.2f}")
        
        # Device type context (Samsung-specific risks)
        device_type = context.get('device_type', '')
        if 'tv' in device_type.lower():
            # Smart TVs have higher exposure risk
            adjusted_score *= 1.1
            risk_score.context_multipliers['device_type'] = 1.1
        
        return adjusted_score
    
    def _calculate_temporal_multiplier(self, context: Dict[str, Any]) -> float:
        """
        Calculate risk multiplier based on time of day.
        Night hours typically see less legitimate traffic.
        """
        now = context.get('timestamp', datetime.now())
        hour = now.hour
        
        # Night hours (22:00 - 06:00) have higher risk
        if 22 <= hour or hour < 6:
            return 1.3
        # Business hours (09:00 - 18:00) have baseline risk
        elif 9 <= hour < 18:
            return 1.0
        # Evening hours (18:00 - 22:00) have slightly elevated risk
        else:
            return 1.1
    
    def _calculate_historical_multiplier(self, device_id: str) -> float:
        """
        Calculate multiplier based on device's historical behavior.
        Repeat offenders get higher risk scores.
        """
        history = self._device_history.get(device_id, [])
        
        if not history:
            return 1.0
        
        # Count recent incidents
        recent_threats = sum(
            1 for score in history 
            if score.threat_detected and score.risk_level.value >= ThreatLevel.MEDIUM.value
        )
        
        if recent_threats >= 5:
            return 1.5
        elif recent_threats >= 3:
            return 1.3
        elif recent_threats >= 1:
            return 1.1
        else:
            return 1.0
    
    def _calculate_geographic_multiplier(self, context: Dict[str, Any]) -> float:
        """
        Calculate multiplier based on geographic location.
        Can be used for region-specific threat intelligence.
        """
        region = context.get('region', '').lower()
        high_risk_regions = context.get('high_risk_regions', [])
        
        if region in [r.lower() for r in high_risk_regions]:
            return 1.4
        
        return 1.0
    
    def _determine_risk_level(self, normalized_score: float) -> ThreatLevel:
        """
        Map normalized score (0-1 scale) to threat level category.
        
        Args:
            normalized_score: Score in 0-1 range
            
        Returns:
            Corresponding ThreatLevel
        """
        if normalized_score >= self.thresholds['critical']:
            return ThreatLevel.CRITICAL
        elif normalized_score >= self.thresholds['high']:
            return ThreatLevel.HIGH
        elif normalized_score >= self.thresholds['medium']:
            return ThreatLevel.MEDIUM
        elif normalized_score >= self.thresholds['low']:
            return ThreatLevel.LOW
        else:
            return ThreatLevel.NONE
    
    def _generate_recommendations(self, risk_score: RiskScore) -> List[str]:
        """
        Generate actionable mitigation recommendations based on risk level.
        
        Args:
            risk_score: Calculated risk score
            
        Returns:
            List of recommended actions
        """
        recommendations = []
        level = risk_score.risk_level
        
        if level == ThreatLevel.CRITICAL:
            recommendations.extend([
                "🔴 IMMEDIATE ACTION REQUIRED",
                "Isolate device from network immediately",
                "Initiate forensic analysis protocol",
                "Notify security operations center (SOC)",
                "Review all devices on same subnet for lateral movement",
                "Preserve logs and traffic captures for investigation",
                "Consider factory reset after forensic collection"
            ])
        
        elif level == ThreatLevel.HIGH:
            recommendations.extend([
                "🟠 URGENT: Elevated risk detected",
                "Increase monitoring frequency to real-time",
                "Review network traffic logs for indicators of compromise",
                "Update device firmware to latest security patch",
                "Implement network segmentation if not already done",
                "Restrict outbound connections to known-good destinations",
                "Schedule security audit within 24 hours"
            ])
        
        elif level == ThreatLevel.MEDIUM:
            recommendations.extend([
                "🟡 ATTENTION: Moderate risk detected",
                "Schedule security review within 48 hours",
                "Verify firewall rules and access controls",
                "Check for available firmware updates",
                "Review device configuration for hardening opportunities",
                "Enable enhanced logging if available"
            ])
        
        elif level == ThreatLevel.LOW:
            recommendations.extend([
                "🟢 LOW PRIORITY: Minor anomaly detected",
                "Continue routine monitoring",
                "Document incident for trend analysis",
                "Verify device is operating within normal parameters"
            ])
        
        # Add detector-specific recommendations
        for factor in risk_score.contributing_factors:
            detector = factor['detector']
            if detector == 'MiraiDetector' and factor['threat_level'] in ['HIGH', 'CRITICAL']:
                recommendations.append("⚠️ Mirai botnet signatures detected - prioritize remediation")
            elif detector == 'BotnetPatternDetector':
                recommendations.append("🔍 Review command-and-control communication patterns")
        
        return recommendations
    
    def _update_device_history(self, device_id: str, risk_score: RiskScore) -> None:
        """
        Update historical risk scores for a device.
        Maintains rolling window of history.
        """
        if device_id not in self._device_history:
            self._device_history[device_id] = []
        
        # Add new score
        self._device_history[device_id].append(risk_score)
        
        # Prune old entries outside history window
        cutoff_time = datetime.now() - self._history_window
        self._device_history[device_id] = [
            score for score in self._device_history[device_id]
            if score.timestamp > cutoff_time
        ]
        
        self.logger.debug(f"Device {device_id} history size: "
                         f"{len(self._device_history[device_id])}")
    
    def get_device_history(self, device_id: str) -> List[RiskScore]:
        """
        Retrieve historical risk scores for a device.
        
        Args:
            device_id: Device identifier
            
        Returns:
            List of historical RiskScore objects
        """
        return self._device_history.get(device_id, [])
    
    def get_statistics(self) -> Dict[str, Any]:
        """
        Get engine statistics for monitoring.
        
        Returns:
            Dictionary with statistics
        """
        total_devices = len(self._device_history)
        total_assessments = sum(len(scores) for scores in self._device_history.values())
        
        return {
            'total_devices_monitored': total_devices,
            'total_risk_assessments': total_assessments,
            'weights': self.weights,
            'thresholds': self.thresholds,
            'history_window_hours': self._history_window.total_seconds() / 3600
        }

