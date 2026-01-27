"""
Base Detector Abstract Class
Defines the contract for all threat detectors in the framework
"""
from abc import ABC, abstractmethod
from typing import Dict, Any, List, Optional
from datetime import datetime
from enum import Enum
import logging


class ThreatLevel(Enum):
    """Enumeration of threat severity levels"""
    NONE = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4
    
    def __str__(self):
        return self.name
    
    def __lt__(self, other):
        if self.__class__ is other.__class__:
            return self.value < other.value
        return NotImplemented


class BaseCollector(ABC):
    """
    Abstract base class for all data collectors.
    Mirrors BaseDetector behavior for consistency.
    """

    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.name = self.__class__.__name__
        self.enabled = self.config.get("enabled", True)
        self.logger = logging.getLogger(self.name)
        self._initialize()

    @abstractmethod
    def _initialize(self) -> None:
        pass

    @abstractmethod
    def collect(self) -> Dict[str, Any]:
        pass

    def validate_data(self, data: Dict[str, Any]) -> bool:
        return True

    def cleanup(self) -> None:
        pass


class DetectionResult:
    """
    Structured result from a detection operation.
    Encapsulates all information about a threat detection.
    """
    
    def __init__(
        self,
        threat_detected: bool,
        threat_level: ThreatLevel,
        confidence: float,
        indicators: List[str],
        metadata: Dict[str, Any],
        detector_name: str
    ):
        """
        Initialize detection result.
        
        Args:
            threat_detected: Whether a threat was detected
            threat_level: Severity of the threat
            confidence: Confidence score (0.0 to 1.0)
            indicators: List of IoCs (Indicators of Compromise)
            metadata: Additional detection metadata
            detector_name: Name of the detector that produced this result
        """
        self.threat_detected = threat_detected
        self.threat_level = threat_level
        self.confidence = max(0.0, min(1.0, confidence))  # Clamp to [0, 1]
        self.indicators = indicators or []
        self.metadata = metadata or {}
        self.detector_name = detector_name
        self.timestamp = datetime.now()
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert result to dictionary for serialization"""
        return {
            'threat_detected': self.threat_detected,
            'threat_level': self.threat_level.name,
            'confidence': self.confidence,
            'indicators': self.indicators,
            'metadata': self.metadata,
            'detector_name': self.detector_name,
            'timestamp': self.timestamp.isoformat()
        }
    
    def __repr__(self) -> str:
        return (f"DetectionResult(threat={self.threat_detected}, "
                f"level={self.threat_level.name}, "
                f"confidence={self.confidence:.2f})")


class BaseDetector(ABC):
    """
    Abstract base class for all threat detectors.
    Implements the Strategy pattern for different detection algorithms.
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        """
        Initialize detector with configuration.
        
        Args:
            config: Dictionary with detector-specific configuration
        """
        self.config = config or {}
        self.name = self.__class__.__name__
        self.enabled = self.config.get('enabled', True)
        self.threshold = self.config.get('threshold', 0.7)
        self.version = self.config.get('version', '1.0.0')
        self.logger = logging.getLogger(f"{__name__}.{self.name}")
        
        self._model = None
        self._rules = None
        
        self._initialize()
    
    @abstractmethod
    def _initialize(self) -> None:
        """
        Initialize detector-specific resources.
        Load models, rules, signatures, etc.
        """
        pass
    
    @abstractmethod
    def detect(self, data: Dict[str, Any]) -> DetectionResult:
        """
        Execute detection logic on collected data.
        
        Args:
            data: Data collected by collectors (normalized format)
            
        Returns:
            DetectionResult with findings
            
        Raises:
            DetectionError: If detection process fails
        """
        pass
    
    @abstractmethod
    def update_model(self, training_data: Any) -> None:
        """
        Update detection model with new training data.
        Allows for continuous learning and adaptation.
        
        Args:
            training_data: New data for model training/updating
        """
        pass
    
    def preprocess_data(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Preprocess data before detection (optional override).
        
        Args:
            data: Raw collected data
            
        Returns:
            Preprocessed data ready for detection
        """
        return data
    
    def get_metadata(self) -> Dict[str, Any]:
        """
        Get detector metadata for auditing.
        
        Returns:
            Dictionary with detector information
        """
        return {
            'name': self.name,
            'version': self.version,
            'enabled': self.enabled,
            'threshold': self.threshold,
            'type': 'detector',
            'config': self.config
        }
    
    def validate_confidence(self, confidence: float) -> float:
        """
        Validate and normalize confidence score.
        
        Args:
            confidence: Raw confidence value
            
        Returns:
            Normalized confidence in [0, 1]
        """
        return max(0.0, min(1.0, confidence))
    
    def __repr__(self) -> str:
        return f"{self.name}(enabled={self.enabled}, threshold={self.threshold})"


class DetectionError(Exception):
    """Exception raised when detection process fails"""
    pass