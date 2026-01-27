"""
IoT Security Framework - Main API
Provides the primary interface for framework usage
"""
from typing import Dict, Any, List, Callable, Optional
from datetime import datetime
import logging
import yaml
import json
from pathlib import Path

from .core.base.base_detector import BaseCollector, BaseDetector, DetectionResult
from .core.engines.risk_engine import RiskEngine, RiskScore


class IoTSecurityFramework:
    """
    Main framework class - primary entry point for users.
    Orchestrates collectors, detectors, risk engine, and alerts.
    """
    
    def __init__(self, config: Dict[str, Any] = None, config_path: str = None):
        """
        Initialize the framework.
        
        Args:
            config: Configuration dictionary (optional)
            config_path: Path to YAML/JSON config file (optional)
        """
        # Load configuration
        if config_path:
            self.config = self._load_config(config_path)
        elif config:
            self.config = config
        else:
            self.config = self._get_default_config()
        
        # Setup logging
        self.logger = self._setup_logging()
        self.logger.info("=" * 60)
        self.logger.info("IoT Security Framework Initializing")
        self.logger.info("=" * 60)
        
        # Initialize components
        self.risk_engine = RiskEngine(self.config.get('risk_engine', {}))
        
        # Component registries
        self._collectors: List[BaseCollector] = []
        self._detectors: List[BaseDetector] = []
        
        # State
        self._running = False
        self._cycle_count = 0
        
        # Extensibility hooks
        self.hooks = {
            'before_collection': [],
            'after_collection': [],
            'before_detection': [],
            'after_detection': [],
            'on_risk_calculated': [],
            'on_alert_triggered': [],
            'on_cycle_complete': []
        }
        
        # Statistics
        self.stats = {
            'total_cycles': 0,
            'total_detections': 0,
            'total_threats': 0,
            'start_time': datetime.now()
        }
        
        self.logger.info(f"Framework initialized with {len(self.config)} config sections")
    
    def _load_config(self, config_path: str) -> Dict[str, Any]:
        """Load configuration from YAML or JSON file"""
        path = Path(config_path)
        
        if not path.exists():
            raise FileNotFoundError(f"Config file not found: {config_path}")
        
        with open(path, 'r') as f:
            if path.suffix in ['.yaml', '.yml']:
                config = yaml.safe_load(f)
            elif path.suffix == '.json':
                config = json.load(f)
            else:
                raise ValueError(f"Unsupported config format: {path.suffix}")
        
        self.logger.info(f"Configuration loaded from {config_path}")
        return config
    
    def _get_default_config(self) -> Dict[str, Any]:
        """Get default configuration"""
        return {
            'framework': {
                'name': 'IoT Security Framework',
                'version': '2.0.0',
                'log_level': 'INFO'
            },
            'risk_engine': {
                'detector_weights': {},
                'risk_thresholds': {
                    'low': 0.2,
                    'medium': 0.4,
                    'high': 0.6,
                    'critical': 0.8
                }
            }
        }
    
    def _setup_logging(self) -> logging.Logger:
        """Setup logging configuration"""
        log_level = self.config.get('framework', {}).get('log_level', 'INFO')
        
        logging.basicConfig(
            level=getattr(logging, log_level),
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        
        return logging.getLogger(__name__)
    
    def register_collector(self, collector: BaseCollector) -> None:
        """
        Register a data collector.
        
        Args:
            collector: Instance of BaseCollector subclass
        """
        if not isinstance(collector, BaseCollector):
            raise TypeError("Collector must inherit from BaseCollector")
        
        self._collectors.append(collector)
        self.logger.info(f"✓ Registered collector: {collector.name}")
    
    def register_detector(self, detector: BaseDetector) -> None:
        """
        Register a threat detector.
        
        Args:
            detector: Instance of BaseDetector subclass
        """
        if not isinstance(detector, BaseDetector):
            raise TypeError("Detector must inherit from BaseDetector")
        
        self._detectors.append(detector)
        self.logger.info(f"✓ Registered detector: {detector.name}")
    
    def register_hook(self, hook_name: str, callback: Callable) -> None:
        """
        Register a callback for a framework hook.
        
        Args:
            hook_name: Name of the hook ('before_detection', etc.)
            callback: Function to call at hook point
        """
        if hook_name not in self.hooks:
            raise ValueError(f"Unknown hook: {hook_name}. "
                           f"Available: {list(self.hooks.keys())}")
        
        self.hooks[hook_name].append(callback)
        self.logger.info(f"✓ Registered hook: {hook_name}")
    
    def run_detection_cycle(
        self, 
        device_id: str,
        context: Dict[str, Any] = None
    ) -> Dict[str, Any]:
        """
        Execute a complete detection cycle.
        
        Args:
            device_id: Identifier of the IoT device to analyze
            context: Additional context (location, time, etc.)
            
        Returns:
            Dictionary with cycle results:
            {
                'device_id': str,
                'timestamp': datetime,
                'collected_data': Dict,
                'detection_results': List[DetectionResult],
                'risk_score': RiskScore,
                'alerts_triggered': bool
            }
        """
        context = context or {}
        context['timestamp'] = datetime.now()
        
        self._cycle_count += 1
        self.logger.info(f"\n{'=' * 60}")
        self.logger.info(f"Starting Detection Cycle #{self._cycle_count} for {device_id}")
        self.logger.info(f"{'=' * 60}")
        
        try:
            # PHASE 1: Data Collection
            self.logger.info("PHASE 1: Data Collection")
            self._execute_hooks('before_collection', {'device_id': device_id})
            
            collected_data = {}
            for collector in self._collectors:
                if not collector.enabled:
                    self.logger.debug(f"Skipping disabled collector: {collector.name}")
                    continue
                
                try:
                    self.logger.info(f"  → Running {collector.name}...")
                    data = collector.collect()
                    
                    if collector.validate_data(data):
                        collected_data[collector.name] = data
                        self.logger.info(f"  ✓ {collector.name} completed")
                    else:
                        self.logger.warning(f"  ✗ {collector.name} data validation failed")
                
                except Exception as e:
                    self.logger.error(f"  ✗ {collector.name} failed: {e}")
            
            self._execute_hooks('after_collection', collected_data)
            
            # PHASE 2: Threat Detection
            self.logger.info("\nPHASE 2: Threat Detection")
            self._execute_hooks('before_detection', collected_data)
            
            detection_results: List[DetectionResult] = []
            
            for detector in self._detectors:
                if not detector.enabled:
                    self.logger.debug(f"Skipping disabled detector: {detector.name}")
                    continue
                
                try:
                    self.logger.info(f"  → Running {detector.name}...")
                    
                    # Prepare data for this detector
                    detector_data = self._prepare_detector_data(collected_data, device_id)
                    
                    result = detector.detect(detector_data)
                    detection_results.append(result)
                    
                    if result.threat_detected:
                        self.logger.warning(
                            f"  ⚠ {detector.name}: {result.threat_level.name} "
                            f"(confidence: {result.confidence:.2f})"
                        )
                    else:
                        self.logger.info(f"  ✓ {detector.name}: No threats")
                
                except Exception as e:
                    self.logger.error(f"  ✗ {detector.name} failed: {e}")
            
            self._execute_hooks('after_detection', detection_results)
            
            # PHASE 3: Risk Calculation
            self.logger.info("\nPHASE 3: Risk Assessment")
            
            risk_score = self.risk_engine.calculate_risk(
                detection_results,
                device_id,
                context
            )
            
            self.logger.info(f"  Risk Level: {risk_score.risk_level.name}")
            self.logger.info(f"  Risk Score: {risk_score.normalized_score:.2f}/100")
            self.logger.info(f"  Confidence: {risk_score.confidence:.2f}")
            
            self._execute_hooks('on_risk_calculated', risk_score)
            
            # PHASE 4: Alert Handling (if needed)
            alerts_triggered = False
            if risk_score.threat_detected:
                self.logger.warning("\nPHASE 4: Alert Management")
                self.logger.warning(f"  ⚠ Threat detected - triggering alerts")
                
                self._execute_hooks('on_alert_triggered', risk_score)
                alerts_triggered = True
            
            # Update statistics
            self.stats['total_cycles'] += 1
            self.stats['total_detections'] += len(detection_results)
            if risk_score.threat_detected:
                self.stats['total_threats'] += 1
            
            # Build result
            result = {
                'device_id': device_id,
                'timestamp': context['timestamp'],
                'cycle_number': self._cycle_count,
                'collected_data': collected_data,
                'detection_results': [r.to_dict() for r in detection_results],
                'risk_score': risk_score.to_dict(),
                'alerts_triggered': alerts_triggered
            }
            
            self._execute_hooks('on_cycle_complete', result)
            
            self.logger.info(f"\n{'=' * 60}")
            self.logger.info(f"Cycle #{self._cycle_count} Complete")
            self.logger.info(f"{'=' * 60}\n")
            
            return result
        
        except Exception as e:
            self.logger.error(f"Detection cycle failed: {e}", exc_info=True)
            raise
    
    def _prepare_detector_data(
        self, 
        collected_data: Dict[str, Any],
        device_id: str
    ) -> Dict[str, Any]:
        """
        Prepare normalized data for detectors.
        
        Args:
            collected_data: Raw collected data from all collectors
            device_id: Device identifier
            
        Returns:
            Normalized data dictionary
        """
        # Extract packets from traffic collector if available
        packets = []
        for collector_name, data in collected_data.items():
            if 'packets' in data:
                packets.extend(data['packets'])
        
        return {
            'device_id': device_id,
            'packets': packets,
            'raw_data': collected_data,
            'timestamp': datetime.now()
        }
    
    def start_monitoring(
        self, 
        device_id: str,
        interval: int = 60,
        max_cycles: Optional[int] = None
    ) -> None:
        """
        Start continuous monitoring.
        
        Args:
            device_id: Device to monitor
            interval: Seconds between cycles
            max_cycles: Maximum cycles to run (None = infinite)
        """
        self._running = True
        cycles_run = 0
        
        self.logger.info(f"Starting continuous monitoring of {device_id}")
        self.logger.info(f"Interval: {interval}s, Max cycles: {max_cycles or 'infinite'}")
        
        import time
        
        try:
            while self._running:
                self.run_detection_cycle(device_id)
                
                cycles_run += 1
                if max_cycles and cycles_run >= max_cycles:
                    self.logger.info(f"Reached max cycles ({max_cycles})")
                    break
                
                if self._running:
                    self.logger.info(f"Sleeping {interval}s until next cycle...")
                    time.sleep(interval)
        
        except KeyboardInterrupt:
            self.logger.info("\nMonitoring interrupted by user")
        finally:
            self.stop_monitoring()
    
    def stop_monitoring(self) -> None:
        """Stop continuous monitoring"""
        self._running = False
        self.logger.info("Monitoring stopped")
        self._cleanup()
    
    def _cleanup(self) -> None:
        """Clean up all components"""
        self.logger.info("Cleaning up framework components...")
        
        for collector in self._collectors:
            try:
                collector.cleanup()
            except Exception as e:
                self.logger.error(f"Collector cleanup failed: {e}")
        
        self.logger.info("Cleanup complete")
    
    def _execute_hooks(self, hook_name: str, data: Any) -> None:
        """Execute all callbacks registered for a hook"""
        for callback in self.hooks[hook_name]:
            try:
                callback(data)
            except Exception as e:
                self.logger.error(f"Hook '{hook_name}' callback failed: {e}")
    
    def get_statistics(self) -> Dict[str, Any]:
        """
        Get framework statistics.
        
        Returns:
            Dictionary with framework stats
        """
        uptime = datetime.now() - self.stats['start_time']
        
        return {
            **self.stats,
            'uptime_seconds': uptime.total_seconds(),
            'registered_collectors': len(self._collectors),
            'registered_detectors': len(self._detectors),
            'risk_engine_stats': self.risk_engine.get_statistics()
        }
    
    def print_summary(self) -> None:
        """Print a summary of framework status"""
        stats = self.get_statistics()
        
        print("\n" + "=" * 60)
        print("IoT SECURITY FRAMEWORK - SUMMARY")
        print("=" * 60)
        print(f"Uptime: {stats['uptime_seconds']:.0f}s")
        print(f"Total Cycles: {stats['total_cycles']}")
        print(f"Total Detections: {stats['total_detections']}")
        print(f"Total Threats: {stats['total_threats']}")
        print(f"\nCollectors: {stats['registered_collectors']}")
        for c in self._collectors:
            print(f"  • {c.name} ({'enabled' if c.enabled else 'disabled'})")
        print(f"\nDetectors: {stats['registered_detectors']}")
        for d in self._detectors:
            print(f"  • {d.name} ({'enabled' if d.enabled else 'disabled'})")
        print("=" * 60 + "\n")