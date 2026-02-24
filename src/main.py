"""
IoT Botnet Security Framework - Main Entry Point
Samsung IoT Device Protection System
"""
import sys
from pathlib import Path

from src.framework import IoTSecurityFramework
from src.collectors.traffic_collector import TrafficCollector
from src.detectors.anomaly_detector import AnomalyDetector


# Configuration
USE_SIMULATOR = False  # Set to False for real network capture
DEVICE_ID = "samsung-tv-001"


def setup_framework() -> IoTSecurityFramework:
    """
    Initialize and configure the framework.
    
    Returns:
        Configured IoTSecurityFramework instance
    """
    # Framework configuration
    config = {
        'framework': {
            'name': 'Samsung IoT Botnet Security Framework',
            'version': '2.0.0',
            'log_level': 'INFO'
        },
        'risk_engine': {
            'detector_weights': {
                'AnomalyDetector': 1.0,
                'MiraiDetector': 1.5,  # Higher weight for known malware
            },
            'risk_thresholds': {
                'low': 0.2,
                'medium': 0.4,
                'high': 0.6,
                'critical': 0.8
            },
            'enable_temporal_context': True,
            'enable_historical_context': True,
            'history_window_hours': 24
        }
    }
    
    # Initialize framework
    framework = IoTSecurityFramework(config=config)
    
    return framework


def setup_collectors(framework: IoTSecurityFramework, device_id: str):
    """
    Setup and register data collectors.
    
    Args:
        framework: Framework instance
        device_id: Device identifier
    """
    # Traffic Collector configuration
    traffic_config = {
        'device_id': device_id,
        'interface': 'eth0',
        'packet_limit': 100,
        'timeout': 10,
        'use_simulator': USE_SIMULATOR,
        'suspicious_ports': [23, 2323, 5555, 7547],
        'enabled': True
    }
    
    traffic_collector = TrafficCollector(config=traffic_config)
    framework.register_collector(traffic_collector)
    
    # If using simulator, setup simulated data
    if USE_SIMULATOR:
        from src.simulator.samsung_iot_simulator import SamsungIoTSimulator
        
        print("[SETUP] Initializing Samsung IoT Simulator...")
        simulator = SamsungIoTSimulator(device_id=device_id)
        
        # Generate simulated botnet traffic
        simulated_packets = simulator.generate_bot_traffic()
        traffic_collector.set_simulated_packets(simulated_packets)
        
        print(f"[SETUP] Loaded {len(simulated_packets)} simulated packets")


def setup_detectors(framework: IoTSecurityFramework):
    """
    Setup and register threat detectors.
    
    Args:
        framework: Framework instance
    """
    # Anomaly Detector configuration
    anomaly_config = {
        'max_packets': 50,
        'max_unique_destinations': 20,
        'max_unique_ports': 15,
        'suspicious_ports': [23, 2323, 5555, 7547, 8080, 8081],
        'protocol_whitelist': ['TCP', 'UDP', 'ICMP'],
        'threshold': 0.7,
        'enabled': True
    }
    
    anomaly_detector = AnomalyDetector(config=anomaly_config)
    framework.register_detector(anomaly_detector)


def setup_hooks(framework: IoTSecurityFramework):
    """
    Setup framework hooks for custom behavior.
    
    Args:
        framework: Framework instance
    """
    
    def on_critical_threat(risk_score):
        """Handle critical threats"""
        if risk_score.risk_level.name == 'CRITICAL':
            print("\n" + "!" * 60)
            print("CRITICAL THREAT DETECTED!")
            print("!" * 60)
            print(f"Device: {risk_score.device_id}")
            print(f"Score: {risk_score.normalized_score:.2f}/100")
            print("\nRecommendations:")
            for rec in risk_score.recommendations:
                print(f"  • {rec}")
            print("!" * 60 + "\n")
    
    def on_alert_triggered(risk_score):
        """Custom alert handler"""
        print(f"\n[ALERT] {risk_score.risk_level.name} threat detected")
        print(f"[ALERT] Confidence: {risk_score.confidence:.2f}")
        print(f"[ALERT] Contributing factors: {len(risk_score.contributing_factors)}")
    
    # Register hooks
    framework.register_hook('on_risk_calculated', on_critical_threat)
    framework.register_hook('on_alert_triggered', on_alert_triggered)


def main():
    """
    Main entry point for the framework.
    """
    print("\n" + "=" * 60)
    print("IoT BOTNET SECURITY FRAMEWORK")
    print("Samsung IoT Device Protection System")
    print("=" * 60 + "\n")
    
    try:
        # 1. Setup Framework
        print("[1/4] Initializing framework...")
        framework = setup_framework()
        
        # 2. Setup Collectors
        print("[2/4] Configuring data collectors...")
        setup_collectors(framework, DEVICE_ID)
        
        # 3. Setup Detectors
        print("[3/4] Configuring threat detectors...")
        setup_detectors(framework)
        
        # 4. Setup Hooks
        print("[4/4] Configuring alert hooks...")
        setup_hooks(framework)
        
        print("\n[READY] Framework initialized successfully\n")
        
        # Run single detection cycle
        print(f"[MAIN] Running detection cycle for device: {DEVICE_ID}")
        result = framework.run_detection_cycle(
            device_id=DEVICE_ID,
            context={
                'device_type': 'samsung-smart-tv',
                'region': 'US',
                'is_night_time': False
            }
        )
        
        # Print results summary
        print("\n" + "=" * 60)
        print("DETECTION CYCLE RESULTS")
        print("=" * 60)
        
        risk_score = result['risk_score']
        print(f"Device ID: {result['device_id']}")
        print(f"Risk Level: {risk_score['risk_level']}")
        print(f"Risk Score: {risk_score['normalized_score']:.2f}/100")
        print(f"Confidence: {risk_score['confidence']:.2f}")
        print(f"Threat Detected: {risk_score['risk_level'] != 'NONE'}")
        
        if risk_score['contributing_factors']:
            print(f"\nContributing Factors ({len(risk_score['contributing_factors'])}):")
            for factor in risk_score['contributing_factors']:
                print(f"  • {factor['detector']}: {factor['threat_level']} "
                      f"(confidence: {factor['confidence']:.2f})")
        
        if risk_score['recommendations']:
            print(f"\nRecommendations:")
            for rec in risk_score['recommendations'][:5]:  # Show first 5
                print(f"  • {rec}")
        
        print("=" * 60)
        
        # Print framework statistics
        framework.print_summary()
        
        # Option to start continuous monitoring
        print("\n[OPTIONS]")
        print("To enable continuous monitoring, uncomment the line below:")
        print("# framework.start_monitoring(device_id=DEVICE_ID, interval=60)")
        
        # Uncomment to run continuous monitoring:
        # framework.start_monitoring(device_id=DEVICE_ID, interval=60, max_cycles=10)
    
    except KeyboardInterrupt:
        print("\n\n[INTERRUPTED] Framework stopped by user")
    except Exception as e:
        print(f"\n[ERROR] Framework failed: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
    
    print("\n[SHUTDOWN] Framework terminated\n")


if __name__ == "__main__":
    main()




