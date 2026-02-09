"""
IoT Botnet Security Framework - Main Entry Point
Samsung IoT Device Protection System
"""
import sys
from pathlib import Path

from .framework import IoTSecurityFramework
from .collectors.traffic_collector import TrafficCollector
from .detectors.statistical_anomaly_detector import StatisticalAnomalyDetector
from .detectors.samsung_device_detector import SamsungDeviceDetector


# =========================
# CONFIGURACIÓN GLOBAL
# =========================

# False → capturar tráfico real de red (NO intrusivo)
USE_SIMULATOR = False

# Identificador lógico de la red (ya no un solo dispositivo)
DEVICE_ID = "home-network"


# =========================
# FRAMEWORK
# =========================

def setup_framework() -> IoTSecurityFramework:
    config = {
        'framework': {
            'name': 'Samsung IoT Botnet Security Framework',
            'version': '2.0.0',
            'log_level': 'INFO'
        },
        'risk_engine': {
            'detector_weights': {
                'AnomalyDetector': 1.0,
                'SamsungDeviceDetector': 0.8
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

    framework = IoTSecurityFramework(config=config)
    return framework


# =========================
# COLECTORES
# =========================

def setup_collectors(framework: IoTSecurityFramework, device_id: str):
    traffic_config = {
        'device_id': device_id,
        'interface': 'eth0',   # cambia a wlan0 si estás por WiFi
        'packet_limit': 200,
        'timeout': 10,
        'use_simulator': USE_SIMULATOR,
        'enabled': True
    }

    traffic_collector = TrafficCollector(config=traffic_config)
    framework.register_collector(traffic_collector)

    # El simulador queda disponible SOLO para pruebas
    if USE_SIMULATOR:
        from .simulator.samsung_iot_simulator import SamsungIoTSimulator

        print("[SETUP] Initializing Samsung IoT Simulator...")
        simulator = SamsungIoTSimulator(device_id=device_id)
        simulated_packets = simulator.generate_bot_traffic()
        traffic_collector.set_simulated_packets(simulated_packets)
        print(f"[SETUP] Loaded {len(simulated_packets)} simulated packets")


# =========================
# DETECTORES
# =========================

def setup_detectors(framework: IoTSecurityFramework):

    anomaly_config = {
        'max_packets': 100,
        'max_unique_destinations': 30,
        'max_unique_ports': 20,
        'suspicious_ports': [23, 2323, 5555, 7547, 8080, 8081],
        'protocol_whitelist': ['TCP', 'UDP', 'ICMP'],
        'threshold': 0.7,
        'enabled': True
    }

    # ✅ Detector concreto (NO abstracto)
    anomaly_detector = StatisticalAnomalyDetector(config=anomaly_config)
    framework.register_detector(anomaly_detector)

    # 🔥 Detector pasivo de dispositivos Samsung
    samsung_detector = SamsungDeviceDetector(config={
        "enabled": True
    })
    framework.register_detector(samsung_detector)



# =========================
# HOOKS
# =========================

def setup_hooks(framework: IoTSecurityFramework):

    def on_critical_threat(risk_score):
        if risk_score.risk_level.name == 'CRITICAL':
            print("\n" + "!" * 60)
            print("CRITICAL THREAT DETECTED")
            print("!" * 60)
            print(f"Device: {risk_score.device_id}")
            print(f"Score: {risk_score.normalized_score:.2f}/100")
            print("\nRecommendations:")
            for rec in risk_score.recommendations:
                print(f"  • {rec}")
            print("!" * 60 + "\n")

    def on_alert_triggered(risk_score):
        print(f"\n[ALERT] {risk_score.risk_level.name} threat detected")
        print(f"[ALERT] Confidence: {risk_score.confidence:.2f}")

    framework.register_hook('on_risk_calculated', on_critical_threat)
    framework.register_hook('on_alert_triggered', on_alert_triggered)


# =========================
# MAIN
# =========================

def main():
    print("\n" + "=" * 60)
    print("IoT BOTNET SECURITY FRAMEWORK")
    print("Samsung IoT Passive Detection System")
    print("=" * 60 + "\n")

    try:
        print("[1/4] Initializing framework...")
        framework = setup_framework()

        print("[2/4] Configuring collectors...")
        setup_collectors(framework, DEVICE_ID)

        print("[3/4] Configuring detectors...")
        setup_detectors(framework)

        print("[4/4] Configuring hooks...")
        setup_hooks(framework)

        print("\n[READY] Framework initialized successfully\n")

        print("[MAIN] Running detection cycle (passive scan)...")
        result = framework.run_detection_cycle(
            device_id=DEVICE_ID,
            context={
                'network_type': 'home',
                'detection_mode': 'passive',
                'vendor_focus': 'samsung'
            }
        )

        print("\n" + "=" * 60)
        print("DETECTION RESULTS")
        print("=" * 60)

        risk_score = result['risk_score']
        print(f"Risk Level: {risk_score['risk_level']}")
        print(f"Risk Score: {risk_score['normalized_score']:.2f}/100")
        print(f"Confidence: {risk_score['confidence']:.2f}")

        framework.print_summary()

        print("\n[OPTIONAL]")
        print("# framework.start_monitoring(device_id=DEVICE_ID, interval=60)")

    except KeyboardInterrupt:
        print("\n[INTERRUPTED] Execution stopped by user")
    except Exception as e:
        print(f"\n[ERROR] Framework failed: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

    print("\n[SHUTDOWN] Framework terminated\n")


if __name__ == "__main__":
    main()
