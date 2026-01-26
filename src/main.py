from core.engine import FrameworkEngine
from collectors.traffic_collector import TrafficCollector
from detectors.anomaly_detector import AnomalyDetector
from alerts.alert_manager import AlertManager
from config.settings import USE_SIMULATOR


if USE_SIMULATOR:
    from simulator.samsung_iot_simulator import SamsungIoTSimulator #Para simular trafico con comportamiento IoT Samsung



def main():
    print("IoT Anomaly Security Framework - starting")

    engine = FrameworkEngine()
    alerts = AlertManager()

    # 1. Obtención de tráfico
    if USE_SIMULATOR:
        print("[MAIN] Using Samsung IoT Simulator")
        simulator = SamsungIoTSimulator()
        packets = simulator.generate_bot_traffic()
    else:
        print("[MAIN] Capturing real network traffic")
        collector = TrafficCollector()
        collector.start()
        packets = collector.captured_packets

    print("[MAIN] Traffic data collected")

    # 2. Detección de anomalías
    detector = AnomalyDetector(packets)
    severity = detector.analyze()

    if severity:
        print("[MAIN] Anomalous behavior detected")
        alerts.send_alert(
            message=f"Anomalous IoT traffic detected (severity={severity})",
            severity=severity
        )
    else:
        print("[MAIN] Traffic behavior normal")

    # 3. Framework en ejecución continua
    engine.run()


if __name__ == "__main__":
    main()



