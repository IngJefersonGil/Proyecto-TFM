from core.engine import FrameworkEngine
from collectors.traffic_collector import TrafficCollector
from detectors.anomaly_detector import AnomalyDetector
from alerts.alert_manager import AlertManager


def main():
    print("IoT Anomaly Security Framework - starting")

    engine = FrameworkEngine()
    collector = TrafficCollector()
    alerts = AlertManager()

    # 1. Captura de tráfico
    collector.start()
    print("[MAIN] Traffic data collected")

    # 2. Detección de anomalías
    detector = AnomalyDetector(collector.captured_packets)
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



