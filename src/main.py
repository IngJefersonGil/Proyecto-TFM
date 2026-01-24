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

    # 2. Detección de anomalías (AHORA sí con datos)
    detector = AnomalyDetector(collector.captured_packets)
    anomaly_detected = detector.analyze()

    if anomaly_detected:
        print("[MAIN] Anomalous behavior detected")
    else:
        print("[MAIN] Traffic behavior normal")

    # 3. Alerta informativa
    alerts.send_alert("Framework initialized correctly")

    # 4. Framework en ejecución
    engine.run()


if __name__ == "__main__":
    main()

