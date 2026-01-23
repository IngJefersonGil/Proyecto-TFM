from core.engine import FrameworkEngine
from collectors.traffic_collector import TrafficCollector
from detectors.anomaly_detector import AnomalyDetector
from alerts.alert_manager import AlertManager


def main():
    print("IoT Anomaly Security Framework - starting")

    engine = FrameworkEngine()
    collector = TrafficCollector()
    detector = AnomalyDetector()
    alerts = AlertManager()

    collector.start()
    print("[MAIN] Traffic data collected")

    detector.analyze()
    alerts.send_alert("Framework initialized correctly")

    engine.run()


if __name__ == "__main__":
    main()
