from core.engine import FrameworkEngine
from collectors.traffic_collector import TrafficCollector
from detectors.anomaly_detector import AnomalyDetector
from alerts.alert_manager import AlertManager
from core.risk_engine import RiskEngine
from config.settings import USE_SIMULATOR


if USE_SIMULATOR:
    from simulator.samsung_iot_simulator import SamsungIoTSimulator  # Simulación Samsung IoT


def main():
    print("IoT Anomaly Security Framework - starting")

    engine = FrameworkEngine()
    alerts = AlertManager()
    risk_engine = RiskEngine(threshold=10)

    device_id = "samsung-tv-001"  # Identidad lógica del dispositivo IoT

    # 1. Obtención de tráfico
    if USE_SIMULATOR:
        print("[MAIN] Using Samsung IoT Simulator")
        simulator = SamsungIoTSimulator(device_id=device_id)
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

        # 3. Actualización de riesgo acumulativo
        critical = risk_engine.update(
            device_id=device_id,
            severity=severity
        )

        if critical:
            alerts.send_alert(
                message="Device reached critical risk threshold",
                severity="CRITICAL"
            )

    else:
        print("[MAIN] Traffic behavior normal")

    # 4. Framework en ejecución continua
    engine.run()


if __name__ == "__main__":
    main()




