#Documento unico y exclusivo para pruebas del simulador de IoT de Samsung antes de producción


from src.simulator.samsung_iot_simulator import SamsungIoTSimulator
from src.detectors.anomaly_detector import AnomalyDetector


def test_bot_behavior():
    sim = SamsungIoTSimulator()
    traffic = sim.generate_bot_traffic()

    detector = AnomalyDetector(traffic)
    severity = detector.analyze()

    print("Severity:", severity)

if __name__ == "__main__":
    test_bot_behavior()