from src.simulator.samsung_iot_simulator import SamsungIoTSimulator
from src.detectors.anomaly_detector import AnomalyDetector

def test_normal_behavior():
    print("\n[TEST] Samsung normal traffic")

    sim = SamsungIoTSimulator()
    traffic = sim.generate_normal_traffic()

    detector = AnomalyDetector(traffic)
    severity = detector.analyze()

    print("Severity:", severity)

    assert severity is None

if __name__ == "__main__":
    test_normal_behavior()

