from persistence.risk_storage import RiskStorage


class RiskEngine:
    SEVERITY_WEIGHTS = {
        "LOW": 1,
        "MEDIUM": 3,
        "HIGH": 5,
        "CRITICAL": 10
    }

    def __init__(self, threshold=10):
        self.threshold = threshold
        self.storage = RiskStorage()
        self.risk_scores = self.storage.load()

    def update(self, device_id: str, severity: str):
        weight = self.SEVERITY_WEIGHTS.get(severity, 0)

        current = self.risk_scores.get(device_id, 0)
        current += weight
        self.risk_scores[device_id] = current

        self.storage.save(self.risk_scores)

        print(f"[RISK] Device {device_id} score: {current}")

        return current >= self.threshold

