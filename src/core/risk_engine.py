class RiskEngine:
    def __init__(self, threshold=10):
        self.scores = {}
        self.threshold = threshold

    def update(self, device_id, severity):
        if severity is None:
            return None

        points = {"MEDIUM": 2, "HIGH": 5}.get(severity, 0)

        self.scores.setdefault(device_id, 0)
        self.scores[device_id] += points

        print(f"[RISK] {device_id} score = {self.scores[device_id]}")

        if self.scores[device_id] >= self.threshold:
            return "CRITICAL"

        return None
