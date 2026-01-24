import json
from datetime import datetime, timezone
from pathlib import Path


class AlertStorage:
    def __init__(self, filepath="data/alerts.json"):
        self.filepath = Path(filepath)

    def save(self, alert_data: dict):

        alert_data["timestamp"] = datetime.now(timezone.utc).isoformat()

        self.filepath.parent.mkdir(parents=True, exist_ok=True)

        if self.filepath.exists():
            with open(self.filepath, "r", encoding="utf-8") as f:
                data = json.load(f)
        else:
            data = []

        data.append(alert_data)

        with open(self.filepath, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

        print(f"[PERSISTENCE] Alert saved to {self.filepath}")

