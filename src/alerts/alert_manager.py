from datetime import datetime, timezone
from persistence.storage import AlertStorage


class AlertManager:
    
    def __init__(self):
        self.storage = AlertStorage()

    def send_alert(self, message, severity="LOW"):
        timestamp = datetime.now(timezone.utc).isoformat()

        alert = {
            "timestamp": timestamp,
            "severity": severity,
            "message": message
        }

        print(f"[ALERT][{severity}] {timestamp} - {message}")

        self.storage.save(alert)

        return alert


