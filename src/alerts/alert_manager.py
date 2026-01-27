from datetime import datetime, timezone
from persistence.storage import AlertStorage


class AlertManager:
    
    def __init__(self):
        self.storage = AlertStorage()

    def send_alert(self, message, severity, device_id=None):

        alert = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "severity": severity,
            "message": message,
            "device_id": device_id
        }

        print(f"[ALERT][{severity}] {alert['timestamp']} - {message}")

        self.storage.save(alert)

        return alert


