from datetime import datetime, timezone


class AlertManager:
    def send_alert(self, message, severity="LOW"):
        timestamp = datetime.now(timezone.utc).isoformat()

        alert = {
            "timestamp": timestamp,
            "severity": severity,
            "message": message
        }

        print(f"[ALERT][{severity}] {timestamp} - {message}")

        return alert

