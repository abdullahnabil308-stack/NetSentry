import json
from datetime import datetime, timezone
from pathlib import Path


class AlertLogger:
    def __init__(self, log_dir="logs"):
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(parents=True, exist_ok=True)

        self.text_file = self.log_dir / "alerts.log"
        self.json_file = self.log_dir / "alerts.json"

    def log_alert(self, alert):
        recorded_alert = {
            **alert,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }

        # Save a readable text record
        with self.text_file.open("a", encoding="utf-8") as file:
            file.write(
                f"[{recorded_alert['timestamp']}] "
                f"{recorded_alert['severity']} "
                f"{recorded_alert['type']} | "
                f"Source: {recorded_alert['source_ip']} | "
                f"Destination: {recorded_alert['destination_ip']} | "
                f"{recorded_alert['details']}\n"
            )

        # Save structured JSON records
        if self.json_file.exists():
            with self.json_file.open("r", encoding="utf-8") as file:
                records = json.load(file)
        else:
            records = []

        if not isinstance(records, list):
            raise ValueError("alerts.json must contain a JSON list")

        records.append(recorded_alert)

        with self.json_file.open("w", encoding="utf-8") as file:
            json.dump(records, file, indent=4, ensure_ascii=False)

        return recorded_alert
