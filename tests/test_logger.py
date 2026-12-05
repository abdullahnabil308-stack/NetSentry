import json

from src.nids.logger import AlertLogger


def test_alert_is_saved_to_log_and_json(tmp_path):
    logger = AlertLogger(log_dir=tmp_path)

    alert = {
        "type": "PORT_SCAN",
        "severity": "HIGH",
        "source_ip": "10.0.0.5",
        "destination_ip": "10.0.0.10",
        "details": "Contacted 10 different destination ports"
    }

    recorded = logger.log_alert(alert)

    # Check text log
    text_content = (tmp_path / "alerts.log").read_text(
        encoding="utf-8"
    )

    assert "PORT_SCAN" in text_content
    assert "HIGH" in text_content
    assert "10.0.0.5" in text_content

    # Check JSON log
    with (tmp_path / "alerts.json").open(
        "r", encoding="utf-8"
    ) as file:
        records = json.load(file)

    assert len(records) == 1
    assert records[0]["type"] == "PORT_SCAN"
    assert records[0]["severity"] == "HIGH"
    assert "timestamp" in records[0]
    assert recorded["timestamp"]


def test_logger_appends_multiple_alerts(tmp_path):
    logger = AlertLogger(log_dir=tmp_path)

    alert = {
        "type": "HIGH_SYN_RATE",
        "severity": "MEDIUM",
        "source_ip": "10.0.0.5",
        "destination_ip": "10.0.0.10",
        "details": "3 SYN packets in the time window"
    }

    logger.log_alert(alert)
    logger.log_alert(alert)

    with (tmp_path / "alerts.json").open(
        "r", encoding="utf-8"
    ) as file:
        records = json.load(file)

    assert len(records) == 2
