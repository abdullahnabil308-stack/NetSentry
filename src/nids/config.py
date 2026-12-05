import json
from pathlib import Path

DEFAULT_CONFIG = {
    "detection": {
        "port_scan_threshold": 10,
        "syn_threshold": 100,
        "icmp_threshold": 100,
        "window_seconds": 10
    },
    "log_dir": "logs"
}


def load_config(config_path="config.json"):
    path = Path(config_path)

    if not path.exists():
        raise FileNotFoundError(f"Config file not found: {path}")

    with path.open("r", encoding="utf-8") as file:
        user_config = json.load(file)

    if not isinstance(user_config, dict):
        raise ValueError("Configuration must be a JSON object")

    detection = user_config.get("detection", {})

    if not isinstance(detection, dict):
        raise ValueError("'detection' must be a JSON object")

    config = {
        "detection": {
            **DEFAULT_CONFIG["detection"],
            **detection
        },
        "log_dir": user_config.get(
            "log_dir",
            DEFAULT_CONFIG["log_dir"]
        )
    }

    for key in (
        "port_scan_threshold",
        "syn_threshold",
        "icmp_threshold"
    ):
        value = config["detection"][key]

        if type(value) is not int or value <= 0:
            raise ValueError(f"{key} must be a positive integer")

    window = config["detection"]["window_seconds"]

    if (
        isinstance(window, bool)
        or not isinstance(window, (int, float))
        or window <= 0
    ):
        raise ValueError("window_seconds must be a positive number")

    if (
        not isinstance(config["log_dir"], str)
        or not config["log_dir"].strip()
    ):
        raise ValueError("log_dir must be a non-empty string")

    return config
