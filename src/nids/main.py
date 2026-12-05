import argparse

from .capture import CaptureEngine
from .pcap_analyzer import OfflineAnalyzer
from .detector import DetectionEngine
from .logger import AlertLogger
from .config import load_config


def main():
    parser = argparse.ArgumentParser(
        description="NIDS - Network Intrusion Detection System"
    )

    mode = parser.add_mutually_exclusive_group(required=True)

    mode.add_argument(
        "--iface",
        help="Network interface for live monitoring"
    )

    mode.add_argument(
        "--pcap",
        help="PCAP or PCAPNG file for offline analysis"
    )

    parser.add_argument(
        "--count",
        type=int,
        default=0,
        help="Number of packets to capture (0 = unlimited)"
    )

    parser.add_argument(
        "--config",
        default="config.json",
        help="Path to configuration JSON file"
    )

    args = parser.parse_args()

    if args.count < 0:
        parser.error("--count cannot be negative")

    try:
        config = load_config(args.config)

        detector = DetectionEngine(**config["detection"])
        logger = AlertLogger(log_dir=config["log_dir"])

        if args.pcap:
            analyzer = OfflineAnalyzer(
                detection_engine=detector,
                alert_logger=logger
            )
            analyzer.analyze_file(args.pcap)

        else:
            engine = CaptureEngine(
                detection_engine=detector,
                alert_logger=logger
            )
            engine.start(
                interface=args.iface,
                packet_count=args.count
            )

    except KeyboardInterrupt:
        print("\n[*] Operation stopped by user.")

    except (OSError, ValueError) as error:
        print(f"\n[!] Error: {error}")

    finally:
        print("\n[*] NIDS Operation Finished")


if __name__ == "__main__":
    main()
