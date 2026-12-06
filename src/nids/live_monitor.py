import shutil
import subprocess
import threading
from collections import Counter, deque
from datetime import datetime, timezone

from scapy.utils import PcapReader

from .analyzer import analyze_packet
from .detector import DetectionEngine
from .logger import AlertLogger


class LiveMonitor:
    def __init__(self, detection_engine=None, alert_logger=None):
        self.detection_engine = detection_engine or DetectionEngine()
        self.alert_logger = alert_logger or AlertLogger()

        self._lock = threading.Lock()
        self._process = None
        self._reader = None
        self._capture_thread = None
        self._stderr_thread = None
        self._stderr_data = []

        self._running = False
        self._interface = None

        self.total_packets = 0
        self.protocol_counts = Counter()
        self.recent_packets = deque(maxlen=50)
        self.live_alerts = 0
        self.started_at = None
        self.last_error = None

    def process_packet(self, packet):
        result = analyze_packet(packet)

        if result is None:
            return

        packet_record = {
            **result,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }

        with self._lock:
            self.total_packets += 1
            self.protocol_counts[result["protocol"]] += 1
            self.recent_packets.appendleft(packet_record)

        alerts = self.detection_engine.analyze(result)

        for alert in alerts:
            recorded_alert = self.alert_logger.log_alert(alert)

            with self._lock:
                self.live_alerts += 1

            print(
                f"[LIVE ALERT] {recorded_alert['severity']} "
                f"{recorded_alert['type']} "
                f"{recorded_alert['source_ip']} -> "
                f"{recorded_alert['destination_ip']}"
            )

    def _read_stderr(self, stream):
        try:
            for line in iter(stream.readline, b""):
                self._stderr_data.append(
                    line.decode(errors="replace")
                )
        except Exception:
            pass
        finally:
            stream.close()

    def _capture_loop(self, reader, process):
        try:
            for packet in reader:
                self.process_packet(packet)

        except Exception as exc:
            with self._lock:
                self.last_error = str(exc)

        finally:
            try:
                reader.close()
            except Exception:
                pass

            with self._lock:
                if self._process is process:
                    self._running = False

    def start(self, interface):
        interface = interface.strip()

        if not interface:
            raise ValueError("Network interface cannot be empty")

        with self._lock:
            if self._running or self._process is not None:
                raise RuntimeError("Live monitoring is already running")

        with self._lock:
            self._stderr_data = []

        dumpcap_path = shutil.which("dumpcap")

        if not dumpcap_path:
            raise RuntimeError("dumpcap was not found on this system")

        command = [
            dumpcap_path,
            "-q",
            "-i", interface,
            "-F", "pcap",
            "-w", "-"
        ]

        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0
        )

        stderr_thread = threading.Thread(
            target=self._read_stderr,
            args=(process.stderr,),
            daemon=True
        )
        stderr_thread.start()

        try:
            reader = PcapReader(process.stdout)
        except Exception as exc:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

            stderr_thread.join(timeout=2)
            details = "".join(self._stderr_data).strip()
            raise RuntimeError(
                f"Could not initialize packet stream: {exc}. {details}"
            ) from exc

        with self._lock:
            self._process = process
            self._reader = reader
            self._stderr_thread = stderr_thread
            self._interface = interface
            self._running = True
            self.last_error = None
            self.started_at = datetime.now(timezone.utc).isoformat()

            capture_thread = threading.Thread(
                target=self._capture_loop,
                args=(reader, process),
                daemon=True
            )
            self._capture_thread = capture_thread

        capture_thread.start()

        if process.poll() is not None:
            with self._lock:
                self._running = False
                self.last_error = "dumpcap exited unexpectedly"

            raise RuntimeError("dumpcap exited unexpectedly during startup")

        return self.get_status()

    def stop(self):
        with self._lock:
            process = self._process
            capture_thread = self._capture_thread
            stderr_thread = self._stderr_thread

        if process is None:
            return self.get_status()

        if process.poll() is None:
            process.terminate()

        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()

        if capture_thread and capture_thread is not threading.current_thread():
            capture_thread.join(timeout=5)

        if stderr_thread and stderr_thread is not threading.current_thread():
            stderr_thread.join(timeout=2)

        with self._lock:
            self._running = False
            self._process = None
            self._reader = None
            self._capture_thread = None
            self._stderr_thread = None
            self._interface = None

        return self.get_status()

    def get_status(self):
        with self._lock:
            return {
                "running": self._running,
                "interface": self._interface,
                "started_at": self.started_at,
                "total_packets": self.total_packets,
                "protocols": dict(self.protocol_counts),
                "live_alerts": self.live_alerts,
                "last_error": self.last_error
            }

    def get_recent_packets(self, limit=50):
        with self._lock:
            return list(self.recent_packets)[:limit]
