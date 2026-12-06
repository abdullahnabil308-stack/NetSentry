import io
import os
import selectors
import shutil
import signal
import subprocess
import threading
from collections import Counter, deque
from datetime import datetime, timezone

from scapy.utils import PcapReader

from .analyzer import analyze_packet
from .detector import DetectionEngine
from .logger import AlertLogger


STATE_STOPPED = "STOPPED"
STATE_STARTING = "STARTING"
STATE_RUNNING = "RUNNING"
STATE_STOPPING = "STOPPING"
STATE_ERROR = "ERROR"

VALID_STATES = {
    STATE_STOPPED,
    STATE_STARTING,
    STATE_RUNNING,
    STATE_STOPPING,
    STATE_ERROR,
}


class MonitorConflictError(RuntimeError):
    """Raised when a lifecycle transition conflicts with the current state."""


class _StoppableStream:
    """Wraps a raw pipe stream so reads unblock immediately when stop_event is set."""

    def __init__(self, stream, stop_event, wakeup_r):
        self._stream = stream
        self._stop_event = stop_event
        self._wakeup_r = wakeup_r
        self.name = getattr(stream, "name", "dumpcap-stdout")

        self._fd = None
        if isinstance(stream, io.RawIOBase) and wakeup_r is not None:
            try:
                self._fd = stream.fileno()
            except (AttributeError, io.UnsupportedOperation, OSError, ValueError):
                self._fd = None

    def read(self, size=-1):
        if self._stop_event.is_set():
            return b""

        if self._fd is None:
            return self._stream.read(size)

        if size is None or size < 0:
            return self._read_until_eof()

        if size == 0:
            return b""

        chunks = []
        remaining = size
        while remaining > 0:
            if self._stop_event.is_set():
                return b""

            if not self._wait_readable():
                return b""

            try:
                chunk = os.read(self._fd, remaining)
            except OSError:
                return b""

            if not chunk:
                break

            chunks.append(chunk)
            remaining -= len(chunk)

        return b"".join(chunks)

    def _read_until_eof(self):
        chunks = []
        while not self._stop_event.is_set():
            if not self._wait_readable():
                return b""

            try:
                chunk = os.read(self._fd, 65536)
            except OSError:
                break

            if not chunk:
                break
            chunks.append(chunk)

        return b"".join(chunks)

    def _wait_readable(self):
        selector = selectors.DefaultSelector()
        try:
            selector.register(self._fd, selectors.EVENT_READ, data="stream")
            selector.register(self._wakeup_r, selectors.EVENT_READ, data="wakeup")

            while not self._stop_event.is_set():
                events = selector.select()
                stream_ready = False
                for key, _ in events:
                    if key.data == "wakeup":
                        return False
                    if key.data == "stream":
                        stream_ready = True
                if stream_ready:
                    return True
            return False
        except (OSError, ValueError):
            return False
        finally:
            selector.close()

    def readable(self):
        return True

    def seekable(self):
        return False

    def close(self):
        try:
            self._stream.close()
        except Exception:
            pass


class _CaptureSession:
    """Holds per-run process, thread, pipe, and wakeup state."""

    def __init__(self, interface, process):
        self.interface = interface
        self.process = process
        self.reader = None
        self.capture_thread = None
        self.stderr_thread = None

        self.stop_event = threading.Event()
        self.done_event = threading.Event()
        self.stop_requested = False

        self._stderr_lock = threading.Lock()
        self._stderr_chunks = []

        self._pipe_lock = threading.Lock()
        try:
            self.wakeup_r, self.wakeup_w = os.pipe()
            os.set_blocking(self.wakeup_r, False)
            os.set_blocking(self.wakeup_w, False)
        except OSError:
            self.wakeup_r = None
            self.wakeup_w = None

    def append_stderr(self, text):
        with self._stderr_lock:
            self._stderr_chunks.append(text)

    def stderr_message(self):
        with self._stderr_lock:
            return "".join(self._stderr_chunks).strip()

    def signal_stop(self):
        self.stop_requested = True
        self.stop_event.set()
        with self._pipe_lock:
            if self.wakeup_w is not None:
                try:
                    os.write(self.wakeup_w, b"x")
                except OSError:
                    pass

    def close_wakeup_pipes(self):
        with self._pipe_lock:
            for attr in ("wakeup_r", "wakeup_w"):
                fd = getattr(self, attr)
                if fd is not None:
                    setattr(self, attr, None)
                    try:
                        os.close(fd)
                    except OSError:
                        pass


class LiveMonitor:
    def __init__(
        self,
        detection_engine=None,
        alert_logger=None,
        terminate_timeout=1.0,
        kill_timeout=1.0,
        thread_join_timeout=1.5,
    ):
        self.detection_engine = detection_engine or DetectionEngine()
        self.alert_logger = alert_logger or AlertLogger()
        self._terminate_timeout = terminate_timeout
        self._kill_timeout = kill_timeout
        self._thread_join_timeout = thread_join_timeout

        self._lock = threading.Lock()
        self._lifecycle_lock = threading.Lock()
        self._alert_lock = threading.Lock()

        self._session = None
        self._state = STATE_STOPPED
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

        with self._alert_lock:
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

    def _read_stderr(self, stream, session):
        try:
            for line in iter(stream.readline, b""):
                session.append_stderr(line.decode(errors="replace"))
        except Exception:
            pass
        finally:
            try:
                stream.close()
            except Exception:
                pass

    def _terminate_process(self, process):
        if process.poll() is not None:
            return

        if os.name == "posix":
            try:
                pgid = os.getpgid(process.pid)
                os.killpg(pgid, signal.SIGTERM)
            except (OSError, ProcessLookupError):
                try:
                    process.terminate()
                except OSError:
                    pass
        else:
            try:
                process.terminate()
            except OSError:
                pass

        try:
            process.wait(timeout=self._terminate_timeout)
            return
        except subprocess.TimeoutExpired:
            pass

        if os.name == "posix":
            try:
                pgid = os.getpgid(process.pid)
                os.killpg(pgid, signal.SIGKILL)
            except (OSError, ProcessLookupError):
                try:
                    process.kill()
                except OSError:
                    pass
        else:
            try:
                process.kill()
            except OSError:
                pass

        try:
            process.wait(timeout=self._kill_timeout)
        except subprocess.TimeoutExpired:
            pass

    def _capture_loop(self, session):
        reader = None
        stream = None
        error_message = None

        try:
            if session.process.stdout is None:
                raise RuntimeError("dumpcap stdout stream is unavailable")

            stream = _StoppableStream(
                session.process.stdout,
                session.stop_event,
                session.wakeup_r,
            )
            reader = PcapReader(stream)

            if session.stop_event.is_set():
                return

            with self._lock:
                if (
                    self._session is not session
                    or session.stop_requested
                    or self._state == STATE_STOPPING
                ):
                    return

                session.reader = reader
                self._state = STATE_RUNNING
                self._running = True

            for packet in reader:
                if session.stop_event.is_set():
                    break

                with self._lock:
                    if (
                        self._session is not session
                        or session.stop_requested
                        or self._state == STATE_STOPPING
                    ):
                        break

                self.process_packet(packet)

        except Exception as exc:
            if not session.stop_event.is_set() and not session.stop_requested:
                error_message = str(exc)

        finally:
            if reader is not None:
                try:
                    reader.close()
                except Exception:
                    pass
            elif stream is not None:
                stream.close()

            if not session.stop_requested and session.process.poll() is None:
                # Allow an exiting dumpcap process a brief moment to record its exit code.
                try:
                    session.process.wait(timeout=0.2)
                except subprocess.TimeoutExpired:
                    self._terminate_process(session.process)

            if (
                session.stderr_thread is not None
                and session.stderr_thread is not threading.current_thread()
                and not session.stop_requested
            ):
                session.stderr_thread.join(timeout=0.5)

            session.close_wakeup_pipes()

            details = session.stderr_message()
            returncode = session.process.returncode

            with self._lock:
                if self._session is session:
                    if session.stop_requested or self._state == STATE_STOPPING:
                        self._running = False
                    else:
                        if error_message or returncode not in (None, 0):
                            if details:
                                self.last_error = details
                            elif error_message:
                                self.last_error = error_message
                            else:
                                self.last_error = (
                                    f"dumpcap exited unexpectedly with code {returncode}"
                                )
                            self._state = STATE_ERROR
                        else:
                            self._state = STATE_STOPPED

                        self._running = False
                        self._session = None
                        self._interface = None

            session.done_event.set()

    def start(self, interface):
        interface = interface.strip()

        if not interface:
            raise ValueError("Network interface cannot be empty")

        if not self._lifecycle_lock.acquire(blocking=False):
            with self._lock:
                current_state = self._state.lower()
            raise MonitorConflictError(f"Monitoring is already {current_state}")

        try:
            with self._lock:
                if (
                    self._state in (STATE_STARTING, STATE_RUNNING, STATE_STOPPING)
                    or self._session is not None
                ):
                    raise MonitorConflictError(
                        f"Monitoring is already {self._state.lower()}"
                    )

                self._state = STATE_STARTING
                self._running = False
                self._interface = interface
                self.last_error = None
                self.started_at = datetime.now(timezone.utc).isoformat()

            dumpcap_path = shutil.which("dumpcap")
            if not dumpcap_path:
                message = "dumpcap was not found on this system"
                with self._lock:
                    self._state = STATE_ERROR
                    self._running = False
                    self._interface = None
                    self.last_error = message
                raise FileNotFoundError(message)

            command = [
                dumpcap_path,
                "-q",
                "-i", interface,
                "-F", "pcap",
                "-w", "-",
            ]

            popen_kwargs = {
                "stdout": subprocess.PIPE,
                "stderr": subprocess.PIPE,
                "bufsize": 0,
            }
            if os.name == "posix":
                popen_kwargs["start_new_session"] = True

            try:
                process = subprocess.Popen(command, **popen_kwargs)
            except OSError as exc:
                with self._lock:
                    self._state = STATE_ERROR
                    self._running = False
                    self._interface = None
                    self.last_error = f"Failed to start dumpcap: {exc}"
                raise

            session = _CaptureSession(interface=interface, process=process)

            stderr_thread = threading.Thread(
                target=self._read_stderr,
                args=(process.stderr, session),
                daemon=True,
                name="nids-dumpcap-stderr",
            )
            capture_thread = threading.Thread(
                target=self._capture_loop,
                args=(session,),
                daemon=True,
                name="nids-dumpcap-capture",
            )
            session.stderr_thread = stderr_thread
            session.capture_thread = capture_thread

            with self._lock:
                self._session = session

            stderr_thread.start()
            capture_thread.start()

            return self.get_status()
        finally:
            self._lifecycle_lock.release()

    def stop(self):
        with self._lifecycle_lock:
            with self._lock:
                session = self._session

                if session is None:
                    self._running = False
                    self._interface = None
                    self._state = STATE_STOPPED
                    return self._build_status()

                self._state = STATE_STOPPING
                self._running = False
                session.signal_stop()

            self._terminate_process(session.process)

            if (
                session.capture_thread is not None
                and session.capture_thread is not threading.current_thread()
            ):
                session.capture_thread.join(timeout=self._thread_join_timeout)

            for stream in (session.process.stdout, session.process.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass

            if (
                session.stderr_thread is not None
                and session.stderr_thread is not threading.current_thread()
            ):
                session.stderr_thread.join(timeout=0.5)

            session.done_event.wait(timeout=0.5)

            thread_still_alive = (
                session.capture_thread is not None
                and session.capture_thread.is_alive()
            )
            if not thread_still_alive:
                session.close_wakeup_pipes()

            with self._lock:
                if self._session is session:
                    self._session = None
                    self._interface = None
                    self._running = False
                    if thread_still_alive:
                        self.last_error = (
                            "Capture thread did not stop within timeout"
                        )
                        self._state = STATE_ERROR
                    else:
                        self._state = STATE_STOPPED

            return self.get_status()

    def _build_status(self):
        return {
            "running": self._running,
            "state": self._state,
            "interface": self._interface,
            "started_at": self.started_at,
            "total_packets": self.total_packets,
            "protocols": dict(self.protocol_counts),
            "live_alerts": self.live_alerts,
            "last_error": self.last_error,
        }

    def get_status(self):
        with self._lock:
            return self._build_status()

    def get_recent_packets(self, limit=50):
        with self._lock:
            return list(self.recent_packets)[:limit]

    def get_packets_snapshot(self, limit=50):
        with self._lock:
            return {
                "total_packets": self.total_packets,
                "packets": list(self.recent_packets)[:limit],
            }
