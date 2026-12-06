import asyncio
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest
from scapy.all import IP, TCP, wrpcap

from src.nids import api
from src.nids.detector import DetectionEngine
from src.nids.live_monitor import (
    STATE_ERROR,
    STATE_RUNNING,
    STATE_STARTING,
    STATE_STOPPED,
    LiveMonitor,
    MonitorConflictError,
)
from src.nids.logger import AlertLogger


_REAL_POPEN = subprocess.Popen


def _build_pcap_bytes(packets):
    with tempfile.NamedTemporaryFile(suffix=".pcap") as tmp:
        wrpcap(tmp.name, packets)
        tmp.seek(0)
        return tmp.read()


def _wait_until(predicate, timeout=3.0, interval=0.02):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def _asgi_request(app, method, path, json_body=None):
    async def _call():
        body = b""
        headers = []
        if json_body is not None:
            body = json.dumps(json_body).encode("utf-8")
            headers = [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ]

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method.upper(),
            "scheme": "http",
            "path": path.split("?")[0],
            "raw_path": path.split("?")[0].encode("ascii"),
            "query_string": (
                path.split("?", 1)[1].encode("ascii") if "?" in path else b""
            ),
            "headers": headers,
            "client": ("127.0.0.1", 12345),
            "server": ("127.0.0.1", 8000),
        }

        sent = False
        done_event = asyncio.Event()
        response_status = None
        response_headers = {}
        response_body = bytearray()

        async def receive():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            await done_event.wait()
            return {"type": "http.disconnect"}

        async def send(message):
            nonlocal response_status, response_headers
            if message["type"] == "http.response.start":
                response_status = message["status"]
                response_headers = {
                    k.decode("latin1").lower(): v.decode("latin1")
                    for k, v in message.get("headers", [])
                }
            elif message["type"] == "http.response.body":
                response_body.extend(message.get("body", b""))
                if not message.get("more_body", False):
                    done_event.set()

        await app(scope, receive, send)
        return response_status, response_headers, bytes(response_body)

    return asyncio.run(_call())


def _spawn_python_script(script_code):
    return _REAL_POPEN(
        [sys.executable, "-u", "-c", script_code],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
        start_new_session=True,
    )


def test_start_returns_promptly_before_pcap_header(monkeypatch, tmp_path):
    pcap_bytes = _build_pcap_bytes([
        IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1111, dport=80, flags="S")
    ])
    header_file = tmp_path / "gate"
    script = f"""
import sys, time
from pathlib import Path
gate = Path({str(header_file)!r})
while not gate.exists():
    time.sleep(0.02)
sys.stdout.buffer.write({pcap_bytes[:24]!r})
sys.stdout.buffer.flush()
time.sleep(5)
"""
    proc_holder = []

    def fake_popen(cmd, **kwargs):
        proc = _spawn_python_script(script)
        proc_holder.append(proc)
        return proc

    monkeypatch.setattr("src.nids.live_monitor.shutil.which", lambda _: "/usr/bin/dumpcap")
    monkeypatch.setattr("src.nids.live_monitor.subprocess.Popen", fake_popen)

    monitor = LiveMonitor(
        alert_logger=AlertLogger(log_dir=tmp_path),
        terminate_timeout=0.3,
        kill_timeout=0.3,
        thread_join_timeout=0.5,
    )

    t0 = time.monotonic()
    status = monitor.start("lo")
    elapsed = time.monotonic() - t0

    try:
        assert elapsed < 0.5
        assert status["state"] == STATE_STARTING
        assert status["running"] is False
        assert status["interface"] == "lo"

        # Status check must remain immediate while STARTING
        t1 = time.monotonic()
        mid_status = monitor.get_status()
        assert time.monotonic() - t1 < 0.2
        assert mid_status["state"] == STATE_STARTING

        # Release PCAP header -> should transition to RUNNING
        header_file.write_text("go")
        assert _wait_until(lambda: monitor.get_status()["state"] == STATE_RUNNING)
        assert monitor.get_status()["running"] is True
    finally:
        stop_status = monitor.stop()
        assert stop_status["state"] == STATE_STOPPED
        assert stop_status["running"] is False
        assert proc_holder and proc_holder[0].poll() is not None


def test_stop_completes_within_bounded_time_when_process_ignores_sigterm(monkeypatch, tmp_path):
    script = """
import signal, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
time.sleep(30)
"""
    proc_holder = []

    def fake_popen(cmd, **kwargs):
        proc = _spawn_python_script(script)
        proc_holder.append(proc)
        return proc

    monkeypatch.setattr("src.nids.live_monitor.shutil.which", lambda _: "/usr/bin/dumpcap")
    monkeypatch.setattr("src.nids.live_monitor.subprocess.Popen", fake_popen)

    monitor = LiveMonitor(
        alert_logger=AlertLogger(log_dir=tmp_path),
        terminate_timeout=0.2,
        kill_timeout=0.3,
        thread_join_timeout=0.5,
    )

    monitor.start("lo")
    assert monitor.get_status()["state"] == STATE_STARTING

    t0 = time.monotonic()
    status = monitor.stop()
    elapsed = time.monotonic() - t0

    assert elapsed < 1.5
    assert status["state"] == STATE_STOPPED
    assert status["running"] is False
    assert status["interface"] is None
    assert proc_holder[0].poll() is not None


def test_repeated_start_stop_and_concurrent_stop(monkeypatch, tmp_path):
    pcap_bytes = _build_pcap_bytes([
        IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1111, dport=80, flags="S")
    ])
    script = f"""
import sys, time
sys.stdout.buffer.write({pcap_bytes[:24]!r})
sys.stdout.buffer.flush()
time.sleep(10)
"""

    monkeypatch.setattr("src.nids.live_monitor.shutil.which", lambda _: "/usr/bin/dumpcap")
    monkeypatch.setattr(
        "src.nids.live_monitor.subprocess.Popen",
        lambda cmd, **kw: _spawn_python_script(script),
    )

    monitor = LiveMonitor(
        alert_logger=AlertLogger(log_dir=tmp_path),
        terminate_timeout=0.3,
        kill_timeout=0.3,
        thread_join_timeout=0.5,
    )

    with pytest.raises(ValueError):
        monitor.start("   ")

    # Idempotent stop when already stopped
    assert monitor.stop()["state"] == STATE_STOPPED

    monitor.start("lo")
    assert _wait_until(lambda: monitor.get_status()["state"] == STATE_RUNNING)

    with pytest.raises(MonitorConflictError):
        monitor.start("lo")

    # Concurrent stops should both return STOPPED cleanly
    results = []
    t1 = threading.Thread(target=lambda: results.append(monitor.stop()))
    t2 = threading.Thread(target=lambda: results.append(monitor.stop()))
    t1.start()
    t2.start()
    t1.join(timeout=3)
    t2.join(timeout=3)

    assert len(results) == 2
    assert all(r["state"] == STATE_STOPPED for r in results)

    # Restart after stop must work
    restart_status = monitor.start("lo")
    assert restart_status["state"] in (STATE_STARTING, STATE_RUNNING)
    assert monitor.stop()["state"] == STATE_STOPPED


def test_missing_dumpcap_and_popen_failure_set_error_state(monkeypatch, tmp_path):
    monitor = LiveMonitor(alert_logger=AlertLogger(log_dir=tmp_path))

    monkeypatch.setattr("src.nids.live_monitor.shutil.which", lambda _: None)
    with pytest.raises(FileNotFoundError):
        monitor.start("lo")

    status = monitor.get_status()
    assert status["state"] == STATE_ERROR
    assert status["running"] is False
    assert "dumpcap" in status["last_error"].lower()

    # Stop resets ERROR -> STOPPED
    assert monitor.stop()["state"] == STATE_STOPPED

    monkeypatch.setattr("src.nids.live_monitor.shutil.which", lambda _: "/usr/bin/dumpcap")

    def raise_perm(*args, **kwargs):
        raise PermissionError("Permission denied")

    monkeypatch.setattr("src.nids.live_monitor.subprocess.Popen", raise_perm)
    with pytest.raises(PermissionError):
        monitor.start("eth0")

    status = monitor.get_status()
    assert status["state"] == STATE_ERROR
    assert "Permission denied" in status["last_error"]


def test_dumpcap_permission_error_exit_transitions_to_error(monkeypatch, tmp_path):
    script = """
import sys
sys.stderr.write("dumpcap: You don't have permission to capture on that device (eth0)\\n")
sys.stderr.flush()
sys.exit(1)
"""
    monkeypatch.setattr("src.nids.live_monitor.shutil.which", lambda _: "/usr/bin/dumpcap")
    monkeypatch.setattr(
        "src.nids.live_monitor.subprocess.Popen",
        lambda cmd, **kw: _spawn_python_script(script),
    )

    monitor = LiveMonitor(alert_logger=AlertLogger(log_dir=tmp_path))
    monitor.start("eth0")

    assert _wait_until(lambda: monitor.get_status()["state"] == STATE_ERROR)
    status = monitor.get_status()
    assert status["running"] is False
    assert status["interface"] is None
    assert "permission" in status["last_error"].lower()


def test_dumpcap_mid_capture_crash_transitions_to_error(monkeypatch, tmp_path):
    pcap_bytes = _build_pcap_bytes([
        IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1111, dport=80, flags="S")
    ])
    script = f"""
import sys, time
sys.stdout.buffer.write({pcap_bytes[:24]!r})
sys.stdout.buffer.flush()
time.sleep(0.1)
sys.stderr.write("dumpcap: interface went down\\n")
sys.stderr.flush()
sys.exit(2)
"""
    monkeypatch.setattr("src.nids.live_monitor.shutil.which", lambda _: "/usr/bin/dumpcap")
    monkeypatch.setattr(
        "src.nids.live_monitor.subprocess.Popen",
        lambda cmd, **kw: _spawn_python_script(script),
    )

    monitor = LiveMonitor(alert_logger=AlertLogger(log_dir=tmp_path))
    monitor.start("eth0")

    assert _wait_until(lambda: monitor.get_status()["state"] == STATE_ERROR)
    status = monitor.get_status()
    assert status["running"] is False
    assert "interface went down" in status["last_error"]


def test_live_monitor_processes_packets_and_logs_alerts(monkeypatch, tmp_path):
    packets = [
        IP(src="192.168.1.50", dst="192.168.1.10") / TCP(sport=44444, dport=port, flags="S")
        for port in (21, 22, 23)
    ]
    pcap_bytes = _build_pcap_bytes(packets)

    script = f"""
import sys, time
sys.stdout.buffer.write({pcap_bytes!r})
sys.stdout.buffer.flush()
time.sleep(0.2)
"""
    monkeypatch.setattr("src.nids.live_monitor.shutil.which", lambda _: "/usr/bin/dumpcap")
    monkeypatch.setattr(
        "src.nids.live_monitor.subprocess.Popen",
        lambda cmd, **kw: _spawn_python_script(script),
    )

    monitor = LiveMonitor(
        detection_engine=DetectionEngine(port_scan_threshold=3),
        alert_logger=AlertLogger(log_dir=tmp_path),
    )
    monitor.start("lo")

    assert _wait_until(lambda: monitor.get_status()["total_packets"] == 3)
    snapshot = monitor.get_packets_snapshot(limit=10)
    assert snapshot["total_packets"] == 3
    assert len(snapshot["packets"]) == 3

    status = monitor.get_status()
    assert status["protocols"]["TCP"] == 3
    assert status["live_alerts"] >= 1

    alerts_file = tmp_path / "alerts.json"
    assert alerts_file.exists()
    records = json.loads(alerts_file.read_text(encoding="utf-8"))
    assert any(r["type"] == "PORT_SCAN" for r in records)

    assert monitor.stop()["state"] == STATE_STOPPED


def test_api_monitor_endpoints_and_dashboard_states(monkeypatch, tmp_path):
    pcap_bytes = _build_pcap_bytes([
        IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1111, dport=80, flags="S")
    ])
    script = f"""
import sys, time
sys.stdout.buffer.write({pcap_bytes!r})
sys.stdout.buffer.flush()
time.sleep(5)
"""

    test_monitor = LiveMonitor(
        alert_logger=AlertLogger(log_dir=tmp_path),
        terminate_timeout=0.3,
        kill_timeout=0.3,
        thread_join_timeout=0.5,
    )
    monkeypatch.setattr(api, "monitor", test_monitor)
    monkeypatch.setattr(api, "get_if_list", lambda: ["lo", "eth0"])
    monkeypatch.setattr("src.nids.live_monitor.shutil.which", lambda _: "/usr/bin/dumpcap")
    monkeypatch.setattr(
        "src.nids.live_monitor.subprocess.Popen",
        lambda cmd, **kw: _spawn_python_script(script),
    )

    try:
        code, _, raw = _asgi_request(api.app, "GET", "/api/monitor/status")
        assert code == 200
        assert json.loads(raw)["state"] == STATE_STOPPED

        code, _, raw = _asgi_request(api.app, "POST", "/api/monitor/start", {"interface": "bad0"})
        assert code == 400

        code, _, raw = _asgi_request(api.app, "POST", "/api/monitor/start", {"interface": "lo"})
        assert code == 200
        assert json.loads(raw)["state"] in (STATE_STARTING, STATE_RUNNING)

        # Second start must return 409 Conflict
        code, _, _ = _asgi_request(api.app, "POST", "/api/monitor/start", {"interface": "lo"})
        assert code == 409

        assert _wait_until(lambda: test_monitor.get_status()["total_packets"] == 1)
        code, _, raw = _asgi_request(api.app, "GET", "/api/monitor/packets?limit=10")
        assert code == 200
        pkt_payload = json.loads(raw)
        assert pkt_payload["total_packets"] == 1
        assert len(pkt_payload["packets"]) == 1

        code, _, raw = _asgi_request(api.app, "POST", "/api/monitor/stop")
        assert code == 200
        assert json.loads(raw)["state"] == STATE_STOPPED

        # Missing dumpcap returns 500 and sets ERROR
        monkeypatch.setattr("src.nids.live_monitor.shutil.which", lambda _: None)
        code, _, _ = _asgi_request(api.app, "POST", "/api/monitor/start", {"interface": "lo"})
        assert code == 500
        code, _, raw = _asgi_request(api.app, "GET", "/api/monitor/status")
        assert json.loads(raw)["state"] == STATE_ERROR

        # Dashboard HTML contains all required lifecycle states
        code, _, html_raw = _asgi_request(api.app, "GET", "/")
        assert code == 200
        html = html_raw.decode("utf-8")
        for state_name in ("STARTING", "RUNNING", "STOPPING", "STOPPED", "ERROR"):
            assert state_name in html
    finally:
        test_monitor.stop()
