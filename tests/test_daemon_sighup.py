"""
Issue #26: logrotate's SIGHUP ended the daemon (Python's default action) and systemd,
counting that as a clean exit, did not restart it. The daemon must keep running on
SIGHUP and keep logging to the same file after logrotate's copytruncate.
"""
import os
import shutil
import signal
import subprocess
import sys
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DAEMON = os.path.join(ROOT, "cryptdaemon", "daemon.py")


def _wait_for(cond, timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


def _read(path):
    with open(path, "rb") as f:
        return f.read()


@pytest.fixture
def running_daemon(tmp_path):
    sock = tmp_path / "run" / "cryptdaemon.sock"
    log = tmp_path / "cryptdaemon.log"
    env = dict(os.environ, CRYPTDAEMON_SOCKET=str(sock), CRYPTDAEMON_LOG=str(log),
               DAEMON_AUTH_KEY="ab" * 32)
    env.pop("CRYPTDAEMON_SOCKET_GID", None)
    proc = subprocess.Popen([sys.executable, DAEMON], env=env, cwd=os.path.dirname(DAEMON),
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        assert _wait_for(sock.exists), "daemon did not create its socket"
        yield proc, log, sock
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=10)


def test_sighup_does_not_stop_the_daemon(running_daemon):
    proc, log, sock = running_daemon
    proc.send_signal(signal.SIGHUP)
    assert _wait_for(lambda: b"SIGHUP received" in _read(log))
    time.sleep(0.3)
    assert proc.poll() is None, "daemon exited on SIGHUP"
    assert sock.exists()


def test_daemon_keeps_logging_after_copytruncate(running_daemon, tmp_path):
    proc, log, _ = running_daemon
    # What logrotate's copytruncate does: copy the file away, truncate it in place
    rotated = tmp_path / "cryptdaemon.log.1"
    shutil.copyfile(log, rotated)
    with open(log, "r+b") as f:
        f.truncate(0)
    assert b"listening on" in _read(rotated)

    proc.send_signal(signal.SIGHUP)       # any later line, here the SIGHUP one
    assert _wait_for(lambda: b"SIGHUP received" in _read(log))
    data = _read(log)
    # Append mode: the next line starts at the new end, not at the old offset (no hole of NULs)
    assert not data.startswith(b"\0"), "log written at the old offset after truncate"
    assert proc.poll() is None


def test_sigterm_still_stops_the_daemon_and_removes_the_socket(running_daemon):
    proc, _, sock = running_daemon
    proc.send_signal(signal.SIGTERM)
    assert proc.wait(timeout=10) == 0
    assert not sock.exists()
