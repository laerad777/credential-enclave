"""Launch-owned native node; pin its public identity before permitting any grant."""

import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = Path(__file__).resolve().parent
FOLDER = (
    Path(os.environ.get("HERMES_HOME", Path.home() / ".hermes")) / "credential-broker"
)


def main():
    child = subprocess.Popen(
        [str(ROOT / "bin" / "credential-enclave"), "--platform", "local"],
        stdout=subprocess.DEVNULL,
    )

    def stop(*_):
        if child.poll() is None:
            child.terminate()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        FOLDER.mkdir(mode=0o700, exist_ok=True)
        last_reason = "node_not_ready"
        for _ in range(200):
            if child.poll() is not None:
                raise RuntimeError("node_start_failed")
            try:
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                with opener.open("http://127.0.0.1:8080/v1/health", timeout=0.5) as r:
                    health = json.load(r)
                owned = subprocess.run(
                    [
                        "/usr/sbin/lsof",
                        "-a",
                        "-p",
                        str(child.pid),
                        "-nP",
                        "-iTCP:8080",
                        "-sTCP:LISTEN",
                        "-Fn",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if "n127.0.0.1:8080" not in owned.stdout.splitlines():
                    last_reason = "node_listener_not_owned"
                    time.sleep(0.1)
                    continue
                if (
                    health.get("platform") != "local"
                    or health.get("custody") != "operator"
                    or not isinstance(health.get("node"), str)
                ):
                    raise RuntimeError("node_identity_invalid")
                fd, path = tempfile.mkstemp(prefix=".node-", dir=FOLDER)
                with os.fdopen(fd, "w") as f:
                    json.dump({"node": health["node"], "pid": child.pid}, f)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(path, FOLDER / "node.json")
                break
            except (OSError, ValueError, subprocess.TimeoutExpired):
                time.sleep(0.1)
        else:
            raise RuntimeError(last_reason)
        return child.wait()
    finally:
        stop()
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        ts = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        print(
            f"{ts} credential supervisor failed: {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        sys.exit(1)
