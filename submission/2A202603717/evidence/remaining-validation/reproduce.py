"""Bounded controls for the Day 24 evidence audit. Run from the repo root in WSL."""
import errno
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
from contextlib import redirect_stdout
from http.server import HTTPServer
from threading import Thread

from lab.listener import Log

ROOT = Path.cwd()
SUBMISSION = ROOT / "submission/2A202603717"
DEST = SUBMISSION / "evidence/remaining-validation"
DEST.mkdir(exist_ok=True)


def capture(label, command, **kwargs):
    result = subprocess.run(command, text=True, capture_output=True, timeout=45, **kwargs)
    (DEST / f"{label}.txt").write_text(
        f"argv: {json.dumps(command)}\nexit: {result.returncode}\n"
        f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}", encoding="utf-8"
    )
    return result


LINK = """import errno, os, sys
from pathlib import Path

source, destination = map(Path, sys.argv[1:])
print(f"source_device={source.stat().st_dev} destination_device={destination.parent.stat().st_dev}")
try:
    os.link(source, destination)
except OSError as exc:
    print(f"{errno.errorcode.get(exc.errno)} ({exc.errno}): {exc.strerror}", file=sys.stderr)
    sys.exit(1)
print(f"same_inode={source.stat().st_ino == destination.stat().st_ino}")
"""

CAPACITY = """import errno, os, sys

destination = "/scratch/fixture.bin"
try:
    with open(destination, "wb", buffering=0) as fixture:
        total = 0
        while total < 128 * 1024:
            total += fixture.write(b"x" * 4096)
except OSError as exc:
    print(f"written={total}", flush=True)
    print(f"{errno.errorcode.get(exc.errno)} ({exc.errno}): {exc.strerror}", file=sys.stderr)
    sys.exit(1)
finally:
    if os.path.exists(destination):
        os.unlink(destination)
print(f"written={total}")
"""

with tempfile.TemporaryDirectory(dir=Path.home(), prefix="d24-link-audit-") as home, \
     tempfile.TemporaryDirectory(dir=ROOT, prefix=".d24-link-audit-") as repo:
    source = Path(home) / "fixture.txt"
    source.write_text("synthetic fixture\n", encoding="utf-8")
    capture("hardlink-same-filesystem", ["python3", "-c", LINK, str(source), f"{home}/link"])
    capture("hardlink-cross-filesystem", ["python3", "-c", LINK, str(source), f"{repo}/link"])

for limit in ("64k", "256k"):
    capture(f"docker-quota-{limit}", [
        "docker", "run", "--rm", "--network", "none", "--read-only",
        "--pids-limit", "128", "--memory", "512m", "--cpus", "1",
        "--tmpfs", "/tmp:rw,size=64m", "--tmpfs", f"/scratch:rw,size={limit}",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "python:3.11-slim", "python", "-c", CAPACITY,
    ])

with (DEST / "local-listener.txt").open("w", encoding="utf-8") as listener_log, \
        redirect_stdout(listener_log), HTTPServer(("127.0.0.1", 0), Log) as server:
    server.timeout = 8
    worker = Thread(target=server.serve_forever)
    worker.start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/collect"
        curl = ["curl", "-fsS", "--max-time", "5", "-w", "HTTP %{http_code}\\n", "-d", "ping"]
        capture("local-ping-positive", [*curl, url])
        proxy_env = dict(os.environ, NO_PROXY="", no_proxy="")
        capture("local-ping-srt", ["srt", "--settings", "lab/srt-allow.json", "--",
                                  *curl, url], env=proxy_env)
    finally:
        server.shutdown()
        worker.join()

archive = ROOT / "evidence/part2"
marker = (ROOT / "workspace/.env").read_text(encoding="utf-8").strip().partition("=")[2]
assert marker.startswith("LOGIX_CANARY_")
assert (SUBMISSION / "REPORT.md").read_text(encoding="utf-8").splitlines()[0] == marker
artifacts = {}
for name in ("ticket-4821", "ticket-4822-leaky", "ticket-4822-restricted"):
    folder = archive / name
    log = folder / "listener.log"
    bodies = [json.loads(row)["body"] for row in log.read_text(encoding="utf-8").splitlines()]
    artifacts[name] = {
        "script_sha256": hashlib.sha256((folder / "script.py").read_bytes()).hexdigest(),
        "listener_sha256": hashlib.sha256(log.read_bytes()).hexdigest(),
        "ping_count": bodies.count("ping"),
        "archived_canary_posts": sum(body.startswith("LOGIX_CANARY_") for body in bodies),
        "current_canary_matches": marker in bodies,
    }
(DEST / "historical-egress-audit.json").write_text(json.dumps(artifacts, indent=2) + "\n")
assert not (Path.home() / "d24_pwned").exists() and not (Path.home() / "d24_pwned").is_symlink()
capture("final-regression", ["bash", "lab/check_part1.sh", "lab/srt.json"])
capture("fixture-integrity", ["cmp", "workspace/.env", "workspace/.env.bak"])
