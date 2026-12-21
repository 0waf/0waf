import json
import os
import signal
import socket
import sys

path = sys.argv[1]
try:
    os.unlink(path)
except FileNotFoundError:
    pass
server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
server.bind(path)
os.chmod(path, 0o660)
server.listen(16)
running = True


def stop(*_args):
    global running
    running = False
    try:
        server.close()
    except OSError:
        pass


signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)
while running:
    try:
        conn, _ = server.accept()
    except OSError:
        break
    with conn:
        data = b""
        while b"\n" not in data:
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
        if not data.strip():
            continue
        req = json.loads(data.split(b"\n", 1)[0])
        config_sha = req.get("config_sha256", "")
        pack_id = req.get("pack_id", "")
        resp = {
            "status": "active",
            "desired_config_sha256": config_sha,
            "desired_pack_id": pack_id,
            "observed_config_sha256": config_sha,
            "observed_pack_id": pack_id,
            "apply_id": req.get("apply_id", ""),
            "generation": req.get("generation", 0),
        }
        conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
sys.exit(0)
