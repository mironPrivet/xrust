"""VLESS header that arrives late: the core against official Xray.

XHTTP: opens the download GET, waits, then sends the header in the first packet-up
POST. TCP: connects, waits, sends the header. Xray sets no deadline on that wait
over XHTTP and 60 s over a socket; the core must not drop either session sooner.

Usage: CORE=/path/to/core XRAY=/path/to/xray python3 -B test_late_header.py
Needs network access to example.com:80. Exits 1 if the core loses a session.
"""
import http.client
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import time
import uuid

USER = uuid.UUID(int=0x1234567890ABCDEF1234567890ABCDEF)
HEADERS = {"Referer": "http://h/p/?x_padding=" + "X" * 200}
DELAYS = (1, 4, 7, 12, 20)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def vless_header():
    return (
        b"\0" + USER.bytes + b"\0\x01" + (80).to_bytes(2, "big") + b"\x02\x0bexample.com"
        + b"HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
    )


def tcp_session(port, delay):
    with socket.create_connection(("127.0.0.1", port), timeout=30) as sock:
        time.sleep(delay)
        try:
            sock.sendall(vless_header())
            received = b""
            while chunk := sock.recv(4096):
                received += chunk
        except OSError:
            return False
        return b"HTTP/1.1" in received


def xhttp_session(port, delay):
    path = f"/p/{uuid.uuid4()}"
    download = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    download.request("GET", path, headers=HEADERS)
    reply = download.getresponse()
    time.sleep(delay)
    upload = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    upload.request("POST", f"{path}/0", body=vless_header(), headers=HEADERS)
    upload.getresponse()
    try:
        return b"HTTP/1.1" in reply.read()
    except (OSError, http.client.HTTPException):
        return False


def run(name, command, directory, network, session):
    port = free_port()
    config = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "in", "listen": "127.0.0.1", "port": port, "protocol": "vless",
            "settings": {"clients": [{"id": str(USER)}], "decryption": "none"},
            "streamSettings": {"network": network, **(
                {"xhttpSettings": {"path": "/p", "mode": "auto"}} if network == "xhttp" else {}
            )},
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
    }
    path = pathlib.Path(directory, f"{name}-{network}.json")
    path.write_text(json.dumps(config))
    process = subprocess.Popen(command + [str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    failed = 0
    try:
        time.sleep(1.5)
        for delay in DELAYS:
            ok = session(port, delay)
            failed += not ok
            print(f"{name:5} {network:5} header after {delay:2}s: {'ok' if ok else 'NO DATA'}", flush=True)
    finally:
        process.terminate()
        process.wait()
    return failed


def main():
    core = [os.environ["CORE"], "-config"]
    xray = [os.environ.get("XRAY", "xray"), "run", "-c"]
    failed = 0
    with tempfile.TemporaryDirectory() as directory:
        for network, session in (("xhttp", xhttp_session), ("tcp", tcp_session)):
            failed += run("core", core, directory, network, session)
            if run("xray", xray, directory, network, session):
                sys.exit("official Xray lost a session: the stand itself is broken")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
