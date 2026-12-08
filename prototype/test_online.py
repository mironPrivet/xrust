#!/usr/bin/env python3
"""Online-user accounting: the same scenarios against Go Xray and xrust.

Runs on loopback only. Client IPs are named through a trusted X-Forwarded-For
header, which is how the production XHTTP inbounds learn them from nginx.

    XRAY=/path/to/xray XRUST=/path/to/xrust python3 test_online.py [xray|xrust ...]
"""
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid

XRAY = os.environ.get("XRAY", "xray")
XRUST = os.environ.get("XRUST", "target/release/xrust")
USERS = {name: str(uuid.uuid4()) for name in ("alice", "bob", "carol")}


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def tcp_echo():
    server = socket.create_server(("127.0.0.1", 0), backlog=1024)

    def serve(conn):
        with conn:
            try:
                while data := conn.recv(4096):
                    conn.sendall(data)
            except OSError:
                pass

    def accept():
        while True:
            conn, _ = server.accept()
            threading.Thread(target=serve, args=(conn,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    return server.getsockname()[1]


def udp_echo():
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))

    def serve():
        while True:
            data, peer = server.recvfrom(4096)
            server.sendto(data, peer)

    threading.Thread(target=serve, daemon=True).start()
    return server.getsockname()[1]


class Process:
    def __init__(self, binary, config, port, directory, name):
        path = os.path.join(directory, f"{name}.json")
        with open(path, "w") as file:
            json.dump(config, file)
        self.log = os.path.join(directory, f"{name}.log")
        self.process = subprocess.Popen(
            [binary, "run", "-c", path], stdout=open(self.log, "w"), stderr=subprocess.STDOUT
        )
        deadline = time.monotonic() + 10
        while True:
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                return
            except OSError:
                if self.process.poll() is not None or time.monotonic() > deadline:
                    raise SystemExit(f"{name} did not start:\n{open(self.log).read()[-3000:]}")
                time.sleep(0.05)

    def stop(self):
        self.process.kill()
        self.process.wait()


def server_config(port, api_port, conn_idle, ws_port):
    config = {
        "log": {"loglevel": "warning"},
        "stats": {},
        "api": {"tag": "api", "listen": f"127.0.0.1:{api_port}",
                "services": ["StatsService", "HandlerService"]},
        "policy": {"levels": {"0": {"statsUserOnline": True, "statsUserUplink": True,
                                    "statsUserDownlink": True, "connIdle": conn_idle}}},
        "inbounds": [{
            "tag": "in", "listen": "127.0.0.1", "port": port, "protocol": "vless",
            "settings": {"decryption": "none",
                         "clients": [{"id": id, "email": name} for name, id in USERS.items()]},
            "streamSettings": {"network": "xhttp", "xhttpSettings": {"path": "/x"},
                               "sockopt": {"trustedXForwardedFor": ["X-Forwarded-For"]}},
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom",
                       "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"], "port": "1-65535"}]}}],
    }
    # Mux is carried over WebSocket: Xray's own client does not run it over XHTTP.
    config["inbounds"].append(dict(config["inbounds"][0], tag="ws", port=ws_port, streamSettings={
        "network": "ws", "wsSettings": {"path": "/x"},
        "sockopt": {"trustedXForwardedFor": ["X-Forwarded-For"]}}))
    return config


def client_config(socks, server, user, ip, mux):
    xhttp = {"path": "/x", "mode": "packet-up" if ip and ":" in ip else "auto"}
    if ip:
        xhttp["headers"] = {"X-Forwarded-For": ip}
    outbound = {
        "protocol": "vless",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": server,
                                "users": [{"id": USERS[user], "encryption": "none"}]}]},
        "streamSettings": {"network": "xhttp", "xhttpSettings": xhttp},
    }
    if mux:
        outbound["streamSettings"] = {"network": "ws", "wsSettings": {
            "path": "/x", "headers": {"X-Forwarded-For": ip}}}
        outbound["mux"] = {"enabled": True, "concurrency": 8, "xudpConcurrency": 8}
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": socks, "protocol": "socks",
                      "settings": {"udp": True}}],
        "outbounds": [outbound],
    }


def socks_request(port, command, target):
    conn = socket.create_connection(("127.0.0.1", port), 5)
    conn.sendall(b"\x05\x01\x00")
    assert conn.recv(2) == b"\x05\x00"
    conn.sendall(b"\x05" + bytes([command]) + b"\x00\x01" + socket.inet_aton("127.0.0.1")
                 + struct.pack("!H", target))
    reply = conn.recv(10)
    assert reply[:2] == b"\x05\x00", reply
    return conn, struct.unpack("!H", reply[8:10])[0]


def tunnel(port, target):
    conn, _ = socks_request(port, 1, target)
    conn.settimeout(10)
    conn.sendall(b"ping")
    assert conn.recv(4) == b"ping"
    return conn


class Api:
    def __init__(self, port):
        self.server = f"--server=127.0.0.1:{port}"

    def call(self, command, *args):
        done = subprocess.run([XRAY, "api", command, self.server, *args],
                              capture_output=True, text=True, timeout=20)
        if done.returncode:
            return {"error": (done.stderr or done.stdout).strip()}
        return json.loads(done.stdout)

    def count(self, user):
        """None when the core has no online map for the user."""
        reply = self.call("statsonline", f"-email={user}")
        if "error" in reply:
            assert f"user>>>{user}>>>online not found." in reply["error"], reply
            return None
        return int(reply["stat"].get("value", 0))

    def ips(self, user):
        reply = self.call("statsonlineiplist", f"-email={user}")
        return {} if "error" in reply else reply.get("ips", {})

    def online(self):
        return sorted(self.call("statsgetallonlineusers").get("users", []))


def until(check, expected, seconds=8):
    deadline = time.monotonic() + seconds
    while (value := check()) != expected and time.monotonic() < deadline:
        time.sleep(0.1)
    assert value == expected, f"got {value!r}, want {expected!r}"


def run(core):
    echo, echo_udp = tcp_echo(), udp_echo()
    port, api_port, ws_port = free_port(), free_port(), free_port()
    processes = []
    with tempfile.TemporaryDirectory() as directory:
        def client(name, user, ip, mux=False):
            socks = free_port()
            process = Process(XRAY, client_config(socks, ws_port if mux else port, user, ip, mux), socks,
                              directory, name)
            processes.append(process)
            return socks, process

        try:
            conn_idle = 4
            processes.append(Process(XRAY if core == "xray" else XRUST,
                                     server_config(port, api_port, conn_idle, ws_port), port,
                                     directory, "server"))
            api = Api(api_port)
            # Go keeps an empty map for a user it has seen (value 0); xrust drops it,
            # so that Remnawave's "is the user online" (NotFound = no) stays truthful.
            gone = 0 if core == "xray" else None

            assert api.count("alice") is None
            assert api.online() == []

            v4, _ = client("v4", "alice", "198.51.100.7")
            v6, _ = client("v6", "alice", "2001:db8::7")
            bob, bob_process = client("bob", "bob", "203.0.113.9")

            # Many concurrent sessions of one address are one online IP.
            first = [tunnel(v4, echo) for _ in range(100)]
            until(lambda: api.count("alice"), 1)
            second = [tunnel(v6, echo) for _ in range(5)]
            until(lambda: api.count("alice"), 2)
            assert sorted(api.ips("alice")) == ["198.51.100.7", "[2001:db8::7]"], api.ips("alice")
            assert all(abs(int(seen) - time.time()) < 60 for seen in api.ips("alice").values())
            assert api.online() == ["user>>>alice>>>online"], api.online()
            users = api.call("statsonlineiplist", "-all", "-include-traffic")["users"]
            assert [u["email"] for u in users] == ["alice"], users
            assert int(users[0]["traffic"]["uplink"]) > 0, users
            print(f"PASS {core}: two addresses, 105 sessions, list formats")

            # The address leaves as soon as its last session ends (no TTL).
            for conn in first[:-1]:
                conn.close()
            time.sleep(0.5)
            assert api.count("alice") == 2
            first[-1].close()
            until(lambda: sorted(api.ips("alice")), ["[2001:db8::7]"])
            for conn in second:
                conn.close()
            until(lambda: api.count("alice"), gone)
            assert api.online() == []
            # Offline users are absent from the bulk answer, their counters untouched.
            assert api.call("statsonlineiplist", "-all", "-include-traffic").get("users", []) == []
            print(f"PASS {core}: refcounted release on close")

            # A client that dies takes its sessions with it.
            held = [tunnel(bob, echo) for _ in range(10)]
            until(lambda: api.count("bob"), 1)
            bob_process.stop()
            until(lambda: api.count("bob"), gone, conn_idle * 3)
            del held
            print(f"PASS {core}: killed client released")

            # Mux: sub-streams are one address, which stays while the carrier does.
            mux, mux_process = client("mux", "carol", "192.0.2.44", mux=True)
            streams = [tunnel(mux, echo) for _ in range(6)]
            until(lambda: api.count("carol"), 1)
            for conn in streams:
                conn.close()
            time.sleep(1)
            assert api.count("carol") == 1
            mux_process.stop()
            until(lambda: api.count("carol"), gone)
            print(f"PASS {core}: mux carrier and sub-streams")

            # UDP keeps the user online while the association lives.
            control, relay = socks_request(v4, 3, 0)
            datagram = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            datagram.settimeout(5)
            datagram.sendto(b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1")
                            + struct.pack("!H", echo_udp) + b"ping", ("127.0.0.1", relay))
            assert datagram.recv(100).endswith(b"ping")
            until(lambda: api.count("alice"), 1)
            print(f"PASS {core}: UDP session")
            control.close()
            datagram.close()

            # A silent connection is closed after connIdle and stops counting.
            idle, _ = client("idle", "bob", "203.0.113.10")
            silent = tunnel(idle, echo)
            until(lambda: api.count("bob"), 1)
            until(lambda: api.count("bob"), gone, conn_idle * 3)
            silent.close()
            print(f"PASS {core}: idle session expired after connIdle")

            # Loopback sources (no forwarded address) are not listed.
            local, _ = client("local", "carol", None)
            conn = tunnel(local, echo)
            time.sleep(0.5)
            assert api.ips("carol") == {} and "user>>>carol>>>online" not in api.online()
            conn.close()
            print(f"PASS {core}: loopback source excluded")
        except BaseException:
            for name in sorted(os.listdir(directory)):
                if name.endswith(".log"):
                    with open(os.path.join(directory, name)) as log:
                        print(f"--- {name}\n{log.read()[-1500:]}", file=sys.stderr)
            raise
        finally:
            for process in processes:
                process.stop()


if __name__ == "__main__":
    for core in sys.argv[1:] or ["xray", "xrust"]:
        run(core)
