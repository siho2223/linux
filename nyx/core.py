"""Core: agent socket server + Roblox/Sober process discovery."""
from __future__ import annotations

import json
import os
import re
import socket
import threading

SOCK_DIR = os.path.expanduser("~/.var/app/org.vinegarhq.Sober/nyx")
SOCK_PATH = os.environ.get("NYX_UI_SOCK") or os.path.join(SOCK_DIR, "nyx-exec.sock")


# --------------------------------------------------------------------------
# process discovery
# --------------------------------------------------------------------------
def _read(path: str, limit: int = 1 << 20) -> bytes:
    try:
        with open(path, "rb") as f:
            return f.read(limit)
    except OSError:
        return b""


def scan_procs() -> list[dict]:
    """Return every Roblox process started by Sober, newest info first."""
    out = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        raw = _read(f"/proc/{pid}/cmdline", 64 << 10)
        if b"roblox-player" not in raw:
            continue
        argv = [a.decode("utf-8", "replace") for a in raw.split(b"\0") if a]
        cmd = " ".join(argv)
        if "launchmode" not in cmd:
            continue

        status = _read(f"/proc/{pid}/status", 8192).decode("utf-8", "replace")
        fields = {}
        for line in status.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                fields[k.strip()] = v.strip()

        m = re.search(r"placeId(?::|%3D)(\d+)", cmd)
        place_id = m.group(1) if m else ""

        out.append(
            {
                "pid": pid,
                "place_id": place_id,
                "in_place": bool(place_id),
                "tracer": fields.get("TracerPid", "0"),
                "dumpable": fields.get("TracerPid", "0") == "0",
                "seccomp": fields.get("Seccomp", "?"),
                "rss_mb": int(fields.get("VmRSS", "0 kB").split()[0]) // 1024
                if fields.get("VmRSS")
                else 0,
                "cmd": cmd,
            }
        )
    out.sort(key=lambda p: (p["in_place"], p["rss_mb"]), reverse=True)
    return out


# --------------------------------------------------------------------------
# agent server
# --------------------------------------------------------------------------
class Agent:
    def __init__(self, conn: socket.socket, addr, on_event):
        self.conn = conn
        self.addr = addr
        self.on_event = on_event
        self.hello: dict = {}
        self.alive = True
        self.lock = threading.Lock()
        threading.Thread(target=self._read_loop, daemon=True).start()

    def _read_loop(self):
        buf = b""
        try:
            while self.alive:
                chunk = self.conn.recv(65536)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if not line.strip():
                        continue
                    try:
                        msg = json.loads(line)
                    except ValueError:
                        self.on_event(self, {"type": "log", "msg": line.decode("utf-8", "replace")})
                        continue
                    if msg.get("type") == "hello":
                        self.hello = msg
                        for other in list(getattr(self, "peers", [])):
                            if other is not self and other.hello.get("pid") == msg.get("pid"):
                                other.close()
                    self.on_event(self, msg)
        except OSError:
            pass
        finally:
            self.alive = False
            self.on_event(self, {"type": "closed"})

    def send(self, obj: dict) -> bool:
        if not self.alive:
            return False
        data = (json.dumps(obj, separators=(",", ":")) + "\n").encode()
        with self.lock:
            try:
                self.conn.sendall(data)
                return True
            except OSError:
                self.alive = False
                return False

    def exec(self, code: str) -> bool:
        return self.send({"type": "exec", "code": code})

    def close(self):
        self.alive = False
        try:
            self.conn.close()
        except OSError:
            pass


class Server:
    """Listens on SOCK_PATH. Agents (preloaded into Roblox) dial in."""

    def __init__(self, on_event):
        self.on_event = on_event
        self.agents: list[Agent] = []
        self.sock: socket.socket | None = None
        self.running = False

    def start(self) -> tuple[bool, str]:
        os.makedirs(os.path.dirname(SOCK_PATH), exist_ok=True)
        try:
            if os.path.exists(SOCK_PATH):
                os.unlink(SOCK_PATH)
        except OSError:
            pass
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.bind(SOCK_PATH)
            os.chmod(SOCK_PATH, 0o600)
            s.listen(8)
        except OSError as e:
            return False, f"cannot bind {SOCK_PATH}: {e}"
        self.sock = s
        self.running = True
        threading.Thread(target=self._accept_loop, daemon=True).start()
        return True, SOCK_PATH

    def _accept_loop(self):
        while self.running and self.sock:
            try:
                conn, addr = self.sock.accept()
            except OSError:
                break
            agent = Agent(conn, addr, self.on_event)
            agent.peers = self.agents
            self.agents.append(agent)
            self.on_event(agent, {"type": "connected"})

    def best_agent(self) -> Agent | None:
        live = [a for a in self.agents if a.alive and a.hello]
        if not live:
            return None
        live.sort(key=lambda a: a.hello.get("in_place", False), reverse=True)
        return live[0]

    def stop(self):
        self.running = False
        for a in self.agents:
            a.close()
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
        try:
            os.unlink(SOCK_PATH)
        except OSError:
            pass
