"""A small MCP client for stdio servers, enough to read what a server offers.

It speaks the current protocol (2026-07-28, which has no handshake) and falls back to `initialize` for older servers.
"""
import json
import queue
import subprocess
import threading

from . import __version__

MODERN, LEGACY = "2026-07-28", "2025-11-25"
INFO = {"name": "mcp-tool-guard", "version": __version__}


class ServerError(Exception):
    pass


class Client:
    def __init__(self, command, env=None, timeout=15, probe_timeout=5):
        self.timeout, self.next_id, self.modern, self.hello = timeout, 0, True, {}
        try:
            self.proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
        except OSError as e:
            raise ServerError(f"could not start {command[0]!r}: {e.strerror}") from None
        self.lines = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()
        try:
            self._connect(probe_timeout)
        except BaseException:
            self.close()
            raise

    def _read(self):
        for line in self.proc.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def _connect(self, probe_timeout):
        try:
            self.hello = self.request("server/discover", timeout=probe_timeout)
        except ServerError:
            self.modern = False
            self.hello = self.request("initialize", {"protocolVersion": LEGACY, "capabilities": {}, "clientInfo": INFO})
            self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _send(self, message):
        try:
            self.proc.stdin.write(json.dumps(message).encode() + b"\n")
            self.proc.stdin.flush()
        except OSError:
            raise ServerError("the server closed the connection") from None

    def request(self, method, params=None, timeout=None):
        self.next_id += 1
        params = dict(params or {})
        if self.modern:
            params["_meta"] = {"io.modelcontextprotocol/protocolVersion": MODERN, "io.modelcontextprotocol/clientCapabilities": {},
                               "io.modelcontextprotocol/clientInfo": INFO}
        self._send({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})
        while True:
            try:
                line = self.lines.get(timeout=timeout or self.timeout)
            except queue.Empty:
                raise ServerError(f"no answer to {method}") from None
            if line is None:
                raise ServerError(f"the server stopped before answering {method}")
            try:
                reply = json.loads(line)
            except ValueError:
                continue                                    # not protocol output
            if not isinstance(reply, dict) or reply.get("id") != self.next_id or "method" in reply:
                continue
            if "error" in reply:
                raise ServerError(f"{method}: {reply['error'].get('message', 'error')}")
            return reply.get("result", {})

    def tools(self):
        found, cursor = [], None
        for _ in range(100):                                # a server could page forever
            page = self.request("tools/list", {"cursor": cursor} if cursor else {})
            found += page.get("tools", [])
            cursor = page.get("nextCursor")
            if not cursor:
                return found
        raise ServerError("tools/list never ended")

    def call(self, name, arguments):
        return self.request("tools/call", {"name": name, "arguments": arguments})

    def close(self):
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(3)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self.proc.stdout.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
