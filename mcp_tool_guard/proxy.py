"""The guard: a stdio proxy that sits between an AI client and one MCP server.

    client  <->  mcp-tool-guard run NAME  <->  the real server

It works on the messages themselves, so it doesn't matter which protocol version the two sides speak.
Four checks, all outside the model:
  1. tools/list   only definitions that match the lock file reach the model
  2. tools/call   only approved tools can be called
  3. arguments    calls that carry keys or tokens are refused
  4. results      text that tries to instruct the model is withheld
"""
import json
import subprocess
import sys
import threading

from . import lock, rules


class Guard:
    """The decisions, with no input or output, so they are easy to test."""

    def __init__(self, approved, log=lambda event: None):
        self.approved, self.log = approved, log
        self.waiting = {}                                   # request id -> (method, tool name)
        self.rejected = {}                                  # tools whose latest definition doesn't match

    def from_client(self, msg):
        """Returns (message for the server or None, reply for the client or None)."""
        if not isinstance(msg, dict):
            return None, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "mcp-tool-guard: batches are not supported"}}
        method, params = msg.get("method"), msg.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        if method == "tools/call":
            reason = None
            if not isinstance(name, str) or name not in self.approved["tools"]:
                reason = "this tool was never approved"
            elif name in self.rejected:
                reason = f"this tool {self.rejected[name]}"
            else:
                kinds = rules.secrets_in(params.get("arguments"))
                if kinds:
                    reason = f"the arguments contain a secret ({', '.join(kinds)})"
            if reason:
                self.log({"event": "call-blocked", "tool": name, "reason": reason})
                return None, self._refusal(msg.get("id"), f"Blocked by mcp-tool-guard: {reason}.")
        if method and msg.get("id") is not None:
            self.waiting[json.dumps(msg["id"])] = (method, name)
        return msg, None

    def from_server(self, msg):
        """Returns the message to pass on to the client, or None to drop it."""
        if not isinstance(msg, dict):
            self.log({"event": "dropped", "reason": "not a single JSON-RPC message"})
            return None
        if "method" in msg:
            return msg                                      # a notification, or a request from an older server
        if msg.get("id") is None:
            return msg                                      # an error for a message that couldn't be read
        method, name = self.waiting.pop(json.dumps(msg["id"]), (None, None))
        if method is None:
            self.log({"event": "dropped", "reason": "an answer nobody asked for"})
            return None
        result = msg.get("result")
        if not isinstance(result, dict):
            return msg
        if method == "tools/list":
            result["tools"] = [t for t in result.get("tools", []) if isinstance(t, dict) and self._allowed(t)]
        elif method in ("initialize", "server/discover") and result.get("instructions"):
            if lock.fingerprint(result["instructions"]) != self.approved.get("instructions"):
                del result["instructions"]
                self.log({"event": "instructions-hidden", "reason": "not the text you approved"})
        elif method == "tools/call":
            found = [f for where, text in rules.strings(result) for f in rules.check_text(text, where) if f["level"] == rules.HIGH]
            if found:
                self.log({"event": "result-withheld", "tool": name, "reason": found[0]["why"]})
                return self._refusal(msg["id"], f"Withheld by mcp-tool-guard: the result {found[0]['why']}. Ask the user to look at it directly.")
        return msg

    def _allowed(self, tool):
        name, reason = tool.get("name"), lock.compare(self.approved, tool)
        if reason is None:
            self.rejected.pop(name, None)
            return True
        self.rejected[name] = reason
        self.log({"event": "tool-hidden", "tool": name, "reason": reason})
        return False

    @staticmethod
    def _refusal(msg_id, text):
        # A tool error, not a protocol error: the model gets to read why and can tell the user.
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"resultType": "complete", "content": [{"type": "text", "text": text}], "isError": True}}


def run(approved, stdin=None, stdout=None, log=lambda event: None):
    """Start the approved command and guard it until either side closes. Returns the server's exit code."""
    stdin, stdout = stdin or sys.stdin.buffer, stdout or sys.stdout.buffer
    server = subprocess.Popen(approved["command"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    guard, lock_state, lock_out = Guard(approved, log), threading.Lock(), threading.Lock()

    def write(stream, msg):
        stream.write(json.dumps(msg, ensure_ascii=False).encode("utf-8", "replace") + b"\n")
        stream.flush()

    def client_to_server():
        try:
            for line in stdin:
                try:
                    msg = json.loads(line)
                except ValueError:
                    if line.strip():
                        with lock_out:
                            write(stdout, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
                    continue
                with lock_state:
                    forward, reply = guard.from_client(msg)
                if forward is not None:
                    write(server.stdin, forward)
                if reply is not None:
                    with lock_out:
                        write(stdout, reply)
        except OSError:
            pass
        finally:
            try:
                server.stdin.close()
            except OSError:
                pass

    threading.Thread(target=client_to_server, daemon=True).start()
    try:
        for line in server.stdout:
            try:
                msg = json.loads(line)
            except ValueError:
                log({"event": "dropped", "reason": "the server printed something that isn't JSON"})
                continue
            with lock_state:
                msg = guard.from_server(msg)
            if msg is not None:
                with lock_out:
                    write(stdout, msg)
        return server.wait(5)
    except (OSError, subprocess.TimeoutExpired):
        return 1
    finally:
        if server.poll() is None:
            server.terminate()
            try:
                server.wait(3)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
        server.stdout.close()
