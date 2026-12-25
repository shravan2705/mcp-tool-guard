"""The lock file: a fingerprint of every tool definition a person approved.

Like a package lock file, it turns "this looked fine when I installed it" into something a program can check later.
"""
import hashlib
import json
from pathlib import Path


def fingerprint(value):
    """SHA-256 over the whole definition, so a change to the schema or annotations counts too, not only the description."""
    return "sha256:" + hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def load(path):
    try:
        data = json.loads(Path(path).read_text())
    except FileNotFoundError:
        return {"version": 1, "servers": {}}
    if data.get("version") != 1:
        raise ValueError(f"{path} was written by a different version of mcp-tool-guard")
    return data


def save(path, data):
    Path(path).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def entry(command, tools, instructions=None):
    return {"command": command, "instructions": fingerprint(instructions) if instructions else None,
            "tools": {t["name"]: fingerprint(t) for t in tools}}


def compare(approved, tool):
    """None if this exact definition was approved, otherwise the reason it isn't."""
    pinned = approved["tools"].get(tool.get("name"))
    if pinned is None:
        return "never approved"
    return None if pinned == fingerprint(tool) else "changed since you approved it"
