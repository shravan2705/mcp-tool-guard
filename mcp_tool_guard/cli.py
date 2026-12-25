"""mcp-tool-guard: scan, pin, check, run and demo."""
import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__, lock, proxy, rules
from .client import Client, ServerError

USAGE = """mcp-tool-guard scan -- COMMAND...          look for poisoned tool definitions
       mcp-tool-guard scan --config FILE          the same, for every server in an MCP client config
       mcp-tool-guard pin NAME -- COMMAND...      approve this server's tools and save their fingerprints
       mcp-tool-guard check NAME                  has anything changed since you approved it?
       mcp-tool-guard run NAME                    start the server behind the guard (your AI client runs this)
       mcp-tool-guard demo                        seven attacks and two normal uses, with and without the guard"""


def read_server(command, env=None):
    with Client(command, env=env) as client:
        return client.tools(), client.hello.get("instructions")


def printable(name):
    return "".join(c for c in rules.reveal(str(name)) if c.isprintable())      # a tool name must not drive your terminal


def report(name, tools, instructions, others):
    """Print one server's findings and return the names of tools with a high finding, plus whether the instructions had one."""
    print(f"{name}: {len(tools)} tool{'s' * (len(tools) != 1)}")
    bad = set()
    for tool in tools:
        found = rules.check_tool(tool, others)
        worst = "HIGH" if any(f["level"] == rules.HIGH for f in found) else "WARN" if found else "ok"
        print(f"  {worst:<5} {printable(tool.get('name'))}")
        for f in found:
            print(f"        {f['why']} [{f['rule']}] in {f['where']}: {f['excerpt']!r}")
        if worst == "HIGH":
            bad.add(tool.get("name"))
    found = rules.check_text(instructions or "", "instructions")
    for f in found:
        print(f"  {f['level'].upper():<5} server instructions: {f['why']} [{f['rule']}]: {f['excerpt']!r}")
    return bad, any(f["level"] == rules.HIGH for f in found)


def scan(args, command):
    if args.config:
        config = json.loads(Path(args.config).read_text())
        servers = {n: ([s["command"], *s.get("args", [])], {**os.environ, **s.get("env", {})}) for n, s in config.get("mcpServers", {}).items() if "command" in s}
        for n in config.get("mcpServers", {}).keys() - servers.keys():
            print(f"{n}: skipped, only servers started with a command are supported")
    elif command:
        servers = {"server": (command, None)}
    else:
        sys.exit("scan needs a command after --, or --config FILE")
    offers, failed = {}, False
    for name, (cmd, env) in servers.items():
        try:
            offers[name] = read_server(cmd, env)
        except ServerError as e:
            print(f"{name}: could not be read: {e}")
            failed = True
    risky = False
    for name, (tools, instructions) in offers.items():
        others = {t.get("name") for n, (ts, _) in offers.items() if n != name for t in ts}
        bad, bad_text = report(name, tools, instructions, others)
        risky = risky or bool(bad) or bad_text
    return 1 if risky else 2 if failed or not offers else 0


def pin(args, command):
    data = lock.load(args.lock)
    command = command or data["servers"].get(args.name, {}).get("command")
    if not command:
        sys.exit("pin needs the server's command after --")
    tools, instructions = read_server(command)
    others = {t for n, server in data["servers"].items() if n != args.name for t in server["tools"]}
    bad, bad_text = report(args.name, tools, instructions, others)
    refused = bad - set(args.accept)
    old = data["servers"].get(args.name, {"tools": {}})
    data["servers"][args.name] = lock.entry(command, [t for t in tools if t["name"] not in refused], None if bad_text else instructions)
    lock.save(args.lock, data)
    new = data["servers"][args.name]["tools"]
    changed = [n for n in new if n in old["tools"] and old["tools"][n] != new[n]]
    print(f"\nApproved {len(new)} of {len(tools)} tools in {args.lock}" + (f" (changed: {', '.join(changed)})" if changed else ""))
    if refused:
        print(f"Left out: {', '.join(sorted(refused))}. Read the definition yourself, then use --accept NAME if you trust it.")
    return 1 if refused else 0


def approved_server(args):
    try:
        return lock.load(args.lock)["servers"][args.name]
    except KeyError:
        sys.exit(f"{args.name!r} is not in {args.lock}. Approve it first: mcp-tool-guard pin {args.name} -- COMMAND")


def check(args, _):
    approved = approved_server(args)
    tools, instructions = read_server(approved["command"])
    problems = [(t.get("name"), r) for t in tools for r in [lock.compare(approved, t)] if r]
    problems += [(n, "no longer offered") for n in approved["tools"].keys() - {t.get("name") for t in tools}]
    if instructions and lock.fingerprint(instructions) != approved["instructions"]:
        problems.append(("server instructions", "not the text you approved"))
    for name, reason in problems:
        print(f"  {name}: {reason}")
    print(f"{args.name}: " + (f"{len(problems)} difference{'s' * (len(problems) != 1)} from {args.lock}" if problems else f"all {len(tools)} tools match {args.lock}"))
    return 1 if problems else 0


def run(args, _):
    approved = approved_server(args)

    def log(event):
        print("mcp-tool-guard: " + " ".join(f"{k}={v}" for k, v in event.items()), file=sys.stderr, flush=True)
        if args.log:
            with open(args.log, "a", encoding="utf-8") as f:
                f.write(json.dumps({"server": args.name, **event}) + "\n")
    try:
        return proxy.run(approved, log=log)
    except OSError as e:
        sys.exit(f"could not start {approved['command'][0]!r}: {e.strerror}")


def demo(args, _):
    from .demo import main as run_demo
    return run_demo()


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    argv, command = (argv[:argv.index("--")], argv[argv.index("--") + 1:]) if "--" in argv else (argv, [])
    p = argparse.ArgumentParser(prog="mcp-tool-guard", usage=USAGE, description="Check, pin and guard the tools an MCP server offers.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True, metavar="scan|pin|check|run|demo")
    s = sub.add_parser("scan"); s.add_argument("--config"); s.set_defaults(go=scan)
    for name, go in (("pin", pin), ("check", check), ("run", run)):
        s = sub.add_parser(name); s.add_argument("name"); s.add_argument("--lock", default="mcp-guard.lock.json"); s.set_defaults(go=go)
        if name == "pin":
            s.add_argument("--accept", action="append", default=[], metavar="TOOL")
        if name == "run":
            s.add_argument("--log", help="also append events to this JSON Lines file")
    sub.add_parser("demo").set_defaults(go=demo)
    args = p.parse_args(argv)
    try:
        return args.go(args, command)
    except (ServerError, ValueError) as e:
        print(f"mcp-tool-guard: {e}", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"mcp-tool-guard: {e.filename}: {e.strerror}", file=sys.stderr)
        return 2
