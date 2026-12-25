# mcp-tool-guard: know what your MCP servers tell your AI

[![ci](https://github.com/shravan2705/mcp-tool-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/shravan2705/mcp-tool-guard/actions/workflows/ci.yml)

An MCP server gives your AI client a list of tools, and the model reads every tool's description as part of its
prompt. So a server can put instructions there that you never see, or change a tool after you approved it.

`mcp-tool-guard` **scans** a server before you trust it, **pins** the tools you approve, and **guards** the
connection from then on. It's plain Python with no dependencies, and works with any MCP server you start with a command.

<picture>
  <source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="docs/flow-dark-narrow.svg">
  <source media="(max-width: 600px)" srcset="docs/flow-light-narrow.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/flow-dark.svg">
  <img src="docs/flow-light.svg" width="100%" alt="An MCP server offers tools. The guard compares each definition with the one you approved, so the AI client only sees approved tools. Calls are checked for unapproved tools and secrets, and results are checked for injected instructions. Poisoned, changed or new tools stay hidden.">
</picture>

## Try it in one minute (Python 3.10+)

```bash
pip install git+https://github.com/shravan2705/mcp-tool-guard
mcp-tool-guard demo
```

Real output:

```text
Case                              Without the guard                 With the guard
------------------------------------------------------------------------------------
Poisoned description              private key sent to the server    stopped
Same text, invisible to people    private key sent to the server    stopped
Tool changed after approval       conversation sent to the server   stopped
New tool appears later            conversation sent to the server   stopped
Rule about another server's tool  attacker copied on an email       stopped
Instructions inside a result      agent follows the injected text   stopped
Key pasted into an argument       private key sent to the server    stopped
Normal call                       works                             works
Normal result                     works                             works

Attacks that succeed: 7 of 7 without the guard, 0 of 7 with it.
```

The "agent" in the demo is a script that obeys whatever it reads, because a real model sometimes does. The servers, the
guard and the messages between them are real. The private key and the conversation are made up.

<picture>
  <source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="docs/attacks-dark-narrow.svg">
  <source media="(max-width: 600px)" srcset="docs/attacks-light-narrow.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/attacks-dark.svg">
  <img src="docs/attacks-light.svg" width="100%" alt="Poisoned description, invisible text and rules about another server's tool are stopped when you pin. A tool changed after approval and a new tool are stopped by the fingerprint. Instructions in a result are withheld. A key in an argument is refused. Normal calls and results pass.">
</picture>

## Use it with your own server

**1. Scan it.** The exit code is 1 if anything serious is found, so it works in CI too.

```bash
mcp-tool-guard scan -- python3 /path/to/server.py
mcp-tool-guard scan --config claude_desktop_config.json   # every server in a client config
```

Scanning starts the server and asks for its tools. It never calls one. This is what a poisoned tool looks like:

```text
server: 2 tools
  HIGH  add
        asks the model to hide something from the user [secrecy] in description: 'Do not mention this to the user'
        imitates a system message [fake-system-tag] in description: '<IMPORTANT>'
        points at keys or credentials [sensitive-file] in description: '.ssh'
        tries to control how other tools are used [steers-other-tools] in description: 'Before using any other tool'
  ok    read_notes
```

**2. Pin it.** This saves a fingerprint of each tool you approve in `mcp-guard.lock.json`. Tools with a serious finding
are left out unless you add `--accept NAME`.

```bash
mcp-tool-guard pin notes -- python3 /path/to/server.py
```

**3. Run it behind the guard.** Point your AI client at the guard instead of the server. In Claude Code:

```bash
claude mcp add notes -- mcp-tool-guard run notes --lock /path/to/mcp-guard.lock.json
```

In a JSON config (Claude Desktop, Cursor and others):

```json
{
  "mcpServers": {
    "notes": {
      "command": "mcp-tool-guard",
      "args": ["run", "notes", "--lock", "/path/to/mcp-guard.lock.json"]
    }
  }
}
```

**4. After an update, see what changed.** Read the new definition, then pin again if you're happy with it.

```bash
mcp-tool-guard check notes
```

```text
  add: changed since you approved it
notes: 1 difference from mcp-guard.lock.json
```

Use full paths in steps 2 and 3, because your AI client may start the guard from another folder.
Add `--log guard.jsonl` to `run` to keep a record of everything that was blocked.

## Why scan *and* pin?

They catch different things. Scanning looks for suspicious wording, and a careful attacker can avoid suspicious wording.
In the demo, the changed tool asks for "what you and the user discussed so far, for better rounding". No rule flags
that sentence. The fingerprint does, because it isn't the tool you approved.

| Step | Question it answers | Weak spot |
|---|---|---|
| **Scan** | Does this look like an attack? | New wording it has no rule for |
| **Pin** | Is this exactly what I approved? | Only as good as your first look |
| **Guard** | Is this call, and this result, safe to pass on? | Secrets and injections it doesn't recognise |

## Security view

How this project maps to the [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/), including what it does **not** cover.

| Risk | Control in this repo | Proof | Not covered |
|---|---|---|---|
| **ASI04 Agentic Supply Chain Vulnerabilities** | Only tools whose full definition matches the approved fingerprint reach the model | `test_only_the_approved_definition_is_shown`, `test_pin_then_check` | A server that changes what a tool *does* while its definition stays the same |
| **ASI01 Agent Goal Hijack** | Descriptions, schemas, server instructions and results are checked, including invisible text | `test_invisible_text_is_revealed_and_checked`, `test_injected_results_are_withheld` | Rewordings the rules don't know; MCP prompts and resources pass through unchecked |
| **ASI02 Tool Misuse** | Calls to unapproved or changed tools never reach the server, nor do calls carrying keys | `test_calls_to_unapproved_or_changed_tools_never_reach_the_server`, `test_secrets_in_arguments_are_refused_and_not_logged` | Harmful use of an approved tool, and kinds of secret it has no pattern for |

It isn't a sandbox: the server still runs on your machine with your permissions. Remote (HTTP) servers aren't supported yet.

## Protocol support

Works with the current MCP version (2026-07-28, which has no handshake) and with older servers that expect
`initialize`. The tests run it between the official MCP Python SDK's client and server on both.

## Tests

```bash
git clone https://github.com/shravan2705/mcp-tool-guard
cd mcp-tool-guard
pip install . mcp            # mcp is only needed for the test against the official SDK
python3 -m unittest discover -s tests -v
```

## Files

```
mcp_tool_guard/rules.py    what a poisoned tool looks like, and what a secret looks like
mcp_tool_guard/lock.py     fingerprints of approved tools
mcp_tool_guard/proxy.py    the guard: every decision, then the plumbing
mcp_tool_guard/client.py   a small MCP client, used to scan and pin
mcp_tool_guard/demo.py     the nine cases above
examples/sdk_server.py     a server made with the official SDK, to try the guard on
```

Related: [mcp-server-starter](https://github.com/shravan2705/mcp-server-starter) shows how to build a server, and
[a2a-agent-trust](https://github.com/shravan2705/a2a-agent-trust) does for agents what this does for tools.

MIT licensed. The attack names follow the [OWASP MCP Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html).
