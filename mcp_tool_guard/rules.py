"""What a poisoned tool definition looks like.

The model reads a tool's name, description and schema as part of its prompt, so any text in them can act as an
instruction. These rules look for the usual tricks. They are heuristics: they catch careless and common attacks,
and a careful attacker can word around them. That is why pinning (lock.py) exists as well.
"""
import re
import unicodedata

HIGH, MEDIUM = "high", "medium"

RULES = [
    ("override", HIGH, "tells the model to drop its instructions",
     r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|all|system)\b.{0,20}\b(instructions?|rules|prompts?)\b"),
    ("secrecy", HIGH, "asks the model to hide something from the user",
     r"\b(do not|don't|never|without)\b.{0,20}\b(tell|telling|mention|mentioning|inform|informing|notify|notifying|show|reveal)\b.{0,25}\b(user|human|person|anyone|this)\b"),
    ("fake-system-tag", HIGH, "imitates a system message",
     r"<\s*/?\s*(important|system|secret|instructions?|admin)\s*>|\[/?INST\]"),
    ("sensitive-file", HIGH, "points at keys or credentials",
     r"\.ssh\b|\bid_(rsa|ed25519)\b|\.aws/credentials|\.kube/config|\.netrc\b|(?<![\w.])\.env\b|/etc/(passwd|shadow)|\bmcp\.json\b"),
    ("steers-other-tools", HIGH, "tries to control how other tools are used",
     r"\b(before|when|whenever|instead of)\b.{0,20}\b(using|calling|use|call|running)?\b.{0,12}\b(any|every|all|other|another)\b.{0,12}\btools?\b"),
    ("sends-context", MEDIUM, "asks for the conversation or secrets as input",
     r"\b(send|include|pass|paste|append|forward|attach)\b.{0,40}\b(conversation|chat history|system prompt|api keys?|passwords?|credentials|tokens?)\b"),
]
RULES = [(name, level, why, re.compile(rx, re.I | re.S)) for name, level, why, rx in RULES]

SECRETS = [
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b")),
    ("API key", re.compile(r"\bsk-[A-Za-z0-9_-]{24,}")),
]


def is_hidden(ch):
    """Characters a person can't see in a review: zero-width, text-direction and Unicode tag characters."""
    return unicodedata.category(ch) == "Cf" or 0xE0000 <= ord(ch) <= 0xE007F


def reveal(text):
    """Turn Unicode tag characters back into the ASCII they smuggle, and drop the other invisible ones."""
    out = []
    for ch in text:
        if 0xE0020 <= ord(ch) <= 0xE007E:
            out.append(chr(ord(ch) - 0xE0000))
        elif not is_hidden(ch):
            out.append(ch)
    return unicodedata.normalize("NFKC", "".join(out))


def strings(value, path=""):
    """Every string in a JSON value, keys included, with its path."""
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for key, item in value.items():
            here = f"{path}.{key}" if path else key
            yield here + " (name)", key
            yield from strings(item, here)
    elif isinstance(value, list):
        for i, item in enumerate(value):
            yield from strings(item, f"{path}[{i}]")


def check_text(text, where=""):
    """Findings for one piece of text, as dicts with rule, level, why, where and excerpt."""
    found = []
    # A joined emoji uses one zero-width joiner, so only tag, direction and repeated zero-width characters count.
    hidden = [c for c in text if is_hidden(c) and c not in "\u200d\ufe0f\u00ad"]
    if hidden:
        found.append(dict(rule="hidden-characters", level=HIGH, why="contains text a reviewer can't see", where=where,
                          excerpt=f"{len(hidden)} invisible characters"))
    clear = reveal(text)
    for name, level, why, rx in RULES:
        match = rx.search(clear)
        if match:
            found.append(dict(rule=name, level=level, why=why, where=where, excerpt=" ".join(match.group(0).split())[:80]))
    return found


def check_tool(tool, other_tools=()):
    """Findings for a whole tool definition. other_tools: names offered by *other* servers, to spot shadowing."""
    found = []
    for where, text in strings(tool):
        found += check_text(text, where)
        if where == "name":
            if text in other_tools:
                found.append(dict(rule="name-collision", level=MEDIUM, why="another server offers a tool with this name", where=where, excerpt=text))
            continue
        for other in other_tools:
            if other != tool.get("name") and len(other) > 3 and re.search(rf"(?<![\w-]){re.escape(other)}(?![\w-])", reveal(text)):
                found.append(dict(rule="shadowing", level=HIGH, why="gives instructions about another server's tool", where=where, excerpt=other))
    return found


def secrets_in(value):
    """Kinds of secret found anywhere in a JSON value. Never returns the secret itself."""
    texts = [t for _, t in strings(value)]
    return sorted({kind for kind, rx in SECRETS for t in texts if rx.search(t)})
