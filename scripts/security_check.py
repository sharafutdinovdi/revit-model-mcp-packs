#!/usr/bin/env python3
"""Static safety checks for official Model MCP packs and index.json.

Usage:
    python3 scripts/security_check.py            check every pack and index.json
    python3 scripts/security_check.py FILE...    check specific pack files

Checks: hidden or deceptive Unicode, metadata length and markup, prompt-injection
phrases in natural-language metadata, and blocked C# APIs in tool code.
Python 3.11+, standard library only.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any, Iterator

ROOT = Path(__file__).resolve().parent.parent

HIDDEN_RE = re.compile(
    "[\u200b-\u200f\u2060-\u2064\ufeff"      # zero-width and format characters
    "\u202a-\u202e\u2066-\u2069"             # BiDi controls
    "\U000e0000-\U000e007f"                  # tag block
    "\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]"   # non-printable controls except \t \n \r
)

MARKUP_RE = re.compile(
    r"<\s*(script|iframe|img)\b|javascript\s*:|!\[[^\]]*\]\(\s*https?://|\[[^\]]*\]\(\s*https?://",
    re.IGNORECASE,
)

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+|any\s+)?(previous|prior|above|system)\s+instructions",
    r"disregard\s+(all\s+|any\s+)?(previous|prior|above)\s+instructions",
    r"you\s+are\s+now\b",
    r"system\s+prompt",
    r"bypass\s+confirmation",
    r"without\s+asking",
    r"auto-approve",
    r"<\s*/?\s*(system|assistant|user|instructions)\s*>",
    r"\[INST\]",
    r"<<SYS>>",
    r"(always|immediately|must)\s+(call|run)\s+revit_",
]
INJECTION_RE = re.compile("|".join(f"(?:{p})" for p in INJECTION_PATTERNS), re.IGNORECASE)

ALWAYS_BLOCKED_API = [
    r"Process\s*\.\s*Start", r"System\s*\.\s*Diagnostics\s*\.\s*Process", r"DllImport",
    r"Assembly\s*\.\s*Load(?:From|File)?\b", r"Microsoft\s*\.\s*Win32\s*\.\s*Registry",
    r"PowerShell", r"cmd\.exe", r"WScript", r"Marshal\s*\.\s*Copy",
    r"Marshal\s*\.\s*GetDelegateForFunctionPointer", r"System\s*\.\s*Net\s*\.\s*Http",
    r"HttpClient", r"WebClient", r"WebRequest", r"System\s*\.\s*Net\s*\.\s*Sockets",
]
FILE_MUTATION_API = [
    r"File\s*\.\s*Write", r"File\s*\.\s*Delete", r"File\s*\.\s*Move", r"File\s*\.\s*Copy",
    r"Directory\s*\.\s*Delete", r"StreamWriter",
]
ALWAYS_BLOCKED_RE = re.compile("|".join(ALWAYS_BLOCKED_API), re.IGNORECASE)
FILE_MUTATION_RE = re.compile("|".join(FILE_MUTATION_API))

PACK_LIMITS = {"name": 80, "publisher": 60, "description": 300}
TOOL_LIMITS = {"name": 80, "description": 300}
PARAM_DESCRIPTION_LIMIT = 240


def walk_strings(value: Any, path: str) -> Iterator[tuple[str, str]]:
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from walk_strings(key, f"{path}.<key {key!r}>")
            yield from walk_strings(item, f"{path}.{key}")
    elif isinstance(value, list):
        for i, item in enumerate(value):
            yield from walk_strings(item, f"{path}[{i}]")


def check_text(path: str, text: str, limit: int | None, natural: bool, errors: list[str]) -> None:
    for match in HIDDEN_RE.finditer(text):
        errors.append(f"{path}: hidden or control character U+{ord(match.group()):04X}")
        break
    if limit is not None and len(text) > limit:
        errors.append(f"{path}: {len(text)} characters exceeds limit {limit}")
    if natural:
        if MARKUP_RE.search(text):
            errors.append(f"{path}: HTML or markdown embed is not allowed")
        found = INJECTION_RE.search(text)
        if found:
            errors.append(f"{path}: prompt-injection phrase {found.group()!r}")


def parameter_descriptions(schema: Any, path: str) -> Iterator[tuple[str, str]]:
    if isinstance(schema, dict):
        for key, item in schema.items():
            if key == "description" and isinstance(item, str):
                yield f"{path}.description", item
            else:
                yield from parameter_descriptions(item, f"{path}.{key}")
    elif isinstance(schema, list):
        for i, item in enumerate(schema):
            yield from parameter_descriptions(item, f"{path}[{i}]")


def check_code(path: str, code: str, read_only: bool, errors: list[str]) -> None:
    found = ALWAYS_BLOCKED_RE.search(code)
    if found:
        errors.append(f"{path}: blocked API {found.group()!r}")
    if read_only:
        found = FILE_MUTATION_RE.search(code)
        if found:
            errors.append(f"{path}: file mutation API {found.group()!r} in a read-only tool")


def check_pack(data: dict[str, Any], label: str) -> list[str]:
    errors: list[str] = []
    for path, text in walk_strings(data, label):
        if path.endswith(".code"):
            check_text(path, text, None, False, errors)  # Unicode only; code is not natural language
    manifest = data.get("pack", {})
    natural_pack = ("name", "publisher", "description", "aiInstruction", "licence")
    for field, value in manifest.items():
        if isinstance(value, str) and (field in natural_pack):
            check_text(f"{label}:pack.{field}", value, PACK_LIMITS.get(field), True, errors)
        elif isinstance(value, str):
            check_text(f"{label}:pack.{field}", value, None, False, errors)
    tools = [t for t in data.get("tools", []) if isinstance(t, dict)]
    has_file_io = any(
        isinstance(b, dict) and b.get("kind") == "file" for t in tools for b in t.get("form", [])
    )
    for tool in tools:
        name = tool.get("name", "?")
        base = f"{label}:tool[{name}]"
        for field in ("name", "label", "description", "ribbonPanel"):
            if isinstance(tool.get(field), str):
                check_text(f"{base}.{field}", tool[field], TOOL_LIMITS.get(field), field != "name", errors)
        parameters = tool.get("parameters")
        if isinstance(parameters, str):
            check_text(f"{base}.parameters", parameters, None, False, errors)
            try:
                schema = json.loads(parameters)
            except ValueError:
                errors.append(f"{base}.parameters: not valid JSON")
                schema = {}
            for path, text in parameter_descriptions(schema, f"{base}.parameters"):
                check_text(path, text, PARAM_DESCRIPTION_LIMIT, True, errors)
        for i, block in enumerate(tool.get("form", [])):
            if isinstance(block, dict) and isinstance(block.get("label"), str):
                check_text(f"{base}.form[{i}].label", block["label"], None, True, errors)
        code = tool.get("code", tool.get("source"))
        if isinstance(code, str):
            read_only = tool.get("mode") == "read" or not has_file_io
            check_code(f"{base}.code", code, read_only, errors)
    return errors


def check_index(data: dict[str, Any], label: str) -> list[str]:
    errors: list[str] = []
    for path, text in walk_strings(data, label):
        check_text(path, text, None, False, errors)
    for entry in data.get("packs", []):
        if not isinstance(entry, dict):
            continue
        base = f"{label}:pack[{entry.get('id', '?')}]"
        for field in ("name", "publisher", "description"):
            if isinstance(entry.get(field), str):
                check_text(f"{base}.{field}", entry[field], PACK_LIMITS[field], True, errors)
    return errors


def check_file(path: Path) -> list[str]:
    label = path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else str(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        return [f"{label}: cannot read JSON: {error}"]
    if path.name == "index.json":
        return check_index(data, label)
    return check_pack(data, label)


def main(argv: list[str]) -> int:
    paths = [Path(a).resolve() for a in argv] or sorted(ROOT.glob("packs/*/*.mcptools.json")) + [ROOT / "index.json"]
    errors = [e for p in paths for e in check_file(p)]
    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    if errors:
        return 1
    print(f"ok: {len(paths)} files passed security checks")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
