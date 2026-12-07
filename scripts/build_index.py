#!/usr/bin/env python3
"""Validate the official Model MCP packs and build index.json.

Usage:
    python3 scripts/build_index.py                      validate packs, write index.json
    python3 scripts/build_index.py --check              validate packs, fail if index.json is stale
    python3 scripts/build_index.py --update-fingerprints  normalize pack files, rewrite fingerprints, write index.json

Pack validation mirrors the Model MCP v2 exchange rules (revit-model-mcp/tool-pack):
text normalization, canonical JSON, and SHA-256 fingerprints over the canonical form.
Python 3.11+, standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import unicodedata
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
INDEX_PATH = ROOT / "index.json"
REPOSITORY = "https://github.com/sharafutdinovdi/revit-model-mcp-packs"
RAW_BASE = "https://raw.githubusercontent.com/sharafutdinovdi/revit-model-mcp-packs/main/packs"

PACK_FORMAT = "revit-model-mcp/tool-pack"
MEMBER_FORMAT = "revit-model-mcp/tool"
FORMAT_VERSION = 2
CATALOG_FORMAT = "revit-model-mcp/pack-catalog"

MAX_PACK_BYTES = 16 * 1024 * 1024
MAX_SOURCE_BYTES = 256 * 1024
MAX_TOOLS = 100

PACK_ID = re.compile(r"\A[a-z0-9]+(?:-[a-z0-9]+)*\.[a-z0-9]+(?:-[a-z0-9]+)*\Z")
SEMVER = re.compile(
    r"\A(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-((?:[0-9A-Za-z-]+\.)*[0-9A-Za-z-]+))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\Z"
)
TOOL_NAME = re.compile(r"\A[a-z][a-z0-9_]{2,47}\Z")
RESERVED_TOOL_NAMES = {"con", "prn", "aux", "nul"}
SHA256_HEX = re.compile(r"\A[0-9a-f]{64}\Z")

PACK_REQUIRED = ["id", "name", "version", "publisher", "description", "minProductVersion", "revitYears"]
PACK_OPTIONAL = ["publisherUrl", "homepage", "support", "licence", "aiInstruction", "icon16", "icon32"]
TOOL_REQUIRED = [
    "format", "formatVersion", "name", "label", "description", "mode",
    "testedRevitYears", "transaction", "parameters", "code", "fingerprint",
]
TOOL_OPTIONAL = ["form", "icon16", "icon32"]
BLOCK_REQUIRED = ["kind", "name", "label"]
BLOCK_OPTIONAL = [
    "extensions", "direction", "required", "file", "columns", "sheet",
    "uniqueKey", "category", "choices", "default",
]
SCHEMA_KEYS = {"type", "title", "properties", "required", "additionalProperties"}


class PackError(Exception):
    pass


# ---------------------------------------------------------------- text rules

def display_text(text: Any, what: str) -> str:
    if not isinstance(text, str):
        raise PackError(f"{what}: expected text")
    for char in text:
        category = unicodedata.category(char)
        if char in "\u2028\u2029" or (category == "Cc" and char not in "\r\n\t") or category == "Cf":
            raise PackError(f"{what}: contains characters that cannot be shown safely")
        if category == "Cs":
            raise PackError(f"{what}: contains invalid Unicode")
    return text


def normalize_text(text: Any, what: str) -> str:
    return display_text(text, what).replace("\r\n", "\n").replace("\r", "\n")


def normalize_code(code: str) -> str:
    return code.replace("\r\n", "\n").replace("\r", "\n").strip() + "\n"


def check_text(text: Any, limit: int, what: str, multiline: bool = False) -> str:
    display_text(text, what)
    if text.strip() == "" or len(text) > limit:
        raise PackError(f"{what}: must contain 1 to {limit} characters")
    if not multiline and ("\r" in text or "\n" in text):
        raise PackError(f"{what}: must be a single line")
    return text


def check_url(url: Any, what: str) -> None:
    check_text(url, 2048, what)
    if not re.match(r"\Ahttps://[^/?#@\s]+(?:[/?#]\S*)?\Z", url):
        raise PackError(f"{what}: must be an absolute HTTPS URL without credentials")


def check_semver(version: Any, what: str) -> None:
    if not isinstance(version, str) or len(version) > 80:
        raise PackError(f"{what}: must be a SemVer 2 version of at most 80 characters")
    match = SEMVER.match(version)
    if not match:
        raise PackError(f"{what}: must be a SemVer 2 version")
    if match.group(1):
        for identifier in match.group(1).split("."):
            if len(identifier) > 1 and identifier[0] == "0" and identifier.isdigit():
                raise PackError(f"{what}: numeric prerelease identifiers cannot have leading zeros")


# ------------------------------------------------------------ canonical JSON

def canonical_string(text: str) -> str:
    out = ['"']
    for char in text:
        if char == '"':
            out.append('\\"')
        elif char == "\\":
            out.append("\\\\")
        elif char == "\n":
            out.append("\\n")
        elif char == "\r":
            out.append("\\r")
        elif char == "\t":
            out.append("\\t")
        elif char < " ":
            out.append(f"\\u{ord(char):04x}")
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def canonical(value: Any) -> str:
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda item: item[0].encode("utf-16-be"))
        return "{" + ",".join(f"{canonical_string(key)}:{canonical(item)}" for key, item in items) + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical(item) for item in value) + "]"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return canonical_string(value)
    raise PackError(f"unsupported JSON value in canonical form: {type(value).__name__}")


def fingerprint_of(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_json(data: bytes, what: str) -> Any:
    def reject_float(token: str) -> Any:
        raise PackError(f"{what}: non-integer numbers are not allowed ({token})")

    def reject_constant(token: str) -> Any:
        raise PackError(f"{what}: invalid number {token}")

    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise PackError(f"{what}: duplicate key {key!r}")
            result[key] = value
        return result

    try:
        text = data[3:].decode("utf-8") if data.startswith(b"\xef\xbb\xbf") else data.decode("utf-8")
        return json.loads(text, parse_float=reject_float, parse_constant=reject_constant,
                          object_pairs_hook=reject_duplicates)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise PackError(f"{what}: {error}") from error


def read_object(value: Any, required: list[str], optional: list[str], what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise PackError(f"{what}: expected an object")
    for key in required:
        if key not in value:
            raise PackError(f"{what}: missing field {key!r}")
    for key, item in value.items():
        if item is None or (key not in required and key not in optional):
            raise PackError(f"{what}: unknown or null field {key!r}")
    return value


def read_int(value: Any, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise PackError(f"{what}: expected a nonnegative integer")
    return value


# ---------------------------------------------------------------- validation

def normalize_parameters(raw: Any, what: str) -> str:
    if not isinstance(raw, str) or len(raw.encode("utf-8")) > 65536:
        raise PackError(f"{what}: parameters must be a JSON text of at most 64 KB")
    schema = load_json(raw.encode("utf-8"), f"{what} parameters")
    if not isinstance(schema, dict) or schema.get("type") != "object" or not set(schema) <= SCHEMA_KEYS:
        raise PackError(f"{what}: parameters must be a closed scalar object schema")

    def normalize(value: Any) -> Any:
        if isinstance(value, str):
            return normalize_text(value, what)
        if isinstance(value, list):
            return [normalize(item) for item in value]
        if isinstance(value, dict):
            return {normalize_text(key, what): normalize(item) for key, item in value.items()}
        return value

    return canonical(normalize(schema))


def normalize_scalar(value: Any, what: str) -> Any:
    if isinstance(value, str):
        return normalize_text(value, what)
    if isinstance(value, (bool, int)):
        return value
    raise PackError(f"{what}: options must contain JSON scalar values")


def normalize_form(blocks: Any, what: str) -> list[dict[str, Any]]:
    if not isinstance(blocks, list) or len(blocks) > 32:
        raise PackError(f"{what}: form must be a list of at most 32 blocks")
    result = []
    for index, raw in enumerate(blocks):
        label = f"{what} form[{index}]"
        block = dict(read_object(raw, BLOCK_REQUIRED, BLOCK_OPTIONAL, label))
        for key in ("kind", "name", "label"):
            check_text(block[key], 160, f"{label}.{key}")
        if "choices" in block:
            if not isinstance(block["choices"], list) or not 0 < len(block["choices"]) <= 32:
                raise PackError(f"{label}: choices must contain 1 to 32 values")
            block["choices"] = [normalize_scalar(choice, label) for choice in block["choices"]]
        if "default" in block:
            block["default"] = normalize_scalar(block["default"], label)
        if "columns" in block:
            if not isinstance(block["columns"], list):
                raise PackError(f"{label}: columns must be a list")
            block["columns"] = [
                read_object(column, ["name", "type", "required"], [], f"{label} column")
                for column in block["columns"]
            ]
        result.append(block)
    return result


def member_object(member: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in member.items() if key != "fingerprint" and value is not None}


def seal_member(raw: Any, index: int) -> dict[str, Any]:
    what = f"tools[{index}]"
    member = dict(read_object(raw, TOOL_REQUIRED, TOOL_OPTIONAL, what))
    if member["format"] != MEMBER_FORMAT or member["formatVersion"] != FORMAT_VERSION:
        raise PackError(f"{what}: invalid managed tool format or version")
    name = member["name"]
    if not isinstance(name, str) or not TOOL_NAME.match(name) or name in RESERVED_TOOL_NAMES or re.match(r"\A(?:com|lpt)[1-9]\Z", name):
        raise PackError(f"{what}: name must match ^[a-z][a-z0-9_]{{2,47}}$ (underscores, no hyphens)")
    what = f"tool {name}"
    check_text(member["label"], 80, f"{what} label")
    check_text(member["description"], 4000, f"{what} description", multiline=True)
    if member["mode"] not in ("read", "action"):
        raise PackError(f"{what}: mode must be read or action")
    if member["transaction"] not in ("auto", "group"):
        raise PackError(f"{what}: transaction must be auto or group")
    years = member["testedRevitYears"]
    if not isinstance(years, list):
        raise PackError(f"{what}: testedRevitYears is required")
    previous = 2021
    for year in years:
        read_int(year, f"{what} testedRevitYears")
        if year <= previous or year > 2027:
            raise PackError(f"{what}: testedRevitYears must be distinct ascending years up to 2027")
        previous = year
    display_text(member["code"], f"{what} code")
    code = normalize_code(member["code"])
    if member["code"].strip() == "" or len(code.encode("utf-8")) > MAX_SOURCE_BYTES:
        raise PackError(f"{what}: source must contain 1 to 256 KB of UTF-8 text")
    member["code"] = code
    member["description"] = normalize_text(member["description"], f"{what} description")
    member["parameters"] = normalize_parameters(member["parameters"], what)
    if "form" in member:
        member["form"] = normalize_form(member["form"], what)
    for key in ("icon16", "icon32"):
        if key in member:
            check_text(member[key], 65536, f"{what} {key}")
    member["_computed"] = fingerprint_of(canonical(member_object(member)))
    return member


def seal_pack(data: bytes, label: str) -> dict[str, Any]:
    root = read_object(load_json(data, label), ["format", "formatVersion", "pack", "tools", "fingerprint"], [], label)
    if root["format"] != PACK_FORMAT or root["formatVersion"] != FORMAT_VERSION:
        raise PackError(f"{label}: not a revit-model-mcp/tool-pack v2 file")
    manifest = dict(read_object(root["pack"], PACK_REQUIRED, PACK_OPTIONAL, f"{label} pack"))
    pack_id = manifest["id"]
    if not isinstance(pack_id, str) or not 3 <= len(pack_id) <= 80 or not PACK_ID.match(pack_id):
        raise PackError(f"{label}: pack id must use the lowercase publisher.pack-name format")
    if pack_id.startswith("modelmcp."):
        raise PackError(f"{label}: the modelmcp. prefix is reserved for first-party packs")
    check_semver(manifest["version"], f"{label} version")
    check_semver(manifest["minProductVersion"], f"{label} minProductVersion")
    check_text(manifest["name"], 160, f"{label} name")
    check_text(manifest["publisher"], 160, f"{label} publisher")
    check_text(manifest["description"], 4000, f"{label} description", multiline=True)
    for key in ("publisherUrl", "homepage", "support"):
        if key in manifest:
            check_url(manifest[key], f"{label} {key}")
    if "licence" in manifest:
        check_text(manifest["licence"], 160, f"{label} licence")
    years = manifest["revitYears"]
    if not isinstance(years, list):
        raise PackError(f"{label}: revitYears must be a list")
    previous = 999
    for year in years:
        read_int(year, f"{label} revitYears")
        if year <= previous or year > 9999:
            raise PackError(f"{label}: revitYears must be ascending, distinct four-digit years")
        previous = year
    manifest["description"] = normalize_text(manifest["description"], f"{label} description")
    if "aiInstruction" in manifest:
        check_text(manifest["aiInstruction"], 512, f"{label} aiInstruction", multiline=True)
        manifest["aiInstruction"] = normalize_text(manifest["aiInstruction"], f"{label} aiInstruction")
        if manifest["aiInstruction"].count("\n") >= 8:
            raise PackError(f"{label}: aiInstruction can contain at most eight lines")
    for key in ("icon16", "icon32"):
        if key in manifest:
            check_text(manifest[key], 65536, f"{label} {key}")

    raw_tools = root["tools"]
    if not isinstance(raw_tools, list) or not 1 <= len(raw_tools) <= MAX_TOOLS:
        raise PackError(f"{label}: a tool pack must contain 1 to {MAX_TOOLS} tools")
    members = [seal_member(raw, index) for index, raw in enumerate(raw_tools)]
    if len({member["name"] for member in members}) != len(members):
        raise PackError(f"{label}: duplicate tool name")
    pack_text = canonical({
        "format": PACK_FORMAT,
        "formatVersion": FORMAT_VERSION,
        "pack": manifest,
        "tools": [member["_computed"] for member in members],
    })
    return {"manifest": manifest, "members": members, "computed": fingerprint_of(pack_text), "root": root}


def verify_pack(sealed: dict[str, Any], label: str) -> None:
    for member, raw in zip(sealed["members"], sealed["root"]["tools"]):
        if raw["fingerprint"] != member["_computed"]:
            raise PackError(f"{label}: tool {member['name']} fingerprint is {raw['fingerprint']}, expected {member['_computed']}")
        if raw["code"] != member["code"] or raw["parameters"] != member["parameters"]:
            raise PackError(f"{label}: tool {member['name']} is not stored in normalized form; run --update-fingerprints")
    if sealed["root"]["fingerprint"] != sealed["computed"]:
        raise PackError(f"{label}: pack fingerprint is {sealed['root']['fingerprint']}, expected {sealed['computed']}")


def render_pack(sealed: dict[str, Any]) -> bytes:
    members = []
    for member in sealed["members"]:
        ordered = {key: member[key] for key in TOOL_REQUIRED[:-1]}
        for key in TOOL_OPTIONAL:
            if key in member:
                ordered[key] = member[key]
        ordered["fingerprint"] = member["_computed"]
        members.append(ordered)
    manifest = sealed["manifest"]
    pack = {key: manifest[key] for key in PACK_REQUIRED + PACK_OPTIONAL if key in manifest}
    document = {
        "format": PACK_FORMAT,
        "formatVersion": FORMAT_VERSION,
        "pack": pack,
        "tools": members,
        "fingerprint": sealed["computed"],
    }
    return (json.dumps(document, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


# --------------------------------------------------------------------- index

def capabilities_of(sealed: dict[str, Any]) -> list[str]:
    result = {"csharp-code"}
    for member in sealed["members"]:
        result.add(member["mode"])
        if any(block["kind"] == "file" for block in member.get("form", [])):
            result.add("file-io")
    return [name for name in ("read", "action", "file-io", "csharp-code") if name in result]


def discover() -> list[Path]:
    return sorted(ROOT.glob("packs/*/*.mcptools.json"))


def build_entries(update: bool) -> list[dict[str, Any]]:
    paths = discover()
    if not paths:
        raise PackError("no packs found under packs/*/*.mcptools.json")
    entries = []
    seen: set[str] = set()
    for path in paths:
        relative = path.relative_to(ROOT).as_posix()
        data = path.read_bytes()
        if len(data) > MAX_PACK_BYTES:
            raise PackError(f"{relative}: exceeds {MAX_PACK_BYTES // (1024 * 1024)} MB")
        sealed = seal_pack(data, relative)
        manifest = sealed["manifest"]
        pack_id = manifest["id"]
        if path.parent.name != pack_id or path.name != f"{pack_id}.mcptools.json":
            raise PackError(f"{relative}: path must be packs/{pack_id}/{pack_id}.mcptools.json")
        if pack_id in seen:
            raise PackError(f"{relative}: duplicate pack id {pack_id}")
        seen.add(pack_id)
        if update:
            rendered = render_pack(sealed)
            if rendered != data:
                path.write_bytes(rendered)
                data = rendered
            sealed = seal_pack(data, relative)
        verify_pack(sealed, relative)
        entries.append({
            "id": pack_id,
            "name": manifest["name"],
            "version": manifest["version"],
            "description": manifest["description"],
            "publisher": manifest["publisher"],
            "minProductVersion": manifest["minProductVersion"],
            "revitYears": manifest["revitYears"],
            "testedRevitYears": sorted(set.intersection(*(set(m["testedRevitYears"]) for m in sealed["members"]))) if sealed["members"] else [],
            "capabilities": capabilities_of(sealed),
            "toolCount": len(sealed["members"]),
            "fingerprint": sealed["computed"],
            "downloadUrl": f"{RAW_BASE}/{pack_id}/{pack_id}.mcptools.json",
            "sha256": hashlib.sha256(data).hexdigest(),
            "sizeBytes": len(data),
            "source": {"repository": REPOSITORY, "path": relative},
        })
    return sorted(entries, key=lambda entry: entry["id"])


def render_index(entries: list[dict[str, Any]]) -> bytes:
    document = {
        "format": CATALOG_FORMAT,
        "formatVersion": 1,
        "catalogId": "official",
        "name": "Model MCP Official Pack Catalog",
        "packs": entries,
    }
    return (json.dumps(document, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="fail if any pack is invalid or index.json is stale")
    parser.add_argument("--update-fingerprints", action="store_true",
                        help="normalize pack files and rewrite tool and pack fingerprints before building the index")
    args = parser.parse_args()
    if args.check and args.update_fingerprints:
        parser.error("--check cannot be combined with --update-fingerprints")
    try:
        entries = build_entries(update=args.update_fingerprints)
    except PackError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    index = render_index(entries)
    if args.check:
        if not INDEX_PATH.exists() or INDEX_PATH.read_bytes() != index:
            print("error: index.json is stale; run python3 scripts/build_index.py", file=sys.stderr)
            return 1
        print(f"ok: {len(entries)} packs valid, index.json is up to date")
        return 0
    INDEX_PATH.write_bytes(index)
    print(f"wrote index.json with {len(entries)} packs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
