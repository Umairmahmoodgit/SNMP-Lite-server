"""Minimal SMIv2 MIB reader: OID names, enum labels and descriptions.

Reads vendor MIB files (plain .mib/.my/.txt, or .zip archives of them) and
resolves every `name ... ::= { parent n }` definition to a full OID. It is not
a full ASN.1 parser; it covers what is needed to name traps, varbinds and
polled values.

Standard library only.
"""
import re
import zipfile
from pathlib import Path

MIB_SUFFIXES = (".mib", ".my", ".txt")

# Roots defined by SNMPv2-SMI and friends, which vendor MIBs import.
WELL_KNOWN = {
    "iso": (1,),
    "org": (1, 3),
    "dod": (1, 3, 6),
    "internet": (1, 3, 6, 1),
    "mgmt": (1, 3, 6, 1, 2),
    "mib-2": (1, 3, 6, 1, 2, 1),
    "transmission": (1, 3, 6, 1, 2, 1, 10),
    "private": (1, 3, 6, 1, 4),
    "enterprises": (1, 3, 6, 1, 4, 1),
    "snmpV2": (1, 3, 6, 1, 6),
    "snmpModules": (1, 3, 6, 1, 6, 3),
}
BUILTIN_ENUMS = {"TruthValue": {1: "true", 2: "false"}}

# Comments run from "--" to end of line; quoted strings may contain "--".
_STRING_OR_COMMENT = re.compile(r'"[^"]*"|--[^\n]*')
_DEFINITION = re.compile(
    r"^([a-z][\w-]*)\s+"
    r"(OBJECT-TYPE|NOTIFICATION-TYPE|OBJECT-IDENTITY|MODULE-IDENTITY|OBJECT IDENTIFIER"
    r"|OBJECT-GROUP|NOTIFICATION-GROUP|MODULE-COMPLIANCE)\b"
    r"(.*?)::=\s*\{\s*([a-zA-Z][\w-]*)\s+(\d+)\s*\}",
    re.MULTILINE | re.DOTALL,
)
_TEXTUAL_CONVENTION = re.compile(
    r"^([A-Z][\w-]*)\s*::=\s*TEXTUAL-CONVENTION(.*?)SYNTAX\s+([\w ]+?)\s*(\{[^}]*\})?\s*$",
    re.MULTILINE | re.DOTALL,
)
_SYNTAX = re.compile(r"SYNTAX\s+([A-Za-z][\w-]*(?: STRING| IDENTIFIER)?)\s*(\{[^}]*\})?")
_ENUM_ITEM = re.compile(r"([a-zA-Z][\w-]*)\s*\(\s*(-?\d+)\s*\)")
_DESCRIPTION = re.compile(r'DESCRIPTION\s+"([^"]*)"')
_DISPLAY_HINT = re.compile(r'DISPLAY-HINT\s+"([^"]*)"')


def _strip_comments(text):
    return _STRING_OR_COMMENT.sub(lambda m: m.group() if m.group().startswith('"') else "", text)


def _enums(braces):
    if not braces:
        return None
    return {int(number): label for label, number in _ENUM_ITEM.findall(braces)} or None


def _clean(description):
    return " ".join(description.split())


class MibTree:
    def __init__(self):
        self.nodes = {}  # oid -> {"name", "kind", "enums", "hint", "description"}
        self.by_name = dict(WELL_KNOWN)
        self.files = []
        self._pending = []
        self._conventions = {}

    def clear(self):
        self.nodes = {}
        self.by_name = dict(WELL_KNOWN)
        self.files = []
        self._pending = []
        self._conventions = {}

    # --- Loading --------------------------------------------------------

    @staticmethod
    def list_dir(path):
        """Return available MIB filenames / .zip archives in a directory."""
        path = Path(path)
        if not path.is_dir():
            return []
        return [
            item.name
            for item in sorted(path.iterdir())
            if item.is_file() and (item.suffix.lower() == ".zip" or item.suffix.lower() in MIB_SUFFIXES)
        ]

    def load_dir(self, path, only_files=None):
        """Load MIB files and .zip archives in a directory.

        When only_files is provided (a non-empty collection of filenames), only
        those files are loaded so a single selected vendor can be isolated.
        """
        path = Path(path)
        if not path.is_dir():
            return self
        allowed = set(only_files) if only_files is not None else None
        for item in sorted(path.iterdir()):
            if allowed is not None and item.name not in allowed:
                continue
            if item.suffix.lower() == ".zip":
                with zipfile.ZipFile(item) as archive:
                    for member in sorted(archive.namelist()):
                        if member.lower().endswith(MIB_SUFFIXES) and not member.endswith("/"):
                            self.load_text(archive.read(member).decode("utf-8", "replace"))
                            self.files.append(f"{item.name}:{member}")
            elif item.suffix.lower() in MIB_SUFFIXES:
                self.load_text(item.read_text("utf-8", "replace"))
                self.files.append(item.name)
        self._resolve()
        return self

    def reload(self, path, only_files=None):
        self.clear()
        return self.load_dir(path, only_files=only_files)

    def enterprise_prefixes(self):
        """Top-level enterprise OID prefixes (1.3.6.1.4.1.<pen>) in loaded MIBs."""
        ent = (1, 3, 6, 1, 4, 1)
        prefixes = sorted({oid[:7] for oid in self.nodes if len(oid) >= 7 and oid[:6] == ent})
        return prefixes

    def load_text(self, text):
        text = _strip_comments(text)
        for name, body, base, braces in _TEXTUAL_CONVENTION.findall(text):
            hint = _DISPLAY_HINT.search(body)
            self._conventions[name] = {
                "enums": _enums(braces),
                "hint": hint.group(1) if hint else None,
            }
        for name, kind, body, parent, number in _DEFINITION.findall(text):
            syntax = _SYNTAX.search(body)
            description = _DESCRIPTION.search(body)
            self._pending.append({
                "name": name,
                "kind": kind,
                "parent": parent,
                "number": int(number),
                "syntax": syntax.group(1) if syntax else None,
                "enums": _enums(syntax.group(2)) if syntax else None,
                "description": _clean(description.group(1)) if description else "",
            })

    def _resolve(self):
        """Turn parent-relative definitions into full OIDs (any order)."""
        pending = self._pending
        conventions = self._conventions
        progress = True
        while pending and progress:
            progress = False
            waiting = []
            for item in pending:
                parent = self.by_name.get(item["parent"])
                if parent is None:
                    waiting.append(item)
                    continue
                oid = parent + (item["number"],)
                convention = conventions.get(item["syntax"], {})
                self.by_name[item["name"]] = oid
                self.nodes[oid] = {
                    "name": item["name"],
                    "kind": item["kind"],
                    "enums": item["enums"] or convention.get("enums") or BUILTIN_ENUMS.get(item["syntax"]),
                    "hint": convention.get("hint"),
                    "description": item["description"],
                }
                progress = True
            pending = waiting
        self._pending = pending

    # --- Lookup ---------------------------------------------------------

    def name(self, oid):
        """Exact name of an OID, or None."""
        node = self.nodes.get(tuple(oid))
        return node["name"] if node else None

    def lookup(self, oid):
        """(node, index suffix) for an object instance, or (None, None).

        Object instances match their OBJECT-TYPE by longest prefix; anything
        else (traps, subtrees, models) must match exactly.
        """
        oid = tuple(oid)
        node = self.nodes.get(oid)
        if node:
            return node, ()
        for length in range(len(oid) - 1, 0, -1):
            node = self.nodes.get(oid[:length])
            if node:
                if node["kind"] == "OBJECT-TYPE":
                    return node, oid[length:]
                return None, None
        return None, None

    def describe(self, oid, value):
        """Readable name and value for one varbind, or None if not in a loaded MIB."""
        node, index = self.lookup(oid)
        if node is None:
            return None
        name = node["name"]
        if index and index != (0,):
            name = f"{name}[{'.'.join(str(part) for part in index)}]"
        return name, self.format_value(node, value)

    def format_value(self, node, value):
        text = str(value)
        if not re.fullmatch(r"-?\d+", text):
            return text
        number = int(text)
        if node["enums"] and number in node["enums"]:
            return node["enums"][number]
        hint = node["hint"] or ""
        match = re.fullmatch(r"d-(\d+)", hint)
        if match:
            places = int(match.group(1))
            return f"{number / 10 ** places:.{places}f}"
        return text

    def entries(self, prefix=()):
        """Every named node under prefix, in OID order, for a reference listing."""
        prefix = tuple(prefix)
        return [
            {
                "name": node["name"],
                "oid": ".".join(str(part) for part in oid),
                "kind": node["kind"],
                "description": node["description"],
            }
            for oid, node in sorted(self.nodes.items())
            if oid[: len(prefix)] == prefix
        ]
