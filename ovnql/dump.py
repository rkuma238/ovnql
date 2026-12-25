"""Parse `ovsdb-client dump` text files into Snapshot-compatible OVSDB data.

Supports both standard OVN (OVN_Northbound / OVN_Southbound) and OVN-IC
(OVN_IC_Northbound / OVN_IC_Southbound) dump files, plain text or gzipped.
"""
from __future__ import annotations

import gzip
import json
import os
import re
from pathlib import Path

from .ovsdb import OvsdbError, Snapshot

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
INT_RE = re.compile(r"^-?[0-9]+$")
FLOAT_RE = re.compile(r"^-?[0-9]+\.[0-9]+([eE][+-]?[0-9]+)?$")

IC_NB_TABLES = {"IC_NB_Global", "Transit_Switch", "Transit_Router", "Transit_Router_Port"}
IC_SB_TABLES = {"IC_SB_Global", "Availability_Zone", "Gateway", "Route"}


def _col_map(val="string"):
    return {"type": {"key": "string", "value": val, "min": 0, "max": "unlimited"}}


def _col_set(key="string", ref=None):
    k = {"type": key, "refTable": ref} if ref else key
    return {"type": {"key": k, "min": 0, "max": "unlimited"}}


def _col_opt(key="string", ref=None):
    k = {"type": key, "refTable": ref} if ref else key
    return {"type": {"key": k, "min": 0, "max": 1}}


def _col_req(key="string", ref=None):
    if ref:
        return {"type": {"key": {"type": key, "refTable": ref}}}
    return {"type": key}


_CONN_COLS = {
    "target": _col_req("string"),
    "max_backoff": _col_opt("integer"),
    "inactivity_probe": _col_opt("integer"),
    "other_config": _col_map(),
    "external_ids": _col_map(),
    "is_connected": _col_req("boolean"),
    "status": _col_map(),
}

_SSL_COLS = {
    "private_key": _col_req("string"),
    "certificate": _col_req("string"),
    "ca_cert": _col_req("string"),
    "bootstrap_ca_cert": _col_req("boolean"),
    "ssl_protocols": _col_req("string"),
    "ssl_ciphers": _col_req("string"),
    "ssl_ciphersuites": _col_req("string"),
    "external_ids": _col_map(),
}

IC_BASELINE_SCHEMA = {
    "ovn_nb": {
        "name": "OVN_IC_Northbound",
        "version": "1.2.0",
        "tables": {
            "IC_NB_Global": {
                "columns": {
                    "nb_ic_cfg": _col_req("integer"),
                    "sb_ic_cfg": _col_req("integer"),
                    "external_ids": _col_map(),
                    "connections": _col_set("uuid", "Connection"),
                    "ssl": _col_opt("uuid", "SSL"),
                    "options": _col_map(),
                }
            },
            "Transit_Switch": {
                "columns": {
                    "name": _col_req("string"),
                    "other_config": _col_map(),
                    "external_ids": _col_map(),
                }
            },
            "Transit_Router": {
                "columns": {
                    "name": _col_req("string"),
                    "ports": _col_set("uuid", "Transit_Router_Port"),
                    "other_config": _col_map(),
                    "external_ids": _col_map(),
                }
            },
            "Transit_Router_Port": {
                "columns": {
                    "name": _col_req("string"),
                    "tr_uuid": _col_req("uuid"),
                    "mac": _col_req("string"),
                    "chassis": _col_req("string"),
                    "networks": _col_set("string"),
                    "other_config": _col_map(),
                }
            },
            "Connection": {"columns": _CONN_COLS},
            "SSL": {"columns": _SSL_COLS},
        },
    },
    "ovn_sb": {
        "name": "OVN_IC_Southbound",
        "version": "2.2.0",
        "tables": {
            "IC_SB_Global": {
                "columns": {
                    "nb_ic_cfg": _col_req("integer"),
                    "external_ids": _col_map(),
                    "connections": _col_set("uuid", "Connection"),
                    "ssl": _col_opt("uuid", "SSL"),
                    "options": _col_map(),
                }
            },
            "Availability_Zone": {
                "columns": {
                    "name": _col_req("string"),
                    "nb_ic_cfg": _col_req("integer"),
                }
            },
            "Gateway": {
                "columns": {
                    "name": _col_req("string"),
                    "hostname": _col_req("string"),
                    "availability_zone": _col_req("uuid", "Availability_Zone"),
                    "encaps": _col_set("uuid", "Encap"),
                    "external_ids": _col_map(),
                }
            },
            "Encap": {
                "columns": {
                    "type": _col_req("string"),
                    "options": _col_map(),
                    "ip": _col_req("string"),
                    "gateway_name": _col_req("string"),
                }
            },
            "Datapath_Binding": {
                "columns": {
                    "transit_switch": _col_req("string"),
                    "type": _col_opt("string"),
                    "nb_ic_uuid": _col_opt("uuid"),
                    "tunnel_key": _col_req("integer"),
                    "external_ids": _col_map(),
                }
            },
            "Port_Binding": {
                "columns": {
                    "logical_port": _col_req("string"),
                    "type": _col_opt("string"),
                    "transit_switch": _col_req("string"),
                    "availability_zone": _col_req("uuid", "Availability_Zone"),
                    "tunnel_key": _col_req("integer"),
                    "gateway": _col_req("string"),
                    "encap": _col_opt("uuid", "Encap"),
                    "address": _col_req("string"),
                    "nb_ic_uuid": _col_opt("uuid"),
                    "external_ids": _col_map(),
                }
            },
            "Route": {
                "columns": {
                    "transit_switch": _col_req("string"),
                    "availability_zone": _col_req("uuid", "Availability_Zone"),
                    "route_table": _col_req("string"),
                    "ip_prefix": _col_req("string"),
                    "nexthop": _col_req("string"),
                    "origin": _col_req("string"),
                    "external_ids": _col_map(),
                }
            },
            "Address_Set": {
                "columns": {
                    "name": _col_req("string"),
                    "addresses": _col_set("string"),
                    "availability_zone": _col_req("uuid", "Availability_Zone"),
                    "external_ids": _col_map(),
                }
            },
            "Service_Monitor": {
                "columns": {
                    "ip": _col_req("string"),
                    "port": _col_req("integer"),
                    "protocol": _col_opt("string"),
                    "logical_port": _col_req("string"),
                    "src_mac": _col_req("string"),
                    "src_ip": _col_req("string"),
                    "status": _col_opt("string"),
                    "source_availability_zone": _col_req("uuid", "Availability_Zone"),
                    "target_availability_zone": _col_req("uuid", "Availability_Zone"),
                    "type": _col_opt("string"),
                    "options": _col_map(),
                    "external_ids": _col_map(),
                }
            },
            "Connection": {"columns": _CONN_COLS},
            "SSL": {"columns": _SSL_COLS},
        },
    },
}


# -- OVSDB text literal parser ---------------------------------------------
class _Atom:
    """Distinguishes quoted string atoms from unquoted atoms during type inference."""

    __slots__ = ("value", "quoted")

    def __init__(self, value: str, quoted: bool):
        self.value = value
        self.quoted = quoted


_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "a": "\a", "b": "\b", "f": "\f", "v": "\v", '"': '"', "\\": "\\"}


class _Parser:
    def __init__(self, text: str):
        self.s = text
        self.n = len(text)
        self.i = 0

    def _ws(self):
        while self.i < self.n and self.s[self.i] in " \t\r\n":
            self.i += 1

    def parse(self):
        self._ws()
        if self.i >= self.n:
            return _Atom("", False)
        c = self.s[self.i]
        if c == "[":
            return self._list()
        if c == "{":
            return self._map()
        return self._atom("")

    def _quoted(self) -> _Atom:
        self.i += 1  # skip opening '"'
        out = []
        while self.i < self.n:
            c = self.s[self.i]
            self.i += 1
            if c == '"':
                return _Atom("".join(out), True)
            if c == "\\" and self.i < self.n:
                e = self.s[self.i]
                self.i += 1
                if e in _ESCAPES:
                    out.append(_ESCAPES[e])
                elif e == "x" and self.i + 2 <= self.n:
                    out.append(chr(int(self.s[self.i:self.i + 2], 16)))
                    self.i += 2
                elif e == "u" and self.i + 4 <= self.n:
                    out.append(chr(int(self.s[self.i:self.i + 4], 16)))
                    self.i += 4
                elif e in "01234567":
                    j = self.i
                    while j < self.n and j < self.i + 2 and self.s[j] in "01234567":
                        j += 1
                    out.append(chr(int(e + self.s[self.i:j], 8)))
                    self.i = j
                else:
                    out.append(e)
            else:
                out.append(c)
        return _Atom("".join(out), True)

    def _atom(self, stop: str) -> _Atom:
        self._ws()
        if self.i < self.n and self.s[self.i] == '"':
            return self._quoted()
        start = self.i
        while self.i < self.n and self.s[self.i] not in stop:
            self.i += 1
        return _Atom(self.s[start:self.i].strip(), False)

    def _list(self) -> list:
        self.i += 1  # skip '['
        items = []
        self._ws()
        if self.i < self.n and self.s[self.i] == "]":
            self.i += 1
            return items
        while self.i < self.n:
            items.append(self._atom(",]"))
            self._ws()
            if self.i < self.n and self.s[self.i] == ",":
                self.i += 1
                continue
            if self.i < self.n and self.s[self.i] == "]":
                self.i += 1
            break
        return items

    def _map(self) -> dict:
        self.i += 1  # skip '{'
        out = {}
        self._ws()
        if self.i < self.n and self.s[self.i] == "}":
            self.i += 1
            return out
        while self.i < self.n:
            k = self._atom("=,}")
            self._ws()
            if self.i < self.n and self.s[self.i] == "=":
                self.i += 1
                v = self._atom(",}")
            else:
                v = _Atom("", False)
            out[k.value] = v
            self._ws()
            if self.i < self.n and self.s[self.i] == ",":
                self.i += 1
                continue
            if self.i < self.n and self.s[self.i] == "}":
                self.i += 1
            break
        return out


def parse_cell(text: str):
    return _Parser(text.strip()).parse()


# -- Table slicing ---------------------------------------------------------
def parse_dump_tables(text: str) -> dict[str, tuple[list[str], list[dict[str, object]]]]:
    """Parse `ovsdb-client dump` text into {table: (columns, [parsed_row_dict])}."""
    lines = text.splitlines()
    tables: dict[str, tuple[list[str], list[dict[str, object]]]] = {}
    i, n = 0, len(lines)
    while i < n:
        line = lines[i].rstrip()
        if line.endswith(" table") and i + 2 < n and re.fullmatch(r"[- ]+", lines[i + 2].strip()) and "-" in lines[i + 2]:
            tname = line[:-6].strip()
            hdr = lines[i + 1]
            sep = lines[i + 2]
            spans = [(m.start(), m.end()) for m in re.finditer(r"-+", sep)]
            cols = [hdr[s:e].strip() for s, e in spans]
            rows = []
            j = i + 3
            while j < n and lines[j].strip():
                row_line = lines[j]
                row = {}
                for idx, (s, e) in enumerate(spans):
                    raw = row_line[s:] if idx == len(spans) - 1 else row_line[s:e]
                    row[cols[idx]] = parse_cell(raw)
                rows.append(row)
                j += 1
            tables[tname] = (cols, rows)
            i = j
        else:
            i += 1
    if not tables:
        raise OvsdbError("no OVSDB tables found (expected `ovsdb-client dump` text format)")
    return tables


# -- Schema detection, inference, and wire conversion ----------------------
def _atom_kind(atom: _Atom) -> str:
    if atom.quoted:
        return "string"
    v = atom.value
    if v in ("true", "false"):
        return "boolean"
    if UUID_RE.match(v):
        return "uuid"
    if INT_RE.match(v):
        return "integer"
    if FLOAT_RE.match(v):
        return "real"
    return "string"


def _merge_types(kinds: set[str]) -> str:
    if not kinds:
        return "string"
    if len(kinds) == 1:
        return next(iter(kinds))
    if kinds <= {"integer", "real"}:
        return "real"
    return "string"


def _infer_col_spec(values: list) -> dict:
    has_map = any(isinstance(v, dict) for v in values)
    if has_map:
        return _col_map()
    has_list = any(isinstance(v, list) for v in values)
    has_multi = any(isinstance(v, list) and len(v) > 1 for v in values)
    has_non_empty_list = any(isinstance(v, list) and len(v) >= 1 for v in values)
    atoms = []
    for v in values:
        if isinstance(v, list):
            atoms.extend(v)
        elif isinstance(v, _Atom):
            atoms.append(v)
    key_type = _merge_types({_atom_kind(a) for a in atoms})
    if has_multi or has_non_empty_list:
        return _col_set(key_type)
    if has_list:
        return _col_opt(key_type)
    return _col_req(key_type)


def _encode_atom(atom, typ: str):
    raw = atom.value if isinstance(atom, _Atom) else str(atom)
    if typ == "uuid":
        return ["uuid", raw]
    if typ == "integer":
        return int(raw)
    if typ == "real":
        return float(raw)
    if typ == "boolean":
        return raw.lower() == "true"
    return raw


def _col_shape(spec: dict) -> tuple[str, str, str | None]:
    t = spec["type"]
    if isinstance(t, str):
        return "scalar", t, None
    key = t["key"] if isinstance(t["key"], dict) else {"type": t["key"]}
    ktype = key["type"]
    if "value" in t:
        val = t["value"] if isinstance(t["value"], dict) else {"type": t["value"]}
        return "map", ktype, val["type"]
    hi = t.get("max", 1)
    if hi == "unlimited" or hi > 1:
        return "set", ktype, None
    return "scalar", ktype, None


def _to_wire(parsed, spec: dict):
    kind, ktype, vtype = _col_shape(spec)
    if kind == "map":
        if isinstance(parsed, dict):
            return ["map", [[_encode_atom(k, ktype), _encode_atom(v, vtype)] for k, v in parsed.items()]]
        return ["map", []]
    if kind == "set":
        if isinstance(parsed, list):
            return ["set", [_encode_atom(x, ktype) for x in parsed]]
        return ["set", [_encode_atom(parsed, ktype)]]
    if isinstance(parsed, list):
        if not parsed:
            return ["set", []]
        return _encode_atom(parsed[0], ktype)
    return _encode_atom(parsed, ktype)


def _standard_baseline() -> dict:
    return json.loads((Path(__file__).parent / "data/baseline_schema.json").read_text())


def detect_db_kind(table_names: set[str], side: str) -> tuple[str, bool]:
    """Return (database_name, is_ic) from the tables present in a dump."""
    if table_names & IC_NB_TABLES:
        return "OVN_IC_Northbound", True
    if table_names & IC_SB_TABLES:
        return "OVN_IC_Southbound", True
    if "NB_Global" in table_names or "Logical_Switch" in table_names:
        return "OVN_Northbound", False
    if "SB_Global" in table_names or "Logical_Flow" in table_names or "Chassis" in table_names:
        return "OVN_Southbound", False
    return ("OVN_Northbound" if side == "ovn_nb" else "OVN_Southbound"), False


def is_dump_path(spec: str | None) -> bool:
    """True if spec looks like a local dump file rather than a tcp:/ssl:/unix: remote."""
    if not spec:
        return False
    s = spec.strip()
    if s.startswith("file:"):
        return True
    first = s.split(",", 1)[0].strip()
    if first.startswith(("unix:", "tcp:", "ssl:", "punix:", "ptcp:", "pssl:")):
        return False
    return True


def resolve_dump_path(spec: str) -> str:
    s = spec.strip()
    if s.startswith("file:"):
        s = s[5:]
    return os.path.expanduser(s)


def load_dump(path: str, side: str) -> Snapshot:
    """Load an `ovsdb-client dump` file into a Snapshot with full schema."""
    p = resolve_dump_path(path)
    try:
        with open(p, "rb") as f:
            raw = f.read()
    except OSError as e:
        raise OvsdbError(f"cannot read dump {path!r}: {e}") from e
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise OvsdbError(f"cannot decode dump {path!r} as UTF-8: {e}") from e

    parsed_tables = parse_dump_tables(text)
    db_name, is_ic = detect_db_kind(set(parsed_tables), side)
    base_all = IC_BASELINE_SCHEMA if is_ic else _standard_baseline()
    # Match baseline side by detected DB name (handles swapped or single-side loads too).
    base_side = "ovn_nb" if db_name in ("OVN_Northbound", "OVN_IC_Northbound") else "ovn_sb"
    base_tables = base_all[base_side]["tables"]

    schema_tables = {}
    wire_rows = {}
    for tname, (cols, rows) in parsed_tables.items():
        base_cols = base_tables.get(tname, {}).get("columns", {})
        col_specs = {}
        for c in cols:
            if c == "_uuid":
                continue
            if c in base_cols:
                col_specs[c] = base_cols[c]
            else:
                col_specs[c] = _infer_col_spec([r[c] for r in rows])
        schema_tables[tname] = {"columns": col_specs}
        t_rows = []
        for r in rows:
            item = {}
            if "_uuid" in r:
                item["_uuid"] = ["uuid", r["_uuid"].value if isinstance(r["_uuid"], _Atom) else str(r["_uuid"])]
            for c, spec in col_specs.items():
                item[c] = _to_wire(r[c], spec)
            t_rows.append(item)
        wire_rows[tname] = t_rows

    schema = {"name": db_name, "version": base_all[base_side].get("version", "0.0.0"), "tables": schema_tables}
    return Snapshot({"schema": schema, "rows": wire_rows})


def is_ic_schema(raw_schema: dict | None) -> bool:
    if not raw_schema:
        return False
    name = raw_schema.get("name", "")
    if name in ("OVN_IC_Northbound", "OVN_IC_Southbound"):
        return True
    tables = set(raw_schema.get("tables", {}))
    return bool(tables & (IC_NB_TABLES | IC_SB_TABLES))
