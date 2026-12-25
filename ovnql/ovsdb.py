"""Read-only OVSDB access (RFC 7047) using only the standard library.

OVSDB reads are `transact` RPCs, so "read-only" is enforced here by building
every request in `_select()`; no other operation can be sent.
"""
from __future__ import annotations

import gzip
import json
import select as _select_mod
import socket
import ssl as _ssl
import threading
import time


class OvsdbError(Exception):
    pass


def from_wire(v):
    """OVSDB JSON -> plain Python (uuid -> str, set -> list, map -> dict)."""
    if isinstance(v, list) and len(v) == 2 and isinstance(v[0], str):
        tag, body = v
        if tag in ("uuid", "named-uuid"):
            return body
        if tag == "set":
            return [from_wire(x) for x in body]
        if tag == "map":
            return {str(from_wire(k)): from_wire(x) for k, x in body}
    return v


class Column:
    """Shape of one OVSDB column and how it is stored in DuckDB."""

    TYPES = {"string": "VARCHAR", "uuid": "VARCHAR", "integer": "BIGINT",
             "real": "DOUBLE", "boolean": "BOOLEAN"}

    def __init__(self, name, spec):
        t = spec["type"]
        self.name = name
        if isinstance(t, str):
            t = {"key": t}
        key = t["key"] if isinstance(t["key"], dict) else {"type": t["key"]}
        lo, hi = t.get("min", 1), t.get("max", 1)
        self.ref = key.get("refTable")
        self.optional = lo == 0
        if "value" in t:
            self.kind, self.sql = "map", "MAP(VARCHAR, VARCHAR)"
        elif hi == "unlimited" or hi > 1:
            self.kind, self.sql = "set", self.TYPES[key["type"]] + "[]"
        else:
            self.kind, self.sql = "scalar", self.TYPES[key["type"]]

    def load(self, v):
        v = from_wire(v)
        if self.kind == "map":
            v = v if isinstance(v, dict) else {}
            return {k: x if isinstance(x, str) else json.dumps(x) for k, x in v.items()}
        if self.kind == "set":
            return v if isinstance(v, list) else [] if v is None else [v]
        if isinstance(v, list):
            return v[0] if v else None
        return v


UUID = Column("_uuid", {"type": "uuid"})


def parse_schema(raw):
    return {t: {"_uuid": UUID, **{c: Column(c, s) for c, s in d["columns"].items()}}
            for t, d in raw["tables"].items()}


class Remote:
    """One database reachable at a comma-separated list of OVSDB remotes."""

    def __init__(self, remotes, database, timeout=30, tls=None, fallbacks=()):
        self.remotes = [r.strip() for r in remotes.split(",") if r.strip()]
        self.database, self.fallbacks = database, tuple(fallbacks)
        self.timeout, self.tls = timeout, tls or {}
        self.sock = None
        self.lock = threading.RLock()  # one conversation at a time per socket
        self.buf = b""
        self._id = 0
        self.raw_schema = None
        self.rpcs = 0
        self.bytes = 0

    # -- transport ---------------------------------------------------------
    def _dial(self, remote):
        kind, _, rest = remote.partition(":")
        if kind == "unix":
            s = socket.socket(socket.AF_UNIX)
            s.settimeout(min(self.timeout, 5))
            try:
                s.connect(rest)
            except OSError:
                s.close()
                raise
            return s
        if kind not in ("tcp", "ssl"):
            raise OvsdbError(f"unsupported remote {remote!r} (use unix:, tcp: or ssl:)")
        host, _, port = rest.rpartition(":")
        host = host.strip("[]")
        s = socket.create_connection((host, int(port)), min(self.timeout, 5))
        if kind == "ssl":
            if not self.tls.get("ca_cert"):
                s.close()
                raise OvsdbError("ssl: remotes need --ca-cert (and usually --certificate/--private-key)")
            ctx = _ssl.create_default_context(cafile=self.tls["ca_cert"])
            ctx.check_hostname = False  # OVN certificates are verified by CA, not hostname
            ctx.verify_flags &= ~_ssl.VERIFY_X509_STRICT  # ovs-pki CAs lack newer extensions
            if self.tls.get("certificate"):
                ctx.load_cert_chain(self.tls["certificate"], self.tls.get("private_key"))
            s = ctx.wrap_socket(s)
        return s

    def connect(self):
        if self.sock:
            return
        errors = []
        for r in self.remotes:
            try:
                self.sock, self.buf = self._dial(r), b""
                try:
                    self.raw_schema = self._rpc("get_schema", [self.database])
                except OvsdbError:
                    if not self.fallbacks:
                        raise
                    dbs = self._rpc("list_dbs", [])
                    hit = next((d for d in (self.database, *self.fallbacks) if d in dbs), None)
                    if not hit:
                        raise OvsdbError(f"server has databases {dbs}, expected one of {[self.database, *self.fallbacks]}") from None
                    self.database = hit
                    self.raw_schema = self._rpc("get_schema", [self.database])
                if not self._member_ok():
                    raise OvsdbError("cluster member is disconnected from its cluster")
                return
            except (OSError, OvsdbError, ValueError) as e:
                errors.append(f"{r}: {e}")
                self.close()
        raise OvsdbError(f"cannot reach {self.database}: " + "; ".join(errors))

    def _member_ok(self):
        try:
            rows = self._select("_Server", [("Database", [["name", "==", self.database]], ["connected"])])[0]
        except OvsdbError:
            return True  # very old servers have no _Server database
        return not rows or rows[0].get("connected", True)

    def close(self):
        if self.sock:
            self.sock.close()
        self.sock = None

    def _rpc(self, method, params):
        self._id += 1
        self.rpcs += 1
        self.sock.settimeout(self.timeout)
        self.sock.sendall(json.dumps({"method": method, "params": params, "id": self._id}).encode())
        deadline = time.monotonic() + self.timeout
        while True:
            msg = self._recv(deadline)
            if msg.get("method") == "echo":
                self.sock.sendall(json.dumps({"result": msg["params"], "error": None, "id": msg["id"]}).encode())
            elif msg.get("id") == self._id and "method" not in msg:
                if msg.get("error"):
                    raise OvsdbError(f"{method}: {msg['error']}")
                return msg["result"]

    def _pending(self):
        if isinstance(self.sock, _ssl.SSLSocket) and self.sock.pending():
            return True
        return bool(_select_mod.select([self.sock], [], [], 0.002)[0])

    def _recv(self, deadline):
        chunks, dec = [self.buf] if self.buf else [], json.JSONDecoder()
        fresh = bool(chunks)
        while True:
            if fresh and chunks[-1].rstrip().endswith(b"}") and not self._pending():
                data = b"".join(chunks)
                try:
                    msg, end = dec.raw_decode(data.decode())
                    self.buf = data.decode()[end:].lstrip().encode()
                    return msg
                except ValueError:
                    chunks = [data]
            left = deadline - time.monotonic()
            if left <= 0:
                raise OvsdbError(f"timed out after {self.timeout}s")
            self.sock.settimeout(left)
            try:
                c = self.sock.recv(1 << 20)
            except TimeoutError:
                raise OvsdbError(f"timed out after {self.timeout}s") from None
            except ConnectionError:
                c = b""
            if not c:
                raise OvsdbError("connection closed by server")
            self.bytes += len(c)
            chunks.append(c)
            fresh = True

    # -- the only data operation ------------------------------------------
    def _select(self, database, requests):
        ops = [{"op": "select", "table": t, "where": w, "columns": c} for t, w, c in requests]
        out = self._rpc("transact", [database, *ops])
        for r in out:
            if r and r.get("error"):
                raise OvsdbError(f"{r['error']}: {r.get('details', '')}")
        return [r["rows"] for r in out]

    def select(self, requests):
        """[(table, where, columns)] -> rows, all from one atomic snapshot."""
        with self.lock:
            reused = self.sock is not None
            self.connect()
            try:
                return self._select(self.database, requests)
            except (OSError, OvsdbError) as e:
                self.close()
                # ovsdb-server drops clients that stay idle. Reads are safe to repeat.
                if not reused or "timed out" in str(e):
                    raise
            self.connect()
            try:
                return self._select(self.database, requests)
            except (OSError, OvsdbError):
                self.close()
                raise

    def schema(self):
        with self.lock:
            if self.raw_schema is None:
                self.connect()
            return self.raw_schema


class Snapshot:
    """Same interface as Remote, over a file written by `ovnql snapshot`."""

    def __init__(self, dump):
        self.dump, self.raw_schema = dump, dump["schema"]
        self.rpcs = self.bytes = 0

    def schema(self):
        return self.raw_schema

    def close(self):
        pass

    def select(self, requests):
        return [[{c: r[c] for c in cols} for r in self.dump["rows"].get(t, [])
                 if all(self._ok(r[c], op, v) for c, op, v in where)]
                for t, where, cols in requests]

    @staticmethod
    def _ok(have, op, want):
        a, b = from_wire(have), from_wire(want)
        if op == "==":
            return a == b
        if op == "includes" and isinstance(b, dict):
            return all(a.get(k) == v for k, v in b.items())
        raise OvsdbError(f"snapshot does not support {op}")


def take_snapshot(remote):
    schema = remote.schema()
    tables = [t for t in schema["tables"] if t not in ("SSL", "Connection")]
    reqs = [(t, [], ["_uuid", *schema["tables"][t]["columns"]]) for t in tables]
    return {"schema": schema, "rows": dict(zip(tables, remote.select(reqs)))}


def load_snapshot(path):
    with open(path, "rb") as f:
        raw = f.read()
    return json.loads(gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw)
