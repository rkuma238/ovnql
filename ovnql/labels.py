"""ACL labels, conntrack labels and external_ids tags.

ovn-controller writes the ACL `label` into the connection-tracking entry, so
`labels=0x...` in `ovs-appctl dpctl/dump-conntrack` leads back to the rule:

  bits 96-127  ACL label
  bits 80-95   ACL id (allow-established ACLs) or a tunnel interface id (bit 8 set)
  bits 17-24   network function id, valid when bit 7 is set
"""
from __future__ import annotations

from .engine import OvnqlError

COLS = {"found_in": "VARCHAR", "kind": "VARCHAR", "value": "VARCHAR", "object": "VARCHAR", "name": "VARCHAR", "detail": "VARCHAR", "ct_label": "VARCHAR", "next_command": "VARCHAR", "uuid": "VARCHAR"}
SHOW = {"Logical_Switch": "sw", "Logical_Switch_Port": "port", "Logical_Router": "routers", "Logical_Router_Port": "interfaces", "Port_Group": "port-groups", "Address_Set": "address-sets"}


def ct_label(label):
    return hex(label << 96)


def decode(value):
    out = {"label": value >> 96, "nf_id": (value >> 17) & 0xFF if value >> 7 & 1 else None, "acl_id": None, "tunnel_if": None}
    mid = value >> 80 & 0xFFFF
    if mid:
        out["tunnel_if" if value >> 8 & 1 else "acl_id"] = mid
    return out


def find(engine, text=None):
    base = {(s, t) for s in ("ovn_nb", "ovn_sb") if engine.active(s) for t in engine.tables(s) if t != "Logical_Flow"}
    data, rows = engine.fetch(base), []
    get = lambda s, t: data.get((s, t), [])
    owner = {}
    for t, what in (("Logical_Switch", "sw"), ("Port_Group", "group")):
        for r in get("ovn_nb", t):
            for u in r["acls"]:
                owner.setdefault(u, []).append((what, r["name"]))

    def add(side, kind, value, obj, name, detail="", ct=None, cmd="", uuid=None):
        rows.append(dict(zip(COLS, (side, kind, str(value), obj, name, detail, ct, cmd and "show " + cmd, uuid))))

    def acl(a, kind, value):
        for what, name in owner.get(a["_uuid"], [("", "?")]):
            add("NB", kind, value, "ACL", a["name"] or f"priority {a['priority']}", f"{name} {'in' if a['direction'] == 'to-lport' else 'out'} priority {a['priority']} {a['action']}: {a['match']}",
                ct_label(a["label"]) if a["label"] else None, f"acl --{what} {name}" if what else "acl", a["_uuid"])

    acls = get("ovn_nb", "ACL")
    if text and "=" not in text:
        try:
            value = int(text, 0)
        except ValueError:
            value = None
        if value is None or value < 0 or value >> 128:
            raise OvnqlError(f"{text!r} is not a label: use an ACL label (1234), a conntrack label (0x4d2...) or a tag (owner=dba)")
        if not text.lower().startswith("0x"):
            for a in acls:
                if a["label"] == value and value:
                    acl(a, "ACL label", value)
            return rows
        d = decode(value)
        if d["label"]:
            before = len(rows)
            for a in acls:
                if a["label"] == d["label"]:
                    acl(a, "ACL label", d["label"])
            if len(rows) == before:
                add("NB" if acls else "conntrack", "ACL label", d["label"], "ACL", "-", "no ACL has this label now" if acls else "NB not read")
        if d["acl_id"]:
            hit = [r["_uuid"] for r in get("ovn_sb", "ACL_ID") if r["id"] == d["acl_id"]]
            named = [a for a in acls if a["_uuid"] in hit]
            for a in named:
                acl(a, "ACL id", d["acl_id"])
            if not named:
                add("conntrack", "ACL id or tunnel interface", d["acl_id"], "-", "-", "no ACL uses this id")
        if d["tunnel_if"]:
            add("conntrack", "tunnel interface", d["tunnel_if"], "-", "-", "the reply goes back through this tunnel interface")
        if d["nf_id"] is not None:
            if not get("ovn_nb", "NB_Global"):
                add("conntrack", "network function id", d["nf_id"], "Network_Function", "-", "NB not read, so its name is unknown")
            for f in get("ovn_nb", "Network_Function"):
                if f["id"] == d["nf_id"]:
                    add("NB", "network function id", d["nf_id"], "Network_Function", f["name"], "this connection was sent through it", None, "sfc functions", f["_uuid"])
        return rows
    key, _, want = (text or "").partition("=")
    for (side, t), rs in sorted(data.items()):
        for r in rs:
            for k, v in (r.get("external_ids") or {}).items():
                if text and (k != key or (want and v != want)):
                    continue
                if not text and side == "ovn_sb":
                    continue  # SB tags are mostly OVN's own bookkeeping
                name = str(r.get("name") or r.get("logical_port") or r["_uuid"][:8])
                if t == "ACL" and side == "ovn_nb":
                    acl(r, "tag", f"{k}={v}")
                else:
                    add(side[4:].upper(), "tag", f"{k}={v}", t, name, "", None, f"{SHOW[t]} {name}" if t in SHOW and side == "ovn_nb" else "", r["_uuid"])
    if not text:
        for a in acls:
            if a["label"]:
                acl(a, "ACL label", a["label"])
    return sorted(rows, key=lambda r: (r["kind"], r["value"], r["object"], r["name"]))
