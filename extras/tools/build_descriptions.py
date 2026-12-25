"""Rebuild ovnql/data/descriptions.json from OVN's own schema docs.

Usage: python tools/build_descriptions.py PATH_TO_OVN_SOURCE
Text comes from ovn-nb.xml and ovn-sb.xml (Open Virtual Network, Apache-2.0).
"""
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def text(e):
    """Element text, writing <ref column="x"/> as x."""
    out = [e.text or ""]
    for c in e:
        out.append((c.get("column") or c.get("table") or c.get("db") or "") if c.tag == "ref" else text(c))
        out.append(c.tail or "")
    return "".join(out)


def first(e, limit=280):
    p = e.find("p")
    s = re.sub(r"\s+", " ", text(p if p is not None else e)).strip()
    m = re.match(r"(.+?[.:])(?= [A-Z]|$)", s)
    s = (m[1] if m else s).rstrip(":")
    return s if len(s) <= limit else s[:limit].rsplit(" ", 1)[0] + "..."


out = {}
for side, f in (("ovn_nb", "ovn-nb.xml"), ("ovn_sb", "ovn-sb.xml")):
    for t in ET.parse(Path(sys.argv[1]) / f).getroot().iter("table"):
        if not t.get("name"):
            continue
        body = first(t)
        cols = {}
        for c in t.iter("column"):
            if c.get("name") and not c.get("key") and c.get("name") not in cols and (d := first(c)):
                cols[c.get("name")] = d
        out[f"{side}.{t.get('name')}"] = {"text": ". ".join(filter(None, [(t.get("title") or "").strip(), body])), "columns": cols}
Path("ovnql/data/descriptions.json").write_text(json.dumps(out, separators=(",", ":"), sort_keys=True))
print(len(out), "tables,", sum(len(v["columns"]) for v in out.values()), "columns")
