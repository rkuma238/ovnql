#!/usr/bin/env python3
"""Add OVN to a checkout of NVIDIA Auto Ontology.

    python integrations/auto_ontology/install.py /path/to/auto-ontology

Copies the connector and the parts of ovnql it needs into auto_ontology/connectors/
and registers the ovsdb:// scheme. No dependency or lock-file changes: everything
it imports is already part of Auto Ontology. Safe to run again after an update.
"""
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PARTS = ["engine.py", "match.py", "ranges.py", "regs.py", "views.py", "paths.py", "links.py", "ovsdb.py", "describe.py", "data/baseline_schema.json", "data/descriptions.json"]


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    conn = Path(sys.argv[1]) / "auto_ontology" / "connectors"
    reg = conn / "registry.py"
    if not reg.exists():
        sys.exit(f"error: {reg} not found. Point me at the top folder of an auto-ontology checkout.")
    text = reg.read_text()
    imp, entry = "from auto_ontology.connectors.ovn import OVNDatabase\n", '    "ovsdb": OVNDatabase,\n'
    marks = "from auto_ontology.connectors.postgres import PostgresDatabase\n", "CONNECTOR_REGISTRY: dict[str, type[SQLDatabase]] = {\n"
    new = text
    if imp not in new:
        if marks[0] not in new:
            sys.exit("error: registry.py has changed upstream; add the import and the \"ovsdb\" entry by hand")
        new = new.replace(marks[0], imp + marks[0], 1)
    if entry not in new:
        if marks[1] not in new:
            sys.exit("error: registry.py has changed upstream; add the import and the \"ovsdb\" entry by hand")
        new = new.replace(marks[1], marks[1] + entry, 1)
    pkg = conn / "_ovnql"
    shutil.rmtree(pkg, ignore_errors=True)
    (pkg / "data").mkdir(parents=True)
    (pkg / "__init__.py").write_text('"""Copied from ovnql by its install.py. Edit it there, not here."""\n')
    for p in PARTS:
        shutil.copy(HERE.parents[1] / "ovnql" / p, pkg / p)
    shutil.copy(HERE / "ovn.py", conn / "ovn.py")
    reg.write_text(new)
    print(f"OVN connector installed in {conn}\nNow set in .env:\n  CONNECTION_STRINGS=ovsdb://?nb=tcp:OVN_IP:6641&sb=tcp:OVN_IP:6642\nand restart Auto Ontology (docker compose up -d --build).")


main()
