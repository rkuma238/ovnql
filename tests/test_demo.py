import json
import subprocess

import pytest


def ql(*w):
    p = subprocess.run(["ovnql", "--demo", "--json", *w], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout)


def test_sfc():
    assert {g["sfc_group"]: g["state"] for g in ql("show", "sfc", "groups")} == {"fw-chain": "redirecting", "ids-tap": "mirroring"}


@pytest.mark.parametrize("args,end", [(["--proto", "tcp", "--dport", "5432"], "arrived"), (["--proto", "tcp", "--dport", "22"], "drop")])
def test_path(args, end):
    assert ql("show", "path", "--from", "web1", "--to", "db1", *args)[-1]["action"] == end


def test_sql():
    assert ql("sql", "SELECT count(*) AS n FROM ovn_nb.Logical_Router") == [{"n": 2}]
