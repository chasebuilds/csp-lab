import json
import shutil
import subprocess
from pathlib import Path

import pytest

from csp_lab.conformance import load_cases, run_case

CASES = load_cases()


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_conformance_case(case):
    ok, got = run_case(case)
    assert ok, f"{case['id']}: expected {case['expect']}, got {got} ({case['spec']})"


def test_case_ids_unique_and_hosts_reserved():
    ids = [c["id"] for c in CASES]
    assert len(ids) == len(set(ids))
    text = json.dumps(CASES)
    for host in ("a.com", "b.com", "google", "github"):
        assert host not in text


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_js_port_agrees_with_python():
    script = Path(__file__).with_name("js_conformance.cjs")
    out = subprocess.run(["node", str(script)], capture_output=True, text=True, check=True, timeout=60)
    data = json.loads(out.stdout)
    python = {c["id"]: run_case(c)[1] for c in CASES}
    mismatches = [r for r in data["results"] if r["got"] != python[r["id"]]]
    assert not mismatches
    import base64
    import hashlib

    assert data["sha"] == base64.b64encode(hashlib.sha256(b"alert(1)").digest()).decode()
