#!/usr/bin/env python3
"""Cross-Engine Cryptographic, Sharding & Rule Parity Verifier (Python stdlib vs JS)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, Sequence

from ralphguard_crypto import blake2b256_hex, inspect_alephium_address
from ralphguard_engine import audit_ralph_contract, verify_blockflow_dag, verify_sutxo_aps

STAGE_ROOT = Path(__file__).resolve().parent.parent


def run_parity_check() -> Dict[str, Any]:
    sutxo = json.loads((STAGE_ROOT / "fixtures" / "sutxo_aps_bundles.json").read_text(encoding="utf-8"))
    dag = json.loads((STAGE_ROOT / "fixtures" / "blockflow_dag_bundles.json").read_text(encoding="utf-8"))
    vuln = (STAGE_ROOT / "fixtures" / "vulnerable_vault.ral").read_text(encoding="utf-8")
    hard = (STAGE_ROOT / "fixtures" / "hardened_vault.ral").read_text(encoding="utf-8")

    sp_ok = verify_sutxo_aps(sutxo["compliant"])
    sp_bad = verify_sutxo_aps(sutxo["broken"])
    dg_ok = verify_blockflow_dag(dag["healthy"])
    dg_bad = verify_blockflow_dag(dag["broken"])
    av = audit_ralph_contract(vuln, "vulnerable_vault.ral")
    ah = audit_ralph_contract(hard, "hardened_vault.ral")
    caller_info = inspect_alephium_address(sutxo["compliant"]["caller_address"])

    checks = {
        "blake2b256_empty_rfc7693": blake2b256_hex("") == "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8",
        "caller_group_zero": caller_info["valid"] is True and caller_info["group"] == 0,
        "sutxo_compliant_passed": sp_ok["passed"] is True and sp_ok["score"] == 100,
        "sutxo_broken_all7": sp_bad["passed"] is False and sp_bad["finding_count"] == 7,
        "dag_healthy_passed": dg_ok["passed"] is True and dg_ok["score"] == 100,
        "dag_broken_all6": dg_bad["passed"] is False and dg_bad["finding_count"] == 6,
        "ralph_vuln_all16": av["finding_count"] == 16 and av["score"] == 0,
        "ralph_hard_zero": ah["finding_count"] == 0 and ah["score"] == 100,
    }
    return {
        "ok": all(checks.values()),
        "checks": checks,
        "blake2b256_abc": blake2b256_hex("abc"),
        "caller_djb2": caller_info["djb2_int32"],
        "caller_group": caller_info["group"],
        "sutxo_compliant_merkle_root": sp_ok["merkle_root_sha256"],
        "ralph_vuln_rules": [f["rule_id"] for f in av["findings"]],
        "ralph_hard_rules": [f["rule_id"] for f in ah["findings"]],
    }


def main(argv: Sequence[str]) -> int:
    if not argv:
        sys.stderr.write("HOLD: pass --verify-parity or --version\n")
        return 3
    if argv[0] == "--version":
        sys.stdout.write("ralphguard-parity-verifier 1.0.0\n")
        return 0
    if argv[0] == "--verify-parity" and len(argv) == 1:
        res = run_parity_check()
        sys.stdout.write(json.dumps(res, indent=2) + "\n")
        return 0 if res["ok"] else 1
    sys.stderr.write(f"ERROR: unsupported args {list(argv)}\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
