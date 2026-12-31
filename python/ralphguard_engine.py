#!/usr/bin/env python3
"""Pure Python 3 stdlib Alephium sUTXO APS, BlockFlow 4x4 DAG & Ralph Static Auditor.

Exact cross-engine mirror of lib/ralphguard_engine.mjs (APS-01..07, DAG-01..06, RALPH-01..16).
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from ralphguard_crypto import (
    ALEPHIUM_GROUPS,
    MIN_CONTRACT_DEPOSIT_ATTO,
    MIN_GAS_AMOUNT,
    MIN_GAS_PRICE_ATTO,
    MIN_UTXO_DUST_ATTO,
    blockflow_chain_index,
    compute_bundle_merkle_root,
    inspect_alephium_address,
)

MAX_U256 = (1 << 256) - 1

APS_SEV = {
    "APS-01": "CRITICAL",
    "APS-02": "CRITICAL",
    "APS-03": "CRITICAL",
    "APS-04": "CRITICAL",
    "APS-05": "HIGH",
    "APS-06": "HIGH",
    "APS-07": "MEDIUM",
}
DAG_SEV = {
    "DAG-01": "CRITICAL",
    "DAG-02": "CRITICAL",
    "DAG-03": "HIGH",
    "DAG-04": "HIGH",
    "DAG-05": "HIGH",
    "DAG-06": "MEDIUM",
}
RALPH_SEV = {
    "RALPH-01": "CRITICAL",
    "RALPH-02": "CRITICAL",
    "RALPH-03": "CRITICAL",
    "RALPH-04": "CRITICAL",
    "RALPH-05": "CRITICAL",
    "RALPH-06": "HIGH",
    "RALPH-07": "HIGH",
    "RALPH-08": "HIGH",
    "RALPH-09": "HIGH",
    "RALPH-10": "HIGH",
    "RALPH-11": "HIGH",
    "RALPH-12": "MEDIUM",
    "RALPH-13": "MEDIUM",
    "RALPH-14": "MEDIUM",
    "RALPH-15": "MEDIUM",
    "RALPH-16": "MEDIUM",
}


def _parse_int_safe(val: Any) -> Optional[int]:
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, str) and re.fullmatch(r"-?\d+", val.strip()):
        return int(val.strip())
    return None


def verify_sutxo_aps(bundle: Dict[str, Any]) -> Dict[str, Any]:
    inputs = list(bundle.get("inputs", []))
    outputs = list(bundle.get("outputs", []))
    approvals = list(bundle.get("aps_approvals", []))
    mints = dict(bundle.get("declared_mints") or {})
    burns = dict(bundle.get("declared_burns") or {})
    gas_amount = _parse_int_safe(bundle.get("gas_amount", 0)) or 0
    gas_price = _parse_int_safe(bundle.get("gas_price_atto", 0)) or 0
    gas_fee = gas_amount * gas_price
    expected_root = bundle.get("expected_merkle_root")

    findings: List[Dict[str, str]] = []

    def add(rule_id: str, detail: str) -> None:
        findings.append({"rule_id": rule_id, "severity": APS_SEV[rule_id], "detail": detail})

    in_alph = 0
    out_alph = 0
    in_tokens: Dict[str, int] = {}
    out_tokens: Dict[str, int] = {}
    leaves: List[str] = []

    for idx, item in enumerate(inputs):
        amt = _parse_int_safe(item.get("alph_atto", 0)) or 0
        in_alph += amt
        for tid, tv in (item.get("tokens") or {}).items():
            in_tokens[tid] = in_tokens.get(tid, 0) + (_parse_int_safe(tv) or 0)
        leaves.append(f"in|{idx}|{item.get('address', '')}|{amt}")

    dust_violations = 0
    for idx, item in enumerate(outputs):
        amt = _parse_int_safe(item.get("alph_atto", 0)) or 0
        out_alph += amt
        is_c = bool(item.get("is_contract", False))
        if is_c and amt < MIN_CONTRACT_DEPOSIT_ATTO:
            dust_violations += 1
        if not is_c and amt < MIN_UTXO_DUST_ATTO:
            dust_violations += 1
        for tid, tv in (item.get("tokens") or {}).items():
            out_tokens[tid] = out_tokens.get(tid, 0) + (_parse_int_safe(tv) or 0)
        leaves.append(f"out|{idx}|{item.get('address', '')}|{amt}|{'C' if is_c else 'A'}")

    if in_alph != out_alph + gas_fee:
        add("APS-01", f"in_alph={in_alph} != out_alph({out_alph}) + gas_fee({gas_fee})")

    all_tids = set(in_tokens) | set(out_tokens) | set(mints) | set(burns)
    imbalanced = []
    for tid in sorted(all_tids):
        lhs = in_tokens.get(tid, 0) + (_parse_int_safe(mints.get(tid, 0)) or 0)
        rhs = out_tokens.get(tid, 0) + (_parse_int_safe(burns.get(tid, 0)) or 0)
        if lhs != rhs:
            imbalanced.append(f"{tid}:{lhs}!={rhs}")
    if imbalanced:
        add("APS-02", "Token conservation mismatch: " + "; ".join(imbalanced))

    caller_group = None
    contract_group = None
    caller_addr = bundle.get("caller_address")
    contract_addr = bundle.get("contract_address")
    if caller_addr and contract_addr:
        ci = inspect_alephium_address(caller_addr)
        ti = inspect_alephium_address(contract_addr)
        caller_group = ci["group"] if ci["valid"] else None
        contract_group = ti["group"] if ti["valid"] else None
        if not ci["valid"] or not ti["valid"]:
            add("APS-03", "Invalid caller or contract address")
        elif not ci["groupless"] and caller_group != contract_group:
            add("APS-03", f"Cross-group contract call forbidden: {caller_group} != {contract_group}")
        leaves.append(f"call|{caller_addr}|{contract_addr}|{caller_group}|{contract_group}")

    if dust_violations > 0:
        add("APS-04", f"{dust_violations} output(s) below minimalContractDeposit or dust floor")

    bad_ap = 0
    for ap in approvals:
        cap = _parse_int_safe(ap.get("max_amount"))
        if cap is None or cap <= 0 or cap >= MAX_U256 or ap.get("unbounded") is True:
            bad_ap += 1
    if bad_ap > 0:
        add("APS-05", f"{bad_ap} APS approval(s) unbounded")

    if gas_amount < MIN_GAS_AMOUNT or gas_price < MIN_GAS_PRICE_ATTO:
        add("APS-06", f"gas_amount={gas_amount}, gas_price_atto={gas_price}")

    merkle_root = compute_bundle_merkle_root(leaves)
    matched = bool(expected_root and str(expected_root).lower() == merkle_root)
    if not matched:
        add("APS-07", "Merkle root mismatch or missing expected pin")

    penalties = {"CRITICAL": 30, "HIGH": 15, "MEDIUM": 10}
    score = max(0, 100 - sum(penalties.get(f["severity"], 10) for f in findings))
    return {
        "tool": "ralphguard_verify_sutxo_aps",
        "schema_version": "1.0.0",
        "conservation": {
            "in_alph_atto": str(in_alph),
            "out_alph_atto": str(out_alph),
            "gas_fee_atto": str(gas_fee),
            "alph_balanced": in_alph == out_alph + gas_fee,
            "token_balanced": len(imbalanced) == 0,
        },
        "routing": {
            "caller_group": caller_group,
            "contract_group": contract_group,
            "intra_group_ok": True if (caller_group is None or contract_group is None) else caller_group == contract_group,
        },
        "merkle_root_sha256": merkle_root,
        "merkle_pin_matched": matched,
        "score": score,
        "passed": len(findings) == 0,
        "finding_count": len(findings),
        "findings": findings,
    }


def verify_blockflow_dag(bundle: Dict[str, Any]) -> Dict[str, Any]:
    fg = bundle.get("from_group")
    tg = bundle.get("to_group")
    ci = bundle.get("chain_index")
    bh = str(bundle.get("block_hash", ""))
    height = int(bundle.get("height", -1))
    ts = int(bundle.get("timestamp_ms", -1))
    deps = list(bundle.get("dependencies", []))
    shard_heights = [int(x) for x in bundle.get("shard_heights", [])]

    findings: List[Dict[str, str]] = []

    def add(rule_id: str, detail: str) -> None:
        findings.append({"rule_id": rule_id, "severity": DAG_SEV[rule_id], "detail": detail})

    valid_groups = (
        isinstance(fg, int) and not isinstance(fg, bool) and 0 <= fg < ALEPHIUM_GROUPS
        and isinstance(tg, int) and not isinstance(tg, bool) and 0 <= tg < ALEPHIUM_GROUPS
    )
    expected_ci = None
    if not valid_groups:
        add("DAG-01", f"Out-of-range group pair ({fg}, {tg})")
    else:
        expected_ci = blockflow_chain_index(fg, tg)
        if ci != expected_ci:
            add("DAG-01", f"chain_index={ci} != expected {expected_ci}")

    req_deps = 2 * ALEPHIUM_GROUPS - 1
    if len(deps) != req_deps:
        add("DAG-02", f"Found {len(deps)} deps; expected {req_deps}")

    own_parent = None
    max_dep_ts = None
    seen = set()
    dup_or_self = False
    for d in deps:
        dh = str(d.get("hash", ""))
        if not dh or dh == bh or dh in seen:
            dup_or_self = True
        seen.add(dh)
        dts = d.get("timestamp_ms")
        if isinstance(dts, (int, float)) and not isinstance(dts, bool):
            if max_dep_ts is None or dts > max_dep_ts:
                max_dep_ts = dts
        if d.get("from_group") == fg and d.get("to_group") == tg:
            own_parent = d

    if own_parent is not None and not (height > int(own_parent.get("height", -1))):
        add("DAG-03", f"height={height} <= own parent height={own_parent.get('height')}")
    elif own_parent is None and valid_groups:
        add("DAG-03", f"Missing own-chain parent for ({fg}, {tg})")

    if max_dep_ts is not None and ts < max_dep_ts:
        add("DAG-04", f"timestamp_ms={ts} < max_dep_ts={max_dep_ts}")

    if dup_or_self:
        add("DAG-05", "Duplicate or self-referencing dependency")

    skew = (max(shard_heights) - min(shard_heights)) if shard_heights else 0
    if skew > 8:
        add("DAG-06", f"Cross-shard height skew={skew} > 8")

    penalties = {"CRITICAL": 30, "HIGH": 15, "MEDIUM": 10}
    score = max(0, 100 - sum(penalties.get(f["severity"], 10) for f in findings))
    return {
        "tool": "ralphguard_verify_blockflow_dag",
        "schema_version": "1.0.0",
        "block": {
            "from_group": fg,
            "to_group": tg,
            "chain_index": ci,
            "expected_chain_index": expected_ci,
            "height": height,
            "dependency_count": len(deps),
            "required_dependencies": req_deps,
            "shard_skew": skew,
        },
        "score": score,
        "passed": len(findings) == 0,
        "finding_count": len(findings),
        "findings": findings,
    }


def strip_ralph_comments(source: str) -> str:
    out: List[str] = []
    n = len(source)
    i = 0
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if ch in ('"', "'"):
            q = ch
            out.append(ch)
            i += 1
            while i < n:
                if source[i] == "\\" and i + 1 < n:
                    out.append(source[i : i + 2])
                    i += 2
                    continue
                out.append(source[i])
                if source[i] == q or source[i] == "\n":
                    i += 1
                    break
                i += 1
            continue
        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if source[i] == "\n" else " ")
                i += 1
            continue
        if ch == "/" and nxt == "/":
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def audit_ralph_contract(source: str, filename: str = "contract.ral") -> Dict[str, Any]:
    clean = strip_ralph_comments(source)
    findings: List[Dict[str, Any]] = []
    seen = set()

    def push_hit(rule_id: str, idx: int, snippet: str) -> None:
        if rule_id in seen:
            return
        seen.add(rule_id)
        ln = clean.count("\n", 0, idx) + 1
        findings.append(
            {
                "rule_id": rule_id,
                "severity": RALPH_SEV[rule_id],
                "file": filename,
                "line": ln,
                "snippet": snippet.strip()[:140],
            }
        )

    fn_re = re.compile(r"((?:@using\s*\([^)]*\)\s*)?)pub\s+fn\s+([A-Za-z0-9_]+)\s*\([^)]*\)[^{]*\{")
    for m in fn_re.finditer(clean):
        start_idx = m.start()
        brace_start = m.end() - 1
        depth = 0
        end_idx = brace_start
        for k in range(brace_start, len(clean)):
            if clean[k] == "{":
                depth += 1
            elif clean[k] == "}":
                depth -= 1
                if depth == 0:
                    end_idx = k + 1
                    break
        using = m.group(1) or ""
        fname = m.group(2)
        body = clean[brace_start:end_idx]
        has_guard = bool(re.search(r"\bcheckCaller!\s*\(", body))

        if re.search(r"preapprovedAssets\s*=\s*true", using) and not has_guard:
            push_hit("RALPH-01", start_idx, f"@using(preapprovedAssets = true) pub fn {fname}")
        if (
            re.search(r"assetsInContract\s*=\s*true", using)
            and re.search(r"\btransferTokenFromSelf!\s*\([^)]*alphRemaining!\s*\(\s*selfAddress!\s*\(\s*\)\s*\)", body)
            and not re.search(r"minimalContractDeposit!\s*\(\s*\)", body)
        ):
            push_hit("RALPH-02", start_idx, f"Full ALPH drain without minimalContractDeposit! in {fname}")
        if re.search(r"checkExternalCaller\s*=\s*false", using) and not has_guard:
            push_hit("RALPH-03", start_idx, f"checkExternalCaller = false in {fname}")
        if re.search(r"\b(?:destroySelf!|migrate!|migrateWithFields!)\s*\(", body) and not has_guard:
            push_hit("RALPH-04", start_idx, f"Unguarded lifecycle op in {fname}")
        if re.search(r"updateFields\s*=\s*true", using) and not has_guard:
            push_hit("RALPH-05", start_idx, f"updateFields = true without checkCaller! in {fname}")
        if re.search(r"\b(?:owner|admin|feeBps)\s*=|\bmigrate(?:WithFields)?!\s*\(", body) and not re.search(
            r"\bemit\s+[A-Z][A-Za-z0-9_]*\s*\(", body
        ):
            push_hit("RALPH-14", start_idx, f"Privileged mutation without emit in {fname}")

    for rule_id, pat, neg_pat in (
        ("RALPH-06", r"\(\s*[A-Za-z0-9_]+\s*/\s*[A-Za-z0-9_]+\s*\)\s*\*\s*[A-Za-z0-9_]+", None),
        ("RALPH-07", r"\bverify(?:Absolute|Relative)Locktime!\s*\(\s*0(?:u)?\s*\)", None),
        ("RALPH-08", r"\b(?:verifySecP256K1!|verifyED25519!|verifyBIP340Schnorr!)\s*\(", r"\b(?:nonce|usedNonces|replayMap|\.contains!\s*\(|txId!\s*\(\s*\))"),
        ("RALPH-09", r"\bcopyCreateSubContract(?:WithToken)?!\s*\(", r"\bcontractExists!\s*\("),
        ("RALPH-10", r"\bminAmountOut\s*=\s*0(?:u)?\b|\bswapExactIn\s*\([^)]*,\s*0(?:u)?\s*\)", None),
        ("RALPH-11", r"\b(?:approveToken!|transferToken!)\s*\([^)]*(?:u256Max!\s*\(\s*\)|0xffffffff|MAX_U256)", None),
        ("RALPH-12", r"\b(?:targetGroup|shardGroup)\s*=\s*[0-3](?:u)?\b", r"\bgroupOfAddress!\s*\("),
        ("RALPH-13", r"\bwhile\s*\(\s*true\s*\)", None),
        ("RALPH-15", r"\b(?:blockTimeStamp!|blockTarget!)\s*\(\s*\)\s*%", None),
        ("RALPH-16", r"\bContract\s+[A-Z][A-Za-z0-9_]*\s*\(", r"@std\s*\(\s*id\s*="),
    ):
        flags = re.IGNORECASE if rule_id == "RALPH-11" else 0
        hit = re.search(pat, clean, flags)
        if hit and (neg_pat is None or not re.search(neg_pat, clean)):
            push_hit(rule_id, hit.start(), hit.group(0))

    findings.sort(key=lambda item: item["rule_id"])
    weights = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6}
    score = max(0, 100 - sum(weights.get(f["severity"], 6) for f in findings))
    return {
        "tool": "ralphguard_audit_contract",
        "schema_version": "1.0.0",
        "file": filename,
        "score": score,
        "passed": len(findings) == 0,
        "finding_count": len(findings),
        "findings": findings,
    }


def main(argv: Sequence[str]) -> int:
    if not argv:
        sys.stderr.write("HOLD: provide --version, --audit <file.ral>, --sutxo <json>, or --dag <json>\n")
        return 3
    if argv[0] == "--version":
        sys.stdout.write("ralphguard-python-engine 1.0.0\n")
        return 0
    if argv[0] == "--audit" and len(argv) == 2:
        p = Path(argv[1])
        sys.stdout.write(json.dumps(audit_ralph_contract(p.read_text(encoding="utf-8"), p.name), indent=2) + "\n")
        return 0
    if argv[0] == "--sutxo" and len(argv) == 2:
        data = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
        target = data.get("compliant", data)
        sys.stdout.write(json.dumps(verify_sutxo_aps(target), indent=2) + "\n")
        return 0
    if argv[0] == "--dag" and len(argv) == 2:
        data = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
        target = data.get("healthy", data)
        sys.stdout.write(json.dumps(verify_blockflow_dag(target), indent=2) + "\n")
        return 0
    sys.stderr.write(f"ERROR: invalid arguments: {list(argv)}\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
