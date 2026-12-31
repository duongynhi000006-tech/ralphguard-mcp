#!/usr/bin/env python3
"""Pure Python 3 stdlib unittest suite (13 tests) for RalphGuard-MCP v1.0.0."""

from __future__ import annotations

import hashlib
import json
import sys
import unittest
from pathlib import Path

STAGE_ROOT = Path(__file__).resolve().parent.parent
PY_DIR = STAGE_ROOT / "python"
if str(PY_DIR) not in sys.path:
    sys.path.insert(0, str(PY_DIR))

from ralphguard_crypto import (
    base58_decode,
    base58_encode,
    blake2b256_bytes,
    blake2b256_hex,
    blockflow_chain_index,
    compute_bundle_merkle_root,
    djb2_hash,
    domain_leaf_hash,
    domain_node_hash,
    encode_alephium_address,
    inspect_alephium_address,
    sha256_hex,
    xor_byte,
)
from ralphguard_engine import (
    audit_ralph_contract,
    main as engine_main,
    verify_blockflow_dag,
    verify_sutxo_aps,
)
from verify_cross_engine_parity import main as parity_main, run_parity_check


class TestRalphGuardPython(unittest.TestCase):
    def test_01_rfc7693_blake2b256_and_sha256(self) -> None:
        self.assertEqual(
            blake2b256_hex(""),
            "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8",
        )
        self.assertEqual(
            blake2b256_hex("abc"),
            "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319",
        )
        self.assertEqual(
            sha256_hex("abc"),
            hashlib.sha256(b"abc").hexdigest(),
        )

    def test_02_merkle_domain_separation_and_order_invariance(self) -> None:
        a = domain_leaf_hash("leafA")
        b = domain_leaf_hash("leafB")
        self.assertNotEqual(domain_leaf_hash(a + b), domain_node_hash(a, b))
        r1 = compute_bundle_merkle_root(["b|1", "a|2", "c|3"])
        r2 = compute_bundle_merkle_root(["c|3", "b|1", "a|2"])
        self.assertEqual(r1, r2)

    def test_03_base58_roundtrip_and_leading_zero_preservation(self) -> None:
        raw = b"\x00\x00\x01\x02\xfe\xff"
        enc = base58_encode(raw)
        self.assertTrue(enc.startswith("11"))
        self.assertEqual(base58_decode(enc), raw)

    def test_04_alephium_address_types_and_group_routing(self) -> None:
        h32 = blake2b256_bytes("ralphguard_synth_caller_v1")
        p2pkh = encode_alephium_address("P2PKH", h32)
        self.assertEqual(p2pkh, "181PUU255m2oC1tfaEhYbXDUMmBrd4X6wkQ1Sgc5nHAjQ")
        info = inspect_alephium_address(p2pkh)
        self.assertTrue(info["valid"])
        self.assertEqual(info["type"], "P2PKH")
        self.assertEqual(info["djb2_int32"], 986608571)
        self.assertEqual(info["xor_byte"], 60)
        self.assertEqual(info["group"], 0)
        self.assertEqual(djb2_hash(h32), 986608571)
        self.assertEqual(xor_byte(986608571), 60)

        p2c_g1_h = bytearray(blake2b256_bytes("ralphguard_synth_vault_other_v1"))
        p2c_g1_h[31] = (p2c_g1_h[31] & 0xFC) | 1
        p2c_info = inspect_alephium_address(encode_alephium_address("P2C", bytes(p2c_g1_h)))
        self.assertTrue(p2c_info["valid"])
        self.assertEqual(p2c_info["type"], "P2C")
        self.assertEqual(p2c_info["group"], 1)

        p2sh_info = inspect_alephium_address(encode_alephium_address("P2SH", blake2b256_bytes("ralphguard_synth_p2sh_v1")))
        self.assertTrue(p2sh_info["valid"])
        self.assertEqual(p2sh_info["type"], "P2SH")
        self.assertEqual(p2sh_info["group"], 1)

        danube_info = inspect_alephium_address(encode_alephium_address("GROUPLESS", blake2b256_bytes("ralphguard_synth_danube_v1")))
        self.assertTrue(danube_info["valid"])
        self.assertEqual(danube_info["type"], "GROUPLESS")
        self.assertTrue(danube_info["groupless"])

        self.assertEqual(blockflow_chain_index(2, 3), 11)

    def test_05_sutxo_compliant_exact_merkle_root_and_broken_all7(self) -> None:
        bundles = json.loads((STAGE_ROOT / "fixtures" / "sutxo_aps_bundles.json").read_text(encoding="utf-8"))
        ok = verify_sutxo_aps(bundles["compliant"])
        self.assertTrue(ok["passed"])
        self.assertEqual(ok["score"], 100)
        self.assertEqual(
            ok["merkle_root_sha256"],
            "8fcc542baf59a25262976c9d096d928d35293ae90afb675b95321f7c1a69d241",
        )
        bad = verify_sutxo_aps(bundles["broken"])
        self.assertFalse(bad["passed"])
        self.assertEqual(sorted(f["rule_id"] for f in bad["findings"]), [f"APS-0{i}" for i in range(1, 8)])

    def test_06_sutxo_single_field_mutations(self) -> None:
        bundles = json.loads((STAGE_ROOT / "fixtures" / "sutxo_aps_bundles.json").read_text(encoding="utf-8"))
        base = bundles["compliant"]

        # APS-01: +1 attoALPH output inflation
        m1 = json.loads(json.dumps(base))
        m1["outputs"][1]["alph_atto"] = str(int(m1["outputs"][1]["alph_atto"]) + 1)
        self.assertIn("APS-01", [f["rule_id"] for f in verify_sutxo_aps(m1)["findings"]])

        # APS-06: gas_amount below 20000
        m6 = json.loads(json.dumps(base))
        m6["gas_amount"] = "19999"
        self.assertIn("APS-06", [f["rule_id"] for f in verify_sutxo_aps(m6)["findings"]])

        # APS-07: isolated 1-nibble Merkle pin tamper
        m7 = json.loads(json.dumps(base))
        m7["expected_merkle_root"] = "9" + m7["expected_merkle_root"][1:]
        self.assertEqual([f["rule_id"] for f in verify_sutxo_aps(m7)["findings"]], ["APS-07"])

    def test_07_blockflow_dag_healthy_and_broken_all6(self) -> None:
        bundles = json.loads((STAGE_ROOT / "fixtures" / "blockflow_dag_bundles.json").read_text(encoding="utf-8"))
        ok = verify_blockflow_dag(bundles["healthy"])
        self.assertTrue(ok["passed"])
        self.assertEqual(ok["score"], 100)
        bad = verify_blockflow_dag(bundles["broken"])
        self.assertFalse(bad["passed"])
        self.assertEqual(sorted(f["rule_id"] for f in bad["findings"]), [f"DAG-0{i}" for i in range(1, 7)])

    def test_08_blockflow_dag_single_field_mutations(self) -> None:
        bundles = json.loads((STAGE_ROOT / "fixtures" / "blockflow_dag_bundles.json").read_text(encoding="utf-8"))
        base = bundles["healthy"]

        # DAG-01: chain_index mismatch
        m1 = json.loads(json.dumps(base))
        m1["chain_index"] = 5
        self.assertEqual([f["rule_id"] for f in verify_blockflow_dag(m1)["findings"]], ["DAG-01"])

        # DAG-06: cross-shard skew = 9 (> 8)
        m6 = json.loads(json.dumps(base))
        m6["shard_heights"][0] = 109
        self.assertEqual([f["rule_id"] for f in verify_blockflow_dag(m6)["findings"]], ["DAG-06"])

    def test_09_ralph_auditor_vulnerable_all16(self) -> None:
        src = (STAGE_ROOT / "fixtures" / "vulnerable_vault.ral").read_text(encoding="utf-8")
        res = audit_ralph_contract(src, "vulnerable_vault.ral")
        self.assertEqual(res["finding_count"], 16)
        self.assertEqual(res["score"], 0)
        self.assertEqual([f["rule_id"] for f in res["findings"]], [f"RALPH-{i:02d}" for i in range(1, 17)])

    def test_10_ralph_auditor_hardened_and_comment_trap_zero_fp(self) -> None:
        hard = (STAGE_ROOT / "fixtures" / "hardened_vault.ral").read_text(encoding="utf-8")
        res_h = audit_ralph_contract(hard, "hardened_vault.ral")
        self.assertEqual(res_h["finding_count"], 0)
        self.assertEqual(res_h["score"], 100)

        trap = """
// @using(checkExternalCaller = false, preapprovedAssets = true, updateFields = true)
/*
  destroySelf!(caller)
  verifyAbsoluteLocktime!(0u)
  approveToken!(caller, tokenId, u256Max!())
  while (true) { owner = caller }
*/
@std(id = #00010203)
Contract CommentSafe(owner: Address) {
  pub fn getOwner() -> Address {
    let url = "https://ralphguard-mcp.pages.dev/#docs"
    return owner
  }
}
"""
        res_t = audit_ralph_contract(trap, "comment_trap.ral")
        self.assertEqual(res_t["finding_count"], 0)
        self.assertEqual(res_t["score"], 100)

    def test_11_cross_engine_parity_runner(self) -> None:
        res = run_parity_check()
        self.assertTrue(res["ok"])
        self.assertEqual(res["caller_group"], 0)
        self.assertEqual(
            res["sutxo_compliant_merkle_root"],
            "8fcc542baf59a25262976c9d096d928d35293ae90afb675b95321f7c1a69d241",
        )

    def test_12_python_cli_fail_closed_and_version(self) -> None:
        self.assertEqual(engine_main([]), 3)
        self.assertEqual(engine_main(["--unknown"]), 2)
        self.assertEqual(engine_main(["--version"]), 0)
        self.assertEqual(parity_main([]), 3)
        self.assertEqual(parity_main(["--unknown"]), 2)
        self.assertEqual(parity_main(["--version"]), 0)

    def test_13_alephium_tally_payload_schema_and_budget_sum(self) -> None:
        payload = json.loads(
            (STAGE_ROOT / "manifests" / "alephium_25k_tally_payload.json").read_text(encoding="utf-8")
        )
        self.assertEqual(payload["portal_url"], "https://tally.so/r/3lg5vV")
        self.assertEqual(len(payload["fields"]), 32)
        req_fields = [f for f in payload["fields"] if f["required"]]
        self.assertEqual(len(req_fields), 19)
        for rf in req_fields:
            self.assertTrue(len(str(rf["value"]).strip()) > 0, rf["label"])
        m_sum = sum(
            int(f["value"])
            for f in payload["fields"]
            if f["label"].endswith("Grant Size (USD Equivalent)") and str(f["value"]).strip()
        )
        self.assertEqual(m_sum, 25000)


if __name__ == "__main__":
    unittest.main(verbosity=2)
