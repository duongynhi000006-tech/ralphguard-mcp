# RalphGuard-MCP v1.0.0

**Offline Alephium BlockFlow DAG, sUTXO Asset Permission System (APS) & Ralph Smart-Contract Security Verifier**

- **License**: MIT (`0` third-party runtime dependencies, `0` telemetry)
- **Live Edge MCP Demo Target**: `https://ralphguard-mcp.pages.dev` (`/health`, `/mcp`, `/RalphGuard_MCP_Alephium_25k_Proposal.pdf`)
- **Repository Target**: `https://github.com/duongynhi000006-tech/ralphguard-mcp`
- **Grant Track**: Alephium Foundation Grants -- Infrastructure & Core Tooling (`$25,000 USD` / 4 Months | `$12,000 USD` 2-Month Phase-1 Pilot Option | `$0` upfront)
- **Applicant**: Nguyen Quang Huy (Independent Security & Verification Systems Engineer, Vietnam)

## Why RalphGuard-MCP Exists for Alephium

Alephium combines three protocol innovations that generic smart-contract linters cannot understand:

1. **Stateful UTXO (sUTXO) & Asset Permission System (APS)**: Every contract call explicitly declares `@using(preapprovedAssets = ..., assetsInContract = ...)` and `approveAssets` allowances, enforces `0.1 ALPH` minimal contract deposit and `0.001 ALPH` dust floors, and requires strict intra-group contract execution with exact `BigInt` `attoALPH` (`10^18`) conservation.
2. **BlockFlow 4x4 Sharded DAG**: `G = 4` address groups (`16` directed shard chains indexed `from_group * 4 + to_group`) where every block commits to `2G - 1 = 7` parent dependencies, causal timestamps, monotonic heights, and deterministic `BLAKE2b-256` / `djb2` / `xorByte` group routing (plus Danube `0x04` groupless addresses).
3. **Ralph Smart-Contract Security Surfaces**: Unguarded `destroySelf!` / `migrate!` / `updateFields` paths, `checkExternalCaller = false` privilege gaps, unguarded `assetsInContract = true` deposit drains, division-before-multiplication precision loss, zero-slippage AMM swaps, signature replay, and subcontract ID collisions.

RalphGuard-MCP verifies all three layers **100% offline** via bit-exact dual runtimes:
- **Pure Web-Standard JavaScript** (`lib/ralphguard_crypto.mjs`, `lib/ralphguard_engine.mjs`, `functions/mcp.js`, `functions/health.js`) -- zero Node runtime globals, ready for Cloudflare Pages Workers and local CLI.
- **Pure Python 3.10+ Standard Library** (`python/ralphguard_crypto.py`, `python/ralphguard_engine.py`, `python/verify_cross_engine_parity.py`) -- zero pip packages required.

## Rule Coverage (`29` Deterministic Rules)

| Suite | Rule IDs | Scope |
| --- | --- | --- |
| **Ralph Static Security (`16`)** | `RALPH-01` .. `RALPH-16` | Comment-stripped (`//`, `/* */`) Ralph contract audit with OASIS SARIF `2.1.0` export |
| **sUTXO & APS Verifier (`7`)** | `APS-01` .. `APS-07` | Exact `BigInt` `attoALPH` & token conservation, intra-group call check, `0.1 ALPH` deposit & `0.001 ALPH` dust floors, `approveAssets` cap, gas floors, `0x00`/`0x01` SHA-256 Merkle pin |
| **BlockFlow 4x4 DAG (`6`)** | `DAG-01` .. `DAG-06` | `(from_group, to_group)` bounds & `chain_index`, `2G-1 = 7` parent deps, height monotonicity, causal timestamps, cycle/duplicate detection, cross-shard skew `<= 8` |

## Cryptographic Primitives Implemented From Scratch (0 Dependencies)

- **RFC 7693 BLAKE2b-256 & BLAKE2b-512**: Full 64-bit `BigInt` 12-round compression verified bit-exact against Node `crypto` and Python `hashlib.blake2b`.
- **FIPS 180-4 SHA-256 + Domain-Separated Merkle Tree**: Leaf prefix `0x00` and internal node prefix `0x01` preventing second-preimage attacks.
- **Alephium Address & Group Codec**: Canonical Base58 decoding/encoding, `0x00` P2PKH / `0x01` P2MPKH / `0x02` P2SH `djb2` + `xorByte % 4` group derivation, `0x03` P2C `last_byte % 4`, and `0x04` Danube groupless detection.

## Provenance Notice

All bundled `.ral` and `.json` fixtures under `fixtures/` and `lib/ralphguard_fixtures.mjs` are explicitly stamped `synthetic_calibration_fixture: true, not_live_alephium_mainnet_tx: true`. They are deterministic calibration test vectors constructed for reproducible offline verification, not live Alephium mainnet transactions or third-party dApp audits.

## Quickstart (Offline CLI & Tests)

```bash
# Node.js 18+ CLI (pre-import hardcoded SHA-256 companion pins, fail-closed)
node bin/ralphguard_cli.mjs --version
node bin/ralphguard_cli.mjs --self-test
node bin/ralphguard_cli.mjs --verify-stage
node bin/ralphguard_cli.mjs --audit-ralph fixtures/vulnerable_vault.ral --sarif
node bin/ralphguard_cli.mjs --verify-sutxo fixtures/sutxo_aps_bundles.json
node bin/ralphguard_cli.mjs --verify-dag fixtures/blockflow_dag_bundles.json
node bin/ralphguard_cli.mjs --inspect-address 181PUU255m2oC1tfaEhYbXDUMmBrd4X6wkQ1Sgc5nHAjQ

# Full Node verification suite (17 tests, incl. Buffer === undefined Workers simulation & active tamper)
node tests/test_ralphguard_suite.mjs

# Pure Python 3 stdlib suite (13 tests) & cross-engine parity
python3 -m unittest tests/test_ralphguard_python.py -v
python3 python/verify_cross_engine_parity.py --verify-parity
```

## MCP JSON-RPC 2.0 Tools (`POST /mcp`)

1. `ralphguard_audit_contract` -- Audits Ralph source code (`RALPH-01..16`), supports `format: "json"` or `"sarif"` (`2.1.0`).
2. `ralphguard_verify_sutxo_aps` -- Verifies sUTXO conservation, APS limits, gas floors, and `0x00`/`0x01` Merkle custody (`APS-01..07`).
3. `ralphguard_verify_blockflow_dag` -- Verifies BlockFlow 4x4 shard header dependency invariants (`DAG-01..06`).
4. `ralphguard_inspect_address` -- Decodes Base58 Alephium address lockup type (`P2PKH`, `P2MPKH`, `P2SH`, `P2C`, `Groupless`), `djb2`, `xor_byte`, and shard group `0..3`.
5. `ralphguard_list_rules` -- Lists all `29` rules across Ralph, sUTXO APS, and BlockFlow DAG suites.

## 4-Month Grant Roadmap (`$25,000 USD` | `$12,000 USD` Phase-1 Pilot Option)

| Milestone | Timeline | Budget (USD) | Verifiable Public MIT Deliverables |
| --- | --- | --- | --- |
| **M1** | 6 weeks | `$8,000` | Full recursive-descent Ralph AST parser, Danube groupless & chained-tx coverage, zero-config GitHub Actions SARIF CI action |
| **M2** | 6 weeks | `$9,000` | Alephium core `BlockFlow`/`sUTXO` test-vector parity harness, empirical audit of 60 open-source Ralph contracts with precision/recall report & opt-in upstream security PRs |
| **M3** | 4 weeks | `$8,000` | `sutxo-proof.json` offline custody spec for wallets/explorers, zero-telemetry npm/PyPI CLI packages, and interactive Alephium developer security guide |
| **Total** | **16 weeks** | **`$25,000`** | **100% MIT open-source, `$0` upfront, optional `$12,000` 2-month Phase-1 pilot** |
