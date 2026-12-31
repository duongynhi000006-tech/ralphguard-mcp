# Alephium Foundation Grants -- Infrastructure & Core Tooling Application Mirror

- **Live Application Portal**: `https://tally.so/r/3lg5vV` (linked from `https://alephium.org/grants/`)
- **Program**: Alephium Foundation Grants -- Infrastructure & Core Tooling
- **Machine Payload Mirror**: `manifests/alephium_25k_tally_payload.json` (`32` total Tally form fields: `28` populated, `4` optional M4 fields empty)
- **Status**: Staged locally awaiting independent 2/2 audit seal and live PC submission.

---

## Page 1: Basic Info

- **Project Name** (`5e15a867`, required):
  `RalphGuard-MCP: Offline BlockFlow, sUTXO APS & Ralph Security Verifier`
- **Website / Demo / GitHub (if any)** (`be19fe13`, optional):
  `https://github.com/duongynhi000006-tech/ralphguard-mcp`
- **Email** (`71cb6ffa`, required):
  `duongynhi000005@gmail.com`
- **Telegram** (`66951327`, required):
  `N/A (Email: duongynhi000005@gmail.com | GitHub: duongynhi000006-tech)`

---

## Page 2: Project Overview

### What are you building, and why is it important for Alephium? (`1792f319`, required)
We are building RalphGuard-MCP, a zero-dependency, offline-first security auditor, sUTXO Asset Permission System (APS) transaction verifier, and BlockFlow 4x4 sharded DAG validator purpose-built for Alephium, exposed via CLI, GitHub Actions SARIF CI, and a stateless Model Context Protocol (MCP) server for AI-assisted IDEs.

Generic smart-contract static analyzers cannot verify Alephium's native architecture: stateful UTXO exact attoALPH conservation, `@using(preapprovedAssets, assetsInContract, checkExternalCaller)` permission flows, `0.1 ALPH` minimal contract deposits, intra-group vs Danube groupless execution, and BlockFlow's `2G - 1 = 7` parent shard dependency rules. As Alephium DeFi and dApp builders adopt AI coding assistants and ship Ralph contracts rapidly, subtle bugs such as unguarded `destroySelf!`/`migrate!`, `assetsInContract = true` deposit drains, unbounded `u256Max!()` approvals, or malformed sUTXO transaction bundles can cause direct user fund loss. RalphGuard-MCP ships a working MIT v1.0.0 prototype today covering 29 deterministic rules (`RALPH-01..16`, `APS-01..07`, `DAG-01..06`) plus from-scratch RFC 7693 BLAKE2b-256 and Alephium `djb2`/`xorByte` group derivation, verified across dual Python + Web-Standard JavaScript runtimes on explicitly labeled synthetic calibration fixtures.

### Who will use this tool/infrastructure? (`17f21f6f`, required)
1. Ralph smart-contract developers and DeFi protocol teams running pre-commit hooks, GitHub Actions OASIS SARIF 2.1.0 security checks, and IDE MCP copilots during contract authoring.
2. Independent security auditors and code reviewers triaging Ralph repositories and verifying sUTXO APS allowance caps offline.
3. Wallet, explorer, and tooling teams validating Base58 Alephium address routing (`P2PKH`, `P2MPKH`, `P2SH`, `P2C`, Danube `0x04` groupless), `0.1 ALPH` contract deposit / `0.001 ALPH` dust floors, and deterministic `sutxo-proof.json` Merkle custody bundles.
4. Node operators and educators verifying BlockFlow 4x4 DAG header invariants (`2G - 1 = 7` deps, height monotonicity, causal timestamps, cross-shard skew) in airgapped testbeds.

### Is this project open-source? (`9a3837c5`, required)
Yes, 100% open-source under the permissive MIT License with zero paywalls, zero proprietary backends, and zero telemetry.
- GitHub Repository: `https://github.com/duongynhi000006-tech/ralphguard-mcp`
- Live Stateless Edge MCP & Health Endpoint: `https://ralphguard-mcp.pages.dev` (`/health`, `/mcp`)
- 1-Page Executive Proposal PDF: `https://ralphguard-mcp.pages.dev/RalphGuard_MCP_Alephium_25k_Proposal.pdf`

---

## Page 3: Team & Experience

### Who's on the core team? (`f705285c`, required)
Nguyen Quang Huy (Independent Security & Verification Systems Engineer, based in Vietnam) -- sole lead architect and developer responsible for protocol cryptography, Ralph static analysis, sUTXO/BlockFlow invariant engines, CI/MCP packaging, documentation, and upstream open-source PR delivery. For Milestone 2 empirical corpus benchmarking, `$2,800` is budgeted to engage an independent Alephium/Ralph security reviewer to externally audit rule precision, false-positive rate, and Danube edge cases.

### What's your relevant experience with infra/dev tools/security/scalability? (`1d306c16`, required)
I specialize in deterministic offline protocol verification, cryptographic primitives, static security analyzers with OASIS SARIF 2.1.0 CI integration, and stateless zero-dependency developer tooling across JavaScript/ESM and Python 3. My working v1.0.0 prototype (`https://github.com/duongynhi000006-tech/ralphguard-mcp` and `https://ralphguard-mcp.pages.dev`) demonstrates this directly: it implements RFC 7693 BLAKE2b-256, FIPS 180-4 SHA-256 with `0x00`/`0x01` domain-separated Merkle trees, Alephium's exact `djb2` + `xorByte % 4` shard-group algorithm, a 16-rule Ralph static auditor, a 7-rule exact `BigInt` sUTXO APS checker, and a 6-rule BlockFlow 4x4 DAG verifier with 0 runtime dependencies and bit-exact Python/JS cross-engine parity.

### Are you currently working with other ecosystems or chains? (`b94e2c3d`, required)
My independent work focuses on open-source security verification, reproducible cryptography, and offline developer tooling (CLI verifiers, SARIF analyzers, and stateless MCP developer servers). RalphGuard-MCP is architected from the ground up specifically around Alephium's native sUTXO, Asset Permission System (APS), BlockFlow 4x4 sharded DAG, Danube groupless addresses, and Ralph contract semantics rather than ported from account-based L1 linters.

---

## Page 4: Technical Competence

### Describe your architecture and tech stack. (`d661f0e5`, required)
RalphGuard-MCP uses a zero-dependency dual-engine architecture so verification results are independently reproducible across both Web/JS and Python ecosystems:
1. Pure Web-Standard ESM Core (`lib/ralphguard_crypto.mjs`, `lib/ralphguard_engine.mjs`): Implements RFC 7693 BLAKE2b-256 via 64-bit `BigInt`, FIPS 180-4 SHA-256, Base58, Alephium `djb2`/`xorByte` shard routing, `APS-01..07`, `DAG-01..06`, and `RALPH-01..16` with OASIS SARIF 2.1.0 output. Runs with zero Node-only globals on both Node.js 18+ CLI and Cloudflare Pages Workers.
2. Pure Python 3.10+ Stdlib Mirror (`python/ralphguard_crypto.py`, `python/ralphguard_engine.py`, `python/verify_cross_engine_parity.py`): Independent implementation proving bit-exact cross-engine parity on BLAKE2b-256, address group routing, exact integer `attoALPH` math, and `0x00`/`0x01` Merkle roots.
3. Stateless Edge MCP Server (`functions/mcp.js`, `functions/health.js`): Exposes 5 JSON-RPC 2.0 MCP tools (`ralphguard_audit_contract`, `ralphguard_verify_sutxo_aps`, `ralphguard_verify_blockflow_dag`, `ralphguard_inspect_address`, `ralphguard_list_rules`) with strict 64 KiB payload caps and `default-src 'none'` CSP headers.
4. Hardened Offline CLI (`bin/ralphguard_cli.mjs`): Verifies hardcoded pre-import SHA-256 companion pins via `O_NOFOLLOW` before dynamically importing engine modules.

### How are you addressing scalability and performance? (`e8d7447b`, required)
1. Zero-Dependency Sub-Millisecond Execution: Eliminating heavy AST runtime bundles and external native binaries keeps cold start near-zero on edge Workers and lets CLI CI checks audit dozens of Ralph contracts per second on modest single-core CI runners.
2. Exact Arbitrary-Precision Integer Math (`BigInt` / Python `int`): All `attoALPH` (`10^18`) and token balances execute in exact integer arithmetic with linear `O(N)` complexity over inputs/outputs and canonical `O(N log N)` sorted Merkle leaf hashing.
3. Stateless Horizontal Scaling: The MCP HTTP layer stores zero session state, zero databases, and zero external RPC dependencies, enabling deterministic parallel validation across CI matrices and airgapped developer machines.
4. M1 Recursive-Descent Parser Design: Milestone 1 upgrades static scanning to a single-pass streaming Ralph lexer + recursive-descent AST with bounded recursion depth and linear token budgets so large multi-contract repos stay predictable and DoS-resistant.

### How are you thinking about security? (`f83f74f7`, required)
Security is enforced at both the protocol-analysis layer and the tool's own runtime boundary:
1. Supply-Chain & Zero-Dependency Isolation: Zero third-party npm or pip runtime packages eliminate transitive dependency attacks. Every file is tracked in `SHA256SUMS.txt` and `bin/ralphguard_cli.mjs` enforces pre-import hardcoded SHA-256 companion pins with `O_NOFOLLOW` and POSIX non-world-writable checks.
2. Strict Fail-Closed Boundaries: Unknown/secret CLI flags, unsafe `--out-json` paths (`/etc`, `.csv`, symlinks, stage overwrites), and oversized (`> 64 KiB`) or malformed MCP payloads reject immediately with explicit error codes.
3. Zero False-Positive Discipline: Comment/string-aware preprocessing prevents comment-injection traps from triggering false findings, and every bundled fixture is clearly stamped `synthetic_calibration_fixture: true, not_live_alephium_mainnet_tx: true`.
4. Web & Edge Hardening: Static HTML contains zero inline scripts or DOM sinks; `public/_headers` enforces `Content-Security-Policy: default-src 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.
5. Independent Security Review: Milestone 2 budgets `$2,800` for an external Alephium/Ralph reviewer to red-team rule soundness and verify test-vector parity against Alephium core.

### How will this improve developer experience? (`be8427de`, required)
1. Instant IDE Feedback via MCP: Ralph developers connect their MCP-compatible editor to local CLI or `https://ralphguard-mcp.pages.dev/mcp` to catch `preapprovedAssets`, `assetsInContract`, `checkExternalCaller`, and slippage bugs as they code, rather than weeks later in manual audit.
2. One-Line GitHub Actions SARIF CI: Drop-in workflow uploads OASIS SARIF 2.1.0 annotations directly onto pull request diffs with rule remediation guidance tailored to Ralph syntax.
3. Offline Address & sUTXO Debugging: Developers can inspect any Base58 address's exact lockup type, `djb2`/`xorByte` group `0..3`, or Danube `0x04` groupless status, and verify exact `attoALPH` conservation and `0.1 ALPH` deposit compliance without waiting for node sync or testnet faucets.

---

## Page 5: Milestones & Timeline

- **The total amount you need (USD Equivalent)** (`c54c935d`, required):
  `25000`
- **Will this project require ongoing maintenance? If yes, how do you plan to support it long-term?** (`e9279b85`, required):
  Yes, lightweight maintenance is needed as Alephium ships Ralph compiler enhancements and protocol upgrades (such as future Danube extensions). Because RalphGuard-MCP has zero third-party runtime dependencies, zero backend servers/databases to fund, and hosts its stateless edge demo on Cloudflare Pages free tier, ongoing operational cost is `$0/month`. Long-term support will be sustained through: (1) automated nightly CI parity checks against upstream Alephium release vectors, (2) a documented public contribution and rule-authoring guide so community auditors can add Ralph/APS checks via MIT pull requests, and (3) maintainer commitment for security patches and compiler compatibility updates for at least 12 months post-grant. Note: If the Foundation prefers an initial pilot, we also offer a modular `$12,000 USD` 2-month Phase-1 option covering M1 core parser/CI plus an initial 25-contract open-source Ralph corpus validation before proceeding to full scope.

### Milestone 1 (required)
- **M1-Title** (`c95e9481`): `Full Ralph AST Parser, Danube Coverage & GitHub Actions SARIF CI`
- **M1-Time estimate** (`3a22e4d0`): `6 weeks`
- **M1-Grant Size (USD Equivalent)** (`62117562`): `8000`
- **M1-Description** (`ec6e3fc1`):
  Deliverables: (1) Upgrade Ralph static engine from lexical/regex scanning to a full zero-dependency recursive-descent Ralph AST & control-flow analyzer covering all 16 rules plus Danube groupless and chained-transaction APS rules (`RALPH-17..24`); (2) Publish reusable GitHub Actions SARIF 2.1.0 workflow action for Alephium repos; (3) Achieve 100% pass across 100+ unit & fuzz test cases in both Node.js and Python 3. Budget: `$6,800` core engineering + `$1,200` CI matrix & documentation. Verification: Public MIT release tag `v1.1.0` + green CI logs + SARIF demo PR.

### Milestone 2 (optional, populated)
- **M2-Title** (`65c3a4d4`): `Alephium Core Test-Vector Parity & 60-Contract Open-Source Corpus Audit`
- **M2-Time estimate** (`cc48c458`): `6 weeks`
- **M2-Grant Size (USD Equivalent)** (`9ca91c4f`): `9000`
- **M2-Description** (`ca4e7694`):
  Deliverables: (1) Automated cross-check harness verifying bit-exact parity of BLAKE2b-256, `djb2`/`xorByte` group routing, P2PKH/P2MPKH/P2SH/P2C/Danube address decoding, sUTXO conservation, and BlockFlow 4x4 header validation against official Alephium core test vectors; (2) Empirical audit of 60 public open-source MIT/Apache Ralph contracts, publishing an open precision/recall benchmark report (targeting `>= 95%` recall and `< 2%` false-positive rate) and submitting opt-in upstream security/hardening PRs; (3) Independent external Alephium/Ralph security review of rules and parser safety. Budget: `$6,200` engineering & upstream PRs + `$2,800` external reviewer stipend. Verification: Public MIT `v1.2.0` tag + published benchmark dataset & PR tracker.

### Milestone 3 (optional, populated)
- **M3-Title** (`9f53aed9`): `sutxo-proof.json Custody Spec, CLI Packages & Alephium Developer Guide`
- **M3-Time estimate** (`f9d1c822`): `4 weeks`
- **M3-Grant Size (USD Equivalent)** (`a6b7a048`): `8000`
- **M3-Description** (`64ea9c8c`):
  Deliverables: (1) Finalize versioned `sutxo-proof.json` deterministic Merkle custody specification and verification library for Alephium wallets, explorers, and multisig signers; (2) Publish zero-telemetry npm (`ralphguard-mcp`) and PyPI (`ralphguard`) CLI packages with reproducible provenance digests; (3) Release interactive Alephium Ralph & APS security workshop guide with vulnerable-vs-hardened walkthroughs and MCP IDE setup templates; (4) Complete live-verified `v2.0.0` release on Cloudflare Pages MCP. Budget: `$6,000` engineering & packaging + `$2,000` developer guides & testnet harness. Verification: Public MIT `v2.0.0` tag, published packages, and live `/health` + `/mcp` verification.

### Milestone 4 (optional, left empty)
- Intentionally empty (`3` crisp milestones cover the full 16-week / `$25,000 USD` scope).
