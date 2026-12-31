# RalphGuard-MCP Threat Model & Protocol Specification (v1.0.0)

## 1. Scope & Trust Boundaries

RalphGuard-MCP is an offline-first static verifier, transaction-bundle checker, and stateless Model Context Protocol (MCP) service for the Alephium L1 ecosystem.

### Trust Boundaries
- **Untrusted Inputs**: Arbitrary `.ral` smart contract source files, JSON sUTXO transaction bundles, JSON BlockFlow DAG header batches, Base58 address strings, and HTTP `POST /mcp` JSON-RPC 2.0 payloads.
- **Trusted Computing Base (TCB)**:
  1. Pure Web-Standard cryptographic and protocol verification core (`lib/ralphguard_crypto.mjs`, `lib/ralphguard_engine.mjs`).
  2. Pre-import SHA-256 companion pin gate in `bin/ralphguard_cli.mjs` verifying all `lib/*.mjs` modules using `O_NOFOLLOW` and POSIX non-world-writable checks before dynamic `import()`.
  3. Pure Python 3 stdlib independent reference mirror (`python/ralphguard_crypto.py`, `python/ralphguard_engine.py`) ensuring zero single-runtime silent bug risk.

### Security Non-Goals (Out of Scope)
- RalphGuard-MCP never holds private keys, never signs transactions, never broadcasts to mainnet/testnet RPC nodes, and never collects telemetry or analytics.

## 2. Protocol Math & Verification Invariants

### 2.1 Alephium Address & Shard Group Derivation (`G = 4`)
- Addresses are canonical Base58 strings with a 1-byte lockup prefix:
  - `0x00` (`P2PKH`, 33 bytes): 32-byte `BLAKE2b-256` hash of public key.
  - `0x01` (`P2MPKH`, variable): multisig lockup script.
  - `0x02` (`P2SH`, 33 bytes): 32-byte `BLAKE2b-256` hash of lockup script.
  - `0x03` (`P2C`, 33 bytes): 32-byte contract ID; shard group = `payload[32] % 4`.
  - `0x04` (`Groupless`, Danube upgrade): cross-group lockup with explicit `groupless: true` semantics.
- For `P2PKH` and `P2SH`, the 32-byte hash is hashed with Alephium's signed-byte `djb2` (`h = 5381; for b in bytes: h = (((h << 5) + h) + signed_int8(b)) | 0; djb2 = (h | 1)`) and folded via 4-byte XOR (`xor_byte = ((djb2 >>> 24) ^ (djb2 >>> 16) ^ (djb2 >>> 8) ^ djb2) & 0xff`), yielding `group = xor_byte % 4`.

### 2.2 sUTXO & Asset Permission System (`APS-01` .. `APS-07`)
- **APS-01 (Exact `attoALPH` Conservation)**: `sum(inputs.alph_atto) == sum(outputs.alph_atto) + gas_amount * gas_price_atto` using exact arbitrary-precision integers (`BigInt` / Python `int`), preventing floating-point rounding exploits.
- **APS-02 (Exact Fungible Token Conservation)**: For every 32-byte token ID, `sum(inputs.tokens[id]) == sum(outputs.tokens[id])` (accounting for explicitly declared mint/burn deltas when authorized).
- **APS-03 (Intra-Group Contract Execution)**: Contract calls (`P2C` target) must match the caller group (`caller.group == contract.group`) unless explicitly executed through Danube groupless routing; cross-group direct contract calls are rejected.
- **APS-04 (Minimal Contract Deposit & Dust Floors)**: Contract outputs must carry `>= 10^17 attoALPH` (`0.1 ALPH`) and standard asset outputs `>= 10^15 attoALPH` (`0.001 ALPH`).
- **APS-05 (APS `approveAssets` Allowance Cap)**: Every contract call using `preapprovedAssets` must explicitly cap each approved asset amount (`approved_alph_atto` / `approved_tokens`) and total contract debit cannot exceed the declared cap.
- **APS-06 (Minimum Gas & Fee Floors)**: `gas_amount >= 20000` and `gas_price_atto >= 10^11 attoALPH` (`100 nanoALPH`).
- **APS-07 (Cryptographic Merkle Custody Pin)**: Canonical sorted leaf descriptors are hashed with domain-separated `SHA-256(0x00 || leaf)` and paired via `SHA-256(0x01 || left || right)`, verifying bit-exact parity against `expected_merkle_root`.

### 2.3 BlockFlow 4x4 Sharded DAG (`DAG-01` .. `DAG-06`)
- **DAG-01**: `0 <= from_group < 4`, `0 <= to_group < 4`, and `chain_index == from_group * 4 + to_group`.
- **DAG-02**: Every non-genesis block header carries exactly `2 * G - 1 = 7` parent hashes (all valid 64-hex `BLAKE2b-256` digests, zero duplicates).
- **DAG-03**: Strict height monotonicity (`block.height == parent.height + 1` on same-chain predecessor).
- **DAG-04**: Strict causal timestamps (`block.timestamp_ms > parent.timestamp_ms` for referenced in-batch predecessors).
- **DAG-05**: Acyclicity and duplicate block-hash rejection.
- **DAG-06**: Cross-shard height skew bounded (`max(height) - min(height) <= 8`) across active shard tips in the verified batch.

### 2.4 Ralph Static Contract Security (`RALPH-01` .. `RALPH-16`)
Before pattern analysis, single-line (`//`) and block (`/* ... */`) comments are stripped while preserving string literals and line numbers (`0` false positives on commented documentation traps):
- `RALPH-01`: `@using(preapprovedAssets = true)` pub fn missing `checkCaller!` caller authorization.
- `RALPH-02`: `@using(assetsInContract = true)` drains contract ALPH without preserving `minimalContractDeposit!()`.
- `RALPH-03`: `@using(checkExternalCaller = false)` disables built-in external-caller protection.
- `RALPH-04`: Unguarded `destroySelf!()` or `migrate!()` / `migrateWithFields!()` lacking owner `checkCaller!`.
- `RALPH-05`: `@using(updateFields = true)` pub fn mutates contract fields without caller authorization.
- `RALPH-06`: Division-before-multiplication precision loss (`(a / b) * c`) on U256 token math.
- `RALPH-07`: Zero or trivially bypassed locktime in `verifyAbsoluteLocktime!` / `verifyRelativeLocktime!`.
- `RALPH-08`: Signature verification (`verifySecP256K1!` / `verifyED25519!` / `verifyBIP340Schnorr!`) lacking nonce/map replay guard.
- `RALPH-09`: `copyCreateSubContract!` / `subContractId!` path missing caller/salt binding or `contractExists!` guard.
- `RALPH-10`: Zero-slippage swap (`minAmountOut == 0` / `swapExactIn(..., 0)`) lacking minimum output protection.
- `RALPH-11`: Wildcard or unchecked `u256Max!()` token approval in `approveToken!` / `transferToken!`.
- `RALPH-12`: Hardcoded shard group literal (`targetGroup` / `shardGroup`) without `groupOfAddress!` validation.
- `RALPH-13`: Unbounded `while (true)` loop risking Alphred VM gas exhaustion.
- `RALPH-14`: Privileged admin/fee/migration update without `emit` event trail for indexers.
- `RALPH-15`: Predictable `blockTimeStamp!() %` / `blockTarget!() %` modulo randomness.
- `RALPH-16`: Contract declaration missing `@std(id = ...)` standard interface identifier.

## 3. Hardening Controls & Fail-Closed Design

1. **Cloudflare Pages Edge Purity**: `functions/*` and edge `lib/*` use exclusively Web-Standard APIs (`TextEncoder`, `Uint8Array`, `BigInt`, `Response`, `Request`), verified under live `globalThis.Buffer = undefined`.
2. **Strict Request Bounds**: `POST /mcp` enforces `64 KiB` UTF-8 payload cap (`413`), strict JSON parsing (`400`), and `POST`-only method enforcement (`405`).
3. **HTTP Security Headers (`public/_headers`)**: Strict `#`-only syntax with `Content-Security-Policy: default-src 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Permissions-Policy`.
4. **CLI Defense-in-Depth**: Pre-import hardcoded `COMPANION_SHA256_PINS` (`O_NOFOLLOW` + POSIX non-world-writable check), upfront `--out-json` path firewall (blocking `/etc`, `.csv`, drive roots, stage-dir overwrite, and symlinks BEFORE `--version`), 15-key paid-GPU env firewall, and strict fail-closed exit codes (`0` pass, `1` audit fail, `2` security/CLI reject, `3` no-op hold).
