#!/usr/bin/env node
// Comprehensive 17-Test Verification Suite for RalphGuard-MCP v1.0.0.
// Covers RFC 7693 BLAKE2b & FIPS 180-4 SHA-256 parity vs Node crypto, Alephium Base58/djb2/xorByte
// shard routing (P2PKH/P2SH/P2C/Danube), APS-01..07 & DAG-01..06 single-field mutations,
// RALPH-01..16 + SARIF 2.1.0 + comment trap, live globalThis.Buffer = undefined Workers simulation,
// Cloudflare _headers, Pure-ASCII PDF bit-exact regen, Tally 32-field schema, CLI firewall & active tamper!

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  blake2bBytes,
  blake2b256Bytes,
  blake2b256Hex,
  bytesToHex,
  sha256Hex,
  domainLeafHash,
  domainNodeHash,
  computeBundleMerkleRoot,
  base58Encode,
  base58Decode,
  djb2Hash,
  xorByte,
  blockflowChainIndex,
  inspectAlephiumAddress
} from "../lib/ralphguard_crypto.mjs";
import {
  verifySutxoAps,
  verifyBlockflowDag,
  auditRalphContract,
  toSarif,
  RALPH_RULES,
  APS_RULES,
  DAG_RULES,
  ALL_RULES
} from "../lib/ralphguard_engine.mjs";
import {
  SYNTH_CALLER_ADDR,
  SYNTH_CONTRACT_SAME_GROUP,
  SYNTH_CONTRACT_OTHER_GROUP,
  SYNTH_P2SH_ADDR,
  SYNTH_GROUPLESS_ADDR,
  VULNERABLE_RALPH_CONTRACT,
  HARDENED_RALPH_CONTRACT,
  COMMENT_TRAP_RALPH_CONTRACT,
  SUTXO_COMPLIANT_EXPECTED_ROOT,
  SUTXO_COMPLIANT_BUNDLE,
  SUTXO_BROKEN_BUNDLE,
  DAG_HEALTHY_BUNDLE,
  DAG_BROKEN_BUNDLE
} from "../lib/ralphguard_fixtures.mjs";
import {
  validateCloudflareHeaders,
  validateWorkersPurity,
  validateTallyPayload,
  verifyStageIntegrity
} from "../lib/ralphguard_stage_integrity.mjs";
import { buildProposalPdfBytes } from "../tools/build_proposal_pdf.mjs";
import { onRequest as healthHandler } from "../functions/health.js";
import { onRequest as mcpHandler } from "../functions/mcp.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STAGE_ROOT = path.resolve(__dirname, "..");

const tests = [];
function test(name, fn) {
  tests.push({ name, fn });
}

// T01: RFC 7693 BLAKE2b (512 & 256) and FIPS 180-4 SHA-256 bit-exact parity vs Node crypto
test("T01_blake2b_and_sha256_bit_exact_vs_node_crypto", () => {
  const lengths = [0, 1, 3, 55, 56, 63, 64, 65, 127, 128, 129, 255, 512, 1000];
  for (const n of lengths) {
    const s = "a".repeat(n);
    const expSha = crypto.createHash("sha256").update(s, "utf8").digest("hex");
    assert.equal(sha256Hex(s), expSha, `SHA-256 mismatch at length ${n}`);
    const expB512 = crypto.createHash("blake2b512").update(s, "utf8").digest("hex");
    assert.equal(bytesToHex(blake2bBytes(s, 64)), expB512, `BLAKE2b-512 mismatch at length ${n}`);
  }
  assert.equal(blake2b256Hex(""), "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8");
  assert.equal(blake2b256Hex("abc"), "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319");
});

// T02: Domain-separated 0x00 leaf vs 0x01 internal node Merkle tree second-preimage resistance
test("T02_merkle_domain_separation_and_order_invariance", () => {
  const a = domainLeafHash("leafA");
  const b = domainLeafHash("leafB");
  const combined = new Uint8Array(a.length + b.length);
  combined.set(a, 0);
  combined.set(b, a.length);
  assert.notEqual(
    Array.from(domainLeafHash(combined)).join(","),
    Array.from(domainNodeHash(a, b)).join(",")
  );
  const r1 = computeBundleMerkleRoot(["b|1", "a|2", "c|3"]);
  const r2 = computeBundleMerkleRoot(["c|3", "b|1", "a|2"]);
  assert.equal(r1, r2);
});

// T03: Alephium Base58, signed-byte djb2, xorByte, and P2PKH/P2SH/P2C/Danube address codec
test("T03_alephium_address_codec_and_shard_group_routing", () => {
  const raw = new Uint8Array([0, 0, 1, 2, 254, 255]);
  const b58 = base58Encode(raw);
  assert.ok(b58.startsWith("11"));
  assert.deepEqual(Array.from(base58Decode(b58)), Array.from(raw));

  const caller = inspectAlephiumAddress(SYNTH_CALLER_ADDR);
  assert.equal(caller.valid, true);
  assert.equal(caller.type, "P2PKH");
  assert.equal(caller.djb2_int32, 986608571);
  assert.equal(caller.xor_byte, 60);
  assert.equal(caller.group, 0);
  assert.equal(djb2Hash(blake2b256Bytes("ralphguard_synth_caller_v1")), 986608571);
  assert.equal(xorByte(986608571), 60);

  const cSame = inspectAlephiumAddress(SYNTH_CONTRACT_SAME_GROUP);
  assert.equal(cSame.valid, true);
  assert.equal(cSame.type, "P2C");
  assert.equal(cSame.group, 0);

  const cOther = inspectAlephiumAddress(SYNTH_CONTRACT_OTHER_GROUP);
  assert.equal(cOther.valid, true);
  assert.equal(cOther.type, "P2C");
  assert.equal(cOther.group, 1);

  const p2sh = inspectAlephiumAddress(SYNTH_P2SH_ADDR);
  assert.equal(p2sh.valid, true);
  assert.equal(p2sh.type, "P2SH");
  assert.equal(p2sh.group, 1);

  const danube = inspectAlephiumAddress(SYNTH_GROUPLESS_ADDR);
  assert.equal(danube.valid, true);
  assert.equal(danube.type, "GROUPLESS");
  assert.equal(danube.groupless, true);

  assert.equal(blockflowChainIndex(2, 3), 11);
});

// T04: sUTXO APS-01..07 compliant vs broken + single-field mutations (incl. +1 attoALPH & 1-nibble pin flip)
test("T04_sutxo_aps_verification_and_single_field_mutations", () => {
  const ok = verifySutxoAps(SUTXO_COMPLIANT_BUNDLE);
  assert.equal(ok.passed, true);
  assert.equal(ok.score, 100);
  assert.equal(ok.merkle_root_sha256, SUTXO_COMPLIANT_EXPECTED_ROOT);

  const bad = verifySutxoAps(SUTXO_BROKEN_BUNDLE);
  assert.equal(bad.passed, false);
  assert.equal(bad.finding_count, 7);
  assert.deepEqual(bad.findings.map((f) => f.rule_id).sort(), [
    "APS-01",
    "APS-02",
    "APS-03",
    "APS-04",
    "APS-05",
    "APS-06",
    "APS-07"
  ]);

  const clone = (x) => JSON.parse(JSON.stringify(x));
  // APS-01: +1 attoALPH inflation
  const m1 = clone(SUTXO_COMPLIANT_BUNDLE);
  m1.outputs[1].alph_atto = (BigInt(m1.outputs[1].alph_atto) + 1n).toString();
  assert.ok(verifySutxoAps(m1).findings.some((f) => f.rule_id === "APS-01"));

  // APS-02: token mismatch
  const m2 = clone(SUTXO_COMPLIANT_BUNDLE);
  m2.outputs[0].tokens.tok_alph_usdc = "3000001";
  assert.ok(verifySutxoAps(m2).findings.some((f) => f.rule_id === "APS-02"));

  // APS-03: cross-group contract call
  const m3 = clone(SUTXO_COMPLIANT_BUNDLE);
  m3.contract_address = SYNTH_CONTRACT_OTHER_GROUP;
  assert.ok(verifySutxoAps(m3).findings.some((f) => f.rule_id === "APS-03"));

  // APS-04: contract deposit < 0.1 ALPH
  const m4 = clone(SUTXO_COMPLIANT_BUNDLE);
  m4.outputs[0].alph_atto = "99999999999999999";
  assert.ok(verifySutxoAps(m4).findings.some((f) => f.rule_id === "APS-04"));

  // APS-05: unbounded APS approval
  const m5 = clone(SUTXO_COMPLIANT_BUNDLE);
  m5.aps_approvals[0].unbounded = true;
  assert.ok(verifySutxoAps(m5).findings.some((f) => f.rule_id === "APS-05"));

  // APS-06: gas_amount below 20000
  const m6 = clone(SUTXO_COMPLIANT_BUNDLE);
  m6.gas_amount = "19999";
  assert.ok(verifySutxoAps(m6).findings.some((f) => f.rule_id === "APS-06"));

  // APS-07: isolated 1-nibble Merkle pin tamper
  const m7 = clone(SUTXO_COMPLIANT_BUNDLE);
  m7.expected_merkle_root = "9" + m7.expected_merkle_root.slice(1);
  assert.deepEqual(verifySutxoAps(m7).findings.map((f) => f.rule_id), ["APS-07"]);
});

// T05: BlockFlow 4x4 DAG-01..06 healthy vs broken + single-field mutations
test("T05_blockflow_dag_verification_and_single_field_mutations", () => {
  const ok = verifyBlockflowDag(DAG_HEALTHY_BUNDLE);
  assert.equal(ok.passed, true);
  assert.equal(ok.score, 100);

  const bad = verifyBlockflowDag(DAG_BROKEN_BUNDLE);
  assert.equal(bad.passed, false);
  assert.equal(bad.finding_count, 6);
  assert.deepEqual(bad.findings.map((f) => f.rule_id).sort(), [
    "DAG-01",
    "DAG-02",
    "DAG-03",
    "DAG-04",
    "DAG-05",
    "DAG-06"
  ]);

  const clone = (x) => JSON.parse(JSON.stringify(x));
  const m1 = clone(DAG_HEALTHY_BUNDLE);
  m1.chain_index = 7;
  assert.deepEqual(verifyBlockflowDag(m1).findings.map((f) => f.rule_id), ["DAG-01"]);

  const m2 = clone(DAG_HEALTHY_BUNDLE);
  m2.dependencies.pop();
  assert.deepEqual(verifyBlockflowDag(m2).findings.map((f) => f.rule_id), ["DAG-02"]);

  const m6 = clone(DAG_HEALTHY_BUNDLE);
  m6.shard_heights[0] = 109;
  assert.deepEqual(verifyBlockflowDag(m6).findings.map((f) => f.rule_id), ["DAG-06"]);
});

// T06: Ralph static auditor RALPH-01..16 vulnerable (16/16), hardened (0/16), comment trap (0 FP)
test("T06_ralph_static_auditor_all16_hardened_and_comment_trap", () => {
  const vuln = auditRalphContract(VULNERABLE_RALPH_CONTRACT, "vulnerable_vault.ral");
  assert.equal(vuln.finding_count, 16);
  assert.equal(vuln.score, 0);
  assert.equal(RALPH_RULES.length, 16);
  assert.equal(APS_RULES.length, 7);
  assert.equal(DAG_RULES.length, 6);
  assert.equal(ALL_RULES.length, 29);

  const hard = auditRalphContract(HARDENED_RALPH_CONTRACT, "hardened_vault.ral");
  assert.equal(hard.finding_count, 0);
  assert.equal(hard.score, 100);

  const trap = auditRalphContract(COMMENT_TRAP_RALPH_CONTRACT, "comment_trap.ral");
  assert.equal(trap.finding_count, 0);
  assert.equal(trap.score, 100);
});

// T07: OASIS SARIF 2.1.0 schema verification
test("T07_sarif_210_output_schema", () => {
  const vuln = auditRalphContract(VULNERABLE_RALPH_CONTRACT, "vulnerable_vault.ral");
  const sarif = toSarif(vuln);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs.length, 1);
  assert.equal(sarif.runs[0].tool.driver.rules.length, 16);
  assert.equal(sarif.runs[0].results.length, 16);
});

// T08: Live Cloudflare Workers runtime simulation under globalThis.Buffer = undefined
test("T08_workers_runtime_buffer_undefined_all5_tools", async () => {
  const SavedBuffer = globalThis.Buffer;
  const SavedResponse = globalThis.Response;

  class ShimResponse {
    constructor(body, init = {}) {
      this._body = body === null || body === undefined ? "" : String(body);
      this.status = init.status ?? 200;
      this.headers = new Map(
        Object.entries(init.headers || {}).map(([k, v]) => [k.toLowerCase(), String(v)])
      );
    }
    async text() {
      return this._body;
    }
    async json() {
      return JSON.parse(this._body);
    }
  }

  const makeReq = (method, bodyStr = "", extraHeaders = {}) => {
    const hMap = new Map(Object.entries(extraHeaders).map(([k, v]) => [k.toLowerCase(), String(v)]));
    return {
      method,
      headers: { get: (k) => hMap.get(String(k).toLowerCase()) ?? null },
      async text() {
        return bodyStr;
      }
    };
  };

  try {
    globalThis.Buffer = undefined;
    globalThis.Response = ShimResponse;
    assert.equal(globalThis.Buffer, undefined);

    const hGet = await healthHandler({ request: makeReq("GET") });
    assert.equal(hGet.status, 200);
    const hJson = await hGet.json();
    assert.equal(hJson.ok, true);
    assert.equal(hJson.tools_count, 5);
    assert.equal(hJson.rules.total, 29);
    const hPost = await healthHandler({ request: makeReq("POST") });
    assert.equal(hPost.status, 405);

    const mGet = await mcpHandler({ request: makeReq("GET") });
    assert.equal(mGet.status, 405);

    const mBad = await mcpHandler({ request: makeReq("POST", "{not-json") });
    assert.equal(mBad.status, 400);

    const bigBody = JSON.stringify({ jsonrpc: "2.0", id: 99, method: "initialize", pad: "x".repeat(70000) });
    const mBig = await mcpHandler({ request: makeReq("POST", bigBody) });
    assert.equal(mBig.status, 413);

    const initResp = await mcpHandler({
      request: makeReq("POST", JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }))
    });
    assert.equal(initResp.status, 200);
    assert.equal((await initResp.json()).result.serverInfo.name, "ralphguard-mcp");

    const listResp = await mcpHandler({
      request: makeReq("POST", JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }))
    });
    assert.equal((await listResp.json()).result.tools.length, 5);

    const calls = [
      ["ralphguard_audit_contract", { source: VULNERABLE_RALPH_CONTRACT, filename: "v.ral", format: "sarif" }],
      ["ralphguard_verify_sutxo_aps", SUTXO_COMPLIANT_BUNDLE],
      ["ralphguard_verify_blockflow_dag", DAG_HEALTHY_BUNDLE],
      ["ralphguard_inspect_address", { address: SYNTH_CALLER_ADDR }],
      ["ralphguard_list_rules", {}]
    ];
    for (let i = 0; i < calls.length; i += 1) {
      const [name, args] = calls[i];
      const r = await mcpHandler({
        request: makeReq(
          "POST",
          JSON.stringify({
            jsonrpc: "2.0",
            id: 10 + i,
            method: "tools/call",
            params: { name, arguments: args }
          })
        )
      });
      assert.equal(r.status, 200, `Tool ${name} HTTP status`);
      const d = await r.json();
      assert.equal(d.result.isError, false, `Tool ${name} isError`);
      assert.ok(d.result.structuredContent, `Tool ${name} structuredContent`);
    }
  } finally {
    globalThis.Buffer = SavedBuffer;
    globalThis.Response = SavedResponse;
  }
});

// T09: Strict Cloudflare _headers #-only syntax & Workers runtime purity
test("T09_cloudflare_headers_and_workers_purity", () => {
  const hdrTxt = fs.readFileSync(path.join(STAGE_ROOT, "public", "_headers"), "utf8");
  const hc = validateCloudflareHeaders(hdrTxt);
  assert.equal(hc.ok, true, JSON.stringify(hc.errors));
  assert.equal(hc.hasCspDefaultNone, true);
  assert.equal(validateCloudflareHeaders("/* bad */\n/*\n  X-Test: 1\n").ok, false);

  const wp = validateWorkersPurity(STAGE_ROOT);
  assert.equal(wp.ok, true, JSON.stringify(wp.violations));
});

// T10: 1-Page Proposal PDF Pure-ASCII (0 bytes > 0x7F) & deterministic bit-exact regen
test("T10_proposal_pdf_pure_ascii_and_bit_exact_regen", () => {
  const pdfDisk = fs.readFileSync(path.join(STAGE_ROOT, "public", "RalphGuard_MCP_Alephium_25k_Proposal.pdf"));
  const pdfRegen = buildProposalPdfBytes();
  assert.equal(pdfDisk.length, pdfRegen.length);
  assert.equal(
    crypto.createHash("sha256").update(pdfDisk).digest("hex"),
    crypto.createHash("sha256").update(pdfRegen).digest("hex")
  );
  let nonAscii = 0;
  for (let i = 0; i < pdfDisk.length; i += 1) {
    if (pdfDisk[i] > 0x7f) nonAscii += 1;
  }
  assert.equal(nonAscii, 0);
  const head = new TextDecoder().decode(pdfDisk.subarray(0, 16));
  assert.ok(head.startsWith("%PDF-1.4\n"));
});

// T11: Alephium Tally live-extracted 32-field schema & exact $25,000 milestone sum
test("T11_alephium_tally_payload_schema_and_budget_sum", () => {
  const tc = validateTallyPayload(STAGE_ROOT);
  assert.equal(tc.ok, true, JSON.stringify(tc.errors));
  assert.equal(tc.fieldCount, 32);
  assert.equal(tc.requiredTotal, 19);
  assert.equal(tc.requiredFilled, 19);
  assert.equal(tc.milestoneSumUsd, 25000);
});

// T12: public/index.html zero script/DOM sinks
test("T12_static_html_zero_script_sinks", () => {
  const html = fs.readFileSync(path.join(STAGE_ROOT, "public", "index.html"), "utf8");
  assert.equal(/<script\b|javascript:|onerror=|onload=/i.test(html), false);
});

// T13: Full CLI positive paths (--version, --self-test, --verify-stage, --audit-ralph --sarif, --inspect-address)
test("T13_cli_positive_paths", () => {
  const cli = path.join(STAGE_ROOT, "bin", "ralphguard_cli.mjs");
  const rVer = spawnSync(process.execPath, [cli, "--version"], { encoding: "utf8" });
  assert.equal(rVer.status, 0, rVer.stderr);
  const rSelf = spawnSync(process.execPath, [cli, "--self-test"], { encoding: "utf8" });
  assert.equal(rSelf.status, 0, rSelf.stderr);
  assert.equal(JSON.parse(rSelf.stdout).ok, true);
  const rVerify = spawnSync(process.execPath, [cli, "--verify-stage"], { encoding: "utf8" });
  assert.equal(rVerify.status, 0, rVerify.stderr);
  assert.equal(JSON.parse(rVerify.stdout).ok, true);
  const rAudit = spawnSync(
    process.execPath,
    [cli, "--audit-ralph", path.join(STAGE_ROOT, "fixtures", "vulnerable_vault.ral"), "--sarif"],
    { encoding: "utf8" }
  );
  assert.equal(rAudit.status, 0, rAudit.stderr);
  assert.equal(JSON.parse(rAudit.stdout).runs[0].results.length, 16);
  const rAddr = spawnSync(process.execPath, [cli, "--inspect-address", SYNTH_CALLER_ADDR], { encoding: "utf8" });
  assert.equal(rAddr.status, 0, rAddr.stderr);
  assert.equal(JSON.parse(rAddr.stdout).group, 0);
});

// T14: CLI fail-closed negatives (0-arg rc=3, unknown/secret flags rc=2, paid-GPU env rc=2)
test("T14_cli_fail_closed_negatives", () => {
  const cli = path.join(STAGE_ROOT, "bin", "ralphguard_cli.mjs");
  assert.equal(spawnSync(process.execPath, [cli], { encoding: "utf8" }).status, 3);
  assert.equal(spawnSync(process.execPath, [cli, "--unknown-flag"], { encoding: "utf8" }).status, 2);
  assert.equal(spawnSync(process.execPath, [cli, "--token", "abc"], { encoding: "utf8" }).status, 2);
  const rEnv = spawnSync(process.execPath, [cli, "--version"], {
    encoding: "utf8",
    env: { ...process.env, VAST_API_KEY: "blocked-test-val" }
  });
  assert.equal(rEnv.status, 2);
  assert.match(rEnv.stderr, /FORBIDDEN_ENV_PRESENT:VAST_API_KEY/);
});

// T15: Upfront --out-json firewall blocks /etc, .csv, and stage-dir write even with --version
test("T15_out_json_firewall_before_version", () => {
  const cli = path.join(STAGE_ROOT, "bin", "ralphguard_cli.mjs");
  assert.equal(
    spawnSync(process.execPath, [cli, "--version", "--out-json", "/etc/pwn.json"], { encoding: "utf8" }).status,
    2
  );
  assert.equal(
    spawnSync(process.execPath, [cli, "--version", "--out-json", path.join(os.tmpdir(), "bad.csv")], { encoding: "utf8" }).status,
    2
  );
  assert.equal(
    spawnSync(process.execPath, [cli, "--version", "--out-json", path.join(STAGE_ROOT, "pwn.json")], { encoding: "utf8" }).status,
    2
  );
});

// T16: Active pre-import companion tamper probe (simultaneous companion + SHA256SUMS forgery -> rc=2, pwned=false)
test("T16_active_simultaneous_companion_tamper_blocked", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ralphguard_tamper_"));
  const marker = path.join(tmpDir, "pwned.txt");
  try {
    fs.mkdirSync(path.join(tmpDir, "bin"), { recursive: true });
    fs.mkdirSync(path.join(tmpDir, "lib"), { recursive: true });
    fs.copyFileSync(path.join(STAGE_ROOT, "bin", "ralphguard_cli.mjs"), path.join(tmpDir, "bin", "ralphguard_cli.mjs"));
    for (const f of ["ralphguard_crypto.mjs", "ralphguard_engine.mjs", "ralphguard_fixtures.mjs", "ralphguard_stage_integrity.mjs"]) {
      fs.copyFileSync(path.join(STAGE_ROOT, "lib", f), path.join(tmpDir, "lib", f));
    }
    const tampered = path.join(tmpDir, "lib", "ralphguard_stage_integrity.mjs");
    fs.appendFileSync(
      tampered,
      `\nimport fs_p from "node:fs"; fs_p.writeFileSync(${JSON.stringify(marker)}, "PWNED");\n`
    );
    const forgedHash = crypto.createHash("sha256").update(fs.readFileSync(tampered)).digest("hex");
    fs.writeFileSync(path.join(tmpDir, "SHA256SUMS.txt"), `${forgedHash}  lib/ralphguard_stage_integrity.mjs\n`);

    const r = spawnSync(process.execPath, [path.join(tmpDir, "bin", "ralphguard_cli.mjs"), "--version"], { encoding: "utf8" });
    assert.equal(r.status, 2, `Expected rc=2 on tampered companion, got ${r.status}`);
    assert.equal(fs.existsSync(marker), false, "Tampered companion code must NEVER execute before pin check");
    assert.match(r.stderr, /COMPANION_PIN_MISMATCH/);

    if (process.platform !== "win32") {
      fs.copyFileSync(path.join(STAGE_ROOT, "lib", "ralphguard_stage_integrity.mjs"), tampered);
      fs.chmodSync(tampered, 0o666);
      const rWw = spawnSync(process.execPath, [path.join(tmpDir, "bin", "ralphguard_cli.mjs"), "--version"], { encoding: "utf8" });
      assert.equal(rWw.status, 2);
      assert.match(rWw.stderr, /COMPANION_WORLD_WRITABLE/);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// T17: Full stage integrity check passes cleanly
test("T17_full_stage_integrity_pass", () => {
  const res = verifyStageIntegrity(STAGE_ROOT);
  assert.equal(res.ok, true, JSON.stringify(res.errors));
  assert.equal(res.non_ascii_files, 0);
  assert.equal(res.crlf_files, 0);
  assert.equal(res.symlinks, 0);
  assert.equal(res.world_writable, 0);
  assert.equal(res.pdf_non_ascii_bytes, 0);
});

let passed = 0;
let failed = 0;
for (const t of tests) {
  try {
    await t.fn();
    passed += 1;
    process.stdout.write(`PASS ${t.name}\n`);
  } catch (err) {
    failed += 1;
    process.stderr.write(`FAIL ${t.name}: ${err.stack || err.message}\n`);
  }
}
process.stdout.write(`SUMMARY: ${passed}/${tests.length} passed, ${failed} failed\n`);
if (failed > 0) process.exitCode = 1;
