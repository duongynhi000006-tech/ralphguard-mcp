#!/usr/bin/env node
// RalphGuard-MCP v1.0.0 CLI - Pre-Import Hardcoded Companion SHA-256 Pin Gate & Fail-Closed Interface.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STAGE_ROOT = path.resolve(__dirname, "..");

// Hardcoded pre-import SHA-256 pins verified with O_NOFOLLOW & POSIX non-WW BEFORE importing any companion module.
export const COMPANION_SHA256_PINS = Object.freeze({
  "lib/ralphguard_crypto.mjs": "20705486100941b0a5612f6dd542c5b81a0a69b5f4b7e5d6f529fb0c4b5d3419",
  "lib/ralphguard_engine.mjs": "119acfeb8cd0a0c02b3d1f246339acfcb268ecd34fb6f8fc9e7419fedb5d6451",
  "lib/ralphguard_fixtures.mjs": "120f0ddb4a29eeeb0afa82d8ff4e929c7f214e42be20e5c64a602d48bf21a14c",
  "lib/ralphguard_stage_integrity.mjs": "d99293517a9889a253f52df690b0ce957dd7b147144002d676c7cd64fb802033"
});

const PRE_IMPORT_FORBIDDEN_ENV = [
  "VAST_API_KEY",
  "VASTAI_API_KEY",
  "VAST_API_TOKEN",
  "RUNPOD_API_KEY",
  "LAMBDA_API_KEY",
  "LAMBDA_LABS_API_KEY",
  "PAPERSPACE_API_KEY",
  "COREWEAVE_API_KEY",
  "PRIME_INTELLECT_API_KEY",
  "TENSORDOCK_API_KEY",
  "FLUIDSTACK_API_KEY",
  "GENESIS_CLOUD_API_KEY",
  "SFCOMPUTE_API_KEY",
  "MODAL_TOKEN_ID",
  "MODAL_TOKEN_SECRET"
];

function preImportHashNoFollow(filePath) {
  const lst = fs.lstatSync(filePath);
  if (lst.isSymbolicLink() || !lst.isFile()) {
    throw new Error(`SECURITY_ERROR:COMPANION_SYMLINK_OR_NON_FILE:${filePath}`);
  }
  if (process.platform !== "win32" && (lst.mode & 0o002) !== 0) {
    throw new Error(`SECURITY_ERROR:COMPANION_WORLD_WRITABLE:${filePath}`);
  }
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(filePath, flags);
  try {
    const buf = fs.readFileSync(fd);
    return crypto.createHash("sha256").update(buf).digest("hex");
  } finally {
    fs.closeSync(fd);
  }
}

function verifyPreImportCompanions() {
  for (const [rel, expected] of Object.entries(COMPANION_SHA256_PINS)) {
    const full = path.join(STAGE_ROOT, rel);
    const actual = preImportHashNoFollow(full);
    if (actual !== expected) {
      throw new Error(`SECURITY_ERROR:COMPANION_PIN_MISMATCH:${rel}`);
    }
  }
}

function checkPreImportEnv() {
  for (const key of PRE_IMPORT_FORBIDDEN_ENV) {
    if (process.env[key] !== undefined && String(process.env[key]).trim() !== "") {
      throw new Error(`SECURITY_ERROR:FORBIDDEN_ENV_PRESENT:${key}`);
    }
  }
}

function parseArgs(argv) {
  const knownFlags = new Set([
    "--version",
    "--self-test",
    "--verify-stage",
    "--audit-ralph",
    "--verify-sutxo",
    "--verify-dag",
    "--inspect-address",
    "--sarif",
    "--out-json"
  ]);
  const opts = {
    version: false,
    selfTest: false,
    verifyStage: false,
    auditRalph: null,
    verifySutxo: null,
    verifyDag: null,
    inspectAddress: null,
    sarif: false,
    outJson: null
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (!knownFlags.has(a)) {
      throw new Error(`SECURITY_ERROR:UNKNOWN_OR_FORBIDDEN_FLAG:${a}`);
    }
    if (a === "--version") opts.version = true;
    else if (a === "--self-test") opts.selfTest = true;
    else if (a === "--verify-stage") opts.verifyStage = true;
    else if (a === "--sarif") opts.sarif = true;
    else if (a === "--audit-ralph") {
      opts.auditRalph = argv[++i];
      if (!opts.auditRalph) throw new Error("SECURITY_ERROR:MISSING_VALUE:--audit-ralph");
    } else if (a === "--verify-sutxo") {
      opts.verifySutxo = argv[++i];
      if (!opts.verifySutxo) throw new Error("SECURITY_ERROR:MISSING_VALUE:--verify-sutxo");
    } else if (a === "--verify-dag") {
      opts.verifyDag = argv[++i];
      if (!opts.verifyDag) throw new Error("SECURITY_ERROR:MISSING_VALUE:--verify-dag");
    } else if (a === "--inspect-address") {
      opts.inspectAddress = argv[++i];
      if (!opts.inspectAddress) throw new Error("SECURITY_ERROR:MISSING_VALUE:--inspect-address");
    } else if (a === "--out-json") {
      opts.outJson = argv[++i];
      if (!opts.outJson) throw new Error("SECURITY_ERROR:MISSING_VALUE:--out-json");
    }
  }
  return opts;
}

async function main() {
  const argv = process.argv.slice(2);
  if (argv.length === 0) {
    process.stderr.write(
      "HOLD: provide --version, --self-test, --verify-stage, --audit-ralph <file>, --verify-sutxo <json>, --verify-dag <json>, or --inspect-address <addr>\n"
    );
    return 3;
  }

  let opts;
  try {
    checkPreImportEnv();
    opts = parseArgs(argv);
    verifyPreImportCompanions();
  } catch (err) {
    process.stderr.write(`${err.message}\n`);
    return 2;
  }

  // Dynamically import verified companions ONLY after pre-import SHA-256 & POSIX checks pass
  const integrity = await import("../lib/ralphguard_stage_integrity.mjs");
  const rgCrypto = await import("../lib/ralphguard_crypto.mjs");
  const rgEngine = await import("../lib/ralphguard_engine.mjs");
  const fixtures = await import("../lib/ralphguard_fixtures.mjs");

  // Validate --out-json UPFRONT before any --version early return
  let safeOutJson = null;
  if (opts.outJson !== null) {
    try {
      safeOutJson = integrity.validateSafeOutJsonPath(opts.outJson, STAGE_ROOT);
    } catch (err) {
      process.stderr.write(`${err.message}\n`);
      return 2;
    }
  }

  const emit = (payload) => {
    const serialized = JSON.stringify(payload, null, 2) + "\n";
    if (safeOutJson) {
      fs.mkdirSync(path.dirname(safeOutJson), { recursive: true });
      fs.writeFileSync(safeOutJson, serialized, "utf8");
    }
    process.stdout.write(serialized);
  };

  if (opts.version) {
    emit({ ok: true, tool: "ralphguard-mcp", version: "1.0.0", license: "MIT" });
    return 0;
  }

  if (opts.verifyStage) {
    const res = integrity.verifyStageIntegrity(STAGE_ROOT);
    emit(res);
    return res.ok ? 0 : 1;
  }

  if (opts.selfTest) {
    const vuln = rgEngine.auditRalphContract(fixtures.VULNERABLE_RALPH_CONTRACT, "vulnerable_vault.ral");
    const hard = rgEngine.auditRalphContract(fixtures.HARDENED_RALPH_CONTRACT, "hardened_vault.ral");
    const trap = rgEngine.auditRalphContract(fixtures.COMMENT_TRAP_RALPH_CONTRACT, "comment_trap.ral");
    const sutxoOk = rgEngine.verifySutxoAps(fixtures.SUTXO_COMPLIANT_BUNDLE);
    const sutxoBad = rgEngine.verifySutxoAps(fixtures.SUTXO_BROKEN_BUNDLE);
    const dagOk = rgEngine.verifyBlockflowDag(fixtures.DAG_HEALTHY_BUNDLE);
    const dagBad = rgEngine.verifyBlockflowDag(fixtures.DAG_BROKEN_BUNDLE);
    const callerInfo = rgCrypto.inspectAlephiumAddress(fixtures.SYNTH_CALLER_ADDR);
    const ok =
      vuln.finding_count === 16 &&
      vuln.score === 0 &&
      hard.finding_count === 0 &&
      hard.score === 100 &&
      trap.finding_count === 0 &&
      trap.score === 100 &&
      sutxoOk.passed === true &&
      sutxoOk.score === 100 &&
      sutxoOk.merkle_root_sha256 === fixtures.SUTXO_COMPLIANT_EXPECTED_ROOT &&
      sutxoBad.passed === false &&
      sutxoBad.finding_count === 7 &&
      dagOk.passed === true &&
      dagOk.score === 100 &&
      dagBad.passed === false &&
      dagBad.finding_count === 6 &&
      callerInfo.valid === true &&
      callerInfo.group === 0;
    emit({
      ok,
      companion_pins_verified: Object.keys(COMPANION_SHA256_PINS).length,
      ralph_vulnerable_findings: vuln.finding_count,
      ralph_hardened_findings: hard.finding_count,
      comment_trap_findings: trap.finding_count,
      sutxo_compliant_merkle_root: sutxoOk.merkle_root_sha256,
      sutxo_broken_findings: sutxoBad.finding_count,
      dag_healthy_passed: dagOk.passed,
      dag_broken_findings: dagBad.finding_count,
      caller_djb2_int32: callerInfo.djb2_int32,
      caller_group: callerInfo.group
    });
    return ok ? 0 : 1;
  }

  if (opts.auditRalph) {
    const abs = path.resolve(opts.auditRalph);
    const src = fs.readFileSync(abs, "utf8");
    const report = rgEngine.auditRalphContract(src, path.basename(abs));
    emit(opts.sarif ? rgEngine.toSarif(report) : report);
    return 0;
  }

  if (opts.verifySutxo) {
    const raw = JSON.parse(fs.readFileSync(path.resolve(opts.verifySutxo), "utf8"));
    const target = raw.compliant ? raw.compliant : raw;
    emit(rgEngine.verifySutxoAps(target));
    return 0;
  }

  if (opts.verifyDag) {
    const raw = JSON.parse(fs.readFileSync(path.resolve(opts.verifyDag), "utf8"));
    const target = raw.healthy ? raw.healthy : raw;
    emit(rgEngine.verifyBlockflowDag(target));
    return 0;
  }

  if (opts.inspectAddress) {
    emit(rgCrypto.inspectAlephiumAddress(opts.inspectAddress));
    return 0;
  }

  process.stderr.write("HOLD: no action flag specified\n");
  return 3;
}

main().then((code) => {
  process.exitCode = code;
});
