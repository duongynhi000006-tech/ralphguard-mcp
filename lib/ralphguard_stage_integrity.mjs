// Node-only stage integrity, OPSEC, Cloudflare Workers purity, and security firewall library.
// NOT imported by Cloudflare Pages Workers (functions/*).

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const FORBIDDEN_ENV_KEYS = [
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

export const FORBIDDEN_CLI_FLAGS = [
  "--token",
  "--api-key",
  "--secret",
  "--password",
  "--passwd",
  "--pat",
  "--cookie",
  "--credential"
];

export function sha256FileNoFollow(filePath) {
  const lst = fs.lstatSync(filePath);
  if (lst.isSymbolicLink() || !lst.isFile()) {
    throw new Error(`SECURITY_ERROR:SYMLINK_OR_NON_FILE:${filePath}`);
  }
  if (process.platform !== "win32" && (lst.mode & 0o002) !== 0) {
    throw new Error(`SECURITY_ERROR:WORLD_WRITABLE:${filePath}`);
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

export function checkForbiddenEnv(envObj = process.env) {
  for (const k of FORBIDDEN_ENV_KEYS) {
    if (envObj[k] !== undefined && String(envObj[k]).trim() !== "") {
      throw new Error(`SECURITY_ERROR:FORBIDDEN_ENV_PRESENT:${k}`);
    }
  }
}

export function validateSafeOutJsonPath(rawPath, stageRoot) {
  if (!rawPath || typeof rawPath !== "string" || !rawPath.trim()) {
    throw new Error("SECURITY_ERROR:EMPTY_OUT_JSON_PATH");
  }
  const norm = path.resolve(rawPath);
  const lower = norm.toLowerCase();
  if (lower.endsWith(".csv")) {
    throw new Error(`SECURITY_ERROR:CSV_OUTPUT_FORBIDDEN:${norm}`);
  }
  if (!lower.endsWith(".json")) {
    throw new Error(`SECURITY_ERROR:OUT_PATH_MUST_END_JSON:${norm}`);
  }
  const blockedPrefixes = [
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/boot",
    "/root",
    "/proc",
    "/sys",
    "/dev",
    "/var/lib",
    "c:\\windows",
    "c:\\program files"
  ];
  const rawPosix = String(rawPath).trim().toLowerCase().replace(/\\/g, "/");
  const posixLower = lower.replace(/\\/g, "/");
  const driveStripped = posixLower.replace(/^[a-z]:/, "");
  for (const bp of blockedPrefixes) {
    const bpNorm = bp.replace(/\\/g, "/");
    if (
      posixLower === bpNorm ||
      posixLower.startsWith(bpNorm + "/") ||
      rawPosix === bpNorm ||
      rawPosix.startsWith(bpNorm + "/") ||
      driveStripped === bpNorm ||
      driveStripped.startsWith(bpNorm + "/")
    ) {
      throw new Error(`SECURITY_ERROR:SYSTEM_PATH_BLOCKED:${norm}`);
    }
  }
  if (/^[a-z]:\\[^\\]+$/i.test(norm)) {
    throw new Error(`SECURITY_ERROR:DRIVE_ROOT_FILE_BLOCKED:${norm}`);
  }
  if (stageRoot) {
    const absStage = path.resolve(stageRoot).toLowerCase();
    if (lower === absStage || lower.startsWith(absStage + path.sep)) {
      throw new Error(`SECURITY_ERROR:WRITE_INTO_STAGE_FORBIDDEN:${norm}`);
    }
  }
  // Reject target symlink (including dangling symlink) and any ancestor directory symlink
  const parsed = path.parse(norm);
  const relParts = norm.slice(parsed.root.length).split(path.sep).filter(Boolean);
  let cur = parsed.root;
  for (let i = 0; i < relParts.length; i += 1) {
    cur = path.join(cur, relParts[i]);
    let st = null;
    try {
      st = fs.lstatSync(cur);
    } catch (err) {
      if (err && err.code === "ENOENT") {
        continue;
      }
      throw err;
    }
    if (st.isSymbolicLink()) {
      throw new Error(`SECURITY_ERROR:SYMLINK_IN_OUT_PATH:${cur}`);
    }
  }
  return norm;
}

export function validateCloudflareHeaders(headersText) {
  const errors = [];
  const lines = String(headersText).split("\n");
  let routeCount = 0;
  let headerCount = 0;
  let hasCspDefaultNone = false;
  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    if (raw.endsWith("\r")) {
      errors.push(`Line ${i + 1}: CRLF detected`);
    }
    const trimmed = raw.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith("#")) continue;
    if (trimmed.startsWith("/*") && trimmed.includes("*/")) {
      errors.push(`Line ${i + 1}: C-style comment forbidden in Cloudflare _headers`);
      continue;
    }
    if (trimmed.startsWith("//")) {
      errors.push(`Line ${i + 1}: double-slash comment forbidden in Cloudflare _headers`);
      continue;
    }
    if (!raw.startsWith(" ") && !raw.startsWith("\t")) {
      if (!trimmed.startsWith("/")) {
        errors.push(`Line ${i + 1}: route must start with / (${trimmed})`);
      } else {
        routeCount += 1;
      }
    } else {
      const colonIdx = trimmed.indexOf(":");
      if (colonIdx <= 0) {
        errors.push(`Line ${i + 1}: invalid header syntax (${trimmed})`);
      } else {
        headerCount += 1;
        const hName = trimmed.slice(0, colonIdx).trim().toLowerCase();
        const hVal = trimmed.slice(colonIdx + 1).trim();
        if (hName === "content-security-policy" && hVal.includes("default-src 'none'")) {
          hasCspDefaultNone = true;
        }
      }
    }
  }
  if (routeCount === 0) errors.push("No route blocks found in _headers");
  if (!hasCspDefaultNone) errors.push("Missing Content-Security-Policy with default-src 'none'");
  return { ok: errors.length === 0, routeCount, headerCount, hasCspDefaultNone, errors };
}

export function validateWorkersPurity(stageRoot) {
  const edgeFiles = [
    "functions/health.js",
    "functions/mcp.js",
    "lib/ralphguard_crypto.mjs",
    "lib/ralphguard_engine.mjs",
    "lib/ralphguard_fixtures.mjs"
  ];
  const violations = [];
  for (const rel of edgeFiles) {
    const full = path.join(stageRoot, rel);
    const txt = fs.readFileSync(full, "utf8");
    if (/\bBuffer\b/.test(txt)) {
      violations.push(`${rel}: forbidden Node Buffer reference`);
    }
    if (/\bnode:[a-z0-9_]+/i.test(txt)) {
      violations.push(`${rel}: forbidden node: import`);
    }
  }
  return { ok: violations.length === 0, checked: edgeFiles.length, violations };
}

export function validateTallyPayload(stageRoot) {
  const p = path.join(stageRoot, "manifests", "alephium_25k_tally_payload.json");
  const data = JSON.parse(fs.readFileSync(p, "utf8"));
  const errors = [];
  if (data.portal_url !== "https://tally.so/r/3lg5vV") {
    errors.push("Unexpected portal_url");
  }
  if (data.landing_url !== "https://alephium.org/grants/") {
    errors.push("Unexpected landing_url");
  }
  if (!Array.isArray(data.fields) || data.fields.length !== 32) {
    errors.push(`Expected 32 Tally fields, got ${data.fields?.length}`);
  }
  let requiredFilled = 0;
  let requiredTotal = 0;
  let milestoneSum = 0;
  for (const f of data.fields || []) {
    if (f.required) {
      requiredTotal += 1;
      if (String(f.value || "").trim().length > 0) {
        requiredFilled += 1;
      } else {
        errors.push(`Required Tally field empty: ${f.uuid_prefix} (${f.label})`);
      }
    }
    if (/^M[1-4]-Grant Size/.test(String(f.label || "")) && String(f.value || "").trim() !== "") {
      milestoneSum += Number(f.value);
    }
  }
  if (data.budget_usd !== 25000 || data.upfront_cost_usd !== 0) {
    errors.push("Unexpected budget_usd or upfront_cost_usd");
  }
  if (milestoneSum !== data.budget_usd) {
    errors.push(`Milestone sum ${milestoneSum} != budget_usd ${data.budget_usd}`);
  }
  return {
    ok: errors.length === 0,
    fieldCount: data.fields?.length || 0,
    requiredFilled,
    requiredTotal,
    milestoneSumUsd: milestoneSum,
    errors
  };
}

export function verifyStageIntegrity(stageRoot) {
  const absRoot = path.resolve(stageRoot);
  const errors = [];
  let fileCount = 0;
  let nonAsciiFiles = 0;
  let crlfFiles = 0;
  let symlinks = 0;
  let worldWritable = 0;
  let pdfNonAsciiBytes = 0;
  let pdfBytes = 0;
  let pdfSha256 = "";

  const walk = (dir) => {
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of entries) {
      const full = path.join(dir, ent.name);
      const rel = path.relative(absRoot, full).replace(/\\/g, "/");
      const lst = fs.lstatSync(full);
      if (lst.isSymbolicLink()) {
        symlinks += 1;
        errors.push(`Symlink forbidden: ${rel}`);
        continue;
      }
      if (ent.name === ".git" || ent.name === "wrangler.toml" || ent.name === "__pycache__" || ent.name.endsWith(".pyc")) {
        errors.push(`Forbidden artifact: ${rel}`);
        continue;
      }
      if (lst.isDirectory()) {
        walk(full);
        continue;
      }
      fileCount += 1;
      if (process.platform !== "win32" && (lst.mode & 0o002) !== 0) {
        worldWritable += 1;
        errors.push(`World-writable file: ${rel}`);
      }
      const raw = fs.readFileSync(full);
      if (rel.endsWith(".pdf")) {
        pdfBytes = raw.length;
        pdfSha256 = crypto.createHash("sha256").update(raw).digest("hex");
        for (let i = 0; i < raw.length; i += 1) {
          if (raw[i] > 0x7f) pdfNonAsciiBytes += 1;
        }
        if (pdfNonAsciiBytes > 0) errors.push(`PDF contains ${pdfNonAsciiBytes} non-ASCII bytes`);
      } else {
        let hasNonAscii = false;
        let hasCr = false;
        for (let i = 0; i < raw.length; i += 1) {
          if (raw[i] > 0x7f) hasNonAscii = true;
          if (raw[i] === 0x0d) hasCr = true;
        }
        if (hasNonAscii) {
          nonAsciiFiles += 1;
          errors.push(`Non-ASCII byte in ${rel}`);
        }
        if (hasCr) {
          crlfFiles += 1;
          errors.push(`CRLF in ${rel}`);
        }
      }
    }
  };
  walk(absRoot);

  const headersCheck = validateCloudflareHeaders(
    fs.readFileSync(path.join(absRoot, "public", "_headers"), "utf8")
  );
  if (!headersCheck.ok) errors.push(...headersCheck.errors);

  const workersCheck = validateWorkersPurity(absRoot);
  if (!workersCheck.ok) errors.push(...workersCheck.violations);

  const tallyCheck = validateTallyPayload(absRoot);
  if (!tallyCheck.ok) errors.push(...tallyCheck.errors);

  const sumsPath = path.join(absRoot, "SHA256SUMS.txt");
  let sumsChecked = 0;
  if (fs.existsSync(sumsPath)) {
    const lines = fs.readFileSync(sumsPath, "utf8").split("\n").filter(Boolean);
    for (const ln of lines) {
      const m = /^([0-9a-f]{64})  (.+)$/.exec(ln);
      if (!m) {
        errors.push(`Malformed SHA256SUMS line: ${ln}`);
        continue;
      }
      const target = path.join(absRoot, m[2]);
      if (!fs.existsSync(target)) {
        errors.push(`Missing SHA256SUMS target: ${m[2]}`);
        continue;
      }
      const actual = sha256FileNoFollow(target);
      if (actual !== m[1]) {
        errors.push(`SHA256 mismatch on ${m[2]}`);
      } else {
        sumsChecked += 1;
      }
    }
    if (sumsChecked !== fileCount - 1) {
      errors.push(`SHA256SUMS count ${sumsChecked} != tracked files ${fileCount - 1}`);
    }
  } else {
    errors.push("Missing SHA256SUMS.txt");
  }

  return {
    ok: errors.length === 0,
    file_count: fileCount,
    sums_checked: sumsChecked,
    non_ascii_files: nonAsciiFiles,
    crlf_files: crlfFiles,
    symlinks,
    world_writable: worldWritable,
    pdf_bytes: pdfBytes,
    pdf_non_ascii_bytes: pdfNonAsciiBytes,
    pdf_sha256: pdfSha256,
    cloudflare_headers: headersCheck,
    workers_purity: workersCheck,
    tally_payload: tallyCheck,
    errors
  };
}
