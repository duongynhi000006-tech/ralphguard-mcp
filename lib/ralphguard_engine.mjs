// Pure Web-Standard JS (zero Node runtime globals) - Cloudflare Workers & Node ESM compatible.
// Alephium RalphGuard-MCP v1.0.0 Core Verification Engines:
//  1. sUTXO & Asset Permission System (APS) Conservation & Intra-Group Verifier (APS-01..07)
//  2. BlockFlow 4x4 (16-Chain) Shard-DAG Dependency & Tip Validator (DAG-01..06)
//  3. 16-Rule Ralph Smart-Contract Static Security Auditor + OASIS SARIF 2.1.0 (RALPH-01..16)

import {
  ALEPHIUM_GROUPS,
  MIN_CONTRACT_DEPOSIT_ATTO,
  MIN_UTXO_DUST_ATTO,
  MIN_GAS_AMOUNT,
  MIN_GAS_PRICE_ATTO,
  blockflowChainIndex,
  computeBundleMerkleRoot,
  inspectAlephiumAddress,
  utf8Bytes
} from "./ralphguard_crypto.mjs";

const MAX_U256 = (1n << 256n) - 1n;

export function utf8ByteLength(text) {
  return utf8Bytes(String(text)).length;
}

export const APS_RULES = [
  {
    id: "APS-01",
    severity: "CRITICAL",
    title: "ALPH attoALPH value conservation violation across sUTXO inputs/outputs + gas fee",
    remediation: "Ensure sum(inputs.alph_atto) == sum(outputs.alph_atto) + gas_amount * gas_price_atto."
  },
  {
    id: "APS-02",
    severity: "CRITICAL",
    title: "Fungible token conservation violation across sUTXO inputs/outputs",
    remediation: "Balance every token_id between inputs and outputs unless explicit contract mint/burn is declared."
  },
  {
    id: "APS-03",
    severity: "CRITICAL",
    title: "Cross-group contract call violates Alephium BlockFlow intra-group VM invariant",
    remediation: "Route caller and target P2C contract into the same shard group (0..3) before contract invocation."
  },
  {
    id: "APS-04",
    severity: "CRITICAL",
    title: "Contract deposit below 0.1 ALPH minimalContractDeposit or UTXO output below 0.001 ALPH dust floor",
    remediation: "Fund contract UTXOs with >= 0.1 ALPH (10^17 attoALPH) and asset outputs with >= 0.001 ALPH."
  },
  {
    id: "APS-05",
    severity: "HIGH",
    title: "Unbounded or wildcard APS asset approval (MAX_U256 or missing explicit upper bound)",
    remediation: "Scope approveAssets / preapprovedAssets strictly to the exact required token amount."
  },
  {
    id: "APS-06",
    severity: "HIGH",
    title: "Transaction gas_amount or gas_price_atto below Alphred protocol minimums",
    remediation: "Set gas_amount >= 20000 and gas_price_atto >= 10^11 attoALPH."
  },
  {
    id: "APS-07",
    severity: "MEDIUM",
    title: "Missing or mismatched domain-separated SHA-256 sUTXO bundle Merkle custody root",
    remediation: "Pin exact 0x00/0x01 Merkle root for reproducible transaction verification."
  }
];

export const DAG_RULES = [
  {
    id: "DAG-01",
    severity: "CRITICAL",
    title: "Invalid BlockFlow (from_group, to_group) outside 0..3 or chain_index mismatch",
    remediation: "Verify 0 <= from_group, to_group < 4 and chain_index == from_group * 4 + to_group."
  },
  {
    id: "DAG-02",
    severity: "CRITICAL",
    title: "BlockFlow header missing required 2*G - 1 = 7 parent DAG dependencies",
    remediation: "Include all 7 BlockFlow tip dependencies (own chain + cross-group peer tips)."
  },
  {
    id: "DAG-03",
    severity: "HIGH",
    title: "Intra-chain block height regression (block.height <= own-chain parent.height)",
    remediation: "Enforce strict monotonic height increment on chain (from_group, to_group)."
  },
  {
    id: "DAG-04",
    severity: "HIGH",
    title: "Cross-group causal timestamp violation (block.timestamp < max parent dep timestamp)",
    remediation: "Ensure block.timestamp >= max(dep.timestamp) across all 7 BlockFlow dependencies."
  },
  {
    id: "DAG-05",
    severity: "HIGH",
    title: "Duplicate or self-referencing dependency cycle in BlockFlow header",
    remediation: "Reference 7 distinct prior block hashes without self-reference."
  },
  {
    id: "DAG-06",
    severity: "MEDIUM",
    title: "Excessive cross-shard height skew (> 8 blocks across the 16 BlockFlow chains)",
    remediation: "Audit peer tip sync and cross-group block propagation before finalizing state."
  }
];

export const RALPH_RULES = [
  {
    id: "RALPH-01",
    severity: "CRITICAL",
    category: "aps-access-control",
    title: "@using(preapprovedAssets = true) pub fn missing caller authorization (checkCaller!)",
    remediation: "Verify callerAddress!() via checkCaller! before consuming preapproved assets."
  },
  {
    id: "RALPH-02",
    severity: "CRITICAL",
    category: "aps-drain",
    title: "@using(assetsInContract = true) drains contract ALPH without preserving minimalContractDeposit!()",
    remediation: "Retain minimalContractDeposit!() or guard withdrawal with explicit owner/accounting bounds."
  },
  {
    id: "RALPH-03",
    severity: "CRITICAL",
    category: "access-control",
    title: "@using(checkExternalCaller = false) disables built-in external-caller protection",
    remediation: "Remove checkExternalCaller = false or enforce strict checkCaller! inside the function."
  },
  {
    id: "RALPH-04",
    severity: "CRITICAL",
    category: "lifecycle-takeover",
    title: "Unguarded destroySelf!() or migrate!() / migrateWithFields!() without owner checkCaller!",
    remediation: "Guard contract destruction and bytecode migration with checkCaller!(callerAddress!() == owner, ...)."
  },
  {
    id: "RALPH-05",
    severity: "CRITICAL",
    category: "state-mutation",
    title: "@using(updateFields = true) pub fn mutates contract fields without caller authorization",
    remediation: "Add checkCaller!(callerAddress!() == admin, ErrorCodes.Unauthorized) to state-mutating pub fns."
  },
  {
    id: "RALPH-06",
    severity: "HIGH",
    category: "arithmetic-precision",
    title: "Division-before-multiplication precision loss ((a / b) * c) on U256 token math",
    remediation: "Multiply before dividing ((a * c) / b) to preserve attoALPH precision."
  },
  {
    id: "RALPH-07",
    severity: "HIGH",
    category: "timelock",
    title: "Zero or trivially bypassed locktime in verifyAbsoluteLocktime! / verifyRelativeLocktime!",
    remediation: "Enforce non-zero configured locktime threshold from immutable/governed contract state."
  },
  {
    id: "RALPH-08",
    severity: "HIGH",
    category: "replay-protection",
    title: "Signature verification (verifySecP256K1!/verifyED25519!/verifyBIP340Schnorr!) lacks nonce/map replay guard",
    remediation: "Bind signed payload to contractId, chain group, and monotonically consumed nonce/Map entry."
  },
  {
    id: "RALPH-09",
    severity: "HIGH",
    category: "subcontract-collision",
    title: "copyCreateSubContract! / subContractId! path missing caller/salt binding or existence guard",
    remediation: "Derive deterministic salted paths and check contractExists! prior to creation."
  },
  {
    id: "RALPH-10",
    severity: "HIGH",
    category: "defi-mev",
    title: "Zero-slippage swap (minAmountOut == 0) or spot-reserve oracle without TWAP/staleness bound",
    remediation: "Require caller-supplied positive minAmountOut and bounded oracle freshness."
  },
  {
    id: "RALPH-11",
    severity: "HIGH",
    category: "aps-safety",
    title: "Wildcard or unchecked max U256 token approval in approveToken! / transferToken!",
    remediation: "Approve exact required token amount and assert non-zero recipient."
  },
  {
    id: "RALPH-12",
    severity: "MEDIUM",
    category: "sharding-safety",
    title: "Hardcoded shard group literal without groupOfAddress! cross-group validation",
    remediation: "Check groupOfAddress!(caller) == groupOfAddress!(selfAddress!()) dynamically."
  },
  {
    id: "RALPH-13",
    severity: "MEDIUM",
    category: "gas-dos",
    title: "Unbounded while(true) or dynamic loop risking Alphred VM gas exhaustion",
    remediation: "Bound iteration counts explicitly with a protocol constant cap."
  },
  {
    id: "RALPH-14",
    severity: "MEDIUM",
    category: "observability",
    title: "Privileged admin/fee/migration update without emit event for indexers",
    remediation: "Emit a typed Ralph event on every privileged configuration or ownership change."
  },
  {
    id: "RALPH-15",
    severity: "MEDIUM",
    category: "randomness",
    title: "Predictable randomness derived from blockTimeStamp!() or blockTarget!()",
    remediation: "Use commit-reveal or verifiable external VRF instead of miner-influenceable block fields."
  },
  {
    id: "RALPH-16",
    severity: "MEDIUM",
    category: "standards",
    title: "Contract missing @std(id = #...) standard interface declaration or pragma version",
    remediation: "Declare explicit Ralph @std interface ID and reproducible compiler version."
  }
];

export const ALL_RULES = [...RALPH_RULES, ...APS_RULES, ...DAG_RULES];

function parseBigIntSafe(v) {
  if (typeof v === "bigint") return v;
  if (typeof v === "number" && Number.isInteger(v)) return BigInt(v);
  if (typeof v === "string" && /^-?\d+$/.test(v.trim())) return BigInt(v.trim());
  return null;
}

// ---------- 1. sUTXO & APS Conservation Verifier ----------
export function verifySutxoAps(bundle) {
  const b = bundle && typeof bundle === "object" ? bundle : {};
  const inputs = Array.isArray(b.inputs) ? b.inputs : [];
  const outputs = Array.isArray(b.outputs) ? b.outputs : [];
  const approvals = Array.isArray(b.aps_approvals) ? b.aps_approvals : [];
  const mints = b.declared_mints && typeof b.declared_mints === "object" ? b.declared_mints : {};
  const burns = b.declared_burns && typeof b.declared_burns === "object" ? b.declared_burns : {};
  const gasAmount = parseBigIntSafe(b.gas_amount ?? 0) ?? 0n;
  const gasPrice = parseBigIntSafe(b.gas_price_atto ?? 0) ?? 0n;
  const gasFee = gasAmount * gasPrice;
  const expectedRoot = b.expected_merkle_root ?? null;

  const findings = [];
  const add = (id, detail) => {
    const meta = APS_RULES.find((r) => r.id === id);
    findings.push({
      rule_id: id,
      severity: meta.severity,
      title: meta.title,
      detail,
      remediation: meta.remediation
    });
  };

  let inAlph = 0n;
  let outAlph = 0n;
  const inTokens = new Map();
  const outTokens = new Map();
  const leaves = [];

  for (let i = 0; i < inputs.length; i += 1) {
    const u = inputs[i];
    const amt = parseBigIntSafe(u?.alph_atto ?? 0) ?? 0n;
    inAlph += amt;
    const tks = u?.tokens && typeof u.tokens === "object" ? u.tokens : {};
    for (const [tid, tv] of Object.entries(tks)) {
      const bi = parseBigIntSafe(tv) ?? 0n;
      inTokens.set(tid, (inTokens.get(tid) || 0n) + bi);
    }
    leaves.push(`in|${i}|${u?.address || ""}|${amt.toString()}`);
  }

  let dustViolations = 0;
  for (let i = 0; i < outputs.length; i += 1) {
    const u = outputs[i];
    const amt = parseBigIntSafe(u?.alph_atto ?? 0) ?? 0n;
    outAlph += amt;
    const isContract = Boolean(u?.is_contract);
    if (isContract && amt < MIN_CONTRACT_DEPOSIT_ATTO) dustViolations += 1;
    if (!isContract && amt < MIN_UTXO_DUST_ATTO) dustViolations += 1;
    const tks = u?.tokens && typeof u.tokens === "object" ? u.tokens : {};
    for (const [tid, tv] of Object.entries(tks)) {
      const bi = parseBigIntSafe(tv) ?? 0n;
      outTokens.set(tid, (outTokens.get(tid) || 0n) + bi);
    }
    leaves.push(`out|${i}|${u?.address || ""}|${amt.toString()}|${isContract ? "C" : "A"}`);
  }

  // APS-01: ALPH conservation
  if (inAlph !== outAlph + gasFee) {
    add(
      "APS-01",
      `in_alph=${inAlph.toString()} != out_alph(${outAlph.toString()}) + gas_fee(${gasFee.toString()})`
    );
  }

  // APS-02: Token conservation
  const allTids = new Set([...inTokens.keys(), ...outTokens.keys(), ...Object.keys(mints), ...Object.keys(burns)]);
  const imbalanced = [];
  for (const tid of allTids) {
    const lhs = (inTokens.get(tid) || 0n) + (parseBigIntSafe(mints[tid] ?? 0) ?? 0n);
    const rhs = (outTokens.get(tid) || 0n) + (parseBigIntSafe(burns[tid] ?? 0) ?? 0n);
    if (lhs !== rhs) imbalanced.push(`${tid}:in+mint=${lhs.toString()}!=out+burn=${rhs.toString()}`);
  }
  if (imbalanced.length > 0) {
    add("APS-02", `Token conservation mismatch: ${imbalanced.join("; ")}`);
  }

  // APS-03: Intra-group contract call invariant
  let callerGroup = null;
  let contractGroup = null;
  if (b.caller_address && b.contract_address) {
    const cInfo = inspectAlephiumAddress(b.caller_address);
    const tInfo = inspectAlephiumAddress(b.contract_address);
    callerGroup = cInfo.valid ? cInfo.group : null;
    contractGroup = tInfo.valid ? tInfo.group : null;
    if (!cInfo.valid || !tInfo.valid) {
      add("APS-03", `Invalid caller or contract address: caller_valid=${cInfo.valid}, contract_valid=${tInfo.valid}`);
    } else if (!cInfo.groupless && callerGroup !== contractGroup) {
      add("APS-03", `Cross-group contract call forbidden: caller_group=${callerGroup} != contract_group=${contractGroup}`);
    }
    leaves.push(`call|${b.caller_address}|${b.contract_address}|${callerGroup}|${contractGroup}`);
  }

  // APS-04: Contract deposit & dust floors
  if (dustViolations > 0) {
    add("APS-04", `${dustViolations} output(s) below minimalContractDeposit (0.1 ALPH) or dust floor (0.001 ALPH)`);
  }

  // APS-05: Unbounded APS approval check
  let badApprovals = 0;
  for (const ap of approvals) {
    const cap = parseBigIntSafe(ap?.max_amount ?? null);
    if (cap === null || cap <= 0n || cap >= MAX_U256 || ap?.unbounded === true) {
      badApprovals += 1;
    }
  }
  if (badApprovals > 0) {
    add("APS-05", `${badApprovals} APS asset approval(s) unbounded or missing explicit cap`);
  }

  // APS-06: Gas amount / gas price floors
  if (gasAmount < MIN_GAS_AMOUNT || gasPrice < MIN_GAS_PRICE_ATTO) {
    add("APS-06", `gas_amount=${gasAmount.toString()} (min 20000), gas_price_atto=${gasPrice.toString()} (min 10^11)`);
  }

  // APS-07: Merkle root custody pin
  const merkleRoot = computeBundleMerkleRoot(leaves);
  const merkleMatched = Boolean(expectedRoot && String(expectedRoot).toLowerCase() === merkleRoot);
  if (!merkleMatched) {
    add(
      "APS-07",
      expectedRoot
        ? `Merkle root mismatch: expected=${String(expectedRoot).slice(0, 16)} computed=${merkleRoot.slice(0, 16)}`
        : "Missing expected_merkle_root custody pin"
    );
  }

  const penalties = { CRITICAL: 30, HIGH: 15, MEDIUM: 10 };
  const totalPenalty = findings.reduce((acc, f) => acc + (penalties[f.severity] || 10), 0);
  const score = Math.max(0, 100 - totalPenalty);

  return {
    tool: "ralphguard_verify_sutxo_aps",
    schema_version: "1.0.0",
    conservation: {
      in_alph_atto: inAlph.toString(),
      out_alph_atto: outAlph.toString(),
      gas_fee_atto: gasFee.toString(),
      alph_balanced: inAlph === outAlph + gasFee,
      token_balanced: imbalanced.length === 0
    },
    routing: {
      caller_group: callerGroup,
      contract_group: contractGroup,
      intra_group_ok: callerGroup === null || contractGroup === null ? true : callerGroup === contractGroup
    },
    merkle_root_sha256: merkleRoot,
    merkle_pin_matched: merkleMatched,
    score,
    passed: findings.length === 0,
    finding_count: findings.length,
    findings
  };
}

// ---------- 2. BlockFlow 4x4 Shard-DAG Validator ----------
export function verifyBlockflowDag(bundle) {
  const b = bundle && typeof bundle === "object" ? bundle : {};
  const fromGroup = b.from_group;
  const toGroup = b.to_group;
  const chainIndex = b.chain_index;
  const blockHash = String(b.block_hash || "");
  const height = Number(b.height ?? -1);
  const timestampMs = Number(b.timestamp_ms ?? -1);
  const deps = Array.isArray(b.dependencies) ? b.dependencies : [];
  const shardHeights = Array.isArray(b.shard_heights) ? b.shard_heights : [];

  const findings = [];
  const add = (id, detail) => {
    const meta = DAG_RULES.find((r) => r.id === id);
    findings.push({
      rule_id: id,
      severity: meta.severity,
      title: meta.title,
      detail,
      remediation: meta.remediation
    });
  };

  let expectedChainIdx = null;
  const validGroups =
    Number.isInteger(fromGroup) && Number.isInteger(toGroup) &&
    fromGroup >= 0 && fromGroup < ALEPHIUM_GROUPS &&
    toGroup >= 0 && toGroup < ALEPHIUM_GROUPS;

  if (!validGroups) {
    add("DAG-01", `Out-of-range group pair (${fromGroup}, ${toGroup})`);
  } else {
    expectedChainIdx = blockflowChainIndex(fromGroup, toGroup);
    if (chainIndex !== expectedChainIdx) {
      add("DAG-01", `chain_index=${chainIndex} != expected ${expectedChainIdx} for (${fromGroup}, ${toGroup})`);
    }
  }

  const requiredDeps = 2 * ALEPHIUM_GROUPS - 1; // 7 for G=4
  if (deps.length !== requiredDeps) {
    add("DAG-02", `Found ${deps.length} dependencies; BlockFlow G=4 requires exact ${requiredDeps}`);
  }

  let ownParent = null;
  let maxDepTs = -Infinity;
  const seenHashes = new Set();
  let hasDupOrSelf = false;
  for (const d of deps) {
    const dh = String(d?.hash || "");
    if (!dh || dh === blockHash || seenHashes.has(dh)) {
      hasDupOrSelf = true;
    }
    seenHashes.add(dh);
    if (typeof d?.timestamp_ms === "number" && d.timestamp_ms > maxDepTs) {
      maxDepTs = d.timestamp_ms;
    }
    if (d?.from_group === fromGroup && d?.to_group === toGroup) {
      ownParent = d;
    }
  }

  if (ownParent && !(Number.isFinite(height) && height > Number(ownParent.height))) {
    add("DAG-03", `block.height=${height} must strictly exceed own-chain parent height=${ownParent.height}`);
  } else if (!ownParent && validGroups) {
    add("DAG-03", `Missing own-chain parent dependency for (${fromGroup}, ${toGroup})`);
  }

  if (Number.isFinite(maxDepTs) && !(Number.isFinite(timestampMs) && timestampMs >= maxDepTs)) {
    add("DAG-04", `block.timestamp_ms=${timestampMs} < max_dep_timestamp_ms=${maxDepTs}`);
  }

  if (hasDupOrSelf) {
    add("DAG-05", "Duplicate dependency hash or self-reference detected in BlockFlow DAG");
  }

  let skew = 0;
  if (shardHeights.length > 0) {
    const nums = shardHeights.map(Number).filter(Number.isFinite);
    if (nums.length > 0) {
      skew = Math.max(...nums) - Math.min(...nums);
      if (skew > 8) {
        add("DAG-06", `Cross-shard height skew=${skew} exceeds 8-block bound`);
      }
    }
  }

  const penalties = { CRITICAL: 30, HIGH: 15, MEDIUM: 10 };
  const totalPenalty = findings.reduce((acc, f) => acc + (penalties[f.severity] || 10), 0);
  const score = Math.max(0, 100 - totalPenalty);

  return {
    tool: "ralphguard_verify_blockflow_dag",
    schema_version: "1.0.0",
    block: {
      from_group: fromGroup,
      to_group: toGroup,
      chain_index: chainIndex,
      expected_chain_index: expectedChainIdx,
      is_intra_group: validGroups ? fromGroup === toGroup : false,
      height,
      dependency_count: deps.length,
      required_dependencies: requiredDeps,
      shard_skew: skew
    },
    score,
    passed: findings.length === 0,
    finding_count: findings.length,
    findings
  };
}

// ---------- 3. String-Aware Comment Stripper & 16-Rule Ralph Static Auditor ----------
export function stripRalphCommentsPreservingStrings(source) {
  const s = String(source ?? "");
  const out = [];
  const n = s.length;
  let i = 0;
  while (i < n) {
    const ch = s[i];
    const next = i + 1 < n ? s[i + 1] : "";
    if (ch === '"' || ch === "'") {
      const q = ch;
      out.push(ch);
      i += 1;
      while (i < n) {
        if (s[i] === "\\" && i + 1 < n) {
          out.push(s[i], s[i + 1]);
          i += 2;
          continue;
        }
        out.push(s[i]);
        if (s[i] === q || s[i] === "\n") {
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }
    if (ch === "/" && next === "*") {
      out.push("  ");
      i += 2;
      while (i < n) {
        if (s[i] === "*" && s[i + 1] === "/") {
          out.push("  ");
          i += 2;
          break;
        }
        out.push(s[i] === "\n" ? "\n" : " ");
        i += 1;
      }
      continue;
    }
    if (ch === "/" && next === "/") {
      while (i < n && s[i] !== "\n") {
        out.push(" ");
        i += 1;
      }
      continue;
    }
    out.push(ch);
    i += 1;
  }
  return out.join("");
}

function lineOf(text, idx) {
  let ln = 1;
  for (let i = 0; i < idx && i < text.length; i += 1) {
    if (text[i] === "\n") ln += 1;
  }
  return ln;
}

export function auditRalphContract(source, filename = "contract.ral") {
  const raw = String(source ?? "");
  const byteLen = utf8ByteLength(raw);
  const clean = stripRalphCommentsPreservingStrings(raw);
  const findings = [];
  const seen = new Set();

  const pushHit = (ruleId, idx, snippet) => {
    if (seen.has(ruleId)) return;
    seen.add(ruleId);
    const meta = RALPH_RULES.find((r) => r.id === ruleId);
    findings.push({
      rule_id: ruleId,
      severity: meta.severity,
      category: meta.category,
      title: meta.title,
      file: filename,
      line: lineOf(clean, idx),
      snippet: String(snippet).trim().slice(0, 140),
      remediation: meta.remediation
    });
  };

  // Extract pub fn blocks along with preceding @using(...) annotations
  const fnRe = /((?:@using\s*\([^)]*\)\s*)?)pub\s+fn\s+([A-Za-z0-9_]+)\s*\([^)]*\)[^{]*\{/g;
  const fnBlocks = [];
  let fm;
  while ((fm = fnRe.exec(clean)) !== null) {
    const startIdx = fm.index;
    const braceStart = fm.index + fm[0].length - 1;
    let depth = 0;
    let endIdx = braceStart;
    for (let k = braceStart; k < clean.length; k += 1) {
      if (clean[k] === "{") depth += 1;
      else if (clean[k] === "}") {
        depth -= 1;
        if (depth === 0) {
          endIdx = k + 1;
          break;
        }
      }
    }
    fnBlocks.push({
      using: fm[1] || "",
      name: fm[2],
      startIdx,
      body: clean.slice(braceStart, endIdx)
    });
  }

  for (const fn of fnBlocks) {
    const hasCallerGuard = /\bcheckCaller!\s*\(/.test(fn.body);
    if (/preapprovedAssets\s*=\s*true/.test(fn.using) && !hasCallerGuard) {
      pushHit("RALPH-01", fn.startIdx, `@using(preapprovedAssets = true) pub fn ${fn.name} lacks checkCaller!`);
    }
    if (/assetsInContract\s*=\s*true/.test(fn.using) && /\btransferTokenFromSelf!\s*\([^)]*alphRemaining!\s*\(\s*selfAddress!\s*\(\s*\)\s*\)/.test(fn.body) && !/minimalContractDeposit!\s*\(\s*\)/.test(fn.body)) {
      pushHit("RALPH-02", fn.startIdx, `pub fn ${fn.name} drains full ALPH balance without minimalContractDeposit!()`);
    }
    if (/checkExternalCaller\s*=\s*false/.test(fn.using) && !hasCallerGuard) {
      pushHit("RALPH-03", fn.startIdx, `@using(checkExternalCaller = false) on pub fn ${fn.name}`);
    }
    if (/\b(?:destroySelf!|migrate!|migrateWithFields!)\s*\(/.test(fn.body) && !hasCallerGuard) {
      pushHit("RALPH-04", fn.startIdx, `Unguarded destroySelf!/migrate! in pub fn ${fn.name}`);
    }
    if (/updateFields\s*=\s*true/.test(fn.using) && !hasCallerGuard) {
      pushHit("RALPH-05", fn.startIdx, `@using(updateFields = true) pub fn ${fn.name} lacks checkCaller!`);
    }
    if (/\b(?:owner|admin|feeBps)\s*=|\bmigrate(?:WithFields)?!\s*\(/.test(fn.body) && !/\bemit\s+[A-Z][A-Za-z0-9_]*\s*\(/.test(fn.body)) {
      pushHit("RALPH-14", fn.startIdx, `Privileged mutation in pub fn ${fn.name} omits emit event`);
    }
  }

  // RALPH-06: Division before multiplication precision loss ((a / b) * c)
  const m06 = /\(\s*[A-Za-z0-9_]+\s*\/\s*[A-Za-z0-9_]+\s*\)\s*\*\s*[A-Za-z0-9_]+/.exec(clean);
  if (m06) pushHit("RALPH-06", m06.index, m06[0]);

  // RALPH-07: Zero locktime in verifyAbsoluteLocktime! / verifyRelativeLocktime!
  const m07 = /\bverify(?:Absolute|Relative)Locktime!\s*\(\s*0(?:u)?\s*\)/.exec(clean);
  if (m07) pushHit("RALPH-07", m07.index, m07[0]);

  // RALPH-08: Signature verification without nonce / Map replay check
  const m08 = /\b(?:verifySecP256K1!|verifyED25519!|verifyBIP340Schnorr!)\s*\(/.exec(clean);
  if (m08 && !/\b(?:nonce|usedNonces|replayMap|\.contains!\s*\(|txId!\s*\(\s*\))/.test(clean)) {
    pushHit("RALPH-08", m08.index, m08[0]);
  }

  // RALPH-09: copyCreateSubContract! / subContractId! without contractExists! guard
  const m09 = /\bcopyCreateSubContract(?:WithToken)?!\s*\(/.exec(clean);
  if (m09 && !/\bcontractExists!\s*\(/.test(clean)) {
    pushHit("RALPH-09", m09.index, m09[0]);
  }

  // RALPH-10: Zero slippage (minAmountOut == 0 or arg 0u) / unchecked spot swap
  const m10 = /\bminAmountOut\s*=\s*0(?:u)?\b|\bswapExactIn\s*\([^)]*,\s*0(?:u)?\s*\)/.exec(clean);
  if (m10) pushHit("RALPH-10", m10.index, m10[0]);

  // RALPH-11: Unbounded MAX_U256 approval in approveToken! / transferToken!
  const m11 = /\b(?:approveToken!|transferToken!)\s*\([^)]*(?:u256Max!\s*\(\s*\)|0xffffffff|MAX_U256)/i.exec(clean);
  if (m11) pushHit("RALPH-11", m11.index, m11[0]);

  // RALPH-12: Hardcoded shard group literal without groupOfAddress! validation
  const m12 = /\b(?:targetGroup|shardGroup)\s*=\s*[0-3](?:u)?\b/.exec(clean);
  if (m12 && !/\bgroupOfAddress!\s*\(/.test(clean)) {
    pushHit("RALPH-12", m12.index, m12[0]);
  }

  // RALPH-13: Unbounded while(true) loop
  const m13 = /\bwhile\s*\(\s*true\s*\)/.exec(clean);
  if (m13) pushHit("RALPH-13", m13.index, m13[0]);

  // RALPH-15: Predictable randomness using blockTimeStamp!() or blockTarget!() with modulo
  const m15 = /\b(?:blockTimeStamp!|blockTarget!)\s*\(\s*\)\s*%/.exec(clean);
  if (m15) pushHit("RALPH-15", m15.index, m15[0]);

  // RALPH-16: Contract definition missing @std(id = #...)
  const mContract = /\bContract\s+[A-Z][A-Za-z0-9_]*\s*\(/.exec(clean);
  if (mContract && !/@std\s*\(\s*id\s*=/.test(clean)) {
    pushHit("RALPH-16", mContract.index, "Contract missing @std(id = #...) interface declaration");
  }

  findings.sort((a, b) => a.rule_id.localeCompare(b.rule_id));
  const weights = { CRITICAL: 20, HIGH: 12, MEDIUM: 6 };
  const totalPenalty = findings.reduce((acc, f) => acc + (weights[f.severity] || 6), 0);
  const score = Math.max(0, 100 - totalPenalty);

  return {
    tool: "ralphguard_audit_contract",
    schema_version: "1.0.0",
    file: filename,
    source_bytes: byteLen,
    score,
    passed: findings.length === 0,
    finding_count: findings.length,
    findings
  };
}

export function toSarif(auditResult) {
  const levelMap = { CRITICAL: "error", HIGH: "error", MEDIUM: "warning", LOW: "note" };
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "RalphGuard-MCP",
            version: "1.0.0",
            informationUri: "https://github.com/duongynhi000006-tech/ralphguard-mcp",
            rules: RALPH_RULES.map((r) => ({
              id: r.id,
              name: r.id,
              shortDescription: { text: r.title },
              help: { text: r.remediation },
              defaultConfiguration: { level: levelMap[r.severity] || "warning" }
            }))
          }
        },
        results: (auditResult.findings || []).map((f) => ({
          ruleId: f.rule_id,
          level: levelMap[f.severity] || "warning",
          message: { text: `${f.title}: ${f.snippet}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file || "contract.ral" },
                region: { startLine: f.line || 1 }
              }
            }
          ]
        }))
      }
    ]
  };
}
