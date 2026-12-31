#!/usr/bin/env node
// Deterministic Pure-ASCII (0 bytes > 0x7F) 1-Page Letter PDF Builder for RalphGuard-MCP.
// Programmatic anti-footer-overlap guard (y < 58 throws immediately).

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STAGE_ROOT = path.resolve(__dirname, "..");
const DEFAULT_PDF_OUT = path.join(STAGE_ROOT, "public", "RalphGuard_MCP_Alephium_25k_Proposal.pdf");

function escapePdfText(str) {
  const s = String(str);
  for (let i = 0; i < s.length; i += 1) {
    const code = s.charCodeAt(i);
    if (code < 0x20 || code > 0x7e) {
      throw new Error(`Non-ASCII or control byte detected in PDF text: U+${code.toString(16)}`);
    }
  }
  return s.replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
}

function wrapLines(text, maxChars) {
  const words = String(text).trim().split(/\s+/);
  const lines = [];
  let cur = "";
  for (const w of words) {
    if (!cur) {
      cur = w;
    } else if (cur.length + 1 + w.length <= maxChars) {
      cur += " " + w;
    } else {
      lines.push(cur);
      cur = w;
    }
  }
  if (cur) lines.push(cur);
  return lines;
}

export function buildProposalPdfBytes() {
  const cmds = [];
  const PAGE_W = 612;
  const PAGE_H = 792;
  const MARGIN_X = 44;
  const FOOTER_Y = 34;
  const SAFE_MIN_Y = 58;

  // Header Deep Slate-Navy Banner
  cmds.push("0.07 0.10 0.18 rg");
  cmds.push(`0 ${PAGE_H - 96} ${PAGE_W} 96 re f`);
  // Accent Alephium-Warm-Coral Bar
  cmds.push("0.96 0.36 0.22 rg");
  cmds.push(`0 ${PAGE_H - 100} ${PAGE_W} 4 re f`);

  // Header Text
  cmds.push("1 1 1 rg");
  cmds.push(`BT /F2 17 Tf ${MARGIN_X} ${PAGE_H - 38} Td (${escapePdfText("RalphGuard-MCP v1.0.0")}) Tj ET`);
  cmds.push("1.00 0.78 0.66 rg");
  cmds.push(
    `BT /F2 9.5 Tf ${MARGIN_X} ${PAGE_H - 55} Td (${escapePdfText("Offline Alephium BlockFlow DAG, sUTXO APS & Ralph Smart-Contract Security Verifier")}) Tj ET`
  );
  cmds.push("0.90 0.92 0.96 rg");
  cmds.push(
    `BT /F1 8.2 Tf ${MARGIN_X} ${PAGE_H - 72} Td (${escapePdfText("Proposal for Alephium Foundation Grants -- Infrastructure & Core Tooling  |  $25,000 USD / 4 Months ($12,000 Phase-1 Opt)")}) Tj ET`
  );
  cmds.push(
    `BT /F1 8.0 Tf ${MARGIN_X} ${PAGE_H - 85} Td (${escapePdfText("Applicant: Nguyen Quang Huy (Vietnam, Independent)  |  MIT License  |  github.com/duongynhi000006-tech/ralphguard-mcp")}) Tj ET`
  );

  // Subtle summary pill strip
  cmds.push("0.98 0.95 0.94 rg");
  cmds.push(`${MARGIN_X} ${PAGE_H - 134} ${PAGE_W - 2 * MARGIN_X} 24 re f`);
  cmds.push("0.92 0.76 0.70 RG 0.6 w");
  cmds.push(`${MARGIN_X} ${PAGE_H - 134} ${PAGE_W - 2 * MARGIN_X} 24 re S`);
  cmds.push("0.32 0.12 0.08 rg");
  cmds.push(
    `BT /F2 8.1 Tf ${MARGIN_X + 9} ${PAGE_H - 125} Td (${escapePdfText("Live Prototype: https://ralphguard-mcp.pages.dev (/health, /mcp)  |  29 Rules (RALPH-01..16, APS-01..07, DAG-01..06)  |  0 Deps")}) Tj ET`
  );

  let y = PAGE_H - 154;

  const drawSection = (numTitle, paragraphs, bullets = []) => {
    cmds.push("0.76 0.24 0.12 rg");
    cmds.push(`BT /F2 10.2 Tf ${MARGIN_X} ${y} Td (${escapePdfText(numTitle)}) Tj ET`);
    y -= 4;
    cmds.push("0.88 0.82 0.80 RG 0.6 w");
    cmds.push(`${MARGIN_X} ${y} m ${PAGE_W - MARGIN_X} ${y} l S`);
    y -= 12;

    cmds.push("0.12 0.15 0.20 rg");
    for (const p of paragraphs) {
      for (const line of wrapLines(p, 102)) {
        if (y < SAFE_MIN_Y) {
          throw new Error(`PDF vertical overflow at y=${y} (< ${SAFE_MIN_Y}) near: ${line}`);
        }
        cmds.push(`BT /F1 8.6 Tf ${MARGIN_X} ${y} Td (${escapePdfText(line)}) Tj ET`);
        y -= 11.2;
      }
      y -= 3;
    }

    for (const b of bullets) {
      const wrapped = wrapLines(b, 98);
      for (let i = 0; i < wrapped.length; i += 1) {
        if (y < SAFE_MIN_Y) {
          throw new Error(`PDF vertical overflow at y=${y} (< ${SAFE_MIN_Y}) near bullet: ${wrapped[i]}`);
        }
        const prefix = i === 0 ? "- " : "  ";
        cmds.push(`BT /F1 8.4 Tf ${MARGIN_X + 6} ${y} Td (${escapePdfText(prefix + wrapped[i])}) Tj ET`);
        y -= 10.8;
      }
      y -= 1.8;
    }
    y -= 5;
  };

  drawSection(
    "1. Problem Statement & Alignment with Alephium Infrastructure",
    [
      "Alephium's stateful UTXO (sUTXO) Asset Permission System (APS), BlockFlow 4x4 sharded DAG, Danube groupless addresses, and Ralph smart-contract language provide strong protocol-level safety, yet generic smart-contract linters cannot understand them. As DeFi teams and AI-assisted builders ship Ralph code rapidly, silent bugs in @using(preapprovedAssets, assetsInContract, checkExternalCaller), unguarded destroySelf!/migrate!, 0.1 ALPH contract deposits, or malformed sUTXO transaction bundles risk direct fund loss.",
      "RalphGuard-MCP closes this tooling gap with a zero-dependency, offline-first security auditor, sUTXO/BlockFlow verifier, GitHub Actions OASIS SARIF 2.1.0 CI suite, and stateless MCP server built natively around Alephium's exact protocol invariants."
    ]
  );

  drawSection(
    "2. Working v1.0.0 Architecture (Already Built & Reproducible)",
    [
      "RalphGuard-MCP ships bit-exact Dual-Engine verification (pure Web-Standard ESM Cloudflare Pages Workers + pure Python 3.10+ stdlib mirror, 0 third-party runtime dependencies, 0 telemetry) verified across 29 rules on explicitly labeled synthetic calibration fixtures (not live Alephium mainnet transactions):"
    ],
    [
      "From-Scratch Alephium Crypto & Group Codec: RFC 7693 BLAKE2b-256 (64-bit BigInt), FIPS 180-4 SHA-256, Base58, exact djb2 + xorByte % 4 shard routing (P2PKH, P2MPKH, P2SH, P2C, Danube 0x04 groupless), and 0x00/0x01 Merkle custody trees.",
      "sUTXO APS & BlockFlow 4x4 Verifiers (APS-01..07, DAG-01..06): Exact BigInt attoALPH (10^18) & token conservation, intra-group call checks, 0.1 ALPH deposit / 0.001 ALPH dust & gas floors, approveAssets cap, and 2G-1 = 7 parent DAG invariants.",
      "Ralph Static Security Auditor (RALPH-01..16) & MCP: Comment-stripped (0 FP) detection of APS drains, checkExternalCaller = false, unguarded destroySelf!/migrate!/updateFields, div-before-mul, replay, slippage, u256Max!(), and SARIF 2.1.0 export."
    ]
  );

  drawSection(
    "3. 4-Month Milestone Plan & Budget ($25,000 USD | $12,000 Phase-1 Pilot Option)",
    [
      "Requested grant: $25,000 USD over 16 weeks ($0 upfront; modular $12,000 2-month Phase-1 option covering M1 core parser + initial 25-contract corpus validation). Total breakdown: $19,000 engineering, $2,800 external security review, $3,200 CI/docs:"
    ],
    [
      "M1 (6 wks, $8,000): Full zero-dependency recursive-descent Ralph AST parser (RALPH-17..24 Danube/chained-tx coverage), reusable GitHub Actions SARIF 2.1.0 workflow, and 100+ unit/fuzz tests ($6,800 engineering + $1,200 CI/docs).",
      "M2 (6 wks, $9,000): Automated Alephium core test-vector parity harness + empirical audit of 60 open-source MIT/Apache Ralph contracts with public precision/recall benchmark & upstream security PRs ($6,200 eng + $2,800 external Ralph reviewer).",
      "M3 (4 wks, $8,000): Finalize sutxo-proof.json custody spec for wallets/explorers, publish zero-telemetry npm/PyPI CLI packages, and release interactive Ralph & APS security workshop guide ($6,000 eng/packages + $2,000 guides/testnet harness)."
    ]
  );

  drawSection(
    "4. Quantitative Acceptance Criteria & Sustainability ($0/mo Ops)",
    [],
    [
      "Accuracy & Rigor: >= 95% recall and < 2% false-positive rate on 60 real open-source Ralph contracts; 0-bit drift vs Alephium core BLAKE2b-256, djb2/xorByte group routing, and exact attoALPH conservation vectors.",
      "Zero-Cost Maintenance: Zero runtime dependencies and stateless Cloudflare Pages hosting mean $0/mo operational cost, backed by automated nightly parity CI and 12+ months of maintainer security/Danube compatibility support."
    ]
  );

  if (y < SAFE_MIN_Y) {
    throw new Error(`Final y=${y} violated safe footer margin (${SAFE_MIN_Y})`);
  }

  // Footer rule + footer text
  cmds.push("0.84 0.80 0.78 RG 0.6 w");
  cmds.push(`${MARGIN_X} ${FOOTER_Y + 14} m ${PAGE_W - MARGIN_X} ${FOOTER_Y + 14} l S`);
  cmds.push("0.35 0.40 0.48 rg");
  cmds.push(
    `BT /F1 7.8 Tf ${MARGIN_X} ${FOOTER_Y} Td (${escapePdfText("RalphGuard-MCP v1.0.0  |  Nguyen Quang Huy (duongynhi000005@gmail.com)  |  https://ralphguard-mcp.pages.dev  |  Page 1 of 1")}) Tj ET`
  );

  const stream = cmds.join("\n") + "\n";
  const objects = [
    "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
    "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
    `3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${PAGE_W} ${PAGE_H}] /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>\nendobj\n`,
    "4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n",
    "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>\nendobj\n",
    `6 0 obj\n<< /Length ${stream.length} >>\nstream\n${stream}endstream\nendobj\n`
  ];

  // Pure-ASCII PDF 1.4 header (0 bytes > 0x7F)
  let pdf = "%PDF-1.4\n%RalphGuard-MCP-Pure-ASCII\n";
  const offsets = [0];
  for (const obj of objects) {
    offsets.push(pdf.length);
    pdf += obj;
  }
  const xrefPos = pdf.length;
  pdf += `xref\n0 ${objects.length + 1}\n`;
  pdf += "0000000000 65535 f \n";
  for (let i = 1; i < offsets.length; i += 1) {
    pdf += `${String(offsets[i]).padStart(10, "0")} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;

  const bytes = new TextEncoder().encode(pdf);
  for (let i = 0; i < bytes.length; i += 1) {
    if (bytes[i] > 0x7f) {
      throw new Error(`Non-ASCII byte 0x${bytes[i].toString(16)} at offset ${i}`);
    }
  }
  return bytes;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  const outIdx = process.argv.indexOf("--out");
  const outPath = outIdx !== -1 && process.argv[outIdx + 1] ? path.resolve(process.argv[outIdx + 1]) : DEFAULT_PDF_OUT;
  const pdfBytes = buildProposalPdfBytes();
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, pdfBytes);
  process.stdout.write(JSON.stringify({ ok: true, path: outPath, bytes: pdfBytes.length }) + "\n");
}
