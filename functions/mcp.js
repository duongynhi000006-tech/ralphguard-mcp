// Cloudflare Pages Function - POST /mcp (JSON-RPC 2.0 Stateless MCP Server)
// Pure Web-Standard Workers ESM (zero Node runtime globals or built-in imports).

import { inspectAlephiumAddress } from "../lib/ralphguard_crypto.mjs";
import {
  verifySutxoAps,
  verifyBlockflowDag,
  auditRalphContract,
  toSarif,
  RALPH_RULES,
  APS_RULES,
  DAG_RULES,
  ALL_RULES,
  utf8ByteLength
} from "../lib/ralphguard_engine.mjs";

const MAX_BODY_BYTES = 65536;

const HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff"
};

export const MCP_TOOLS = [
  {
    name: "ralphguard_audit_contract",
    description: "Static security audit of Alephium Ralph smart contracts across 16 rules (RALPH-01..16) with optional OASIS SARIF 2.1.0 output.",
    inputSchema: {
      type: "object",
      properties: {
        source: { type: "string", description: "Ralph (.ral) source code (max 64 KiB)" },
        filename: { type: "string" },
        format: { type: "string", enum: ["json", "sarif"] }
      },
      required: ["source"]
    }
  },
  {
    name: "ralphguard_verify_sutxo_aps",
    description: "Verify Alephium sUTXO attoALPH & token conservation, intra-group contract call invariant, 0.1 ALPH minimal contract deposit, APS caps, and domain-separated SHA-256 Merkle custody (APS-01..07).",
    inputSchema: {
      type: "object",
      properties: {
        caller_address: { type: "string" },
        contract_address: { type: "string" },
        gas_amount: { type: "string" },
        gas_price_atto: { type: "string" },
        inputs: { type: "array" },
        outputs: { type: "array" },
        aps_approvals: { type: "array" },
        expected_merkle_root: { type: "string" }
      },
      required: ["inputs", "outputs"]
    }
  },
  {
    name: "ralphguard_verify_blockflow_dag",
    description: "Validate Alephium BlockFlow 4x4 (16-chain) header dependencies (2G-1=7 parents), height monotonicity, causal timestamps, cycle freedom, and shard skew (DAG-01..06).",
    inputSchema: {
      type: "object",
      properties: {
        from_group: { type: "integer" },
        to_group: { type: "integer" },
        chain_index: { type: "integer" },
        block_hash: { type: "string" },
        height: { type: "integer" },
        timestamp_ms: { type: "number" },
        dependencies: { type: "array" },
        shard_heights: { type: "array" }
      },
      required: ["from_group", "to_group", "dependencies"]
    }
  },
  {
    name: "ralphguard_inspect_address",
    description: "Decode Alephium Base58 P2PKH/P2MPKH/P2SH/P2C/Groupless address and derive exact BlockFlow 4x4 shard group via djb2 + xorByte.",
    inputSchema: {
      type: "object",
      properties: {
        address: { type: "string" }
      },
      required: ["address"]
    }
  },
  {
    name: "ralphguard_list_rules",
    description: "List all 29 RalphGuard-MCP security rules across Ralph static analysis (RALPH-01..16), sUTXO APS (APS-01..07), and BlockFlow 4x4 DAG (DAG-01..06).",
    inputSchema: {
      type: "object",
      properties: {}
    }
  }
];

function jsonRpcOk(id, result) {
  return new Response(JSON.stringify({ jsonrpc: "2.0", id: id ?? null, result }), {
    status: 200,
    headers: HEADERS
  });
}

function jsonRpcErr(id, code, message, httpStatus = 200) {
  return new Response(
    JSON.stringify({ jsonrpc: "2.0", id: id ?? null, error: { code, message } }),
    { status: httpStatus, headers: HEADERS }
  );
}

function executeTool(name, args) {
  const a = args && typeof args === "object" ? args : {};
  if (name === "ralphguard_audit_contract") {
    const report = auditRalphContract(a.source ?? "", a.filename || "contract.ral");
    return a.format === "sarif" ? toSarif(report) : report;
  }
  if (name === "ralphguard_verify_sutxo_aps") {
    return verifySutxoAps(a);
  }
  if (name === "ralphguard_verify_blockflow_dag") {
    return verifyBlockflowDag(a);
  }
  if (name === "ralphguard_inspect_address") {
    return inspectAlephiumAddress(a.address ?? "");
  }
  if (name === "ralphguard_list_rules") {
    return {
      total: ALL_RULES.length,
      ralph_rules: RALPH_RULES,
      aps_rules: APS_RULES,
      dag_rules: DAG_RULES
    };
  }
  return null;
}

export async function onRequest(context) {
  const request = context?.request;
  if (!request || request.method !== "POST") {
    return new Response(
      JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Method Not Allowed; use POST" } }),
      { status: 405, headers: { ...HEADERS, allow: "POST" } }
    );
  }

  const contentLength = Number(request.headers?.get?.("content-length") || 0);
  if (Number.isFinite(contentLength) && contentLength > MAX_BODY_BYTES) {
    return jsonRpcErr(null, -32600, "Payload Too Large (max 64 KiB)", 413);
  }

  let rawText = "";
  try {
    rawText = await request.text();
  } catch (_err) {
    return jsonRpcErr(null, -32700, "Failed to read request body", 400);
  }

  if (utf8ByteLength(rawText) > MAX_BODY_BYTES) {
    return jsonRpcErr(null, -32600, "Payload Too Large (max 64 KiB)", 413);
  }

  let msg;
  try {
    msg = JSON.parse(rawText);
  } catch (_err) {
    return jsonRpcErr(null, -32700, "Parse error: invalid JSON", 400);
  }

  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    return jsonRpcErr(msg?.id ?? null, -32600, "Invalid JSON-RPC 2.0 request", 400);
  }

  if (msg.method === "initialize") {
    return jsonRpcOk(msg.id, {
      protocolVersion: "2024-11-05",
      serverInfo: { name: "ralphguard-mcp", version: "1.0.0" },
      capabilities: { tools: {} }
    });
  }

  if (msg.method === "notifications/initialized") {
    return jsonRpcOk(msg.id, { acknowledged: true });
  }

  if (msg.method === "tools/list") {
    return jsonRpcOk(msg.id, { tools: MCP_TOOLS });
  }

  if (msg.method === "tools/call") {
    const toolName = msg.params?.name;
    const toolArgs = msg.params?.arguments;
    const output = executeTool(toolName, toolArgs);
    if (output === null) {
      return jsonRpcErr(msg.id, -32601, `Unknown tool: ${String(toolName)}`, 200);
    }
    return jsonRpcOk(msg.id, {
      content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
      structuredContent: output,
      isError: false
    });
  }

  return jsonRpcErr(msg.id, -32601, `Method not found: ${msg.method}`, 200);
}
