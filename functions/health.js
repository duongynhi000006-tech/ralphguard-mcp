// Cloudflare Pages Function - GET /health (Pure Web-Standard Workers ESM, zero Node globals)
import { ALL_RULES, RALPH_RULES, APS_RULES, DAG_RULES } from "../lib/ralphguard_engine.mjs";

const HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff"
};

export async function onRequest(context) {
  const method = context?.request?.method || "GET";
  if (method !== "GET" && method !== "HEAD") {
    return new Response(
      JSON.stringify({ ok: false, error: "Method Not Allowed; use GET" }),
      { status: 405, headers: { ...HEADERS, allow: "GET, HEAD" } }
    );
  }
  const payload = {
    ok: true,
    service: "ralphguard-mcp",
    version: "1.0.0",
    license: "MIT",
    network: "Alephium BlockFlow 4x4 (16-chain sUTXO + Ralph VM)",
    runtime: "cloudflare-pages-stateless-web-standard",
    mcp_endpoint: "/mcp",
    tools_count: 5,
    rules: {
      total: ALL_RULES.length,
      ralph_static: RALPH_RULES.length,
      sutxo_aps: APS_RULES.length,
      blockflow_dag: DAG_RULES.length
    },
    proposal_pdf: "/RalphGuard_MCP_Alephium_25k_Proposal.pdf"
  };
  return new Response(method === "HEAD" ? null : JSON.stringify(payload, null, 2), {
    status: 200,
    headers: HEADERS
  });
}
