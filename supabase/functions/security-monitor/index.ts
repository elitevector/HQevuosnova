import { createClient } from "npm:@supabase/supabase-js@2";

const SUPABASE_URL = (Deno.env.get("SUPABASE_URL") ?? "").trim();
const SERVICE_ROLE_KEY = (Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "").trim();
if (!SUPABASE_URL || !SERVICE_ROLE_KEY) {
  throw new Error("Security monitor requires Supabase server credentials");
}

const sb = createClient(SUPABASE_URL, SERVICE_ROLE_KEY, {
  auth: { persistSession: false, autoRefreshToken: false },
});

const MAX_BODY_BYTES = 12 * 1024;
const RPC_CODES = new Set(["22P02", "42601", "PGRST100", "PGRST102", "PGRST202"]);
const SCRIPT_DIRECTIVES = new Set([
  "script-src", "script-src-elem", "script-src-attr",
  "object-src", "base-uri", "worker-src",
]);
const RECRUIT_SECURITY_KINDS = new Set([
  "recruit_auth_denied",
  "recruit_admin_denied",
  "recruit_privilege_denied",
  "recruit_rate_limited",
  "recruit_admin_rate_limited",
]);
const RECRUIT_ROLES = new Set(["", "viewer", "reviewer", "owner"]);

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}

function cleanLocation(value: unknown): string {
  if (typeof value !== "string" || !value) return "";
  if (value === "inline" || value === "eval" || value === "wasm-eval") return value;
  try {
    const u = new URL(value);
    return (u.origin + u.pathname).slice(0, 240);
  } catch {
    return value.replace(/[\r\n\t]/g, " ").slice(0, 120);
  }
}

async function hashReporter(req: Request): Promise<string> {
  const rawIp =
    req.headers.get("cf-connecting-ip") ??
    (req.headers.get("x-forwarded-for") ?? "").split(",")[0] ??
    "";
  const material = rawIp.trim() || req.headers.get("user-agent") || "unknown";
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(material));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

Deno.serve(async (req: Request) => {
  if (req.method !== "POST") return new Response("Method not allowed", { status: 405 });
  const contentLength = Number(req.headers.get("content-length") || "0");
  if (Number.isFinite(contentLength) && contentLength > MAX_BODY_BYTES) {
    return new Response("Payload too large", { status: 413 });
  }

  let raw = "";
  try {
    const reader = req.body?.getReader();
    if (!reader) return new Response("Empty body", { status: 400 });
    const chunks: Uint8Array[] = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_BODY_BYTES) {
        await reader.cancel();
        return new Response("Payload too large", { status: 413 });
      }
      chunks.push(value);
    }
    const joined = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      joined.set(chunk, offset);
      offset += chunk.byteLength;
    }
    raw = new TextDecoder().decode(joined);
  } catch {
    return new Response("Invalid body", { status: 400 });
  }

  let input: Record<string, unknown>;
  try {
    input = JSON.parse(raw);
  } catch {
    return new Response("Invalid JSON", { status: 400 });
  }
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return new Response("Invalid report", { status: 400 });
  }

  const kind = String(input.kind || "");
  let report: Record<string, string>;
  let trustedReporterHash = "";

  if (RECRUIT_SECURITY_KINDS.has(kind)) {
    // Only the recruit Edge Function may submit server-side authorization events.
    const trustedServiceRequest =
      req.headers.get("authorization") === `Bearer ${SERVICE_ROLE_KEY}` &&
      req.headers.get("apikey") === SERVICE_ROLE_KEY;
    if (!trustedServiceRequest) return new Response("Forbidden", { status: 403 });

    const reporterHash = String(input.reporter_hash || "");
    const action = String(input.action || "");
    const status = String(input.status || "");
    const role = String(input.role || "");
    if (!/^[a-f0-9]{64}$/.test(reporterHash) ||
      !/^[a-z0-9_]{1,40}$/.test(action) ||
      !["401", "403", "429"].includes(status) ||
      !RECRUIT_ROLES.has(role)) {
      return new Response("Invalid report", { status: 400 });
    }
    trustedReporterHash = reporterHash;
    report = { kind, action, status, role };
  } else if (kind === "csp_violation") {
    const directive = String(input.directive || "").slice(0, 80);
    if (!SCRIPT_DIRECTIVES.has(directive)) return new Response(null, { status: 204 });
    report = {
      kind,
      directive,
      blocked_uri: cleanLocation(input.blocked_uri),
      document_uri: cleanLocation(input.document_uri),
      source_file: cleanLocation(input.source_file),
      line_number: String(input.line_number || "").slice(0, 12),
    };
  } else if (kind === "rpc_parse_error") {
    const code = String(input.code || "");
    const rpc = String(input.rpc || "");
    const status = String(input.status || "");
    if (!RPC_CODES.has(code) || !/^hq_[a-z0-9_]{2,64}$/.test(rpc) || !["400", "404", "422"].includes(status)) {
      return new Response(null, { status: 204 });
    }
    report = { kind, code, rpc, status };
  } else {
    return new Response(null, { status: 204 });
  }

  const reporterHash = trustedReporterHash || await hashReporter(req);
  const { data, error } = await sb.rpc("evu_security_report", {
    p_report: report,
    p_reporter_hash: reporterHash,
  });
  if (error) {
    console.error("security report insert failed", error.code || "unknown");
    return json({ ok: false }, 503);
  }

  return new Response(null, { status: 204 });
});
