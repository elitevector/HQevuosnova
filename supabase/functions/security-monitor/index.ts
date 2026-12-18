import { createClient } from "npm:@supabase/supabase-js@2.120.1";

const SUPABASE_URL = (Deno.env.get("SUPABASE_URL") ?? "").trim();
const SERVICE_ROLE_KEY = (Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "").trim();
if (!SUPABASE_URL || !SERVICE_ROLE_KEY) {
  throw new Error("Security monitor requires Supabase server credentials");
}

const sb = createClient(SUPABASE_URL, SERVICE_ROLE_KEY, {
  auth: { persistSession: false, autoRefreshToken: false },
});

const allowedOrigins = new Set(
  (Deno.env.get("ALLOWED_ORIGIN") ?? "https://elitevector.github.io")
    .split(",").map((value) => value.trim()).filter(Boolean)
    .map((value) => {
      const parsed = new URL(value);
      if (parsed.origin !== value || parsed.protocol !== "https:") {
        throw new Error("ALLOWED_ORIGIN must contain exact HTTPS origins");
      }
      return parsed.origin;
    }),
);

function corsHeaders(origin: string | null): HeadersInit {
  if (!origin || !allowedOrigins.has(origin)) return { "Vary": "Origin" };
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "apikey, authorization, content-type, x-client-info, x-supabase-api-version",
    "Access-Control-Max-Age": "600",
    "Vary": "Origin",
  };
}

const MAX_BODY_BYTES = 12 * 1024;
const RPC_CODES = new Set(["22P02", "42601", "PGRST100", "PGRST102", "PGRST202"]);
const SCRIPT_DIRECTIVES = new Set([
  "script-src", "script-src-elem", "script-src-attr",
  "object-src", "base-uri", "worker-src",
]);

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
  // Trust only the gateway-provided Cloudflare address. X-Forwarded-For and
  // User-Agent can be supplied by a caller and must not control rate-limit identity.
  const candidate = (req.headers.get("cf-connecting-ip") ?? "").trim();
  const trustedIp = candidate && candidate.length <= 80 && !/[\r\n,]/.test(candidate)
    ? candidate
    : "unknown";

  // HMAC prevents offline recovery of IP addresses from stored reporter hashes.
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(SERVICE_ROLE_KEY),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const digest = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode("evu-security-reporter-v1:" + trustedIp),
  );
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

Deno.serve(async (req: Request) => {
  const origin = req.headers.get("Origin");
  if (origin && !allowedOrigins.has(origin)) {
    return new Response("Forbidden origin", { status: 403, headers: { "Vary": "Origin" } });
  }
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders(origin) });
  }
  if (req.method !== "POST") {
    return new Response("Method not allowed", { status: 405, headers: corsHeaders(origin) });
  }
  const contentLength = Number(req.headers.get("content-length") || "0");
  if (Number.isFinite(contentLength) && contentLength > MAX_BODY_BYTES) {
    return new Response("Payload too large", { status: 413, headers: corsHeaders(origin) });
  }

  let raw = "";
  try {
    const reader = req.body?.getReader();
    if (!reader) return new Response("Empty body", { status: 400, headers: corsHeaders(origin) });
    const chunks: Uint8Array[] = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_BODY_BYTES) {
        await reader.cancel();
        return new Response("Payload too large", { status: 413, headers: corsHeaders(origin) });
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
    return new Response("Invalid body", { status: 400, headers: corsHeaders(origin) });
  }

  let input: Record<string, unknown>;
  try {
    input = JSON.parse(raw);
  } catch {
    return new Response("Invalid JSON", { status: 400, headers: corsHeaders(origin) });
  }
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return new Response("Invalid report", { status: 400, headers: corsHeaders(origin) });
  }

  const kind = String(input.kind || "");
  let report: Record<string, string>;

  if (kind === "csp_violation") {
    const directive = String(input.directive || "").slice(0, 80);
    if (!SCRIPT_DIRECTIVES.has(directive)) return new Response(null, { status: 204, headers: corsHeaders(origin) });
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
      return new Response(null, { status: 204, headers: corsHeaders(origin) });
    }
    report = { kind, code, rpc, status };
  } else {
    return new Response(null, { status: 204, headers: corsHeaders(origin) });
  }

  const reporterHash = await hashReporter(req);
  const { data, error } = await sb.rpc("evu_security_report", {
    p_report: report,
    p_reporter_hash: reporterHash,
  });
  if (error) {
    console.error("security report insert failed", error.code || "unknown");
    return new Response(JSON.stringify({ ok: false }), { status: 503, headers: { ...corsHeaders(origin), "Content-Type": "application/json", "Cache-Control": "no-store" } });
  }

  return new Response(null, { status: 204, headers: corsHeaders(origin) });
});
