import { readFile } from "node:fs/promises";
import { spawnSync } from "node:child_process";

const jsFiles = [
  "config.js", "hq.js", "app.js", "admin.js",
  "editor.js", "landing.js", "guard.js", "texts.js",
];

function fail(message) {
  console.error(`FAIL: ${message}`);
  process.exitCode = 1;
}

for (const file of jsFiles) {
  const result = spawnSync(process.execPath, ["--check", file], { encoding: "utf8" });
  if (result.status !== 0) {
    fail(`JavaScript syntax: ${file}\n${result.stderr || result.stdout}`);
  } else {
    console.log(`OK: JavaScript syntax: ${file}`);
  }
}

const forbiddenSinks = [
  [/\binnerHTML\s*=|\bouterHTML\s*=|\binsertAdjacentHTML\s*\(/, "HTML injection sink"],
  [/\bdocument\.write\s*\(/, "document.write"],
  [/\beval\s*\(/, "eval"],
  [/\bnew\s+Function\s*\(/, "Function constructor"],
];

for (const file of jsFiles) {
  const source = await readFile(file, "utf8");
  for (const [pattern, label] of forbiddenSinks) {
    if (pattern.test(source)) fail(`${label} found in ${file}`);
  }
}

for (const file of ["index.html", "app.html", "admin.html", "editor.html"]) {
  const html = await readFile(file, "utf8");
  const csp = html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)">/i)?.[1] ?? "";
  if (!csp.includes("default-src 'none'") || !csp.includes("script-src 'self'") || csp.includes("unsafe-inline")) {
    fail(`CSP policy missing or weakened in ${file}`);
  }
}

const config = await readFile("supabase/config.toml", "utf8");
if (!/\[functions\.recruit\][\s\S]*?verify_jwt\s*=\s*true/.test(config)) {
  fail("recruit must keep gateway JWT verification enabled");
}
if (!/\[functions\.security-monitor\][\s\S]*?verify_jwt\s*=\s*false/.test(config)) {
  fail("security-monitor must allow unauthenticated browser reports and validate them internally");
}

for (const file of ["supabase/functions/recruit/index.ts", "supabase/functions/security-monitor/index.ts"]) {
  const source = await readFile(file, "utf8");
  if (!/npm:@supabase\/supabase-js@\d+\.\d+\.\d+/.test(source)) {
    fail(`Supabase JS dependency must be pinned to an exact version in ${file}`);
  }
}

const recruitSource = await readFile("supabase/functions/recruit/index.ts", "utf8");
const outboundFetchCount = (recruitSource.match(/\bfetch\s*\(/g) ?? []).length;
const redirectBlockCount = (recruitSource.match(/redirect:\s*"error"/g) ?? []).length;
if (outboundFetchCount !== redirectBlockCount) {
  fail(`All recruit outbound fetch calls must reject redirects (${redirectBlockCount}/${outboundFetchCount})`);
}
if (!recruitSource.includes('sb.rpc("evu_recruit_role_begin"') ||
    !recruitSource.includes('sb.rpc("evu_recruit_role_finish"') ||
    !recruitSource.includes("async function removeRole(") ||
    !recruitSource.includes('method: "DELETE"') ||
    !recruitSource.includes("role.ok ? await removeRole(app.discord_id)")) {
  fail("Recruit role assignment must use database leases and compensate stale Discord grants");
}

if (!recruitSource.includes('url.hostname !== "elitevector.github.io"') ||
    !recruitSource.includes("url.username || url.password || url.port") ||
    !recruitSource.includes('typeof s[k] !== "boolean"') ||
    !recruitSource.includes('typeof s[k] !== "string"') ||
    !recruitSource.includes('select("id,created_at,discord_id,discord_name,roblox,status,role_status,role_error,reviewed_by,reviewed_at,source")')) {
  fail("Recruit admin URLs, settings types or bulk response projection are not hardened");
}

if (!recruitSource.includes('"Cache-Control": "no-store, max-age=0"') ||
    !recruitSource.includes('"X-Content-Type-Options": "nosniff"')) {
  fail("Recruit API responses must disable caching and MIME sniffing");
}

const recruitMigration = await readFile("supabase/migrations/20261208190000_evu_legacy_retirement_and_recruit_protection.sql", "utf8");
if (!recruitMigration.includes(">= 50000") ||
    !recruitMigration.includes("LIMIT 5000") ||
    !recruitMigration.includes("evu_recruit_rate_limits_last_seen_idx")) {
  fail("Recruit rate-limit table must have bounded growth and an indexed cleanup path");
}

const submitSnapshot = await readFile("supabase/schemas/public/functions/evu_recruit_submit_atomic.sql", "utf8");
if (!recruitSource.includes('sb.rpc("evu_recruit_submit_atomic"') ||
    recruitSource.includes('sb.rpc("try_lock"') ||
    recruitSource.includes('sb.rpc("release_lock"')) {
  fail("Candidate submissions must use the atomic submit RPC, not a split lock/insert/release sequence");
}
if (!recruitMigration.includes("CREATE OR REPLACE FUNCTION public.evu_recruit_submit_atomic") ||
    !recruitMigration.includes("REVOKE ALL ON FUNCTION public.evu_recruit_submit_atomic") ||
    !recruitMigration.includes("GRANT EXECUTE ON FUNCTION public.evu_recruit_submit_atomic") ||
    !submitSnapshot.includes("SECURITY DEFINER") ||
    !submitSnapshot.includes("FOR SHARE") ||
    !submitSnapshot.includes("INSERT INTO public.applications") ||
    !submitSnapshot.includes("INSERT INTO public.admin_log")) {
  fail("Atomic recruitment submit must protect the lock, settings, application and audit log in one DB transaction");
}

for (const functionName of ["evu_recruit_add_note_atomic", "evu_recruit_set_status_atomic"]) {
  const snapshot = await readFile(`supabase/schemas/public/functions/${functionName}.sql`, "utf8");
  if (!snapshot.includes("^[0-9]{17,20}$")) {
    fail(`Schema snapshot has a mismatched Discord ID validator for ${functionName}`);
  }
  if (!recruitMigration.includes(`CREATE OR REPLACE FUNCTION public.${functionName}`)) {
    fail(`Recruit migration is missing ${functionName}`);
  }
  if (!recruitMigration.includes(`REVOKE ALL ON FUNCTION public.${functionName}`)) {
    fail(`Recruit migration must revoke public/client execution for ${functionName}`);
  }
  if (!recruitMigration.includes(`GRANT EXECUTE ON FUNCTION public.${functionName}`)) {
    fail(`Recruit migration must grant service-role execution for ${functionName}`);
  }
}

for (const functionName of ["evu_recruit_role_begin", "evu_recruit_role_finish"]) {
  const roleMigration = await readFile("supabase/migrations/20261208190000_evu_legacy_retirement_and_recruit_protection.sql", "utf8");
  const roleSnapshot = await readFile(`supabase/schemas/public/functions/${functionName}.sql`, "utf8");
  for (const [label, source] of [["migration", roleMigration], ["schema snapshot", roleSnapshot]]) {
    if (!source.includes(`CREATE OR REPLACE FUNCTION public.${functionName}`) ||
        !source.includes(`REVOKE ALL ON FUNCTION public.${functionName}`) ||
        !source.includes(`GRANT EXECUTE ON FUNCTION public.${functionName}`)) {
      fail(`${label} is missing the secured definition for ${functionName}`);
    }
  }
}
const roleFinishSnapshot = await readFile("supabase/schemas/public/functions/evu_recruit_role_finish.sql", "utf8");
const roleFinishMigration = recruitMigration.slice(
  recruitMigration.indexOf("CREATE OR REPLACE FUNCTION public.evu_recruit_role_finish"),
  recruitMigration.indexOf("$function$;", recruitMigration.indexOf("CREATE OR REPLACE FUNCTION public.evu_recruit_role_finish")) + 11,
);
if (!roleFinishSnapshot.includes("role_status = 'failed'") ||
    !roleFinishMigration.includes("role_status = 'failed'") ||
    !roleFinishMigration.includes("'lease_expired', 'application'")) {
  fail("An expired Discord role lease must clear the pending state and return the updated application");
}

const statusSnapshot = await readFile("supabase/schemas/public/functions/evu_recruit_set_status_atomic.sql", "utf8");
const statusMigration = recruitMigration.slice(
  recruitMigration.indexOf("CREATE OR REPLACE FUNCTION public.evu_recruit_set_status_atomic"),
  recruitMigration.indexOf("$function$;", recruitMigration.indexOf("CREATE OR REPLACE FUNCTION public.evu_recruit_set_status_atomic")) + 11,
);
if (!statusSnapshot.includes("SECURITY DEFINER") || !statusMigration.includes("SECURITY DEFINER")) {
  fail("The status RPC must be SECURITY DEFINER because it accesses the private role-lease table");
}
if ((statusSnapshot.match(/IF p_status <> 'accepted' THEN/g) ?? []).length !== 1 ||
    (statusMigration.match(/IF p_status <> 'accepted' THEN/g) ?? []).length !== 1) {
  fail("The status RPC must have exactly one active-role-lease guard");
}

if (!statusSnapshot.includes("role_pending")) {
  fail("Status RPC snapshot must block changes while a role lease is active");
}
if (!recruitMigration.includes("CREATE TABLE IF NOT EXISTS private.evu_recruit_role_jobs") ||
    !recruitMigration.includes("REVOKE ALL ON TABLE private.evu_recruit_role_jobs")) {
  fail("Recruit role lease table must exist in the deployment migration with all direct access revoked");
}
const roleTable = await readFile("supabase/schemas/private/tables/evu_recruit_role_jobs.sql", "utf8");
if (!roleTable.includes("ENABLE ROW LEVEL SECURITY") ||
    !roleTable.includes("REVOKE ALL ON TABLE private.evu_recruit_role_jobs")) {
  fail("Recruit role lease table must have RLS enabled and all direct grants revoked");
}
if (!recruitMigration.includes("role_pending") ||
    !recruitMigration.includes("interval '90 seconds'")) {
  fail("Recruit status changes must respect the 90-second role lease");
}

const monitorSource = await readFile("supabase/functions/security-monitor/index.ts", "utf8");
const lastMonitorNoContent = monitorSource.slice(monitorSource.lastIndexOf("return new Response(null"));
if (!lastMonitorNoContent.includes("status: 204") || !lastMonitorNoContent.includes("headers: corsHeaders(origin)") ||
    monitorSource.includes("return new Response(null, { status: 204 });")) {
  fail("Every security monitor 204 response must include the matching CORS headers");
}

const ageStart = recruitSource.indexOf("const age =");
const ageEnd = recruitSource.indexOf("if (!Number.isInteger(age)", ageStart);
const ageValidation = ageStart >= 0 && ageEnd > ageStart ? recruitSource.slice(ageStart, ageEnd) : "";
if (!ageValidation.includes('&& /^\\d{1,2}$/.test(s.min_age)')) {
  fail("Recruit min_age string validation must use a digit regex, not a literal backslash sequence");
}

const clientConfig = await readFile("config.js", "utf8");
if (/SUPABASE_SERVICE_ROLE_KEY|service_role|DISCORD_BOT_TOKEN|DISCORD_WEBHOOK_URL|discord\.com\/api\/webhooks\//i.test(clientConfig)) {
  fail("Server-side secret marker found in public config.js");
}

if (process.exitCode) process.exit(process.exitCode);
console.log("All repository static security checks passed.");
