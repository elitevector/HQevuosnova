

import { createClient } from "npm:@supabase/supabase-js@2.120.1";

// deno-lint-ignore no-explicit-any
type Row = Record<string, any>;

/** Все приватные настройки читаются исключительно из Supabase Edge Function Secrets. */
const env = (name: string): string => (Deno.env.get(name) ?? "").trim();
const allowedOriginConfig = env("ALLOWED_ORIGIN") || "https://elitevector.github.io";
const allowedOrigins = new Set(
  allowedOriginConfig.split(",").map((value) => value.trim()).filter(Boolean).map((value) => {
    const parsed = new URL(value);
    if (parsed.origin !== value || !["https:", "http:"].includes(parsed.protocol)) {
      throw new Error("ALLOWED_ORIGIN must contain exact origins without paths or trailing slashes");
    }
    if (parsed.protocol === "http:" && !["localhost", "127.0.0.1"].includes(parsed.hostname)) {
      throw new Error("HTTP origins are allowed only for localhost development");
    }
    return parsed.origin;
  }),
);

// ==================== ОБЩИЕ ФУНКЦИИ (Supabase, Discord) ====================
const supabaseUrl = env("SUPABASE_URL");
const serviceRoleKey = env("SUPABASE_SERVICE_ROLE_KEY");
if (!supabaseUrl || !serviceRoleKey) throw new Error("Required Supabase server environment is missing");
const sb = createClient(supabaseUrl, serviceRoleKey, {
  auth: { persistSession: false, autoRefreshToken: false },
});
const RESPONSE_HEADERS = {
  "Cache-Control": "no-store, max-age=0",
  "Pragma": "no-cache",
  "X-Content-Type-Options": "nosniff",
};
const corsHeaders = (origin: string | null = null) => ({
  ...(origin && allowedOrigins.has(origin) ? { "Access-Control-Allow-Origin": origin } : {}),
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-supabase-api-version",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin",
});
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...corsHeaders(), ...RESPONSE_HEADERS, "Content-Type": "application/json" } });

type AuthUser = { id: string; discord_id: string; name: string };

/** Проверяет JWT и достаёт ПОДТВЕРЖДЁННЫЙ Discord ID из OAuth-идентичности (а не из никнейма). */
async function authUser(req: Request): Promise<AuthUser | null> {
  const token = (req.headers.get("Authorization") ?? "").replace(/^Bearer\s+/i, "");
  if (!token) return null;
  const { data, error } = await sb.auth.getUser(token);
  if (error || !data.user) return null;
  const u = data.user, m = u.user_metadata ?? {};
  const idn = (u.identities ?? []).find((i) => i.provider === "discord");
  // Never fall back to user_metadata: users can edit it themselves.
  const identityData = idn?.identity_data as Record<string, unknown> | undefined;
  const discord_id = String(identityData?.provider_id ?? identityData?.sub ?? "");
  if (!/^\d{17,20}$/.test(discord_id)) return null;
  const name = String(m.custom_claims?.global_name ?? m.full_name ?? m.name ?? m.user_name ?? "Discord user").slice(0, 80);
  return { id: u.id, discord_id, name };
}

const API = "https://discord.com/api/v10";
function webhookUrl(): string {
  const raw = env("DISCORD_WEBHOOK_URL");
  if (!raw) return "";
  try {
    const url = new URL(raw);
    if (url.protocol !== "https:" || url.hostname !== "discord.com" || url.username || url.password || url.port || url.search || url.hash ||
      !/^\/api\/webhooks\/\d{17,20}\/[A-Za-z0-9._-]+\/?$/.test(url.pathname)) return "";
    return url.toString();
  } catch { return ""; }
}

function adminUrl(): string {
  const raw = env("ADMIN_URL");
  if (!raw) return "";
  try {
    const url = new URL(raw);
    if (url.protocol !== "https:" || url.hostname !== "elitevector.github.io" ||
        url.username || url.password || url.port || url.search || url.hash ||
        !url.pathname.startsWith("/HQevuosnova")) return "";
    return url.origin + url.pathname;
  } catch { return ""; }
}

async function notify(kind: "new" | "accepted" | "rejected" | "toggle" | "error", embed: { title: string; fields?: { name: string; value: string }[]; description?: string }, appId?: string) {
  try {
    const url = webhookUrl();
    if (!url) return;
    const { data: s } = await sb.from("settings").select("*").eq("id", 1).single();
    if (!s || s["notify_" + kind] === false) return;
    const admin = adminUrl();
    const body = {
      username: "EVU Recruitment",
      allowed_mentions: { parse: [] },
      embeds: [{
        title: embed.title.slice(0, 250), description: embed.description?.slice(0, 1000),
        color: 0xE6E6E6, timestamp: new Date().toISOString(),
        fields: (embed.fields ?? []).map((f) => ({ name: f.name.slice(0, 250), value: (f.value || "—").slice(0, 1000), inline: true })),
        footer: { text: "EVU // RECRUITMENT" },
        ...(admin ? { url: appId ? `${admin}#apps` : admin } : {}),
      }],
    };
    const response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(8000),
      redirect: "error",
    });
    if (!response.ok) console.error("Discord webhook returned HTTP", response.status);
  } catch (e) { console.error("notify failed", e instanceof Error ? e.name : "unknown"); }
}

type RoleResult = { ok: boolean; error?: string };

/** Находит участника по Discord ID и выдаёт настроенную роль. Токен бота — только в секретах функции. */
async function grantRole(discordId: string): Promise<RoleResult> {
  const T = env("DISCORD_BOT_TOKEN"), G = env("DISCORD_GUILD_ID"), R = env("DISCORD_ROLE_ID");
  if (!T || !/^\d{17,20}$/.test(G) || !/^\d{17,20}$/.test(R) || !/^\d{17,20}$/.test(discordId)) {
    return { ok: false, error: "Discord-интеграция не настроена или содержит некорректные ID." };
  }
  const h = { Authorization: `Bot ${T}` };
  try {
    const m = await fetch(`${API}/guilds/${G}/members/${discordId}`, { headers: h, signal: AbortSignal.timeout(8000), redirect: "error" });
    if (m.status === 404) return { ok: false, error: "Пользователь не найден на сервере Discord (он должен находиться на сервере)." };
    if (!m.ok) return { ok: false, error: `Не удалось проверить участника (HTTP ${m.status}).` };
    const r = await fetch(`${API}/guilds/${G}/members/${discordId}/roles/${R}`, {
      method: "PUT",
      headers: { ...h, "X-Audit-Log-Reason": "EVU recruitment: application accepted" },
      signal: AbortSignal.timeout(8000),
      redirect: "error",
    });
    if (r.status === 204) return { ok: true };
    if (r.status === 403) return { ok: false, error: "Нет прав: у бота должно быть право Manage Roles, а его роль — выше выдаваемой." };
    if (r.status === 429) return { ok: false, error: "Discord ограничил запросы. Повторите чуть позже." };
    return { ok: false, error: `Discord вернул HTTP ${r.status}.` };
  } catch (_e) { return { ok: false, error: "Нет соединения с Discord API." }; }
}

async function checkIntegrations() {
  const T = env("DISCORD_BOT_TOKEN"), G = env("DISCORD_GUILD_ID"), R = env("DISCORD_ROLE_ID"), W = webhookUrl();
  const out: { name: string; ok: boolean; detail: string }[] = [];
  const { error } = await sb.from("settings").select("id").eq("id", 1).single();
  out.push({ name: "База данных", ok: !error, detail: error ? error.message : "Соединение установлено" });
  if (!T || !/^\d{17,20}$/.test(G) || !/^\d{17,20}$/.test(R)) {
    out.push({ name: "Discord-бот", ok: false, detail: "Не заданы секреты или некорректны DISCORD_GUILD_ID / DISCORD_ROLE_ID" });
  }
  else {
    const h = { Authorization: `Bot ${T}` };
    try {
      const me = await fetch(`${API}/users/@me`, { headers: h, signal: AbortSignal.timeout(8000), redirect: "error" });
      if (!me.ok) out.push({ name: "Discord-бот", ok: false, detail: `Токен отклонён (HTTP ${me.status})` });
      else {
        const bot = await me.json();
        out.push({ name: "Discord-бот", ok: true, detail: `Авторизован как ${bot.username}` });
        const [roles, bm] = await Promise.all([fetch(`${API}/guilds/${G}/roles`, { headers: h, signal: AbortSignal.timeout(8000), redirect: "error" }), fetch(`${API}/guilds/${G}/members/${bot.id}`, { headers: h, signal: AbortSignal.timeout(8000), redirect: "error" })]);
        if (!roles.ok || !bm.ok) out.push({ name: "Роль EVU и иерархия", ok: false, detail: "Бот не состоит на сервере или нет доступа к ролям" });
        else {
          const rl = await roles.json() as { id: string; position: number; name: string }[], mem = await bm.json() as { roles: string[] };
          const target = rl.find((r) => r.id === R), top = Math.max(0, ...rl.filter((r) => mem.roles.includes(r.id)).map((r) => r.position));
          if (!target) out.push({ name: "Роль EVU и иерархия", ok: false, detail: "Роль с указанным DISCORD_ROLE_ID не найдена" });
          else out.push({ name: "Роль EVU и иерархия", ok: top > target.position, detail: top > target.position ? `Роль «${target.name}» ниже роли бота: выдача возможна` : `Роль бота должна стоять ВЫШЕ роли «${target.name}»` });
        }
      }
    } catch (_e) { out.push({ name: "Discord-бот", ok: false, detail: "Нет соединения с Discord API" }); }
  }
  if (!W) out.push({ name: "Webhook уведомлений", ok: false, detail: "Webhook URL отсутствует или имеет недопустимый формат" });
  else {
    try {
      const r = await fetch(W, { signal: AbortSignal.timeout(8000), redirect: "error" });
      out.push({ name: "Webhook уведомлений", ok: r.ok, detail: r.ok ? "Webhook доступен" : `HTTP ${r.status}` });
    } catch (_e) { out.push({ name: "Webhook уведомлений", ok: false, detail: "Нет соединения или превышено время ожидания" }); }
  }
  return out;
}

// ==================== ПРОВЕРКА АНКЕТЫ ====================
// Серверная копия схемы анкеты. Должна совпадать с core.js.
const TZ: string[] = [];
for (let h = -12; h <= 14; h++) TZ.push("UTC" + (h < 0 ? "-" : "+") + Math.abs(h));

type Q = { id: string; t: "text" | "number" | "tz" | "area" | "discord"; req: number; min?: number; max?: number };
const QUESTIONS: Q[] = [
  { id: "q1", t: "text", req: 1, min: 3, max: 40 }, { id: "q2", t: "discord", req: 1 },
  { id: "q3", t: "number", req: 1, min: 1, max: 99 }, { id: "q4", t: "tz", req: 1 },
  { id: "q5", t: "area", req: 1, min: 20, max: 1500 }, { id: "q6", t: "area", req: 1, min: 20, max: 1000 },
  { id: "q7", t: "area", req: 1, min: 20, max: 1500 }, { id: "q8", t: "area", req: 1, min: 40, max: 1500 },
  { id: "q9", t: "area", req: 1, min: 40, max: 1500 }, { id: "q10", t: "area", req: 1, min: 2, max: 1500 },
  { id: "q11", t: "area", req: 1, min: 20, max: 1200 }, { id: "q12", t: "area", req: 1, min: 30, max: 1200 },
  { id: "q13", t: "area", req: 1, min: 30, max: 1200 }, { id: "q14", t: "area", req: 1, min: 30, max: 1200 },
  { id: "q15", t: "area", req: 1, min: 30, max: 1200 }, { id: "q16", t: "text", req: 1, min: 2, max: 60 },
  { id: "q17", t: "area", req: 1, min: 60, max: 2500 }, { id: "q18", t: "area", req: 1, min: 30, max: 1500 },
  { id: "q19", t: "area", req: 1, min: 30, max: 1500 }, { id: "q20", t: "area", req: 0, min: 0, max: 1500 },
];

/** Возвращает { errors, clean }. clean содержит только известные ключи, обрезанные строки. */
function validate(input: unknown, minAge: number, discordName: string) {
  const a = (input && typeof input === "object" ? input : {}) as Record<string, unknown>;
  const errors: Record<string, string> = {}, clean: Record<string, string> = {};
  for (const q of QUESTIONS) {
    if (q.t === "discord") { clean[q.id] = discordName; continue; }
    const raw = a[q.id];
    const v = (typeof raw === "string" || typeof raw === "number" ? String(raw) : "").trim();
    clean[q.id] = v;
    if (!v) { if (q.req) errors[q.id] = "Обязательное поле."; continue; }
    if (q.t === "number") {
      const n = Number(v);
      if (!/^\d{1,2}$/.test(v) || n < 1 || n > 99) errors[q.id] = "Укажите возраст числом от 1 до 99.";
      else if (minAge && n < minAge) errors[q.id] = `Минимальный возраст для подачи: ${minAge}.`;
    } else if (q.t === "tz") {
      if (!TZ.includes(v)) errors[q.id] = "Выберите часовой пояс из списка.";
    } else {
      if (v.length < (q.min ?? 0)) errors[q.id] = `Слишком коротко: минимум ${q.min} симв.`;
      else if (v.length > (q.max ?? 2000)) errors[q.id] = `Слишком длинно: максимум ${q.max} симв.`;
    }
  }
  return { errors, clean };
}

// ==================== КАНДИДАТ: статус и подача заявки ====================
async function candidate(u: AuthUser, body: Row): Promise<Response> {
    const { data: st, error: se } = await sb.from("settings").select("*").eq("id", 1).single();
    if (se || !st) return json({ error: "server", message: "Не удалось загрузить настройки." }, 500);

    const { data: lock } = await sb.from("submission_locks").select("locked_until").eq("discord_id", u.discord_id).maybeSingle();
    const lockedUntil = lock && new Date(lock.locked_until) > new Date() ? lock.locked_until : null;

    if (body.action === "status") {
      return json({ open: st.recruitment_open, closed_message: st.closed_message, locked_until: lockedUntil, discord: { id: u.discord_id, name: u.name } });
    }
    if (body.action !== "submit") return json({ error: "bad_request", message: "Неизвестное действие." }, 400);

    if (!st.recruitment_open) return json({ error: "closed", message: st.closed_message }, 403);

    // Защита: слишком молодые аккаунты Discord (время создания зашито в Discord ID). Порог: секрет MIN_ACCOUNT_DAYS, по умолчанию 7, 0 отключает.
    const configuredMinDays = Number(env("MIN_ACCOUNT_DAYS") || "7");
    const minDays = Number.isFinite(configuredMinDays)
      ? Math.max(0, Math.min(3650, Math.floor(configuredMinDays)))
      : 7;
    if (minDays > 0) {
      const createdMs = Number((BigInt(u.discord_id) >> 22n) + 1420070400000n);
      if (Date.now() - createdMs < minDays * 864e5) {
        return json({ error: "account_new", message: `Аккаунту Discord должно быть не меньше ${minDays} дн. Подайте заявку позже.` }, 403);
      }
    }
    const { errors, clean } = validate(body.answers, st.min_age, u.name);
    if (Object.keys(errors).length) return json({ error: "validation", message: "Проверьте поля анкеты.", errors }, 422);

    // Лимит, заявка, указатель последней заявки и журнал сохраняются одной транзакцией.
    const { data: submitted, error: submitError } = await sb.rpc("evu_recruit_submit_atomic", {
      p_discord_id: u.discord_id,
      p_discord_name: u.name,
      p_roblox: clean.q1,
      p_answers: clean,
    });
    if (submitError) {
      const errorCode = /^[A-Z0-9]{5,8}$/.test(String(submitError.code ?? "")) ? String(submitError.code) : "DB_SUBMIT_FAILED";
      await sb.from("admin_log").insert({ action: "notify_error", admin_name: "system", details: { stage: "submit_atomic", error_code: errorCode } });
      await notify("error", { title: "Ошибка обработки заявки", description: "База данных отклонила сохранение. Код: " + errorCode });
      return json({ error: "server", message: "Не удалось сохранить заявку. Попробуйте ещё раз." }, 500);
    }
    if (!submitted?.ok) {
      if (submitted?.error === "locked") {
        return json({ error: "locked", message: "Повторная подача пока недоступна.", locked_until: submitted.locked_until ?? lockedUntil }, 429);
      }
      if (submitted?.error === "closed") {
        return json({ error: "closed", message: st.closed_message }, 403);
      }
      if (submitted?.error === "min_age") {
        const requiredAge = Number.isInteger(submitted.min_age) ? submitted.min_age : st.min_age;
        return json({ error: "validation", message: "Минимальный возраст для подачи изменился. Проверь ответ о возрасте.", errors: { q3: `Минимальный возраст для подачи: ${requiredAge}.` } }, 422);
      }
      return json({ error: "bad_request", message: "Сервер отклонил данные заявки." }, 422);
    }
    const appId = String(submitted.id ?? "");
    if (!UUID.test(appId)) {
      console.error("atomic recruitment submit returned an invalid application id");
      return json({ error: "server", message: "Заявка сохранена, но сервер вернул некорректный идентификатор. Обратитесь к администрации." }, 500);
    }
    await notify("new", { title: "Новая заявка в EVU", fields: [{ name: "Roblox", value: clean.q1 }, { name: "Discord", value: u.name }, { name: "ID заявки", value: appId.slice(0, 8) }] }, appId);
    return json({ ok: true, id: appId, locked_until: submitted.locked_until });
}

// ==================== АДМИНИСТРАТОР ====================
type Role = "viewer" | "reviewer" | "owner";
type Me = { name: string; discord_id: string; role: Role };

const RANK: Record<Role, number> = { viewer: 1, reviewer: 2, owner: 3 };
// Минимальный уровень прав для каждого действия
const NEED: Record<string, number> = {
  me: 1, dashboard: 1, list: 1, get: 1, logs: 1, get_settings: 1,
  set_status: 2, bulk_status: 2, add_note: 2, retry_role: 2,
  delete: 3, import: 3, set_settings: 3, test: 3,
};
const STATUSES = ["new", "review", "accepted", "rejected", "info"];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function requestIp(req: Request): string {
  // Trust only the gateway-provided Cloudflare header; client-supplied X-Forwarded-For is spoofable.
  const value = (req.headers.get("cf-connecting-ip") ?? "").trim();
  return value && value.length <= 80 && !/[\r\n,]/.test(value) ? value : "";
}

async function keyedHash(value: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(serviceRoleKey),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const digest = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function durableRateLimited(scope: "ip" | "user" | "admin", subject: string, limit: number): Promise<boolean> {
  const subjectHash = await keyedHash("evu-recruit-rate-v1:" + scope + ":" + subject);
  const { data, error } = await sb.rpc("evu_recruit_rate_limit", {
    p_scope: scope,
    p_subject_hash: subjectHash,
    p_limit: limit,
    p_window_seconds: 60,
  });
  if (error) {
    console.error("durable recruit rate limit unavailable", error.code || "unknown");
    throw new Fail("rate_limit_unavailable", "Защита запросов временно недоступна. Повторите позже.", 503);
  }
  return data !== true;
}

async function reportSecurity(
  req: Request,
  kind: "recruit_auth_denied" | "recruit_admin_denied" | "recruit_privilege_denied" | "recruit_rate_limited" | "recruit_admin_rate_limited",
  action: string,
  status: 401 | 403 | 429,
  role = "",
): Promise<void> {
  const ip = requestIp(req);
  if (!ip) return;
  try {
    const reporterHash = await keyedHash("evu-security-reporter-v1:" + ip);
    const safeAction = /^[a-z0-9_]{1,40}$/.test(action) ? action : "unknown";
    const { error } = await sb.rpc("evu_security_report", {
      p_report: {
        kind,
        action: safeAction,
        status: String(status),
        role: ["viewer", "reviewer", "owner"].includes(role) ? role : "",
      },
      p_reporter_hash: reporterHash,
    });
    if (error) console.warn("security report rejected", error.code || "unknown");
  } catch (_error) {
    // Monitoring must never change the result of the protected request.
  }
}

class Fail extends Error {
  constructor(public code: string, message: string, public status = 400) { super(message); }
}

async function log(me: Me, appId: string | null, action: string, details: Row = {}) {
  await sb.from("admin_log").insert({ admin_discord_id: me.discord_id, admin_name: me.name, application_id: appId, action, details });
}

async function getApp(id: unknown): Promise<Row> {
  if (!UUID.test(String(id))) throw new Fail("bad_request", "Некорректный id заявки.");
  const { data, error } = await sb.from("applications").select("*").eq("id", String(id)).maybeSingle();
  if (error) throw error;
  if (!data) throw new Fail("not_found", "Заявка не найдена.", 404);
  return data;
}

/** Записывает результат выдачи роли в заявку и в журнал. */
/** Отзывает автоматически выданную роль, если заявка изменила статус во время операции. */
async function removeRole(discordId: string): Promise<RoleResult> {
  const T = env("DISCORD_BOT_TOKEN"), G = env("DISCORD_GUILD_ID"), R = env("DISCORD_ROLE_ID");
  if (!T || !/^\d{17,20}$/.test(G) || !/^\d{17,20}$/.test(R) || !/^\d{17,20}$/.test(discordId)) {
    return { ok: false, error: "Не заданы корректные Discord-секреты или ID для отзыва роли." };
  }
  try {
    const response = await fetch(`${API}/guilds/${G}/members/${discordId}/roles/${R}`, {
      method: "DELETE",
      headers: { Authorization: `Bot ${T}`, "X-Audit-Log-Reason": "EVU recruitment: compensating role removal" },
      signal: AbortSignal.timeout(8000),
      redirect: "error",
    });
    if (response.status === 204 || response.status === 404) return { ok: true };
    return { ok: false, error: `Discord не подтвердил отзыв роли (HTTP ${response.status}).` };
  } catch (_error) {
    return { ok: false, error: "Не удалось подтвердить отзыв роли через Discord." };
  }
}

/** Выдаёт роль только пока заявка остаётся принятой и подтверждает результат в БД. */
async function applyRole(app: Row, me: Me, action: "role" | "role_retry"): Promise<{ app: Row; role: RoleResult }> {
  const leaseToken = crypto.randomUUID();
  const { data: started, error: startError } = await sb.rpc("evu_recruit_role_begin", {
    p_application_id: app.id, p_lease_token: leaseToken,
  });
  if (startError) throw new Fail("role_state_unavailable", "Не удалось начать выдачу роли. Повтори позже.", 503);
  if (!started?.ok) {
    if (started?.error === "busy") throw new Fail("role_pending", "Выдача роли уже выполняется. Обнови заявку чуть позже.", 409);
    if (started?.error === "not_found") throw new Fail("not_found", "Заявка не найдена.", 404);
    if (started?.error === "bad_state") throw new Fail("bad_state", "Роль выдаётся только по принятой заявке.", 409);
    throw new Fail("role_state_unavailable", "Не удалось заблокировать выдачу роли.", 503);
  }

  const role = await grantRole(app.discord_id);
  let { data: finished, error: finishError } = await sb.rpc("evu_recruit_role_finish", {
    p_application_id: app.id, p_lease_token: leaseToken,
    p_success: role.ok, p_error: role.error ?? "",
  });

  // Retry the same token once if the response was lost after a database commit.
  if (finishError) {
    const retry = await sb.rpc("evu_recruit_role_finish", {
      p_application_id: app.id, p_lease_token: leaseToken,
      p_success: role.ok, p_error: role.error ?? "",
    });
    if (!retry.error) { finished = retry.data; finishError = null; }
  }

  if (!finishError && finished?.ok && finished.application) {
    const completedApp = finished.application as Row;
    await log(me, app.id, action, { ok: role.ok, error: role.error ?? null, persisted: true });
    if (!role.ok) await notify("error", {
      title: "Не удалось выдать роль EVU", description: role.error,
      fields: [{ name: "Roblox", value: app.roblox }, { name: "Discord", value: app.discord_name }],
    }, app.id);
    return { app: completedApp, role };
  }

  const latest = await sb.from("applications")
    .select("id,status,role_status,role_error").eq("id", app.id).maybeSingle();
  if (latest.data?.status === "accepted" && latest.data?.role_status === "granted") {
    await log(me, app.id, action, { ok: true, persisted: true, recovered_after_response_error: true });
    return { app: latest.data, role: { ok: true } };
  }

  const compensation = role.ok ? await removeRole(app.discord_id) : { ok: true };
  const reason = finished?.error === "status_changed"
    ? "Заявка изменила статус во время выдачи роли."
    : finishError
      ? "Не удалось подтвердить сохранение результата в Supabase."
      : "Блокировка выдачи роли истекла или была потеряна.";
  const message = compensation.ok
    ? reason + (role.ok ? " Выданная роль отозвана." : "")
    : reason + " Не удалось подтвердить отзыв роли: " + compensation.error + " Нужна ручная проверка.";

  let persistedApp = latest.data ?? app;
  if (finished?.error === "status_changed" && finished.application) {
    const { data: marked } = await sb.from("applications")
      .update({ role_status: "failed", role_error: message })
      .eq("id", app.id).select("*").maybeSingle();
    if (marked) persistedApp = marked;
  }
  await log(me, app.id, action, { ok: false, persisted: false, compensation_ok: compensation.ok, error: message });
  await notify("error", {
    title: "Не удалось подтвердить выдачу роли EVU",
    description: message,
    fields: [{ name: "Roblox", value: app.roblox }, { name: "Discord", value: app.discord_name }],
  }, app.id);
  return { app: { ...persistedApp, role_error: message }, role: { ok: false, error: message } };
}

async function setStatus(app: Row, status: string, note: unknown, me: Me): Promise<{ app: Row; role: RoleResult | null }> {
  if (!STATUSES.includes(status)) throw new Fail("bad_status", "Неизвестный статус.");
  const now = new Date().toISOString();
  const text = String(note ?? "").trim().slice(0, 2000);
  const { data: result, error } = await sb.rpc("evu_recruit_set_status_atomic", {
    p_application_id: app.id,
    p_expected_status: app.status,
    p_status: status,
    p_note: text,
    p_reviewer_name: me.name,
    p_reviewer_discord_id: me.discord_id,
    p_reviewed_at: now,
  });
  if (error) throw error;
  if (!result?.ok || !result.application) {
    if (result?.error === "conflict") throw new Fail("conflict", "Заявка уже изменена другим администратором. Обнови данные и повтори действие.", 409);
    if (result?.error === "not_found") throw new Fail("not_found", "Заявка не найдена.", 404);
    if (result?.error === "notes_limit") throw new Fail("notes_limit", "В истории заявки достигнут лимит 500 записей.", 409);
    if (result?.error === "role_pending") throw new Fail("role_pending", "Подожди завершения выдачи Discord-роли и обнови заявку.", 409);
    throw new Fail("bad_request", "Сервер отклонил изменение статуса.", 400);
  }
  const data = result.application as Row;

  let cur: Row = data, role: RoleResult | null = null;
  if (status === "accepted") {
    // Автовыдача роли EVU ботом сразу после принятия
    const r = await applyRole(data, me, "role");
    cur = r.app; role = r.role;
  }
  if (status === "accepted" || status === "rejected") {
    const fields = [{ name: "Roblox", value: app.roblox }, { name: "Discord", value: app.discord_name }, { name: "Решил", value: me.name }];
    if (role) fields.push({ name: "Роль", value: (role.ok ? "выдана" : "не подтверждена: " + (role.error || "нужна проверка")).slice(0, 1000) });
    await notify(status, { title: status === "accepted" ? "Заявка принята" : "Заявка отклонена", fields }, app.id);
  }
  return { app: cur, role };
}

const S_STR: Record<string, number> = { closed_message: 1000, success_message: 1000, rules_text: 4000 };
const S_BOOL = ["recruitment_open", "notify_new", "notify_accepted", "notify_rejected", "notify_toggle", "notify_error"];

async function run(act: string, p: Row, me: Me): Promise<Row> {
  switch (act) {
    case "me": return { name: me.name, discord_id: me.discord_id, role: me.role };

    case "dashboard": {
      const counts: Record<string, number> = {};
      const since = new Date(Date.now() - 14 * 864e5).toISOString();
      const [total, byStatus, recent, series, logs, st] = await Promise.all([
        sb.from("applications").select("id", { count: "exact", head: true }),
        Promise.all(STATUSES.map((s) => sb.from("applications").select("id", { count: "exact", head: true }).eq("status", s))),
        sb.from("applications").select("id,created_at,discord_id,discord_name,roblox,status,role_status,reviewed_by,reviewed_at").order("created_at", { ascending: false }).limit(6),
        sb.from("applications").select("created_at").gte("created_at", since),
        sb.from("admin_log").select("*").order("created_at", { ascending: false }).limit(8),
        sb.from("settings").select("recruitment_open").eq("id", 1).single(),
      ]);
      counts.total = total.count ?? 0;
      STATUSES.forEach((s, i) => { counts[s] = byStatus[i].count ?? 0; });
      const days: Record<string, number> = {};
      (series.data ?? []).forEach((r: Row) => { const d = String(r.created_at).slice(0, 10); days[d] = (days[d] ?? 0) + 1; });
      const ser = [];
      for (let i = 13; i >= 0; i--) { const d = new Date(Date.now() - i * 864e5).toISOString().slice(0, 10); ser.push({ day: d, n: days[d] ?? 0 }); }
      return { counts, series: ser, recent: recent.data ?? [], logs: logs.data ?? [], open: !!st.data?.recruitment_open };
    }

    case "list": {
      const { data, error } = await sb.from("applications").select("id,created_at,discord_id,discord_name,roblox,status,role_status,role_error,reviewed_by,reviewed_at,source").order("created_at", { ascending: false }).limit(2000);
      if (error) throw error;
      return { items: data ?? [] };
    }

    case "get": {
      const app = await getApp(p.id);
      const { data } = await sb.from("admin_log").select("*").eq("application_id", app.id).order("created_at", { ascending: false }).limit(100);
      return { app, logs: data ?? [] };
    }

    case "set_status": return await setStatus(await getApp(p.id), String(p.status ?? ""), p.note, me);

    case "bulk_status": {
      const ids = Array.isArray(p.ids) ? p.ids.slice(0, 100) : [];
      if (!STATUSES.includes(String(p.status))) throw new Fail("bad_status", "Неизвестный статус.");
      const results: Row[] = [];
      for (const id of ids) {
        try { const r = await setStatus(await getApp(id), String(p.status), "", me); results.push({ id, role_status: r.app.role_status }); }
        catch (e) { if (e instanceof Fail && e.code === "not_found") continue; throw e; }
      }
      return { results };
    }

    case "add_note": {
      const app = await getApp(p.id), text = String(p.text ?? "").trim().slice(0, 2000);
      if (!text) throw new Fail("empty", "Пустая заметка.");
      const { data: result, error } = await sb.rpc("evu_recruit_add_note_atomic", {
        p_application_id: app.id, p_note: text,
        p_reviewer_name: me.name, p_reviewer_discord_id: me.discord_id,
      });
      if (error) throw error;
      if (!result?.ok || !result.application) {
        if (result?.error === "not_found") throw new Fail("not_found", "Заявка не найдена.", 404);
        if (result?.error === "notes_limit") throw new Fail("notes_limit", "В истории заявки достигнут лимит 500 записей.", 409);
        throw new Fail("bad_request", "Сервер отклонил добавление заметки.", 400);
      }
      return { app: result.application as Row };
    }

    case "retry_role": {
      const app = await getApp(p.id);
      if (app.status !== "accepted") throw new Fail("bad_state", "Роль выдаётся только принятым кандидатам.");
      return await applyRole(app, me, "role_retry");
    }

    case "delete": {
      const ids = (Array.isArray(p.ids) ? p.ids : []).map(String).filter((i: string) => UUID.test(i)).slice(0, 200);
      if (!ids.length) return { deleted: 0 };
      const { error } = await sb.from("applications").delete().in("id", ids);
      if (error) throw error;
      // submission_locks не трогаем: 14-дневное ограничение переживает удаление заявки
      await log(me, null, "delete", { count: ids.length });
      return { deleted: ids.length };
    }

    case "import": {
      const items = Array.isArray(p.items) ? p.items.slice(0, 200) : [];
      let imported = 0, skipped = 0;
      const rows: Row[] = [];
      for (const it of items as Row[]) {
        if (!it || typeof it !== "object" || Array.isArray(it) ||
            typeof it.roblox !== "string" || !it.roblox.trim() ||
            !it.answers || typeof it.answers !== "object" || Array.isArray(it.answers)) {
          skipped++;
          continue;
        }

        const discordId = String(it.discord_id ?? "").trim();
        const discordName = String(it.discord_name ?? "").trim();
        const roblox = it.roblox.trim();
        if (!/^\d{17,20}$/.test(discordId) ||
            !discordName || discordName.length > 80 ||
            roblox.length < 3 || roblox.length > 40) {
          skipped++;
          continue;
        }

        const answers: Record<string, string> = {};
        let invalidAnswers = false;
        for (let n = 1; n <= 20; n++) {
          const raw = it.answers["q" + n];
          if (raw == null) {
            answers["q" + n] = "";
            continue;
          }
          if (typeof raw !== "string" && typeof raw !== "number") {
            invalidAnswers = true;
            break;
          }
          const value = String(raw).trim();
          if (value.length > 2500) {
            invalidAnswers = true;
            break;
          }
          answers["q" + n] = value;
        }
        if (invalidAnswers) {
          skipped++;
          continue;
        }

        const created = new Date(it.created_at);
        rows.push({
          discord_id: discordId,
          discord_name: discordName,
          roblox,
          answers,
          status: STATUSES.includes(it.status) ? it.status : "new",
          created_at: isNaN(created.getTime()) ? new Date().toISOString() : created.toISOString(),
          source: "import",
        });
      }
      if (rows.length) {
        const { error } = await sb.from("applications").insert(rows);
        if (error) throw error;
        imported = rows.length;
      }
      await log(me, null, "import", { imported, skipped });
      return { imported, skipped };
    }

    case "logs": {
      const n = Math.max(1, Math.min(500, parseInt(String(p.limit ?? 300), 10) || 300));
      const { data } = await sb.from("admin_log").select("*").order("created_at", { ascending: false }).limit(n);
      return { items: data ?? [] };
    }

    case "get_settings": {
      const { data, error } = await sb.from("settings").select("*").eq("id", 1).single();
      if (error) throw error;
      return { settings: data };
    }

    case "set_settings": {
      const s: Row = p.settings && typeof p.settings === "object" && !Array.isArray(p.settings) ? p.settings : {};
      const patch: Row = {};
      for (const k of S_BOOL) {
        if (!(k in s)) continue;
        if (typeof s[k] !== "boolean") throw new Fail("bad_settings", `Настройка ${k} должна быть boolean.`);
        patch[k] = s[k];
      }
      for (const k in S_STR) {
        if (!(k in s)) continue;
        if (typeof s[k] !== "string") throw new Fail("bad_settings", `Настройка ${k} должна быть строкой.`);
        patch[k] = s[k].slice(0, S_STR[k]);
      }
      if ("min_age" in s) {
        const age = typeof s.min_age === "number" ? s.min_age :
          (typeof s.min_age === "string" && /^\d{1,2}$/.test(s.min_age) ? Number(s.min_age) : NaN);
        if (!Number.isInteger(age) || age < 0 || age > 99) throw new Fail("bad_settings", "Минимальный возраст должен быть целым числом от 0 до 99.");
        patch.min_age = age;
      }
      patch.updated_at = new Date().toISOString(); patch.updated_by = me.name;
      const { data: old } = await sb.from("settings").select("recruitment_open").eq("id", 1).single();
      const { data, error } = await sb.from("settings").update(patch).eq("id", 1).select("*").single();
      if (error) throw error;
      const toggled = "recruitment_open" in patch && !!old && old.recruitment_open !== patch.recruitment_open;
      await log(me, null, "settings", { open: data.recruitment_open, toggled });
      if (toggled) await notify("toggle", { title: data.recruitment_open ? "Набор в EVU открыт" : "Набор в EVU закрыт", fields: [{ name: "Администратор", value: me.name }] });
      return { settings: data };
    }

    case "test": return { checks: await checkIntegrations() };
  }
  throw new Fail("unknown", "Неизвестное действие.");
}

// ==================== ВХОД В ФУНКЦИЮ ====================

async function readJsonBody(req: Request, maxBytes: number): Promise<{ body: Row; byteLength: number }> {
  const type = (req.headers.get("content-type") ?? "").split(";")[0].trim().toLowerCase();
  if (type !== "application/json") throw new Fail("content_type", "Ожидается Content-Type: application/json.", 415);
  const declared = Number(req.headers.get("content-length") ?? 0);
  if (Number.isFinite(declared) && declared > maxBytes) throw new Fail("too_large", "Слишком большой запрос.", 413);
  if (!req.body) throw new Fail("bad_request", "Пустое тело запроса.");
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Fail("too_large", "Слишком большой запрос.", 413);
      }
      chunks.push(value);
    }
  } finally { reader.releaseLock(); }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  let parsed: unknown;
  try { parsed = JSON.parse(new TextDecoder().decode(bytes)); }
  catch { throw new Fail("bad_json", "Некорректный JSON."); }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Fail("bad_json", "Тело запроса должно быть JSON-объектом.");
  }
  return { body: parsed as Row, byteLength: total };
}

// Secondary per-isolate guard; shared IP/user/admin limits are enforced in Postgres above.
const requestWindows = new Map<string, { startedAt: number; count: number }>();
const MAX_RATE_LIMIT_KEYS = 5000;

function rateLimited(key: string, limit = 120, windowMs = 60_000): boolean {
  const now = Date.now();
  const current = requestWindows.get(key);

  if (current && now - current.startedAt < windowMs) {
    current.count++;
    return current.count > limit;
  }

  // Expire old keys before allocating a new one.
  if (requestWindows.size >= MAX_RATE_LIMIT_KEYS) {
    for (const [k, v] of requestWindows) {
      if (now - v.startedAt >= windowMs) requestWindows.delete(k);
    }
  }

  // Fail closed for new identities if the isolate is still at capacity.
  // Existing identities retain their normal per-user limit above.
  if (requestWindows.size >= MAX_RATE_LIMIT_KEYS) return true;

  requestWindows.set(key, { startedAt: now, count: 1 });
  return false;
}

async function handleRequest(req: Request): Promise<Response> {
  if (req.method !== "POST") return json({ error: "method", message: "Метод не поддерживается." }, 405);
  try {
    // Edge-wide IP limit covers unauthenticated requests too; only the digest is stored.
    const ip = requestIp(req);
    if (ip && await durableRateLimited("ip", ip, 240)) {
      await reportSecurity(req, "recruit_rate_limited", "ip", 429);
      return json({ error: "rate_limited", message: "Слишком много запросов с этого адреса. Подождите минуту." }, 429);
    }

    const u = await authUser(req);
    if (!u) {
      await reportSecurity(req, "recruit_auth_denied", "auth", 401);
      return json({ error: "unauthorized", message: "Требуется вход через Discord." }, 401);
    }
    if (await durableRateLimited("user", u.id, 120) || rateLimited(u.id)) {
      await reportSecurity(req, "recruit_rate_limited", "user", 429);
      return json({ error: "rate_limited", message: "Слишком много запросов. Подождите минуту." }, 429);
    }

    const { body, byteLength } = await readJsonBody(req, 256 * 1024);
    const act = String(body.action ?? "");
    if (act === "status" || act === "submit") {
      if (byteLength > 65536) return json({ error: "too_large", message: "Слишком большой запрос." }, 413);
      return await candidate(u, body);
    }

    const { data: adm, error: adminError } = await sb.from("admins").select("*").eq("discord_id", u.discord_id).maybeSingle();
    if (adminError) throw adminError;
    if (!adm) {
      await reportSecurity(req, "recruit_admin_denied", /^[a-z0-9_]{1,40}$/.test(act) ? act : "unknown", 403);
      return json({ error: "forbidden", message: "Ваш аккаунт не входит в список администраторов EVU." }, 403);
    }

    const me: Me = { name: String(adm.name || u.name), discord_id: u.discord_id, role: adm.role as Role };
    if (await durableRateLimited("admin", u.id, 60)) {
      await reportSecurity(req, "recruit_admin_rate_limited", /^[a-z0-9_]{1,40}$/.test(act) ? act : "unknown", 429, me.role);
      return json({ error: "rate_limited", message: "Слишком много запросов к панели набора. Подождите минуту." }, 429);
    }
    if (!Object.hasOwn(NEED, act)) return json({ error: "unknown", message: "Неизвестное действие." }, 400);
    if ((RANK[me.role] ?? 0) < NEED[act]) {
      await reportSecurity(req, "recruit_privilege_denied", act, 403, me.role);
      return json({ error: "forbidden", message: "Недостаточно прав для этого действия." }, 403);
    }
    return json(await run(act, body, me));
  } catch (e) {
    if (e instanceof Fail) return json({ error: e.code, message: e.message }, e.status);
    console.error("recruit request failed", e instanceof Error ? e.name : "unknown");
    return json({ error: "server", message: "Внутренняя ошибка сервера." }, 500);
  }
}

Deno.serve(async (req) => {
  const origin = req.headers.get("Origin");
  if (origin && !allowedOrigins.has(origin)) return new Response("Forbidden origin", { status: 403, headers: { ...RESPONSE_HEADERS, "Vary": "Origin" } });
  if (req.method === "OPTIONS") return new Response("ok", { headers: { ...corsHeaders(origin), ...RESPONSE_HEADERS } });
  const response = await handleRequest(req);
  const headers = new Headers(response.headers);
  for (const [key, value] of Object.entries(corsHeaders(origin))) headers.set(key, value);
  for (const [key, value] of Object.entries(RESPONSE_HEADERS)) headers.set(key, value);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
});
