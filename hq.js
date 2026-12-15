// EVU HQ: общий код (вход через Discord, вызовы функций, аватарки, оформление страниц)
(function () {
  "use strict";
  var K = window.EVU_CONFIG || {}, API = String(K.SUPABASE_URL || "").replace(/\/$/, ""), SKEY = "evu_hq_session", PKCE_KEY = "evu_hq_pkce_verifier";
  var SECURITY_REPORT_URL = API ? API + "/functions/v1/security-monitor" : "";
  function reportSecurity(data) {
    if (!SECURITY_REPORT_URL || !K.SUPABASE_ANON_KEY) return;
    try {
      fetch(SECURITY_REPORT_URL, {
        method: "POST", mode: "cors", cache: "no-store", keepalive: true,
        headers: { apikey: K.SUPABASE_ANON_KEY, "Content-Type": "application/json" },
        body: JSON.stringify(data)
      }).catch(function () {});
    } catch (e) {}
  }
  if (window.addEventListener) {
    window.addEventListener("securitypolicyviolation", function (e) {
      reportSecurity({
        kind: "csp_violation",
        directive: String(e.effectiveDirective || e.violatedDirective || "").slice(0, 80),
        blocked_uri: String(e.blockedURI || "").slice(0, 500),
        document_uri: String(e.documentURI || "").slice(0, 500),
        source_file: String(e.sourceFile || "").slice(0, 500),
        line_number: String(e.lineNumber || "").slice(0, 12)
      });
    });
  }
  var $ = function (s, c) { return (c || document).querySelector(s); };
  var $$ = function (s, c) { return Array.prototype.slice.call((c || document).querySelectorAll(s)); };

  /* ---------- DOM ---------- */
  function h(tag, attrs) {
    var e = document.createElement(tag);
    for (var k in (attrs || {})) {
      var v = attrs[k];
      if (v == null || v === false) continue;
      if (k === "class") e.className = v;
      else if (k.slice(0, 2) === "on") e.addEventListener(k.slice(2), v);
      else if (k === "dataset") for (var d in v) e.dataset[d] = v[d];
      else if (k === "style" && typeof v === "string") {
        // Не создаём inline style-атрибуты: строгий CSP их блокирует. Меняем только отдельные CSSOM-свойства.
        v.split(";").forEach(function (decl) {
          var at = decl.indexOf(":");
          if (at < 1) return;
          var prop = decl.slice(0, at).trim(), value = decl.slice(at + 1).trim();
          if (!/^(--[a-z0-9_-]+|[a-z][a-z0-9-]*)$/i.test(prop) ||
              !value || /[{};]/.test(value) || /url\s*\(|expression\s*\(|@import/i.test(value)) return;
          e.style.setProperty(prop, value);
        });
      }
      else if (k === "list" || k === "for" || k === "viewBox" || k === "role" || k.indexOf("aria-") === 0) e.setAttribute(k, v);
      else e[k] = v;
    }
    for (var i = 2; i < arguments.length; i++) add(e, arguments[i]);
    return e;
  }
  // дети могут быть узлами, строками, числами, null или массивами (вложенными)
  function add(e, c) {
    if (c == null || c === false) return;
    if (Array.isArray(c)) { c.forEach(function (x) { add(e, x); }); return; }
    e.append(c.nodeType ? c : document.createTextNode(String(c)));
  }
  // replaceChildren из браузера превращает null и массивы в текст. Здесь он понимает узлы, строки, null и массивы, как h().
  (function () {
    var native = Element.prototype.replaceChildren;
    Element.prototype.replaceChildren = function () {
      var f = document.createDocumentFragment();
      for (var i = 0; i < arguments.length; i++) add(f, arguments[i]);
      native.call(this, f);
    };
  })();
  function svgEl(tag, attrs) {
    var e = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (var k in (attrs || {})) e.setAttribute(k, attrs[k]);
    for (var i = 2; i < arguments.length; i++) add(e, arguments[i]);
    return e;
  }
  var tt;
  function toast(msg, err) {
    var t = $("#hqToast"); if (!t) { t = h("div", { id: "hqToast", class: "hq-toast" }); document.body.append(t); }
    t.textContent = msg; t.className = "hq-toast" + (err ? " err" : ""); t.hidden = false; void t.offsetWidth; t.classList.add("show");
    clearTimeout(tt); tt = setTimeout(function () { t.hidden = true; }, 4200);
  }

  /* ---------- сессия и вызовы ---------- */
  function sget() { try { return JSON.parse(localStorage.getItem(SKEY) || "null"); } catch (e) { return null; } }
  function sset(s) { if (s) localStorage.setItem(SKEY, JSON.stringify(s)); else localStorage.removeItem(SKEY); }
  async function fromHash() {
    // Supabase PKCE redirects with a short-lived authorization code in the query string.
    var callbackUrl = new URL(location.href);
    var authCode = callbackUrl.searchParams.get("code");
    if (authCode) {
      callbackUrl.searchParams.delete("code");
      callbackUrl.searchParams.delete("state");
      history.replaceState(null, "", callbackUrl.pathname + callbackUrl.search + callbackUrl.hash);
      var verifier = "";
      try { verifier = sessionStorage.getItem(PKCE_KEY) || ""; sessionStorage.removeItem(PKCE_KEY); } catch (e) {}
      if (!verifier) {
        setTimeout(function () { toast("Не найден ключ проверки входа. Начни вход через Discord заново.", true); }, 100);
        return false;
      }
      var ctl = new AbortController(), timer = setTimeout(function () { ctl.abort(); }, 10000);
      try {
        var response = await fetch(API + "/auth/v1/token?grant_type=pkce", {
          method: "POST", signal: ctl.signal, cache: "no-store",
          headers: { apikey: K.SUPABASE_ANON_KEY, "Content-Type": "application/json" },
          body: JSON.stringify({ auth_code: authCode, code_verifier: verifier })
        });
        var session = await response.json();
        if (!response.ok || !session || typeof session.access_token !== "string" ||
            typeof session.refresh_token !== "string") {
          throw new Error("Supabase не принял одноразовый код входа (HTTP " + response.status + ").");
        }
        sset({ access_token: session.access_token, refresh_token: session.refresh_token,
          expires_at: Math.floor(Date.now() / 1000) + (Number(session.expires_in) || 3600) });
        return true;
      } catch (e) {
        setTimeout(function () {
          toast(e && e.name === "AbortError" ? "Сервер входа не ответил. Повтори вход." : (e.message || "Не удалось завершить вход."), true);
        }, 100);
        return false;
      } finally { clearTimeout(timer); }
    }

    var authError = callbackUrl.searchParams.get("error_description") || callbackUrl.searchParams.get("error");
    if (authError) {
      callbackUrl.searchParams.delete("error");
      callbackUrl.searchParams.delete("error_description");
      callbackUrl.searchParams.delete("error_code");
      history.replaceState(null, "", callbackUrl.pathname + callbackUrl.search + callbackUrl.hash);
      setTimeout(function () { toast("Вход не удался: " + String(authError).slice(0, 160), true); }, 100);
      return false;
    }

    // Implicit token callbacks are intentionally not accepted. Remove any legacy tokens
    // from the address bar without ever persisting or using them.
    if (/(?:access_token|refresh_token|error_description)=/.test(location.hash)) {
      history.replaceState(null, "", location.pathname + location.search);
    }
    return false;
  }
  function err(code, msg) { var e = new Error(msg); e.code = code; return e; }
  var refreshInFlight = null, loginInFlight = false;
  async function token() {
    var s = sget(); if (!s || typeof s.access_token !== "string") return null;
    if (Number(s.expires_at) - Math.floor(Date.now() / 1000) > 60) return s.access_token;
    if (typeof s.refresh_token !== "string" || !s.refresh_token) { sset(null); return null; }
    if (refreshInFlight) return refreshInFlight;
    refreshInFlight = (async function () {
      var ctl = new AbortController(), timer = setTimeout(function () { ctl.abort(); }, 8000);
      try {
        var r = await fetch(API + "/auth/v1/token?grant_type=refresh_token", {
          method: "POST", signal: ctl.signal,
          headers: { apikey: K.SUPABASE_ANON_KEY, "Content-Type": "application/json" },
          body: JSON.stringify({ refresh_token: s.refresh_token })
        });
        var d = await r.json();
        if (!r.ok || !d || typeof d.access_token !== "string" || typeof d.refresh_token !== "string") {
          sset(null); return null;
        }
        sset({ access_token: d.access_token, refresh_token: d.refresh_token,
          expires_at: Math.floor(Date.now() / 1000) + (Number(d.expires_in) || 3600) });
        return d.access_token;
      } catch (e) {
        // При сетевом сбое используем ещё не истёкший access token; если он уже истёк — явно сообщаем о сети.
        if (Number(s.expires_at) > Math.floor(Date.now() / 1000)) return s.access_token;
        throw err("network", "Не удалось обновить сессию из-за проблем с сетью. Повтори позже.");
      } finally {
        clearTimeout(timer);
        refreshInFlight = null;
      }
    })();
    return refreshInFlight;
  }
  async function rpc(name, p) {
    if (typeof name !== "string" || !/^hq_[a-z0-9_]{1,60}$/.test(name)) throw err("bad_request", "Недопустимая операция.");
    var t = await token();
    if (!t) throw err("unauthorized", "Нужно войти через Discord.");
    var payload;
    try { payload = JSON.stringify({ p: p || {} }); } catch (e) { throw err("bad_request", "Не удалось подготовить запрос."); }
    if (payload.length > 131072) throw err("bad_request", "Размер запроса превышает 128 КБ.");
    var ctl = new AbortController(), to = setTimeout(function () { ctl.abort(); }, 10000), r, txt;
    try {
      r = await fetch(API + "/rest/v1/rpc/" + name, {
        method: "POST", signal: ctl.signal, cache: "no-store",
        headers: { apikey: K.SUPABASE_ANON_KEY, Authorization: "Bearer " + t, "Content-Type": "application/json" },
        body: payload
      });
      var declaredLength = Number(r.headers.get("content-length") || 0);
      if (declaredLength > 6291456) throw err("response_too_large", "Ответ сервера превышает допустимый размер.");
      txt = await r.text();
      if (txt.length > 6291456) throw err("response_too_large", "Ответ сервера превышает допустимый размер.");
    } catch (e) {
      if (e && e.code) throw e;
      throw err("network", e.name === "AbortError" ? "Сервер не ответил за 10 секунд. Повтори позже." : "Нет связи с сервером.");
    } finally { clearTimeout(to); }
    var d = null; try { d = JSON.parse(txt); } catch (e) {}
    if (r.status === 401) { sset(null); throw err("unauthorized", "Сессия закончилась. Войди снова."); }
    // Не показываем исходные SQL/PostgREST message и hint: они могут раскрывать структуру БД.
    if (!r.ok) {
      if ([400, 404, 422].indexOf(r.status) >= 0 && d && typeof d.code === "string") {
        reportSecurity({ kind: "rpc_parse_error", code: d.code, rpc: name, status: String(r.status) });
      }
      if (r.status === 429) throw err("rate_limited", "Слишком много запросов. Повтори позже.");
      if (r.status >= 500) throw err("server", "Внутренняя ошибка сервера. Подробности записаны на стороне сервера.");
      throw err("server", "Запрос отклонён сервером (HTTP " + r.status + ").");
    }
    if (d && d.ok === false) {
      var code = typeof d.error === "string" && /^[a-z0-9_]{1,40}$/.test(d.error) ? d.error : "request_failed";
      var messages = {
        unauthorized: "Нужно войти через Discord.",
        forbidden: "Недостаточно прав для этого действия.",
        not_found: "Запись не найдена или недоступна.",
        invalid_code: "Код доступа неверен, истёк или больше недействителен.",
        rate_limited: "Слишком много запросов. Повтори позже.",
        conflict: "Данные уже изменились. Обнови страницу и повтори действие.",
        bad_request: "Проверь введённые данные.",
        privileged_code_single_use: "Код для офицера, командира, директора или админа может использоваться только один раз."
      };
      throw err(code, messages[code] || "Операция отклонена.");
    }
    return d;
  }
  async function pub(path) {
    if (typeof path !== "string" || path !== "evu_texts?select=key,value&site=eq.hq") throw new Error("Недопустимый публичный запрос.");
    var ctl = new AbortController(), timer = setTimeout(function () { ctl.abort(); }, 8000);
    try {
      var r = await fetch(API + "/rest/v1/" + path, {
        signal: ctl.signal, cache: "no-store",
        headers: { apikey: K.SUPABASE_ANON_KEY, Authorization: "Bearer " + K.SUPABASE_ANON_KEY }
      });
      if (!r.ok) throw new Error("Не удалось загрузить публичные тексты (HTTP " + r.status + ").");
      var raw = await r.text();
      if (raw.length > 262144) throw new Error("Ответ публичного API превышает допустимый размер.");
      return JSON.parse(raw);
    } finally { clearTimeout(timer); }
  }
  async function login() {
    if (!API) { toast("Впиши SUPABASE_URL и SUPABASE_ANON_KEY в config.js", true); return; }
    if (loginInFlight) return;
    loginInFlight = true;
    try {
      if (!window.crypto || !crypto.subtle || !crypto.getRandomValues) throw new Error("Браузер не поддерживает безопасный PKCE-вход.");
      var random = new Uint8Array(32);
      crypto.getRandomValues(random);
      var verifier = btoa(String.fromCharCode.apply(null, Array.from(random))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
      var digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
      var challengeBytes = new Uint8Array(digest);
      var challenge = btoa(String.fromCharCode.apply(null, Array.from(challengeBytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
      sessionStorage.setItem(PKCE_KEY, verifier);
      var authorize = new URL(API + "/auth/v1/authorize");
      authorize.searchParams.set("provider", "discord");
      authorize.searchParams.set("redirect_to", location.origin + location.pathname);
      authorize.searchParams.set("code_challenge", challenge);
      authorize.searchParams.set("code_challenge_method", "s256");
      location.assign(authorize.toString());
    } catch (e) {
      loginInFlight = false;
      try { sessionStorage.removeItem(PKCE_KEY); } catch (ignore) {}
      toast(e && e.message ? e.message : "Не удалось начать безопасный вход.", true);
    }
  }
  async function logout() {
    // Refresh shortly-expiring sessions before revocation so the server can invalidate the latest token.
    var s = sget();
    try {
      var freshToken = await token();
      if (freshToken) { s = sget() || s; if (s) s.access_token = freshToken; }
    } catch (e) {}
    // Clear local tokens before the network call so this tab is signed out even if the request fails.
    sset(null);
    // Отзываем refresh-сессию на стороне Supabase, а не только забываем её в этом браузере.
    if (s && s.access_token && API) {
      try { await fetch(API + "/auth/v1/logout", { method: "POST", headers: { apikey: K.SUPABASE_ANON_KEY, Authorization: "Bearer " + s.access_token } }); } catch (e) {}
    }
    location.href = "index.html";
  }
  function safeUrl(u) {
    try { var x = new URL(u, location.href); return x.protocol === "https:" && !x.username && !x.password ? x.href : ""; }
    catch (e) { return ""; }
  }
  // Изображения загружаются только с самого домена штаба: внешние хосты видят IP каждого посетителя.
  function safeImageUrl(u) {
    try {
      var x = new URL(u, location.href);
      return x.origin === location.origin && x.protocol === location.protocol && !x.username && !x.password ? x.href : "";
    } catch (e) { return ""; }
  }
  function safeColor(value, fallback) {
    return typeof value === "string" && /^#[0-9a-f]{6}$/i.test(value) ? value.toLowerCase() : (fallback || "#ffffff");
  }

  /* ---------- справочники текста ---------- */
  var ROLE = { cadet: "Кадет", soldier: "Солдат", officer: "Офицер", commander: "Командир", director: "Директор", admin: "Админ" };
  var ROLES = ["cadet", "soldier", "officer", "commander", "director", "admin"];
  var STATUS = { active: "На службе", reserve: "В резерве", discharged: "Уволен" };
  var UNITS = ["SGA", "SOF", "ETD", "Eclipse"];
  var GLYPHS = ["logo", "initials", "star", "chevron", "shield", "skull", "cross", "diamond", "bolt", "atom", "crown", "eye"];
  var GLYPH_RU = { logo: "Логотип EVU", initials: "Инициалы", star: "Звезда", chevron: "Шеврон", shield: "Щит", skull: "Череп", cross: "Крест", diamond: "Ромб", bolt: "Молния", atom: "Атом", crown: "Корона", eye: "Глаз" };
  var VKIND = { join: "Вступление", promotion: "Повышение", demotion: "Понижение", medal: "Медаль", punishment: "Наказание", note: "Запись", staff_note: "Закрытая заметка" };
  var PATHS = {
    star: "M50 6l13 28 30 4-22 21 6 30-27-15-27 15 6-30L7 38l30-4z",
    chevron: "M12 26L50 60 88 26V44L50 78 12 44z",
    shield: "M50 6L88 20V50C88 73 71 88 50 95 29 88 12 73 12 50V20Z",
    skull: "M50 8C27 8 13 25 13 45c0 12 6 21 15 26v17h13v-9h4v9h13v-9h4v9h13V71c9-5 15-14 15-26C87 25 73 8 50 8zM32 44a8 8 0 1 0 .1 0zM68 44a8 8 0 1 0 .1 0z",
    cross: "M39 8h22v31h31v22H61v31H39V61H8V39h31z",
    diamond: "M50 4L94 50 50 96 6 50z",
    bolt: "M60 4L20 56h25l-9 40 44-54H55z",
    crown: "M8 76L16 28 36 52 50 20 64 52 84 28 92 76z",
    eye: "M4 50C20 24 36 14 50 14s30 10 46 36C80 76 64 86 50 86S20 76 4 50zM50 34a16 16 0 1 0 .1 0z"
  };
  var pad2 = function (n) { return String(n).padStart(2, "0"); };
  function fmt(d, time) {
    if (!d) return "";
    var x = new Date(d); if (isNaN(x)) return "";
    return pad2(x.getDate()) + "." + pad2(x.getMonth() + 1) + "." + x.getFullYear() + (time ? " " + pad2(x.getHours()) + ":" + pad2(x.getMinutes()) : "");
  }
  var initials = function (n) { return String(n || "?").trim().split(/\s+/).slice(0, 2).map(function (w) { return w[0] || ""; }).join("").toUpperCase() || "?"; };

  /* ---------- аватарки и медали ---------- */
  function glyphNode(glyph, fg, name) {
    var g = svgEl("g");
    if (glyph === "initials") { var t = svgEl("text", { x: 50, y: 50, "text-anchor": "middle", "dominant-baseline": "central", "font-size": 40, "font-weight": 700, fill: fg, "font-family": "Bahnschrift,Arial Narrow,sans-serif" }); t.textContent = initials(name); g.append(t); }
    else if (glyph === "logo") g.append(svgEl("image", { href: "logo.png", x: 21, y: 16, width: 58, height: 67, preserveAspectRatio: "xMidYMid meet" }));
    else if (glyph === "atom") [0, 60, 120].forEach(function (a) { g.append(svgEl("ellipse", { cx: 50, cy: 50, rx: 40, ry: 16, fill: "none", stroke: fg, "stroke-width": 5, transform: "rotate(" + a + " 50 50)" })); }), g.append(svgEl("circle", { cx: 50, cy: 50, r: 7, fill: fg }));
    else if (PATHS[glyph]) g.append(svgEl("path", { d: PATHS[glyph], fill: fg, "fill-rule": "evenodd", transform: "translate(18 18) scale(.64)" }));
    return g;
  }
  function genSVG(spec, name) {
    spec = spec || {};
    var glyph = GLYPHS.indexOf(spec.glyph) >= 0 ? spec.glyph : "initials";
    return svgEl("svg", { viewBox: "0 0 100 100", "aria-hidden": "true" },
      svgEl("rect", { width: 100, height: 100, fill: safeColor(spec.bg, "#111111") }),
      glyphNode(glyph, safeColor(spec.fg, "#f0f0f0"), name));
  }
  function imgNode(src) { var i = h("img", { src: src, alt: "", loading: "lazy", referrerPolicy: "no-referrer" }); return i; }
  // p: профиль (avatar_kind, avatar_id, avatar_data, name); avs: список аватарок из справочника
  function avatar(p, avs, size) {
    var box = h("span", { class: "hq-av" }); box.style.setProperty("--s", (size || 48) + "px");
    var kind = p && p.avatar_kind, node = null;
    if (kind === "upload" && typeof p.avatar_data === "string" && p.avatar_data.length <= 50000 &&
        /^data:image\/(?:png|jpeg|webp);base64,[A-Za-z0-9+/]+={0,2}$/.test(p.avatar_data)) {
      node = h("img", { src: p.avatar_data, alt: "", loading: "lazy", referrerPolicy: "no-referrer" });
    } else if (kind === "url" && p.avatar_data) {
      var external = safeImageUrl(p.avatar_data);
      if (external) node = imgNode(external);
    } else if (kind === "preset") {
      var a = (avs || []).filter(function (x) { return x.id === p.avatar_id; })[0];
      if (a) {
        if (a.kind === "image") { var image = safeImageUrl(a.image_url); if (image) node = imgNode(image); }
        else node = genSVG(a, p.name);
      }
    }
    box.append(node || genSVG({ bg: "#1a1a1a", fg: "#8e8e8e", glyph: "initials" }, p && p.name));
    return box;
  }
  function medal(m, size) {
    var box = h("span", { class: "hq-medal" }); box.style.setProperty("--s", (size || 56) + "px");
    box.style.setProperty("--mc", safeColor(m && m.color, "#ffffff"));
    var u = m && safeImageUrl(m.image_url);
    if (u) box.append(imgNode(u));
    else {
      var c = safeColor(m && m.color, "#d9d9d9"), pips = svgEl("g");
      var tier = Math.max(1, Math.min(5, Math.floor(Number(m && m.tier) || 1)));
      for (var i = 0; i < tier; i++) pips.append(svgEl("circle", { cx: 50 + (i - (tier - 1) / 2) * 11, cy: 90, r: 3.2, fill: c }));
      box.append(svgEl("svg", { viewBox: "0 0 100 100", "aria-hidden": "true" },
        svgEl("path", { d: "M34 4h32l-6 30H40z", fill: c, opacity: .45 }),
        svgEl("circle", { cx: 50, cy: 52, r: 32, fill: "#0c0c0c", stroke: c, "stroke-width": 4 }),
        svgEl("g", { transform: "translate(50 52) scale(.48) translate(-50 -50)" }, glyphNode((m && m.glyph) || "star", c, "")), pips));
    }
    return box;
  }


  /* ---------- выбор аватарки (своя загрузка, ссылка, заготовки) ---------- */
  function fileToAvatar(file) {
    return new Promise(function (res, rej) {
      if (!file || !/^image\/(png|jpeg|webp)$/.test(file.type)) return rej(new Error("Нужна картинка PNG, JPEG или WEBP."));
      if (file.size > 6 * 1024 * 1024) return rej(new Error("Файл больше 6 МБ. Выбери изображение поменьше."));
      var fr = new FileReader();
      fr.onerror = function () { rej(new Error("Не удалось прочитать файл.")); };
      fr.onload = function () {
        var img = new Image();
        img.onerror = function () { rej(new Error("Не удалось открыть картинку.")); };
        img.onload = function () {
          try {
            var w = img.naturalWidth || img.width, hgt = img.naturalHeight || img.height;
            if (!w || !hgt || w > 8192 || hgt > 8192 || w * hgt > 16000000) {
              return rej(new Error("Слишком большое разрешение. Максимум 16 мегапикселей."));
            }
            var s = 160, c = document.createElement("canvas"); c.width = c.height = s;
            var ctx = c.getContext("2d");
            if (!ctx) return rej(new Error("Браузер не смог обработать изображение."));
            var m = Math.min(w, hgt);
            ctx.drawImage(img, (w - m) / 2, (hgt - m) / 2, m, m, 0, 0, s, s);
            var q = 0.85, d;
            do { d = c.toDataURL("image/jpeg", q); q -= 0.1; } while (d.length > 30000 && q > 0.15);
            if (d.length > 38000) return rej(new Error("Картинка слишком сложная, возьми другую."));
            var tc = document.createElement("canvas"); tc.width = tc.height = 56;
            var tctx = tc.getContext("2d");
            if (!tctx) return rej(new Error("Браузер не смог создать миниатюру."));
            tctx.drawImage(c, 0, 0, 56, 56);
            var thumbQuality = 0.65, thumb = tc.toDataURL("image/jpeg", thumbQuality);
            while (thumb.length > 4000 && thumbQuality > 0.25) {
              thumbQuality = Math.max(0.25, thumbQuality - 0.1);
              thumb = tc.toDataURL("image/jpeg", thumbQuality);
            }
            if (thumb.length > 4000) return rej(new Error("Не удалось сжать миниатюру до допустимого размера."));
            res({ data: d, thumb: thumb });
          } catch (e) { rej(new Error("Не удалось безопасно обработать изображение.")); }
        };
        img.src = fr.result;
      };
      fr.readAsDataURL(file);
    });
  }
  // Превращает уже сохранённую картинку в компактную JPEG-миниатюру для старых профилей.
  function thumbnailFromDataUrl(data) {
    return new Promise(function (resolve, reject) {
      if (typeof data !== "string" || data.length > 40000 ||
          !/^data:image\/(?:png|jpeg|webp);base64,[A-Za-z0-9+/]+={0,2}$/.test(data)) {
        return reject(new Error("Старая аватарка имеет неподдерживаемый формат. Выбери её заново."));
      }
      var img = new Image();
      img.onerror = function () { reject(new Error("Не удалось прочитать старую аватарку. Выбери её заново.")); };
      img.onload = function () {
        try {
          var w = img.naturalWidth || img.width, hgt = img.naturalHeight || img.height;
          if (!w || !hgt || w > 8192 || hgt > 8192 || w * hgt > 16000000) {
            return reject(new Error("Разрешение старой аватарки превышает допустимое."));
          }
          var c = document.createElement("canvas"); c.width = c.height = 56;
          var ctx = c.getContext("2d");
          if (!ctx) return reject(new Error("Браузер не смог создать миниатюру."));
          var m = Math.min(w, hgt);
          ctx.drawImage(img, (w - m) / 2, (hgt - m) / 2, m, m, 0, 0, 56, 56);
          var q = 0.65, thumb = c.toDataURL("image/jpeg", q);
          while (thumb.length > 4000 && q > 0.25) {
            q = Math.max(0.25, q - 0.1);
            thumb = c.toDataURL("image/jpeg", q);
          }
          if (thumb.length > 4000) return reject(new Error("Не удалось сжать старую аватарку."));
          resolve(thumb);
        } catch (e) { reject(new Error("Не удалось безопасно обработать старую аватарку.")); }
      };
      img.src = data;
    });
  }

  // prof: {name, avatar_kind, avatar_id, avatar_data}; opts: {upload, url}. Возвращает {el, get(), ready()}.
  function avatarPicker(ctx, prof, opts) {
    opts = opts || {};
    var st = { avatar_kind: prof.avatar_kind || "none", avatar_id: prof.avatar_id || null, avatar_data: prof.avatar_data || "", avatar_thumb: prof.avatar_thumb || "" };
    var selectionVersion = 0, pending = Promise.resolve(true), initialThumb = Promise.resolve();
    var initialData = st.avatar_data;
    var prev = h("div", { class: "hq-prev" });
    function draw() { prev.replaceChildren(avatar({ name: prof.name, avatar_kind: st.avatar_kind, avatar_id: st.avatar_id, avatar_data: st.avatar_data }, ctx.avatars, 96)); }
    if (st.avatar_kind === "upload" && !st.avatar_thumb && initialData) {
      initialThumb = thumbnailFromDataUrl(initialData).then(function (thumb) {
        if (selectionVersion === 0 && st.avatar_kind === "upload" && st.avatar_data === initialData) {
          st.avatar_thumb = thumb;
        }
      }).catch(function (e) {
        // If the user selected another avatar while conversion was running, the old conversion is irrelevant.
        if (selectionVersion === 0 && st.avatar_kind === "upload" && st.avatar_data === initialData) throw e;
      });
    }
    var grid = h("div", { class: "hq-picks" });
    ctx.avatars.forEach(function (a) {
      grid.append(h("button", { type: "button", class: "hq-pick", title: a.name, onclick: function () { selectionVersion++; pending = Promise.resolve(true); st.avatar_kind = "preset"; st.avatar_id = a.id; st.avatar_data = ""; st.avatar_thumb = ""; draw(); } },
        avatar({ name: prof.name, avatar_kind: "preset", avatar_id: a.id }, ctx.avatars, 52)));
    });
    var file = h("input", { type: "file", accept: "image/png,image/jpeg,image/webp", hidden: true, onchange: function () {
      var f = file.files[0]; if (!f) return;
      var currentSelection = ++selectionVersion;
      pending = fileToAvatar(f).then(function (d) {
        if (currentSelection !== selectionVersion) return true;
        st.avatar_kind = "upload"; st.avatar_id = null; st.avatar_data = d.data; st.avatar_thumb = d.thumb; draw();
        return true;
      }, function (e) {
        if (currentSelection !== selectionVersion) return true;
        toast(e.message, true); return false;
      });
      file.value = "";
    } });
    var url = h("input", { class: "hq-in", placeholder: "https://... ссылка на картинку", maxLength: 500 });
    var row = h("div", { class: "hq-row" });
    if (opts.upload) row.append(h("button", { type: "button", class: "btn sm dim", onclick: function () { file.click(); } }, "Загрузить файл"), file);
    if (opts.url) row.append(url, h("button", { type: "button", class: "btn sm dim", onclick: function () {
      var u = safeImageUrl(url.value.trim());
      if (!u) return toast("Изображение должно находиться на домене сайта штаба.", true);
      selectionVersion++; pending = Promise.resolve(true);
      st.avatar_kind = "url"; st.avatar_id = null; st.avatar_data = u; st.avatar_thumb = ""; draw();
    } }, "Использовать ссылку"));
    row.append(h("button", { type: "button", class: "btn sm dim", onclick: function () { selectionVersion++; pending = Promise.resolve(true); st.avatar_kind = "none"; st.avatar_id = null; st.avatar_data = ""; st.avatar_thumb = ""; draw(); } }, "Без аватарки"));
    draw();
    return {
      el: h("div", { class: "hq-picker" }, prev, h("div", null, h("span", { class: "hq-lbl" }, "Заготовки"), grid, h("span", { class: "hq-lbl" }, "Своя картинка"), row)),
      get: function () { return st; },
      ready: function () {
        return Promise.all([initialThumb, pending]).then(function (values) {
          if (values[1] === false) throw new Error("Выбранная аватарка не обработана. Повтори загрузку.");
          if (st.avatar_kind === "upload" && (!st.avatar_thumb || st.avatar_thumb.length > 4000)) {
            throw new Error("Не удалось подготовить миниатюру аватарки. Выбери изображение заново.");
          }
          return st;
        });
      }
    };
  }


  /* ---------- свои элементы управления вместо браузерных (список, роль, цвет, подтверждение) ---------- */
  var reduce = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;
  function mkValue(el, state, onset) {
    Object.defineProperty(el, "value", { get: function () { return state.value; }, set: function (v) { state.value = String(v == null ? "" : v); if (onset) onset(); }, configurable: true });
  }
  function fire(el, type) { el.dispatchEvent(new Event(type, { bubbles: true })); }

  var openDD = null;
  function closeDD() { if (openDD) openDD.close(); }
  document.addEventListener("pointerdown", function (e) { if (openDD && !openDD.pop.contains(e.target) && !openDD.root.contains(e.target)) closeDD(); }, true);
  window.addEventListener("resize", closeDD);
  window.addEventListener("scroll", function (e) { if (openDD && !openDD.pop.contains(e.target)) closeDD(); }, true);

  // Выпадающий список. API как у <select>: .value, событие change, setOptions
  function dropdown(opts, val, attrs) {
    var list = opts.slice(), state = { value: "" }, idx = -1, pop = null, typed = "", typedT;
    var lbl = h("span", { class: "hq-dd-lbl" });
    var btn = h("button", { type: "button", class: "hq-dd-btn", "aria-haspopup": "listbox", "aria-expanded": "false" }, lbl, h("i", { class: "hq-dd-chev" }));
    var root = h("div", Object.assign({ class: "hq-dd" }, attrs || {}), btn);
    function find(v) { return list.filter(function (x) { return String(x[0]) === String(v); })[0]; }
    function sync() { var o = find(state.value); lbl.textContent = o ? String(o[1]) : ""; }
    mkValue(root, state, sync);
    state.value = String(find(val) ? val : (list[0] ? list[0][0] : "")); sync();
    root.setOptions = function (o2, v2) { list = o2.slice(); state.value = String(find(v2 == null ? state.value : v2) ? (v2 == null ? state.value : v2) : (list[0] ? list[0][0] : "")); sync(); };
    function visible() { return HQ.$$(".hq-dd-opt", pop); }
    function mark(i) { var v = visible(); if (!v.length) return; idx = (i + v.length) % v.length; v.forEach(function (o, k) { o.classList.toggle("act", k === idx); }); v[idx].scrollIntoView({ block: "nearest" }); }
    function pick(v) { var changed = state.value !== String(v); state.value = String(v); sync(); close(); btn.focus(); if (changed) fire(root, "change"); }
    function draw(filter) {
      var box = HQ.$(".hq-dd-list", pop), f = (filter || "").toLowerCase(); box.replaceChildren();
      list.filter(function (o) { return !f || String(o[1]).toLowerCase().indexOf(f) >= 0; }).forEach(function (o) {
        box.append(h("div", { class: "hq-dd-opt" + (String(o[0]) === state.value ? " sel" : ""), role: "option", "aria-selected": String(String(o[0]) === state.value), onclick: function () { pick(o[0]); } }, String(o[1])));
      });
      if (!box.children.length) box.append(h("div", { class: "hq-dd-empty" }, "Ничего не найдено"));
      var sel = visible().map(function (o) { return o.classList.contains("sel"); }).indexOf(true); idx = -1; mark(sel >= 0 ? sel : 0);
    }
    function open() {
      if (btn.disabled) return;
      if (openDD && openDD.root !== root) closeDD();
      if (pop) return;
      pop = h("div", { class: "hq-dd-pop", role: "listbox" });
      var search = list.length > 8 ? h("input", { class: "hq-dd-search", placeholder: "Поиск...", maxLength: 60, oninput: function () { draw(search.value); } }) : null;
      pop.append(search || "", h("div", { class: "hq-dd-list" }));
      document.body.append(pop); draw("");
      var r = btn.getBoundingClientRect(), below = innerHeight - r.bottom;
      pop.style.minWidth = r.width + "px"; pop.style.left = Math.min(r.left, innerWidth - 20 - Math.max(r.width, 220)) + "px";
      if (below < 260 && r.top > below) pop.style.bottom = (innerHeight - r.top + 4) + "px"; else pop.style.top = (r.bottom + 4) + "px";
      requestAnimationFrame(function () { pop.classList.add("in"); if (search) search.focus(); });
      btn.setAttribute("aria-expanded", "true"); root.classList.add("open");
      openDD = { root: root, pop: pop, close: close };
      pop.addEventListener("keydown", function (e) { onkey(e); });
    }
    function close() {
      if (!pop) return; var p = pop; pop = null; p.classList.remove("in"); setTimeout(function () { p.remove(); }, 150);
      btn.setAttribute("aria-expanded", "false"); root.classList.remove("open"); if (openDD && openDD.root === root) openDD = null;
    }
    function onkey(e) {
      if (!pop) { if (["ArrowDown", "ArrowUp", "Enter", " "].indexOf(e.key) >= 0) { e.preventDefault(); open(); } return; }
      if (e.key === "ArrowDown") { e.preventDefault(); mark(idx + 1); }
      else if (e.key === "ArrowUp") { e.preventDefault(); mark(idx - 1); }
      else if (e.key === "Enter") { e.preventDefault(); var v = visible()[idx]; if (v) v.click(); }
      else if (e.key === "Escape") { e.preventDefault(); close(); btn.focus(); }
      else if (e.key === "Tab") close();
      else if (e.key.length === 1 && !(pop && HQ.$(".hq-dd-search", pop))) {
        clearTimeout(typedT); typed += e.key.toLowerCase(); typedT = setTimeout(function () { typed = ""; }, 700);
        var vs = visible(), k = vs.map(function (o) { return o.textContent.toLowerCase().indexOf(typed) === 0; }).indexOf(true); if (k >= 0) mark(k);
      }
    }
    btn.addEventListener("click", function () { if (pop) close(); else open(); });
    btn.addEventListener("keydown", onkey);
    Object.defineProperty(root, "disabled", { get: function () { return btn.disabled; }, set: function (v) { btn.disabled = !!v; }, configurable: true });
    return root;
  }
  var ROLE_INFO = {
    cadet: { bars: 1, d: "Низшая. Видит только своё дело и состав" }, soldier: { bars: 2, d: "Базовая роль бойца" }, officer: { bars: 3, d: "Медали и наказания нижестоящим" },
    commander: { bars: 4, d: "Плюс повышения и понижения" }, director: { bars: 5, d: "Полный доступ ко всему" }, admin: { bars: 0, d: "Вне фракции. Нарушения правил игры" }
  };
  // Выбор роли карточками (.value и change, как у select)
  function rolePicker(val, attrs) {
    var state = { value: ROLES.indexOf(val) >= 0 ? val : "cadet" };
    var root = h("div", Object.assign({ class: "hq-roles", role: "radiogroup" }, attrs || {}));
    function draw() {
      root.replaceChildren(ROLES.map(function (r) {
        var bars = h("span", { class: "bars" }); for (var i = 0; i < 5; i++) bars.append(h("i", { class: i < ROLE_INFO[r].bars ? "on" : "" }));
        return h("button", { type: "button", class: "hq-role role-" + r + (state.value === r ? " sel" : ""), role: "radio", "aria-checked": String(state.value === r),
          onclick: function () { if (state.value === r) return; state.value = r; draw(); fire(root, "change"); } }, h("b", null, ROLE[r]), bars, h("small", null, ROLE_INFO[r].d));
      }));
    }
    mkValue(root, state, draw); draw(); return root;
  }
  var PALETTE = ["#ffffff", "#d9d9d9", "#8e8e8e", "#e6c36a", "#ffd86b", "#ff9f5a", "#ff7a7a", "#ff5a5a", "#7ab8ff", "#4cc9f0", "#9ae59a", "#c58bff"];
  // Выбор цвета: палитра и ввод #RRGGBB (.value, события input и change)
  function colorPicker(val, attrs) {
    var state = { value: /^#[0-9a-f]{6}$/i.test(val || "") ? val.toLowerCase() : "#ffffff" }, root;
    var sw = h("span", { class: "hq-sw-prev" });
    var hex = h("input", { class: "hq-in hq-hex", maxLength: 7, spellcheck: false, oninput: function (e) {
      e.stopPropagation(); var v = hex.value.trim(); if (v[0] !== "#") v = "#" + v;
      if (/^#[0-9a-fA-F]{6}$/.test(v)) { state.value = v.toLowerCase(); mark(true); fire(root, "input"); fire(root, "change"); }
    } });
    var pal = h("div", { class: "hq-pal" }, PALETTE.map(function (c) {
      var b = h("button", { type: "button", class: "hq-dot", title: c, onclick: function () { state.value = c; mark(); fire(root, "input"); fire(root, "change"); } }); b.style.setProperty("--c", c); return b;
    }));
    function mark(keepHex) { sw.style.setProperty("--c", state.value); if (!keepHex) hex.value = state.value; HQ.$$(".hq-dot", pal).forEach(function (d) { d.classList.toggle("sel", d.title === state.value); }); }
    root = h("div", Object.assign({ class: "hq-color" }, attrs || {}), h("div", { class: "hq-row" }, sw, hex), pal);
    mkValue(root, state, mark); mark(); return root;
  }
  // Окно подтверждения вместо confirm(): возвращает Promise<boolean>
  function confirmBox(text, o) {
    o = o || {};
    return new Promise(function (resolve) {
      var prev = document.activeElement, m;
      function done(v) { document.removeEventListener("keydown", key, true); m.classList.remove("in"); setTimeout(function () { m.remove(); if (prev && prev.focus) prev.focus(); }, 180); resolve(v); }
      function key(e) {
        if (e.key === "Escape") { e.preventDefault(); done(false); }
        else if (e.key === "Tab") { e.preventDefault(); (document.activeElement === ok ? no : ok).focus(); }
      }
      var ok = h("button", { type: "button", class: "btn sm " + (o.danger ? "danger" : "solid"), onclick: function () { done(true); } }, o.ok || "Подтвердить");
      var no = h("button", { type: "button", class: "btn sm dim", onclick: function () { done(false); } }, o.cancel || "Отмена");
      m = h("div", { class: "hq-modal", role: "alertdialog", "aria-modal": "true", onclick: function (e) { if (e.target === m) done(false); } },
        h("div", { class: "hq-dialog" }, h("h2", null, o.title || "Подтверждение"), h("p", null, text), h("div", { class: "hq-row" }, ok, no)));
      document.body.append(m); document.addEventListener("keydown", key, true);
      requestAnimationFrame(function () { m.classList.add("in"); (o.danger ? no : ok).focus(); });
    });
  }

  /* ---------- эффекты (уважают «уменьшить движение» в системе) ---------- */
  function countUp(el, to, ms) {
    to = Number(to) || 0; if (reduce || to === 0) { el.textContent = String(to); return; }
    var t0 = null; function step(t) { if (t0 === null) t0 = t; var k = Math.min(1, (t - t0) / (ms || 1100)); el.textContent = String(Math.round(to * (1 - Math.pow(1 - k, 3)))); if (k < 1) requestAnimationFrame(step); }
    requestAnimationFrame(step);
  }
  var io = window.IntersectionObserver ? new IntersectionObserver(function (es) {
    es.forEach(function (e) { if (!e.isIntersecting) return; var el = e.target; io.unobserve(el); el.classList.add("in"); if (el.dataset && el.dataset.count != null && !el.classList.contains("cu")) { el.classList.add("cu"); countUp(el, el.dataset.count); } });
  }, { threshold: 0.08, rootMargin: "0px 0px -30px 0px" }) : null;
  var AUTO = ".how-grid>div,.hq-cards>*,.hq-medals>*,.hq-ev,.hq-sw,.hq-facts>div,.hq-panel,.hq-sec,.hq-stats>*,.hq-head,.hq-table tbody tr,.hq-roles .hq-role";
  // Включает появление и подсчёт чисел для содержимого страницы. Вызывать после отрисовки.
  function fx(scope, page) {
    scope = scope || document;
    HQ.$$(AUTO, scope).forEach(function (el, i) { if (el.classList.contains("hq-rv")) return; el.classList.add("hq-rv"); el.style.setProperty("--i", String(Math.min(i, 14))); });
    HQ.$$("[data-count]", scope).forEach(function (el) { if (!el.dataset.done) { el.dataset.done = "1"; el.textContent = "0"; } });
    HQ.$$(".hq-rv:not(.in),[data-count]:not(.cu)", scope).forEach(function (el) { if (io) io.observe(el); else { el.classList.add("in"); if (el.dataset.count != null) el.textContent = el.dataset.count; } });
    var r = HQ.$("#root"); if (page && r && !reduce) { r.classList.remove("hq-page"); void r.offsetWidth; r.classList.add("hq-page"); }
  }
  function scramble(el) {
    if (reduce || !el || el.dataset.scr) return; el.dataset.scr = "1";
    var t = el.textContent, chars = "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789#/<>=", i = 0, n = t.length; el.setAttribute("aria-label", t);
    var id = setInterval(function () {
      var out = ""; for (var k = 0; k < n; k++) out += (k < i || t[k] === " ") ? t[k] : chars[Math.floor(Math.random() * chars.length)];
      el.textContent = out; i += Math.max(1, Math.ceil(n / 16)); if (i > n) { clearInterval(id); el.textContent = t; }
    }, 32);
  }
  function stat(label, n) { return h("div", { class: "hq-stat" }, h("b", { dataset: { count: String(n) } }, "0"), h("small", null, label)); }
  function skeleton() { return h("div", { class: "hq-skel" }, h("i"), h("i"), h("i"), h("i")); }
  function splash() {
    try { if (reduce || sessionStorage.getItem("evu_hq_splash")) return; sessionStorage.setItem("evu_hq_splash", "1"); } catch (e) { return; }
    var s = h("div", { class: "hq-splash" }, h("div", { class: "hq-splash-logo" }, h("img", { src: "logo.png", alt: "" }), h("i", { class: "scan" })),
      h("div", { class: "sp-l" }, "INITIALIZING HEADQUARTERS"), h("div", { class: "sp-b" }, h("i")));
    document.body.append(s); setTimeout(function () { s.classList.add("out"); setTimeout(function () { s.remove(); }, 700); }, 1000);
  }
  var fxInit = false;
  function initFx() {
    if (fxInit) return; fxInit = true;
    var raf = 0;
    document.addEventListener("pointermove", function (e) {
      if (!reduce && !raf) raf = requestAnimationFrame(function () { raf = 0; var d = document.documentElement.style; d.setProperty("--gx", e.clientX + "px"); d.setProperty("--gy", e.clientY + "px"); });
      var t = e.target.closest && e.target.closest(".hq-mc,.hq-panel,.hq-ev,.hq-sw,.how-grid>div,.hq-stat");
      if (!t) return;
      var r = t.getBoundingClientRect(), x = e.clientX - r.left, y = e.clientY - r.top;
      t.style.setProperty("--mx", x + "px"); t.style.setProperty("--my", y + "px");
      if (!reduce && t.classList.contains("hq-mc")) { t.style.setProperty("--ry", ((x / r.width - 0.5) * 9).toFixed(2) + "deg"); t.style.setProperty("--rx", (-(y / r.height - 0.5) * 9).toFixed(2) + "deg"); }
    }, { passive: true });
    document.addEventListener("pointerout", function (e) { var t = e.target.closest && e.target.closest(".hq-mc"); if (t && !t.contains(e.relatedTarget)) { t.style.setProperty("--rx", "0deg"); t.style.setProperty("--ry", "0deg"); } });
    document.body.append(h("div", { class: "hq-glow", "aria-hidden": "true" }));
    // эффекты включаются автоматически, когда страница дорисовывает содержимое
    var root = HQ.$("#root");
    if (root && window.MutationObserver) {
      var t1 = 0, t2 = 0;
      new MutationObserver(function () { if (!t1) t1 = requestAnimationFrame(function () { t1 = 0; fx(root, true); }); }).observe(root, { childList: true });
      new MutationObserver(function (muts) {
        if (muts.every(function (m) { return m.target.closest && m.target.closest("[data-count]"); })) return;  // смена цифр при подсчёте не перезапускает эффекты
        if (!t2) t2 = requestAnimationFrame(function () { t2 = 0; fx(root, false); });
      }).observe(root, { childList: true, subtree: true });
    }
  }

  /* ---------- оболочка страницы ---------- */
  function shell(ctx, active) {
    var me = ctx.me, links = [h("a", { href: "app.html", class: active === "app" ? "on" : "" }, "Штаб")];
    if (me && (me.role === "director" || me.role === "admin")) links.push(h("a", { href: "admin.html", class: active === "admin" ? "on" : "" }, "Управление"));
    if (me && me.role === "director") links.push(h("a", { href: "editor.html", class: active === "editor" ? "on" : "" }, "Редактор"));
    var top = h("header", { class: "hq-top" },
      h("a", { class: "hq-brand", href: "index.html" }, h("span", { class: "hq-logo" }, h("img", { src: "logo.png", alt: "" })), h("span", null, h("b", null, "EVU // ШТАБ"), h("small", null, "HEADQUARTERS"))),
      h("nav", { class: "hq-menu" }, links),
      me ? h("div", { class: "hq-user" }, avatar(me, ctx.avatars, 32), h("span", null, h("b", null, me.name), h("small", null, ROLE[me.role])), h("button", { class: "hq-link", type: "button", onclick: logout }, "Выйти")) : null);
    document.body.prepend(top);
    if (me) {
      var clock = h("span", { class: "clock" });
      document.body.append(h("footer", { class: "hq-status" }, h("span", { class: "dot" }), h("span", null, "ONLINE"), h("span", null, "EVU HQ"), h("span", null, ROLE[me.role].toUpperCase()), h("span", { class: "sec" }, "SECURE SESSION"), clock));
      var tick = function () { var d = new Date(); clock.textContent = pad2(d.getHours()) + ":" + pad2(d.getMinutes()) + ":" + pad2(d.getSeconds()); }; tick(); setInterval(tick, 1000);
    }
    initFx();
  }
  function gate(title, text, withLogin) {
    var root = $("#root"); root.replaceChildren(
      h("div", { class: "hq-gate" }, h("span", { class: "hq-logo big" }, h("img", { src: "logo.png", alt: "" })), h("h1", null, title), h("p", null, text),
        withLogin ? h("button", { class: "btn solid", type: "button", onclick: login }, "Войти через Discord") : h("a", { class: "btn", href: "index.html" }, "На главную")));
  }
  function claimForm(ctx, done) {
    var code = h("input", { class: "hq-in", placeholder: "EVU-XXXX-XXXX-XXXX", autocomplete: "off", maxLength: 24 });
    var name = h("input", { class: "hq-in", placeholder: "Имя или позывной", maxLength: 40 });
    var rbx = h("input", { class: "hq-in", placeholder: "Ник в Roblox", maxLength: 40 });
    var msg = h("p", { class: "hq-err", hidden: true });
    var btn = h("button", { class: "btn solid", type: "submit" }, "Вступить");
    var f = h("form", { class: "hq-form", onsubmit: function (e) {
      e.preventDefault(); msg.hidden = true; btn.disabled = true;
      rpc("hq_claim", { code: code.value, name: name.value, roblox: rbx.value }).then(function () { done(); }, function (x) { msg.textContent = x.message; msg.hidden = false; btn.disabled = false; });
    } }, h("label", null, h("span", { class: "hq-lbl" }, "Код доступа"), code), h("label", null, h("span", { class: "hq-lbl" }, "Имя или позывной"), name),
      h("label", null, h("span", { class: "hq-lbl" }, "Ник в Roblox"), rbx), msg, btn);
    $("#root").replaceChildren(h("div", { class: "hq-gate" }, h("span", { class: "hq-logo big" }, h("img", { src: "logo.png", alt: "" })), h("h1", null, "Код доступа"),
      h("p", null, "Ты вошёл через Discord, но личного дела ещё нет. Введи код, который выдал командир или директор. Если код уже задаёт имя или ник, поля игнорируются."), f));
  }

  /* ---------- запуск страницы ---------- */
  // need: "member" (любой с делом), "staff" (админ или директор), "director"
  async function boot(need, cb) {
    await fromHash(); splash();
    var root = $("#root");
    if (!sget()) return gate("Вход в штаб", "Для доступа нужен вход через Discord.", true);
    root.replaceChildren(skeleton());
    var ctx;
    try { ctx = await rpc("hq_init"); } catch (e) {
      if (e.code === "unauthorized") return gate("Вход в штаб", e.message, true);
      return gate("Ошибка", e.message, false);
    }
    ctx.byId = {}; ["ranks", "medals", "punish", "avatars"].forEach(function (k) { ctx[k + "ById"] = {}; ctx[k].forEach(function (x) { ctx[k + "ById"][x.id] = x; }); });
    if (!ctx.me) { shell(ctx, ""); return claimForm(ctx, function () { location.reload(); }); }
    shell(ctx, need === "member" ? "app" : (need === "director" ? "editor" : "admin"));
    var r = ctx.me.role;
    if (need === "director" && r !== "director") return gate("Нет доступа", "Эта страница только для директора.", false);
    if (need === "staff" && r !== "director" && r !== "admin") return gate("Нет доступа", "Эта страница для админов и директора.", false);
    cb(ctx);
  }
  // ctx.reload() обновляет справочники после правок
  async function reloadCtx(ctx) {
    var n = await rpc("hq_init");
    ["me", "settings", "ranks", "medals", "punish", "avatars"].forEach(function (k) { ctx[k] = n[k]; });
    ["ranks", "medals", "punish", "avatars"].forEach(function (k) { ctx[k + "ById"] = {}; ctx[k].forEach(function (x) { ctx[k + "ById"][x.id] = x; }); });
  }
  // единый обработчик ошибок и блокировка кнопки
  function act(fn, okMsg) {
    return function (ev) {
      var b = ev && ev.currentTarget; if (b) b.disabled = true;
      Promise.resolve().then(fn).then(function (r) { if (okMsg) toast(okMsg); return r; }, function (e) { if (e.code === "unauthorized") { toast(e.message, true); setTimeout(function () { location.reload(); }, 800); } else toast(e.message, true); }).then(function () { if (b) b.disabled = false; });
    };
  }
  function select(opts, val, attrs) { return dropdown(opts, val, attrs); }
  function rankOptions(ctx, unit, withNone) {
    var o = withNone ? [["", "Без звания"]] : [];
    ctx.ranks.filter(function (r) { return !unit || r.unit === unit || r.unit === ""; }).forEach(function (r) { o.push([r.id, (r.unit ? r.unit + ": " : "") + r.name]); });
    return o;
  }

  window.HQ = { confirm: confirmBox, rolePicker: rolePicker, colorPicker: colorPicker, dropdown: dropdown, fx: fx, stat: stat, skeleton: skeleton, scramble: scramble, countUp: countUp, initFx: initFx, splash: splash, ROLE_INFO: ROLE_INFO, $: $, $: $, h: h, svgEl: svgEl, toast: toast, rpc: rpc, pub: pub, login: login, logout: logout, boot: boot, act: act, select: select, rankOptions: rankOptions, reloadCtx: reloadCtx,
    avatar: avatar, avatarPicker: avatarPicker, medal: medal, genSVG: genSVG, fmt: fmt, safeUrl: safeUrl, safeImageUrl: safeImageUrl, safeColor: safeColor, initials: initials, ROLE: ROLE, ROLES: ROLES, STATUS: STATUS, UNITS: UNITS, GLYPHS: GLYPHS, GLYPH_RU: GLYPH_RU, VKIND: VKIND, API: API, sget: sget, fromHash: fromHash };
})();
