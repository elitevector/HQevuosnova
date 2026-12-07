// EVU HQ: общий код (вход через Discord, вызовы функций, аватарки, оформление страниц)
(function () {
  "use strict";
  var K = window.EVU_CONFIG || {}, API = String(K.SUPABASE_URL || "").replace(/\/$/, ""), SKEY = "evu_hq_session";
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
      else if (k === "list" || k === "for" || k === "viewBox") e.setAttribute(k, v);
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
    t.textContent = msg; t.className = "hq-toast" + (err ? " err" : ""); t.hidden = false;
    clearTimeout(tt); tt = setTimeout(function () { t.hidden = true; }, 4200);
  }

  /* ---------- сессия и вызовы ---------- */
  function sget() { try { return JSON.parse(localStorage.getItem(SKEY) || "null"); } catch (e) { return null; } }
  function sset(s) { if (s) localStorage.setItem(SKEY, JSON.stringify(s)); else localStorage.removeItem(SKEY); }
  function clearLegacyOAuthFragment() {
    if (!/access_token=|error_description=/.test(location.hash)) return;
    history.replaceState(null, "", location.pathname + location.search);
    toast("Способ входа обновлён. Повтори вход через Discord.", true);
  }
  function securityBeacon(payload) {
    try {
      if (!API || !navigator.sendBeacon) return;
      var body = new Blob([JSON.stringify(payload)], { type: "text/plain" });
      navigator.sendBeacon(API + "/functions/v1/security-monitor", body);
    } catch (e) {}
  }
  document.addEventListener("securitypolicyviolation", function (event) {
    var directive = String(event.effectiveDirective || "");
    if (!/^(script-src|object-src|base-uri|worker-src)/.test(directive)) return;
    securityBeacon({
      kind: "csp_violation",
      directive: directive.slice(0, 80),
      blocked_uri: String(event.blockedURI || "").slice(0, 240),
      document_uri: location.origin + location.pathname,
      source_file: String(event.sourceFile || "").slice(0, 240),
      line_number: String(event.lineNumber || "").slice(0, 12)
    });
  });
  function err(code, msg) { var e = new Error(msg); e.code = code; return e; }
  async function token() {
    var s = sget(); if (!s) return null;
    if (s.expires_at - Math.floor(Date.now() / 1000) > 60) return s.access_token;
    if (!s.refresh_token) { sset(null); return null; }
    try {
      var r = await fetch(API + "/auth/v1/token?grant_type=refresh_token", { method: "POST", headers: { apikey: K.SUPABASE_ANON_KEY, "Content-Type": "application/json" }, body: JSON.stringify({ refresh_token: s.refresh_token }) });
      var d = await r.json();
      if (!r.ok || !d.access_token) { sset(null); return null; }
      sset({ access_token: d.access_token, refresh_token: d.refresh_token, expires_at: Math.floor(Date.now() / 1000) + (d.expires_in || 3600) });
      return d.access_token;
    } catch (e) { return s.access_token; }
  }
  async function rpc(name, p) {
    var t = await token();
    if (!t) throw err("unauthorized", "Нужно войти через Discord.");
    var r = await fetch(API + "/rest/v1/rpc/" + name, { method: "POST", headers: { apikey: K.SUPABASE_ANON_KEY, Authorization: "Bearer " + t, "Content-Type": "application/json" }, body: JSON.stringify({ p: p || {} }) });
    var txt = await r.text(), d = null; try { d = JSON.parse(txt); } catch (e) {}
    if (r.status === 401) { sset(null); throw err("unauthorized", "Сессия закончилась. Войди снова."); }
    if (!r.ok) {
      if (d && ["22P02", "42601", "PGRST100", "PGRST102", "PGRST202"].includes(String(d.code))) {
        securityBeacon({ kind: "rpc_parse_error", rpc: String(name || "").slice(0, 80), code: String(d.code), status: String(r.status) });
      }
      throw err("server", (d && (d.message || d.hint)) || ("Ошибка сервера (" + r.status + ")"));
    }
    if (d && d.ok === false) throw err(d.error, d.message);
    return d;
  }
  async function pub(path) {
    var r = await fetch(API + "/rest/v1/" + path, { headers: { apikey: K.SUPABASE_ANON_KEY, Authorization: "Bearer " + K.SUPABASE_ANON_KEY } });
    if (!r.ok) throw new Error("HTTP " + r.status); return r.json();
  }
  function base64url(bytes) {
    var binary = "";
    for (var i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }
  async function completeOAuthCallback() {
    var params = new URLSearchParams(location.search);
    var code = params.get("code");
    var authError = params.get("error_description") || params.get("error");
    if (!code && !authError) return false;

    function cleanCallbackUrl() {
      params.delete("code");
      params.delete("error");
      params.delete("error_description");
      var query = params.toString();
      history.replaceState(null, "", location.pathname + (query ? "?" + query : "") + location.hash);
    }

    if (authError) {
      cleanCallbackUrl();
      sessionStorage.removeItem("evu_hq_pkce");
      toast("Вход не удался: " + authError, true);
      return false;
    }

    var saved = null;
    try { saved = JSON.parse(sessionStorage.getItem("evu_hq_pkce") || "null"); } catch (e) {}
    if (!saved || !saved.verifier || !saved.created_at || Date.now() - saved.created_at > 10 * 60 * 1000) {
      cleanCallbackUrl();
      sessionStorage.removeItem("evu_hq_pkce");
      toast("Не найдена временная сессия входа. Повтори вход через Discord.", true);
      return false;
    }

    try {
      var response = await fetch(API + "/auth/v1/token?grant_type=pkce", {
        method: "POST",
        headers: { apikey: K.SUPABASE_ANON_KEY, "Content-Type": "application/json" },
        body: JSON.stringify({ auth_code: code, code_verifier: saved.verifier })
      });
      var data = await response.json();
      if (!response.ok || !data.access_token || !data.refresh_token) {
        throw new Error((data && (data.msg || data.message || data.error_description)) || "Не удалось обменять код авторизации.");
      }
      sset({
        access_token: data.access_token,
        refresh_token: data.refresh_token,
        expires_at: Math.floor(Date.now() / 1000) + (data.expires_in || 3600)
      });
      sessionStorage.removeItem("evu_hq_pkce");
      cleanCallbackUrl();
      return true;
    } catch (e) {
      sessionStorage.removeItem("evu_hq_pkce");
      cleanCallbackUrl();
      toast("Не удалось завершить безопасный вход: " + (e.message || "ошибка сети"), true);
      return false;
    }
  }
  async function login() {
    if (!API) { toast("Впиши SUPABASE_URL и SUPABASE_ANON_KEY в config.js", true); return; }
    if (!window.crypto || !window.crypto.subtle || !window.crypto.getRandomValues) {
      toast("Браузер не поддерживает безопасный вход PKCE.", true); return;
    }
    try {
      var random = new Uint8Array(32);
      window.crypto.getRandomValues(random);
      var verifier = base64url(random);
      var digest = await window.crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
      var challenge = base64url(new Uint8Array(digest));
      sessionStorage.setItem("evu_hq_pkce", JSON.stringify({ verifier: verifier, created_at: Date.now() }));
      var redirect = location.origin + location.pathname;
      location.href = API + "/auth/v1/authorize?provider=discord&redirect_to=" + encodeURIComponent(redirect) +
        "&code_challenge=" + encodeURIComponent(challenge) + "&code_challenge_method=s256";
    } catch (e) {
      try { sessionStorage.removeItem("evu_hq_pkce"); } catch (ignore) {}
      toast("Не удалось подготовить безопасный вход.", true);
    }
  }
  async function logout() {
    // Revoke only this Supabase session's refresh token; do not sign out other devices.
    try {
      var access = await token();
      if (API && access) {
        await fetch(API + "/auth/v1/logout?scope=local", {
          method: "POST",
          headers: { apikey: K.SUPABASE_ANON_KEY, Authorization: "Bearer " + access },
          signal: AbortSignal.timeout(5000)
        });
      }
    } catch (e) {
      // Always clear the local session even when the network is unavailable.
    }
    sset(null);
    try { sessionStorage.removeItem("evu_hq_pkce"); } catch (e) {}
    location.href = "index.html";
  }
  function safeUrl(u) { try { var x = new URL(u, location.href); return x.protocol === "https:" ? x.href : ""; } catch (e) { return ""; } }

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
    return svgEl("svg", { viewBox: "0 0 100 100", "aria-hidden": "true" }, svgEl("rect", { width: 100, height: 100, fill: spec.bg || "#111" }), glyphNode(spec.glyph || "initials", spec.fg || "#f0f0f0", name));
  }
  function imgNode(src) { var i = h("img", { src: src, alt: "", loading: "lazy", referrerPolicy: "no-referrer" }); return i; }
  // p: профиль (avatar_kind, avatar_id, avatar_data, name); avs: список аватарок из справочника
  function avatar(p, avs, size) {
    var box = h("span", { class: "hq-av" }); box.style.setProperty("--s", (size || 48) + "px");
    var kind = p && p.avatar_kind, node = null;
    if ((kind === "upload" || kind === "url") && p.avatar_data) { var u = kind === "url" ? safeUrl(p.avatar_data) : (/^data:image\/(png|jpeg|webp);base64,/.test(p.avatar_data) ? p.avatar_data : ""); if (u) node = imgNode(u); }
    else if (kind === "preset") {
      var a = (avs || []).filter(function (x) { return x.id === p.avatar_id; })[0];
      if (a) node = a.kind === "image" && safeUrl(a.image_url) ? imgNode(safeUrl(a.image_url)) : genSVG(a, p.name);
    }
    box.append(node || genSVG({ bg: "#1a1a1a", fg: "#8e8e8e", glyph: "initials" }, p && p.name));
    return box;
  }
  function medal(m, size) {
    var box = h("span", { class: "hq-medal" }); box.style.setProperty("--s", (size || 56) + "px");
    var u = m && safeUrl(m.image_url);
    if (u) box.append(imgNode(u));
    else {
      var c = (m && m.color) || "#d9d9d9", pips = svgEl("g");
      for (var i = 0; i < ((m && m.tier) || 1); i++) pips.append(svgEl("circle", { cx: 50 + (i - (((m && m.tier) || 1) - 1) / 2) * 11, cy: 90, r: 3.2, fill: c }));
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
      if (!/^image\/(png|jpeg|webp|gif)$/.test(file.type)) return rej(new Error("Нужна картинка PNG, JPEG или WEBP."));
      var fr = new FileReader();
      fr.onerror = function () { rej(new Error("Не удалось прочитать файл.")); };
      fr.onload = function () {
        var img = new Image();
        img.onerror = function () { rej(new Error("Не удалось открыть картинку.")); };
        img.onload = function () {
          var s = 160, c = document.createElement("canvas"); c.width = c.height = s;
          var m = Math.min(img.width, img.height);
          c.getContext("2d").drawImage(img, (img.width - m) / 2, (img.height - m) / 2, m, m, 0, 0, s, s);
          var q = 0.85, d;
          do { d = c.toDataURL("image/jpeg", q); q -= 0.1; } while (d.length > 30000 && q > 0.15);
          if (d.length > 38000) rej(new Error("Картинка слишком сложная, возьми другую.")); else res(d);
        };
        img.src = fr.result;
      };
      fr.readAsDataURL(file);
    });
  }
  // prof: {name, avatar_kind, avatar_id, avatar_data}; opts: {upload, url}. Возвращает {el, get()}
  function avatarPicker(ctx, prof, opts) {
    opts = opts || {};
    var st = { avatar_kind: prof.avatar_kind || "none", avatar_id: prof.avatar_id || null, avatar_data: prof.avatar_data || "" };
    var prev = h("div", { class: "hq-prev" });
    function draw() { prev.replaceChildren(avatar({ name: prof.name, avatar_kind: st.avatar_kind, avatar_id: st.avatar_id, avatar_data: st.avatar_data }, ctx.avatars, 96)); }
    var grid = h("div", { class: "hq-picks" });
    ctx.avatars.forEach(function (a) {
      grid.append(h("button", { type: "button", class: "hq-pick", title: a.name, onclick: function () { st.avatar_kind = "preset"; st.avatar_id = a.id; st.avatar_data = ""; draw(); } },
        avatar({ name: prof.name, avatar_kind: "preset", avatar_id: a.id }, ctx.avatars, 52)));
    });
    var file = h("input", { type: "file", accept: "image/png,image/jpeg,image/webp", hidden: true, onchange: function () {
      var f = file.files[0]; if (!f) return;
      fileToAvatar(f).then(function (d) { st.avatar_kind = "upload"; st.avatar_id = null; st.avatar_data = d; draw(); }, function (e) { toast(e.message, true); });
      file.value = "";
    } });
    var url = h("input", { class: "hq-in", placeholder: "https://... ссылка на картинку", maxLength: 500 });
    var row = h("div", { class: "hq-row" });
    if (opts.upload) row.append(h("button", { type: "button", class: "btn sm dim", onclick: function () { file.click(); } }, "Загрузить файл"), file);
    if (opts.url) row.append(url, h("button", { type: "button", class: "btn sm dim", onclick: function () {
      var u = safeUrl(url.value.trim()); if (!u) return toast("Нужна ссылка, начинающаяся с https://", true);
      st.avatar_kind = "url"; st.avatar_id = null; st.avatar_data = u; draw();
    } }, "Использовать ссылку"));
    row.append(h("button", { type: "button", class: "btn sm dim", onclick: function () { st.avatar_kind = "none"; st.avatar_id = null; st.avatar_data = ""; draw(); } }, "Без аватарки"));
    draw();
    return { el: h("div", { class: "hq-picker" }, prev, h("div", null, h("span", { class: "hq-lbl" }, "Заготовки"), grid, h("span", { class: "hq-lbl" }, "Своя картинка"), row)), get: function () { return st; } };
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
    await completeOAuthCallback();
    clearLegacyOAuthFragment();
    var root = $("#root");
    if (!sget()) return gate("Вход в штаб", "Для доступа нужен вход через Discord.", true);
    root.replaceChildren(h("p", { class: "hq-load" }, "Загрузка..."));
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
  function select(opts, val, attrs) {
    var s = h("select", Object.assign({ class: "hq-in" }, attrs || {}));
    opts.forEach(function (o) { var op = h("option", { value: o[0] }, o[1]); if (String(o[0]) === String(val == null ? "" : val)) op.selected = true; s.append(op); });
    return s;
  }
  function rankOptions(ctx, unit, withNone) {
    var o = withNone ? [["", "Без звания"]] : [];
    ctx.ranks.filter(function (r) { return !unit || r.unit === unit || r.unit === ""; }).forEach(function (r) { o.push([r.id, (r.unit ? r.unit + ": " : "") + r.name]); });
    return o;
  }

  window.HQ = { $: $, $$: $$, h: h, svgEl: svgEl, toast: toast, rpc: rpc, pub: pub, login: login, logout: logout, boot: boot, act: act, select: select, rankOptions: rankOptions, reloadCtx: reloadCtx,
    avatar: avatar, avatarPicker: avatarPicker, medal: medal, genSVG: genSVG, fmt: fmt, safeUrl: safeUrl, initials: initials, ROLE: ROLE, ROLES: ROLES, STATUS: STATUS, UNITS: UNITS, GLYPHS: GLYPHS, GLYPH_RU: GLYPH_RU, VKIND: VKIND, API: API, sget: sget };
})();
