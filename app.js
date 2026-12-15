// Штаб: моё личное дело, состав, чужие дела, выдача медалей и наказаний, повышения
HQ.boot("member", function (ctx) {
  "use strict";
  var h = HQ.h, $ = HQ.$, root = HQ.$("#root"), me = ctx.me, act = HQ.act;
  var staff = me.role === "officer" || me.role === "commander" || me.role === "director";

  function tabs(active) {
    return h("div", { class: "hq-tabs" },
      h("button", { type: "button", class: active === "me" ? "on" : "", onclick: function () { location.hash = "me"; } }, "Моё дело"),
      h("button", { type: "button", class: active === "roster" ? "on" : "", onclick: function () { location.hash = "roster"; } }, "Состав"));
  }
  function rankChip(r) { return r ? h("span", { class: "hq-chip" }, h("i", { style: "--c:" + HQ.safeColor(r.color, "#ffffff") }), r.name) : null; }
  function roleChip(role) { return h("span", { class: "hq-chip role-" + role }, HQ.ROLE[role]); }

  /* ---------- состав ---------- */
  function roster() {
    root.replaceChildren(tabs("roster"), HQ.skeleton());
    HQ.rpc("hq_roster").then(function (r) {
      var items = r.items, list = h("div", { class: "hq-cards" });
      var q = h("input", { class: "hq-in", placeholder: "Поиск по имени или нику", oninput: draw });
      var unit = HQ.select([["", "Все подразделения"]].concat(HQ.UNITS.map(function (u) { return [u, u]; })), "", { onchange: draw });
      var role = HQ.select([["", "Все роли"]].concat(HQ.ROLES.filter(function (x) { return x !== "admin"; }).map(function (x) { return [x, HQ.ROLE[x]]; })), "", { onchange: draw });
      var st = HQ.select([["active", "На службе"], ["reserve", "В резерве"], ["discharged", "Уволены"], ["", "Все статусы"]], "active", { onchange: draw });
      function draw() {
        var s = q.value.trim().toLowerCase(); list.replaceChildren();
        var shown = items.filter(function (x) {
          return (!s || x.name.toLowerCase().indexOf(s) >= 0 || (x.roblox || "").toLowerCase().indexOf(s) >= 0) && (!unit.value || x.unit === unit.value) && (!role.value || x.role === role.value) && (!st.value || x.status === st.value);
        });
        shown.forEach(function (x) {
          var rk = ctx.ranksById[x.rank_id];
          list.append(h("button", { type: "button", class: "hq-mc", onclick: function () { location.hash = "p=" + x.id; } },
            HQ.avatar(x, ctx.avatars, 56),
            h("span", null, h("b", null, x.name), h("small", null, (x.roblox || "") + (x.unit ? " | " + x.unit : "")),
              h("span", { class: "hq-row" }, rankChip(rk), roleChip(x.role), x.medals ? h("span", { class: "hq-chip" }, x.medals + " мед.") : null, x.punish ? h("span", { class: "hq-chip bad" }, x.punish + " нак.") : null))));
        });
        if (!shown.length) list.append(h("p", { class: "hq-note" }, "Никого не найдено."));
      }
      var totals = items.reduce(function (s, x) { s.act += x.status === "active" ? 1 : 0; s.med += x.medals || 0; s.pun += x.punish || 0; return s; }, { act: 0, med: 0, pun: 0 });
      var stats = h("div", { class: "hq-stats" }, HQ.stat("В списке", items.length), HQ.stat("На службе", totals.act), HQ.stat("Медалей выдано", totals.med), staff ? HQ.stat("Действующих наказаний", totals.pun) : null);
      var truncNote = r.truncated ? h("p", { class: "hq-note" }, "Показаны первые 1000 личных дел. Остальные записи скрыты ограничением ответа; поиск работает только по показанным записям.") : null;
      root.replaceChildren(tabs("roster"), h("h1", { class: "hq-h" }, "Состав"), stats, truncNote, h("div", { class: "hq-filters" }, q, unit, role, st), list);
      HQ.scramble(HQ.$(".hq-h", root));
      draw();
    }, function (e) { root.replaceChildren(tabs("roster"), h("p", { class: "hq-err" }, e.message)); });
  }

  /* ---------- личное дело ---------- */
  function show(id) {
    root.replaceChildren(tabs(id === me.id ? "me" : ""), HQ.skeleton());
    HQ.rpc("hq_profile_get", { id: id }).then(function (r) { renderProfile(r); }, function (e) { root.replaceChildren(tabs(""), h("p", { class: "hq-err" }, e.message)); });
  }

  function renderProfile(r) {
    var p = r.profile, ev = r.events, can = r.can, tools = h("div"), self = can.self;
    var isAdminProfile = p.role === "admin";
    var head = h("div", { class: "hq-head" }, h("span", { class: "hq-ring" }, HQ.avatar(p, ctx.avatars, 132)),
      h("div", { class: "meta" }, h("h1", null, p.name),
        h("div", { class: "hq-row" }, roleChip(p.role), p.rank ? rankChip(p.rank) : null, p.unit ? h("span", { class: "hq-chip" }, p.unit) : null,
          h("span", { class: "hq-chip " + (p.status === "active" ? "good" : p.status === "reserve" ? "warn" : "bad") }, HQ.STATUS[p.status])),
        p.bio ? h("p", { class: "hq-bio" }, p.bio) : null,
        h("div", { class: "hq-row" },
          self ? h("button", { class: "btn sm", type: "button", onclick: function () { editSelf(p, tools); } }, "Аватар и описание") : null,
          can.issue ? h("button", { class: "btn sm", type: "button", onclick: function () { issueForm(p, "medal", tools); } }, "Выдать медаль") : null,
          can.issue ? h("button", { class: "btn sm", type: "button", onclick: function () { issueForm(p, "punishment", tools); } }, "Наказание") : null,
          can.promote ? h("button", { class: "btn sm", type: "button", onclick: function () { promoteForm(p, tools); } }, "Повысить или понизить") : null,
          can.issue ? h("button", { class: "btn sm dim", type: "button", onclick: function () { issueForm(p, "note", tools); } }, "Запись в дело") : null,
          can.issue ? h("button", { class: "btn sm dim", type: "button", onclick: function () { issueForm(p, "staff_note", tools); } }, "Закрытая заметка") : null,
          can.issue && !self && p.avatar_kind !== "none" ? h("button", { class: "btn sm dim", type: "button", onclick: act(function () {
            return HQ.confirm("Сбросить аватарку «" + p.name + "»? Человек сможет поставить новую.", { title: "Сброс аватарки", ok: "Сбросить", danger: true }).then(function (ok) {
              if (!ok) return;
              return HQ.rpc("hq_update_own", { id: p.id, avatar_kind: "none" }).then(function () { show(p.id); });
            });
          }, "Аватарка сброшена") }, "Сбросить аватар") : null)));
    var facts = h("div", { class: "hq-facts" },
      p.roblox ? h("div", null, h("small", null, "Roblox"), h("b", null, p.roblox)) : null,
      p.discord_name ? h("div", null, h("small", null, "Discord"), h("b", null, p.discord_name)) : null,
      h("div", null, h("small", null, "В штабе с"), h("b", null, HQ.fmt(p.joined_at))),
      isAdminProfile ? null : h("div", null, h("small", null, "Звание"), h("b", null, p.rank ? p.rank.name : "нет")));

    var days = Math.max(0, Math.floor((Date.now() - new Date(p.joined_at).getTime()) / 864e5));
    var medCount = ev.filter(function (e) { return e.kind === "medal" && !e.revoked; }).length, activePun = ev.filter(function (e) { return e.active; }).length;
    var tiles = h("div", { class: "hq-stats" }, HQ.stat("Дней в штабе", days), isAdminProfile ? null : HQ.stat("Медалей", medCount), isAdminProfile ? null : HQ.stat("Действующих наказаний", activePun), HQ.stat("Записей в истории", ev.length));
    var body = [tabs(self ? "me" : ""), head, facts, tiles, tools];
    if (p.staff_notes) body.push(h("div", { class: "hq-panel" }, h("span", { class: "hq-lbl" }, "Закрытые заметки командования"), h("p", { class: "hq-bio" }, p.staff_notes)));

    var meds = ev.filter(function (e) { return e.kind === "medal" && !e.revoked; });
    if (meds.length) {
      var mbox = h("div", { class: "hq-medals" });
      meds.forEach(function (e) { mbox.append(h("div", { class: "hq-md", title: (e.medal && e.medal.description) || e.title }, HQ.medal(e.medal || { name: e.title, glyph: "star", color: "#d9d9d9", tier: 1 }, 64), h("small", null, e.title))); });
      body.push(h("h2", { class: "hq-sec" }, "Медали (" + meds.length + ")"), mbox);
    }
    var pun = ev.filter(function (e) { return e.kind === "punishment"; });
    if (pun.length) body.push(h("h2", { class: "hq-sec" }, "Наказания"), h("div", null, pun.map(function (e) { return evNode(e, can); })));
    if (r.violations.length) {
      var vb = h("div");
      r.violations.forEach(function (v) {
        vb.append(h("div", { class: "hq-ev" }, h("span", { class: "k" }, "Нарушение"), h("div", null, h("b", null, (v.rule || "Нарушение правил игры") + " (тяжесть " + v.severity + ")"), v.description ? h("p", null, v.description) : null,
          h("small", null, HQ.fmt(v.created_at, true) + " | " + v.created_by_name + (v.evidence_url && HQ.safeUrl(v.evidence_url) ? " | " : ""), v.evidence_url && HQ.safeUrl(v.evidence_url) ? h("a", { href: HQ.safeUrl(v.evidence_url), target: "_blank", rel: "noopener noreferrer", class: "hq-note" }, "доказательство") : null)),
          h("span", { class: "hq-chip " + (v.status === "resolved" ? "good" : v.status === "appealed" ? "warn" : "bad") }, v.status === "resolved" ? "закрыто" : v.status === "appealed" ? "обжалуется" : "открыто")));
      });
      body.push(h("h2", { class: "hq-sec" }, "Нарушения правил игры"), vb);
    }
    var hist = ev.filter(function (e) { return e.kind !== "punishment"; });
    if (hist.length) body.push(h("h2", { class: "hq-sec" }, "История"), h("div", null, hist.map(function (e) { return evNode(e, can); })));
    root.replaceChildren.apply(root, body);
    HQ.scramble(HQ.$(".hq-head h1", root));
  }

  function evNode(e, can) {
    var right = null, chip = null;
    if (e.kind === "punishment") {
      chip = e.revoked ? h("span", { class: "hq-chip" }, "снято") : e.active ? h("span", { class: "hq-chip bad" }, e.expires_at ? "до " + HQ.fmt(e.expires_at) : "бессрочно") : h("span", { class: "hq-chip" }, "истекло");
    }
    if (can.issue && ["medal", "punishment", "note", "staff_note"].indexOf(e.kind) >= 0) {
      right = h("button", { class: "hq-link", type: "button", onclick: act(function () {
        var go = e.revoked ? Promise.resolve(true) : HQ.confirm("Отменить запись «" + e.title + "»? Её можно будет вернуть.", { title: "Отмена записи", ok: "Отменить запись", danger: true });
        return go.then(function (ok) {
          if (!ok) return;
          return HQ.rpc("hq_revoke", { event_id: e.id, revoke: !e.revoked }).then(function () { show(location.hash.indexOf("p=") === 1 ? location.hash.slice(3) : me.id); });
        });
      }) }, e.revoked ? "Вернуть" : "Отменить");
    }
    return h("div", { class: "hq-ev" + (e.revoked ? " revoked" : "") }, h("span", { class: "k" }, HQ.VKIND[e.kind] || e.kind),
      h("div", null, h("b", null, e.title), e.body ? h("p", null, e.body) : null,
        h("small", null, HQ.fmt(e.issued_at, true) + (e.issued_by_name ? " | " + e.issued_by_name : "") + (e.revoked ? " | отменено: " + (e.revoked_by || "") : ""))),
      h("div", { class: "hq-row" }, chip, right));
  }

  /* ---------- формы действий ---------- */
  function panel(tools, title, content) {
    tools.replaceChildren(h("div", { class: "hq-panel" }, h("h2", { class: "hq-sec", style: "margin-top:0" }, title), content));
    tools.scrollIntoView({ behavior: "smooth", block: "center" });
  }
  function issueForm(p, kind, tools) {
    var f = h("div", { class: "hq-form" }), ref = null, days = null, txt = h("textarea", { class: "hq-in", maxLength: 1000, placeholder: kind === "punishment" ? "Причина (обязательно)" : "Комментарий" });
    if (kind === "medal") ref = HQ.select(ctx.medals.map(function (m) { return [m.id, m.name]; }), "");
    if (kind === "punishment") {
      ref = HQ.select(ctx.punish.map(function (x) { return [x.id, x.name + (x.days ? " (" + x.days + " дн.)" : " (бессрочно)")]; }), "");
      days = h("input", { class: "hq-in", type: "number", min: 1, max: 3650, placeholder: "Свой срок в днях (необязательно)" });
    }
    if (ref) f.append(h("label", null, h("span", { class: "hq-lbl" }, kind === "medal" ? "Медаль" : "Вид наказания"), ref));
    if (days) f.append(h("label", null, h("span", { class: "hq-lbl" }, "Срок"), days));
    f.append(h("label", null, h("span", { class: "hq-lbl" }, kind === "staff_note" ? "Закрытая заметка (видна только командованию)" : kind === "note" ? "Запись (видна всем в истории)" : "Текст"), txt));
    f.append(h("div", { class: "hq-row" }, h("button", { class: "btn solid sm", type: "button", onclick: act(function () {
      return HQ.rpc("hq_issue", { profile_id: p.id, kind: kind, ref_id: ref ? ref.value : null, text: txt.value, days: days && days.value ? parseInt(days.value, 10) : null }).then(function () { show(p.id); });
    }, "Готово") }, "Сохранить"), h("button", { class: "btn sm dim", type: "button", onclick: function () { tools.replaceChildren(); } }, "Отмена")));
    panel(tools, { medal: "Выдать медаль", punishment: "Выдать наказание", note: "Запись в дело", staff_note: "Закрытая заметка" }[kind] + ": " + p.name, f);
  }
  function promoteForm(p, tools) {
    var unit = h("input", { class: "hq-in", value: p.unit || "", list: "hqUnits", maxLength: 40 }), dl = h("datalist", { id: "hqUnits" }, HQ.UNITS.map(function (u) { return h("option", { value: u }); }));
    var rank = HQ.select(HQ.rankOptions(ctx, unit.value, false), p.rank ? p.rank.id : "");
    unit.addEventListener("change", function () { rank.replaceWith(rank = HQ.select(HQ.rankOptions(ctx, unit.value, false), "")); });
    var txt = h("textarea", { class: "hq-in", maxLength: 1000, placeholder: "Основание (необязательно)" });
    var f = h("div", { class: "hq-form" }, dl, h("label", null, h("span", { class: "hq-lbl" }, "Подразделение"), unit), h("label", null, h("span", { class: "hq-lbl" }, "Новое звание"), rank), h("label", null, h("span", { class: "hq-lbl" }, "Основание"), txt),
      h("div", { class: "hq-row" }, h("button", { class: "btn solid sm", type: "button", onclick: act(function () {
        return HQ.rpc("hq_promote", { profile_id: p.id, rank_id: rank.value, unit: unit.value, text: txt.value }).then(function () { show(p.id); });
      }, "Звание изменено") }, "Применить"), h("button", { class: "btn sm dim", type: "button", onclick: function () { tools.replaceChildren(); } }, "Отмена")));
    panel(tools, "Звание: " + p.name, f);
  }
  function editSelf(p, tools) {
    var bio = h("textarea", { class: "hq-in", maxLength: 1000, value: p.bio || "", placeholder: "Коротко о себе" });
    var picker = HQ.avatarPicker(ctx, p, { upload: ctx.settings.allow_upload || me.role === "director", url: ctx.settings.allow_url || me.role === "director" });
    var f = h("div", { class: "hq-form" }, picker.el, h("label", null, h("span", { class: "hq-lbl" }, "О себе"), bio),
      h("div", { class: "hq-row" }, h("button", { class: "btn solid sm", type: "button", onclick: act(function () {
        return picker.ready().then(function (v) {
          return HQ.rpc("hq_update_own", { bio: bio.value, avatar_kind: v.avatar_kind, avatar_id: v.avatar_id, avatar_data: v.avatar_data, avatar_thumb: v.avatar_thumb });
        }).then(function () { return HQ.reloadCtx(ctx); }).then(function () { Object.assign(me, ctx.me); show(p.id); });
      }, "Сохранено") }, "Сохранить"), h("button", { class: "btn sm dim", type: "button", onclick: function () { tools.replaceChildren(); } }, "Отмена")));
    panel(tools, "Аватар и описание", f);
  }

  /* ---------- маршрут ---------- */
  function route() {
    var hs = location.hash.slice(1);
    if (hs === "roster") roster();
    else if (hs.indexOf("p=") === 0) show(hs.slice(2));
    else show(me.id);
  }
  window.addEventListener("hashchange", route);
  route();
});
