// Управление штабом: коды доступа, участники, нарушения игровых правил, журнал, настройки
HQ.boot("staff", function (ctx) {
  "use strict";
  var h = HQ.h, root = HQ.$("#root"), me = ctx.me, act = HQ.act, dir = me.role === "director";
  var TABS = dir ? [["codes", "Коды"], ["members", "Участники"], ["viol", "Нарушения"], ["log", "Журнал"], ["settings", "Настройки"]] : [["viol", "Нарушения"]];
  var body = h("div"), cur = "";
  function open(t) {
    cur = t;
    root.replaceChildren(h("h1", { class: "hq-h" }, dir ? "Управление штабом" : "Нарушения правил игры"),
      TABS.length > 1 ? h("div", { class: "hq-tabs" }, TABS.map(function (x) { return h("button", { type: "button", class: x[0] === t ? "on" : "", onclick: function () { open(x[0]); } }, x[1]); })) : null, body);
    body.replaceChildren();
    ({ codes: codes, members: members, viol: viol, log: log, settings: settings })[t]();
  }
  function lbl(t, el) { return h("label", null, h("span", { class: "hq-lbl" }, t), el); }
  function copy(text) { if (navigator.clipboard) navigator.clipboard.writeText(text).then(function () { HQ.toast("Скопировано"); }); }

  /* ---------- генератор кодов ---------- */
  function codes() {
    var count = h("input", { class: "hq-in", type: "number", min: 1, max: 20, value: 1 });
    var role = HQ.rolePicker("cadet");
    var unit = h("input", { class: "hq-in", list: "uDl", maxLength: 40, placeholder: "SGA, SOF, ETD, Eclipse или своё" }), dl = h("datalist", { id: "uDl" }, HQ.UNITS.map(function (u) { return h("option", { value: u }); }));
    var rank = HQ.select(HQ.rankOptions(ctx, "", true), "");
    unit.addEventListener("input", function () { rank.replaceWith(rank = HQ.select(HQ.rankOptions(ctx, unit.value.trim(), true), "")); });
    var newRank = h("input", { class: "hq-in", maxLength: 60, placeholder: "Например: Стажёр (создастся в выбранном подразделении)" });
    var nameHint = h("input", { class: "hq-in", maxLength: 40, placeholder: "Если знаешь, как зовут человека" });
    var lock = h("input", { type: "checkbox" }), robloxHint = h("input", { class: "hq-in", maxLength: 40, placeholder: "Закрепить ник Roblox (необязательно)" });
    var avWrap = h("span", { class: "hq-row" }), avSel = HQ.select([["", "Без аватарки"]].concat(ctx.avatars.map(function (a) { return [a.id, a.name]; })), "", { onchange: drawAv });
    function drawAv() { avWrap.replaceChildren(HQ.avatar({ name: nameHint.value || "Имя", avatar_kind: avSel.value ? "preset" : "none", avatar_id: avSel.value }, ctx.avatars, 44)); }
    nameHint.addEventListener("input", drawAv); drawAv();
    var medBox = h("div", { class: "hq-row" });
    ctx.medals.forEach(function (m) { medBox.append(h("label", { class: "hq-chk" }, h("input", { type: "checkbox", value: m.id }), HQ.medal(m, 28), m.name)); });
    var pun = HQ.select([["", "Без наказания"]].concat(ctx.punish.map(function (x) { return [x.id, x.name]; })), ""), punTxt = h("input", { class: "hq-in", maxLength: 300, placeholder: "Причина наказания" });
    var note = h("textarea", { class: "hq-in", maxLength: 1000, placeholder: "Запись, которая попадёт в историю дела при вступлении" });
    var label = h("input", { class: "hq-in", maxLength: 80, placeholder: "Для кого этот код (видишь только ты)" });
    var exp = h("input", { class: "hq-in", type: "number", min: 1, max: 365, placeholder: "Без срока" }), mx = h("input", { class: "hq-in", type: "number", min: 1, max: 1000, value: 1 });
    var out = h("div"), listBox = h("div");
    var f = h("div", { class: "hq-panel hq-form" }, dl,
      h("div", null, h("span", { class: "hq-lbl" }, "Роль"), role),
      h("div", { class: "hq-grid2" }, lbl("Подразделение", unit), lbl("Количество кодов", count)),
      h("div", { class: "hq-grid2" }, lbl("Стартовое звание", rank), lbl("Или новое звание", newRank)),
      h("div", { class: "hq-grid2" }, lbl("Имя или позывной", nameHint), lbl("Ник Roblox", robloxHint)),
      h("label", { class: "hq-chk" }, lock, "Закрепить имя и ник (человек не сможет их изменить при вступлении)"),
      h("div", { class: "hq-grid2" }, lbl("Аватарка", h("div", { class: "hq-row" }, avWrap, avSel)), lbl("Пометка для себя", label)),
      lbl("Медали при вступлении", medBox),
      h("div", { class: "hq-grid2" }, lbl("Наказание при вступлении", pun), lbl("Причина", punTxt)),
      lbl("Запись в дело", note),
      h("div", { class: "hq-grid2" }, lbl("Срок действия кода, дней", exp), lbl("Сколько человек могут использовать", mx)),
      h("p", { class: "hq-note" }, "Для роли «Админ» звание, медали и наказание не применяются: админ не состоит в фракции. Коды офицера, командира, директора и админа одноразовые."),
      h("div", { class: "hq-row" }, h("button", { class: "btn solid", type: "button", onclick: act(function () {
        var meds = HQ.$$("input[type=checkbox]", medBox).filter(function (c) { return c.checked; }).map(function (c) { return c.value; });
        return HQ.rpc("hq_code_create", { count: parseInt(count.value, 10) || 1, role: role.value, unit: unit.value, rank_id: rank.value || null, new_rank_name: newRank.value, name_hint: nameHint.value,
          lock_name: lock.checked, roblox_hint: robloxHint.value, avatar_id: avSel.value || null, medal_ids: meds, punish_id: pun.value || null, punish_text: punTxt.value, start_note: note.value,
          label: label.value, expires_days: exp.value || null, max_uses: parseInt(mx.value, 10) || 1 }).then(function (r) {
          out.replaceChildren(h("div", { class: "hq-panel" }, h("span", { class: "hq-lbl" }, "Готово. Скопируй и отправь человеку"),
            h("div", { class: "hq-codebox" }, r.codes.map(function (c) { return h("button", { type: "button", class: "hq-code", style: "cursor:pointer;color:#fff", onclick: function () { copy(c); }, title: "Нажми, чтобы скопировать" }, c); })),
            h("button", { class: "btn sm", type: "button", onclick: function () { copy(r.codes.join("\n")); } }, "Скопировать все")));
          return HQ.reloadCtx(ctx).then(function () { rank.replaceWith(rank = HQ.select(HQ.rankOptions(ctx, unit.value.trim(), true), "")); newRank.value = ""; }).then(loadList);
        });
      }) }, "Сгенерировать")));
    function loadList() {
      return HQ.rpc("hq_code_list").then(function (r) {
        var now = Date.now(), tb = h("tbody");
        r.items.forEach(function (c) {
          var st = c.revoked ? ["отозван", "bad"] : c.uses >= c.max_uses ? ["использован", ""] : (c.expires_at && new Date(c.expires_at) <= now) ? ["истёк", "warn"] : ["активен " + c.uses + "/" + c.max_uses, "good"];
          var rk = ctx.ranksById[c.rank_id];
          tb.append(h("tr", null, h("td", null, h("span", { class: "hq-note" }, "секрет не раскрывается")), h("td", null, c.label || c.name_hint || "-"), h("td", null, HQ.ROLE[c.role] + (c.unit ? " | " + c.unit : "") + (rk ? " | " + rk.name : "")),
            h("td", null, h("span", { class: "hq-chip " + st[1] }, st[0])), h("td", null, HQ.fmt(c.created_at)),
            h("td", null, h("div", { class: "hq-row" }, h("button", { class: "hq-link", type: "button", onclick: act(function () { return HQ.rpc("hq_code_revoke", { id: c.id, revoke: !c.revoked }).then(loadList); }) }, c.revoked ? "Вернуть" : "Отозвать"),
              h("button", { class: "hq-link", type: "button", onclick: act(function () { return HQ.confirm("Удалить этот код насовсем? Его нельзя будет вернуть.", { title: "Удаление кода", ok: "Удалить", danger: true }).then(function (ok) { if (!ok) return; return HQ.rpc("hq_code_revoke", { id: c.id, delete: true }).then(loadList); }); }) }, "Удалить")))));
        });
        listBox.replaceChildren(h("h2", { class: "hq-sec" }, "Выданные коды"), h("div", { class: "hq-scroll" }, h("table", { class: "hq-table" },
          h("thead", null, h("tr", null, ["Код", "Для кого", "Роль, звание", "Статус", "Создан", ""].map(function (x) { return h("th", null, x); }))), tb)));
      });
    }
    body.replaceChildren(f, out, listBox); loadList();
  }

  /* ---------- участники ---------- */
  function members() {
    HQ.rpc("hq_roster", { all: true }).then(function (r) {
      var q = h("input", { class: "hq-in", placeholder: "Поиск по имени или нику", oninput: draw }), tb = h("tbody");
      function draw() {
        var s = q.value.trim().toLowerCase(); tb.replaceChildren();
        r.items.filter(function (x) { return !s || x.name.toLowerCase().indexOf(s) >= 0 || (x.roblox || "").toLowerCase().indexOf(s) >= 0; }).forEach(function (x) {
          var rk = ctx.ranksById[x.rank_id];
          var rs = HQ.select(HQ.ROLES.map(function (k) { return [k, HQ.ROLE[k]]; }), x.role, { onchange: function () {
            var nr = rs.value;
            HQ.confirm("Сменить роль у «" + x.name + "» на «" + HQ.ROLE[nr] + "»? Права изменятся сразу.", { title: "Смена роли", ok: "Сменить" }).then(function (ok) {
              if (!ok) { rs.value = x.role; return; }
              HQ.rpc("hq_profile_update", { id: x.id, patch: { role: nr } }).then(function () { x.role = nr; HQ.toast("Роль изменена"); }, function (e) { HQ.toast(e.message, true); rs.value = x.role; });
            });
          } });
          tb.append(h("tr", null, h("td", null, HQ.avatar(x, ctx.avatars, 36)), h("td", null, h("b", null, x.name), h("small", { class: "hq-note" }, " " + (x.roblox || ""))), h("td", null, rs), h("td", null, (x.unit || "-") + (rk ? " | " + rk.name : "")),
            h("td", null, HQ.STATUS[x.status]), h("td", null, h("div", { class: "hq-row" }, h("a", { class: "hq-link", href: "app.html#p=" + x.id }, "Дело"), h("a", { class: "hq-link", href: "editor.html#p=" + x.id }, "Править"),
              h("button", { class: "hq-link", type: "button", onclick: act(function () { return HQ.confirm("Удалить личное дело «" + x.name + "» насовсем? Все медали, наказания и история будут потеряны, вернуть их нельзя.", { title: "Удаление дела", ok: "Удалить насовсем", danger: true }).then(function (ok) { if (!ok) return; return HQ.rpc("hq_profile_delete", { id: x.id }).then(function () { r.items = r.items.filter(function (z) { return z.id !== x.id; }); draw(); }); }); }) }, "Удалить")))));
        });
      }
      body.replaceChildren(r.truncated ? h("p", { class: "hq-note" }, "В выборке первые 1000 личных дел. Остальные записи не показаны.") : null,
        h("div", { class: "hq-filters" }, q), h("div", { class: "hq-scroll" }, h("table", { class: "hq-table" }, h("thead", null, h("tr", null, ["", "Имя", "Роль", "Подразделение, звание", "Статус", ""].map(function (x) { return h("th", null, x); }))), tb)));
      draw();
    }, function (e) { body.replaceChildren(h("p", { class: "hq-err" }, e.message)); });
  }

  /* ---------- нарушения игровых правил ---------- */
  function viol() {
    var members = [];
    HQ.rpc("hq_roster").then(function (r) { members = r.items; dlN.replaceChildren.apply(dlN, members.map(function (m) { return h("option", { value: m.roblox }); })); }, function () {});
    var dlN = h("datalist", { id: "nickDl" }), editId = null;
    var rb = h("input", { class: "hq-in", list: "nickDl", maxLength: 40, placeholder: "Ник нарушителя в Roblox" }), rule = h("input", { class: "hq-in", maxLength: 200, placeholder: "Какое правило нарушено" });
    var desc = h("textarea", { class: "hq-in", maxLength: 3000, placeholder: "Что произошло" });
    var sev = HQ.select([1, 2, 3, 4, 5].map(function (n) { return [n, n + (n === 1 ? " (лёгкое)" : n === 5 ? " (тяжёлое)" : "")]; }), 1), st = HQ.select([["open", "Открыто"], ["resolved", "Закрыто"], ["appealed", "Обжалуется"]], "open");
    var ev = h("input", { class: "hq-in", maxLength: 500, placeholder: "https://... скриншот или видео" });
    var title = h("h2", { class: "hq-sec", style: "margin-top:0" }, "Новое нарушение"), listBox = h("div");
    var searchTimer = 0, loadSequence = 0;
    var fq = h("input", { class: "hq-in", placeholder: "Поиск по нику или правилу", oninput: scheduleLoad }), fs = HQ.select([["", "Все статусы"], ["open", "Открытые"], ["appealed", "Обжалуются"], ["resolved", "Закрытые"]], "", { onchange: function () { load(); } });
    function reset() { editId = null; rb.value = rule.value = desc.value = ev.value = ""; sev.value = 1; st.value = "open"; title.textContent = "Новое нарушение"; }
    var f = h("div", { class: "hq-panel hq-form" }, dlN, title, h("div", { class: "hq-grid2" }, lbl("Ник Roblox", rb), lbl("Правило", rule)), lbl("Описание", desc),
      h("div", { class: "hq-grid3" }, lbl("Тяжесть", sev), lbl("Статус", st), lbl("Доказательство", ev)),
      h("div", { class: "hq-row" }, h("button", { class: "btn solid sm", type: "button", onclick: act(function () {
        var m = members.filter(function (x) { return x.roblox && x.roblox.toLowerCase() === rb.value.trim().toLowerCase(); })[0];
        return HQ.rpc("hq_viol_save", { id: editId, roblox: rb.value, profile_id: m ? m.id : null, rule: rule.value, description: desc.value, severity: parseInt(sev.value, 10), status: st.value, evidence_url: ev.value }).then(function () { reset(); return load(); });
      }, "Сохранено") }, "Сохранить"), h("button", { class: "btn sm dim", type: "button", onclick: reset }, "Очистить")));
    function scheduleLoad() {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(load, 300);
    }
    function load() {
      var seq = ++loadSequence;
      return HQ.rpc("hq_viol_list", { q: fq.value, status: fs.value }).then(function (r) {
        if (seq !== loadSequence) return;
        var box = h("div");
        r.items.forEach(function (v) {
          box.append(h("div", { class: "hq-sw" }, h("div", { class: "grow" }, h("b", null, v.roblox + ": " + (v.rule || "нарушение")), h("small", null, (v.description || "").slice(0, 160)), h("small", null, HQ.fmt(v.created_at, true) + " | " + v.created_by_name)),
            h("span", { class: "hq-chip " + (v.severity >= 4 ? "bad" : v.severity >= 2 ? "warn" : "") }, "тяжесть " + v.severity),
            h("span", { class: "hq-chip " + (v.status === "resolved" ? "good" : v.status === "appealed" ? "warn" : "bad") }, v.status === "resolved" ? "закрыто" : v.status === "appealed" ? "обжалуется" : "открыто"),
            h("button", { class: "hq-link", type: "button", onclick: function () { editId = v.id; rb.value = v.roblox; rule.value = v.rule; desc.value = v.description; sev.value = v.severity; st.value = v.status; ev.value = v.evidence_url; title.textContent = "Правка нарушения"; f.scrollIntoView({ behavior: "smooth" }); } }, "Править"),
            h("button", { class: "hq-link", type: "button", onclick: act(function () { return HQ.confirm("Удалить запись о нарушении игрока " + v.roblox + "?", { title: "Удаление записи", ok: "Удалить", danger: true }).then(function (ok) { if (!ok) return; return HQ.rpc("hq_viol_delete", { id: v.id }).then(load); }); }) }, "Удалить")));
        });
        if (!r.items.length) box.append(h("p", { class: "hq-note" }, "Записей нет."));
        listBox.replaceChildren(h("h2", { class: "hq-sec" }, "Журнал нарушений"), h("div", { class: "hq-filters" }, fq, fs), box);
      }, function (e) { if (seq === loadSequence) listBox.replaceChildren(h("p", { class: "hq-err" }, e.message)); });
    }
    body.replaceChildren(f, listBox); load();
  }

  /* ---------- журнал и настройки ---------- */
  function log() {
    HQ.rpc("hq_log_list", { limit: 300 }).then(function (r) {
      var tb = h("tbody"); r.items.forEach(function (l) { tb.append(h("tr", null, h("td", null, HQ.fmt(l.at, true)), h("td", null, l.actor), h("td", null, h("span", { class: "hq-code" }, l.action)), h("td", null, l.target))); });
      body.replaceChildren(h("div", { class: "hq-scroll" }, h("table", { class: "hq-table" }, h("thead", null, h("tr", null, ["Когда", "Кто", "Действие", "Над кем"].map(function (x) { return h("th", null, x); }))), tb)));
    }, function (e) { body.replaceChildren(h("p", { class: "hq-err" }, e.message)); });
  }
  function settings() {
    var s = ctx.settings;
    var a = h("input", { type: "checkbox", checked: !!s.allow_upload }), b = h("input", { type: "checkbox", checked: !!s.allow_url }), c = h("input", { type: "checkbox", checked: !!s.roster_for_members });
    body.replaceChildren(h("div", { class: "hq-panel hq-form" },
      h("label", { class: "hq-chk" }, a, "Участники могут загружать свою аватарку файлом"), h("label", { class: "hq-chk" }, b, "Участники могут ставить аватарку по ссылке"),
      h("label", { class: "hq-chk" }, c, "Кадеты и солдаты видят состав (офицеры и выше видят всегда)"),
      h("p", { class: "hq-note" }, "Если загрузка отключена, участники выбирают из готовых аватарок, которые ты создаёшь в редакторе. Чужие аватарки офицеры могут сбросить."),
      h("div", null, h("button", { class: "btn solid sm", type: "button", onclick: act(function () { return HQ.rpc("hq_settings_set", { allow_upload: a.checked, allow_url: b.checked, roster_for_members: c.checked }).then(function () { return HQ.reloadCtx(ctx); }); }, "Настройки сохранены") }, "Сохранить"))));
  }
  open(TABS[0][0]);
});
