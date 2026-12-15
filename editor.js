// Редактор штаба (директор): звания, медали, наказания, аватарки, личные дела целиком, тексты главной
HQ.boot("director", function (ctx) {
  "use strict";
  var h = HQ.h, root = HQ.$("#root"), act = HQ.act;
  var TABS = [["ranks", "Звания"], ["medals", "Медали"], ["punish", "Наказания"], ["avatars", "Аватарки"], ["profiles", "Личные дела"], ["texts", "Тексты"]];
  var body = h("div");
  function open(t) {
    root.replaceChildren(h("h1", { class: "hq-h" }, "Редактор штаба"), h("div", { class: "hq-tabs" }, TABS.map(function (x) { return h("button", { type: "button", class: x[0] === t ? "on" : "", onclick: function () { location.hash = t === x[0] ? location.hash : x[0]; open(x[0]); } }, x[1]); })), body);
    body.replaceChildren();
    if (t === "profiles") profiles(); else if (t === "texts") texts(); else catalog(t);
  }
  function lbl(t, el) { return h("label", null, h("span", { class: "hq-lbl" }, t), el); }
  function hexColor(value, fallback) { return typeof value === "string" && /^#[0-9a-f]{6}$/i.test(value) ? value.toLowerCase() : (fallback || "#ffffff"); }

  /* ---------- справочники ---------- */
  var glyphOpts = HQ.GLYPHS.map(function (g) { return [g, HQ.GLYPH_RU[g]]; });
  var CATS = {
    ranks: { name: "звание", fields: [["unit", "Подразделение (пусто = для всех)", "text", { list: "uDl" }], ["name", "Название", "text"], ["short", "Сокращение", "text"], ["sort", "Порядок (больше значит выше)", "number"], ["color", "Цвет", "color"]], def: { unit: "", name: "", short: "", sort: 1, color: "#ffffff" },
      preview: function (r) { return h("span", { class: "hq-chip" }, h("i", { style: "--c:" + hexColor(r.color, "#ffffff") }), r.name || "Звание"); }, sub: function (r) { return (r.unit || "для всех") + " | порядок " + r.sort; } },
    medals: { name: "медаль", fields: [["name", "Название", "text"], ["description", "Описание", "area"], ["glyph", "Значок", "select", glyphOpts], ["color", "Цвет", "color"], ["image_url", "Своя картинка (https://, вместо значка)", "text"], ["tier", "Ранг (1 до 5)", "number"], ["sort", "Порядок", "number"]], def: { name: "", description: "", glyph: "star", color: "#d9d9d9", image_url: "", tier: 1, sort: 1 },
      preview: function (r) { return HQ.medal(r, 64); }, sub: function (r) { return r.description || ""; } },
    punish: { name: "вид наказания", fields: [["name", "Название", "text"], ["description", "Описание", "area"], ["severity", "Тяжесть (1 до 5)", "number"], ["days", "Срок в днях (пусто = бессрочно)", "number"], ["color", "Цвет", "color"], ["sort", "Порядок", "number"]], def: { name: "", description: "", severity: 1, days: "", color: "#ff8a8a", sort: 1 },
      preview: function (r) { return h("span", { class: "hq-chip", style: "border-color:" + hexColor(r.color, "#ff8a8a") + ";color:" + hexColor(r.color, "#ff8a8a") }, r.name || "Наказание"); }, sub: function (r) { return "тяжесть " + r.severity + (r.days ? " | " + r.days + " дн." : " | бессрочно"); } },
    avatars: { name: "аватарку", fields: [["name", "Название", "text"], ["kind", "Вид", "select", [["generated", "Нарисованная (цвета и значок)"], ["image", "Картинка по ссылке"]]], ["bg", "Цвет фона", "color"], ["fg", "Цвет значка", "color"], ["glyph", "Значок", "select", glyphOpts], ["image_url", "Ссылка на картинку (для вида «Картинка»)", "text"], ["sort", "Порядок", "number"]], def: { name: "", kind: "generated", bg: "#111111", fg: "#f0f0f0", glyph: "logo", image_url: "", sort: 1 },
      preview: function (r) { return HQ.avatar({ name: r.name || "Имя", avatar_kind: "preset", avatar_id: "tmp" }, [Object.assign({ id: "tmp" }, r)], 80); }, sub: function (r) { return r.kind === "image" ? "картинка" : HQ.GLYPH_RU[r.glyph]; } }
  };
  function catalog(key) {
    var C = CATS[key], items = ctx[key], editing = null, form = h("div", { class: "hq-panel" }), listBox = h("div");
    function render(row) {
      editing = row;
      var cur = Object.assign({}, row), inputs = {}, prevBox = h("div", { class: "hq-row" });
      function read() {
        var o = { id: cur.id };
        C.fields.forEach(function (f) { var v = inputs[f[0]].value; o[f[0]] = f[2] === "number" ? (v === "" ? "" : Number(v)) : v; });
        return o;
      }
      function drawPrev() { prevBox.replaceChildren(C.preview(read())); }
      var grid = h("div", { class: "hq-grid2" });
      C.fields.forEach(function (f) {
        var el, k = f[0], t = f[2];
        if (t === "select") el = HQ.select(f[3], cur[k]);
        else if (t === "area") el = h("textarea", { class: "hq-in", maxLength: 500, value: cur[k] == null ? "" : cur[k] });
        else if (t === "color") el = HQ.colorPicker(cur[k] || "#ffffff");
        else el = h("input", Object.assign({ class: "hq-in", type: t === "number" ? "number" : "text", value: cur[k] == null ? "" : cur[k], maxLength: 500 }, f[3] || {}));
        el.addEventListener("input", drawPrev); el.addEventListener("change", drawPrev);
        inputs[k] = el; grid.append(lbl(f[1], el));
      });
      form.replaceChildren(h("h2", { class: "hq-sec", style: "margin-top:0" }, (cur.id ? "Правка: " : "Новая ") + C.name), key === "ranks" ? h("datalist", { id: "uDl" }, HQ.UNITS.map(function (u) { return h("option", { value: u }); })) : null,
        h("div", { class: "hq-row", style: "margin-bottom:14px" }, h("span", { class: "hq-lbl", style: "margin:0" }, "Предпросмотр"), prevBox), grid,
        h("div", { class: "hq-row", style: "margin-top:16px" },
          h("button", { class: "btn solid sm", type: "button", onclick: act(function () {
            var row = read();
            if ((key === "avatars" || key === "medals") && row.image_url && !HQ.safeImageUrl(row.image_url)) {
              HQ.toast("Картинка должна находиться на домене сайта штаба.", true); return;
            }
            return HQ.rpc("hq_catalog_save", { table: key, row: row }).then(function () { return HQ.reloadCtx(ctx); }).then(function () { items = ctx[key]; render(Object.assign({}, C.def)); drawList(); });
          }, "Сохранено") }, "Сохранить"),
          cur.id ? h("button", { class: "btn sm dim", type: "button", onclick: function () { render(Object.assign({}, C.def)); } }, "Новая запись") : null,
          cur.id ? h("button", { class: "btn sm danger", type: "button", onclick: act(function () {
            return HQ.confirm("Удалить «" + cur.name + "»? В уже выданных записях останется название.", { title: "Удаление из справочника", ok: "Удалить", danger: true }).then(function (ok) {
              if (!ok) return;
              return HQ.rpc("hq_catalog_delete", { table: key, id: cur.id }).then(function () { return HQ.reloadCtx(ctx); }).then(function () { items = ctx[key]; render(Object.assign({}, C.def)); drawList(); });
            });
          }, "Удалено") }, "Удалить") : null));
      drawPrev();
    }
    function drawList() {
      listBox.replaceChildren();
      items.slice().sort(function (a, b) { return key === "ranks" ? ((a.unit || "").localeCompare(b.unit || "") || b.sort - a.sort) : 0; }).forEach(function (r) {
        listBox.append(h("div", { class: "hq-sw" }, C.preview(r), h("div", { class: "grow" }, h("b", null, r.name), h("small", null, C.sub(r))), h("button", { class: "hq-link", type: "button", onclick: function () { render(Object.assign({}, r)); form.scrollIntoView({ behavior: "smooth" }); } }, "Править")));
      });
      if (!items.length) listBox.append(h("p", { class: "hq-note" }, "Пока пусто."));
    }
    body.replaceChildren(form, h("h2", { class: "hq-sec" }, "Все записи"), listBox);
    render(Object.assign({}, C.def)); drawList();
  }

  /* ---------- личные дела: правка вплоть до имени и истории ---------- */
  function profiles() {
    var pick = h("div"), edit = h("div");
    body.replaceChildren(pick, edit);
    HQ.rpc("hq_roster", { all: true }).then(function (r) {
      var q = h("input", { class: "hq-in", placeholder: "Найти по имени или нику", oninput: draw }), list = h("div", { class: "hq-cards" });
      function draw() {
        var s = q.value.trim().toLowerCase(); list.replaceChildren();
        r.items.filter(function (x) { return !s || x.name.toLowerCase().indexOf(s) >= 0 || (x.roblox || "").toLowerCase().indexOf(s) >= 0; }).slice(0, 60).forEach(function (x) {
          list.append(h("button", { type: "button", class: "hq-mc", onclick: function () { load(x.id); } }, HQ.avatar(x, ctx.avatars, 44), h("span", null, h("b", null, x.name), h("small", null, HQ.ROLE[x.role] + (x.roblox ? " | " + x.roblox : "")))));
        });
      }
      pick.replaceChildren(r.truncated ? h("p", { class: "hq-note" }, "В выборке первые 1000 личных дел. Остальные записи не загружены и не доступны через этот список.") : null,
        h("div", { class: "hq-filters" }, q), list); draw();
      var m = location.hash.match(/p=([0-9a-f-]{36})/i); if (m) load(m[1]);
    }, function (e) { pick.replaceChildren(h("p", { class: "hq-err" }, e.message)); });

    function load(id) {
      edit.replaceChildren(HQ.skeleton());
      HQ.rpc("hq_profile_get", { id: id }).then(function (r) { form(r); edit.scrollIntoView({ behavior: "smooth" }); }, function (e) { edit.replaceChildren(h("p", { class: "hq-err" }, e.message)); });
    }
    function form(r) {
      var p = r.profile, f = {};
      f.name = h("input", { class: "hq-in", value: p.name, maxLength: 40 }); f.roblox = h("input", { class: "hq-in", value: p.roblox || "", maxLength: 40 });
      f.discord_name = h("input", { class: "hq-in", value: p.discord_name || "", maxLength: 80 });
      f.role = HQ.rolePicker(p.role);
      f.unit = h("input", { class: "hq-in", value: p.unit || "", list: "uDl2", maxLength: 40 });
      f.rank_id = HQ.select(HQ.rankOptions(ctx, "", true), p.rank ? p.rank.id : "");
      f.unit.addEventListener("input", function () { var cur = f.rank_id.value; f.rank_id.replaceWith(f.rank_id = HQ.select(HQ.rankOptions(ctx, f.unit.value.trim(), true), cur)); });
      f.status = HQ.select(Object.keys(HQ.STATUS).map(function (x) { return [x, HQ.STATUS[x]]; }), p.status);
      f.joined_at = h("input", { class: "hq-in", type: "date", value: p.joined_at ? p.joined_at.slice(0, 10) : "" });
      f.bio = h("textarea", { class: "hq-in", maxLength: 1000, value: p.bio || "" }); f.staff_notes = h("textarea", { class: "hq-in", maxLength: 3000, value: p.staff_notes || "" });
      var picker = HQ.avatarPicker(ctx, p, { upload: true, url: true });
      var evBox = h("div");
      function drawEvents(list) {
        evBox.replaceChildren();
        list.forEach(function (e) { evBox.append(evEditor(p.id, e, function () { reload(); })); });
        evBox.append(h("button", { class: "btn sm dim", type: "button", onclick: function () { evBox.append(evEditor(p.id, { kind: "note", title: "", body: "" }, function () { reload(); })); } }, "Добавить запись"));
      }
      function reload() { HQ.rpc("hq_profile_get", { id: p.id }).then(function (n) { drawEvents(n.events); }); }
      edit.replaceChildren(h("h2", { class: "hq-sec" }, "Дело: " + p.name),
        h("div", { class: "hq-panel hq-form" }, h("datalist", { id: "uDl2" }, HQ.UNITS.map(function (u) { return h("option", { value: u }); })),
          h("div", { class: "hq-grid3" }, lbl("Имя", f.name), lbl("Ник Roblox", f.roblox), lbl("Discord (подпись)", f.discord_name)),
          h("div", null, h("span", { class: "hq-lbl" }, "Роль"), f.role),
          h("div", { class: "hq-grid2" }, lbl("Подразделение", f.unit), lbl("Звание", f.rank_id)),
          h("div", { class: "hq-grid2" }, lbl("Статус", f.status), lbl("В штабе с", f.joined_at)),
          lbl("Аватарка", picker.el), lbl("О себе", f.bio), lbl("Закрытые заметки командования", f.staff_notes),
          h("div", { class: "hq-row" }, h("button", { class: "btn solid", type: "button", onclick: act(function () {
            return picker.ready().then(function (v) {
              var patch = { name: f.name.value, roblox: f.roblox.value, discord_name: f.discord_name.value, role: f.role.value, unit: f.unit.value, rank_id: f.rank_id.value || null, status: f.status.value,
                joined_at: f.joined_at.value ? f.joined_at.value + "T12:00:00Z" : null, bio: f.bio.value, staff_notes: f.staff_notes.value, avatar_kind: v.avatar_kind, avatar_id: v.avatar_id, avatar_data: v.avatar_data, avatar_thumb: v.avatar_thumb };
              return HQ.rpc("hq_profile_update", { id: p.id, patch: patch });
            });
          }, "Дело сохранено") }, "Сохранить дело"), h("a", { class: "btn sm dim", href: "app.html#p=" + p.id }, "Посмотреть как есть"))),
        h("h2", { class: "hq-sec" }, "История дела (можно править и удалять любые записи)"), evBox);
      drawEvents(r.events);
    }
    function evEditor(pid, e, done) {
      var kinds = Object.keys(HQ.VKIND).map(function (k) { return [k, HQ.VKIND[k]]; });
      var kd = HQ.select(kinds, e.kind), tl = h("input", { class: "hq-in", value: e.title || "", maxLength: 200 }), bd = h("textarea", { class: "hq-in", value: e.body || "", maxLength: 3000 });
      var by = h("input", { class: "hq-in", value: e.issued_by_name || "", maxLength: 80, placeholder: "Кто выдал" });
      var at = h("input", { class: "hq-in", type: "datetime-local", value: e.issued_at ? new Date(new Date(e.issued_at).getTime() - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 16) : "" });
      var ex = h("input", { class: "hq-in", type: "datetime-local", value: e.expires_at ? new Date(new Date(e.expires_at).getTime() - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 16) : "" });
      var md = HQ.select([["", "-"]].concat(ctx.medals.map(function (m) { return [m.id, m.name]; })), e.medal_id || ""), pn = HQ.select([["", "-"]].concat(ctx.punish.map(function (x) { return [x.id, x.name]; })), e.punish_id || "");
      var rv = h("input", { type: "checkbox", checked: !!e.revoked });
      var iso = function (v) { return v ? new Date(v).toISOString() : null; };
      return h("div", { class: "hq-panel hq-form" },
        h("div", { class: "hq-grid3" }, lbl("Вид", kd), lbl("Заголовок", tl), lbl("Кто выдал", by)), lbl("Текст", bd),
        h("div", { class: "hq-grid3" }, lbl("Дата записи", at), lbl("Действует до (наказания)", ex), h("label", { class: "hq-chk", style: "margin-top:24px" }, rv, "Отменена")),
        h("div", { class: "hq-grid2" }, lbl("Медаль (для медалей)", md), lbl("Вид наказания (для наказаний)", pn)),
        h("div", { class: "hq-row" }, h("button", { class: "btn solid sm", type: "button", onclick: act(function () {
          return HQ.rpc("hq_event_save", { event: { id: e.id || null, profile_id: pid, kind: kd.value, title: tl.value, body: bd.value, issued_by_name: by.value, issued_at: iso(at.value), expires_at: iso(ex.value), medal_id: md.value || null, punish_id: pn.value || null, revoked: rv.checked } }).then(done);
        }, "Запись сохранена") }, "Сохранить запись"),
          e.id ? h("button", { class: "btn sm danger", type: "button", onclick: act(function () { return HQ.confirm("Удалить запись «" + (e.title || "без названия") + "» из дела насовсем?", { title: "Удаление записи", ok: "Удалить", danger: true }).then(function (ok) { if (!ok) return; return HQ.rpc("hq_event_delete", { id: e.id }).then(done); }); }) }, "Удалить") : null));
    }
  }

  /* ---------- тексты главной ---------- */
  function texts() {
    HQ.pub("evu_texts?select=key,value&site=eq.hq").catch(function () { return []; }).then(function (rows) {
      var cur = {}; rows.forEach(function (x) { cur[x.key] = x.value; });
      body.replaceChildren(h("p", { class: "hq-sub" }, "Тексты главной страницы штаба. Правка перекрывает значение по умолчанию, «Сбросить» возвращает его."),
        window.HQ_TEXTS.map(function (t) {
          var changed = t.key in cur, el = t.long ? h("textarea", { class: "hq-in", value: changed ? cur[t.key] : t.value, maxLength: 5000 }) : h("input", { class: "hq-in", value: changed ? cur[t.key] : t.value, maxLength: 5000 });
          return h("div", { class: "hq-panel hq-form" }, lbl(t.label + (changed ? " (изменено)" : ""), el), h("div", { class: "hq-row" },
            h("button", { class: "btn solid sm", type: "button", onclick: act(function () { return HQ.rpc("hq_text_save", { key: t.key, value: el.value }).then(function () { texts(); }); }, "Сохранено") }, "Сохранить"),
            h("button", { class: "btn sm dim", type: "button", onclick: act(function () { return HQ.rpc("hq_text_save", { key: t.key, reset: true }).then(function () { texts(); }); }, "Возвращено значение по умолчанию") }, "Сбросить")));
        }));
    });
  }
  var start = location.hash.slice(1).indexOf("p=") === 0 ? "profiles" : (location.hash.slice(1) || "ranks");
  open(TABS.some(function (x) { return x[0] === start; }) ? start : "ranks");
});
