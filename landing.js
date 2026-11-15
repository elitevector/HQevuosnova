(function () {
  "use strict";
  var $ = HQ.$, defs = {}; window.HQ_TEXTS.forEach(function (t) { defs[t.key] = t.value; });
  var fresh = HQ.fromHash();
  if (fresh) { location.replace("app.html"); return; }
  var has = !!HQ.sget();
  $("#go").hidden = !has; $("#login").hidden = has;
  $("#login").addEventListener("click", HQ.login);
  // тексты: значения из HTML, поверх них правки директора (если Supabase настроен)
  if (HQ.API) HQ.pub("evu_texts?select=key,value&site=eq.hq").then(function (rows) {
    var m = {}; rows.forEach(function (x) { m[x.key] = x.value; });
    HQ.$$("[data-t]").forEach(function (n) { if (n.dataset.t in m) n.textContent = m[n.dataset.t]; });
    if ("hero.title" in m) document.title = "EVU // " + m["hero.title"];
  }).catch(function () {});
})();
