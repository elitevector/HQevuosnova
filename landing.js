(function () {
  "use strict";
  var $ = HQ.$, defs = {}; window.HQ_TEXTS.forEach(function (t) { defs[t.key] = t.value; });
  HQ.splash(); HQ.initFx();
  HQ.fromHash().then(function (fresh) {
    if (fresh) { location.replace("app.html"); return; }
    var has = !!HQ.sget();
    $("#go").hidden = !has; $("#login").hidden = has;
    $("#login").addEventListener("click", HQ.login);
  }).catch(function () {
    $("#go").hidden = true; $("#login").hidden = false;
    $("#login").addEventListener("click", HQ.login);
  });
  // тексты: значения из HTML, поверх них правки директора (если Supabase настроен)
  if (HQ.API) HQ.pub("evu_texts?select=key,value&site=eq.hq").then(function (rows) {
    var m = {}; rows.forEach(function (x) { m[x.key] = x.value; });
    HQ.$$("[data-t]").forEach(function (n) { if (n.dataset.t in m) n.textContent = m[n.dataset.t]; });
    if ("hero.title" in m) document.title = "EVU // " + m["hero.title"];
  }).catch(function () {});

  // эффекты главной: появление блоков, набор заголовка, наклон логотипа за курсором
  HQ.fx(document);
  var h1 = $("h1"); if (h1) setTimeout(function () { HQ.scramble(h1); }, 1100);
  var lg = $(".land-logo");
  if (lg && !matchMedia("(prefers-reduced-motion: reduce)").matches) {
    document.addEventListener("pointermove", function (e) {
      var r = lg.getBoundingClientRect(), dx = (e.clientX - (r.left + r.width / 2)) / innerWidth, dy = (e.clientY - (r.top + r.height / 2)) / innerHeight;
      lg.style.setProperty("--tx", (dx * 26).toFixed(1) + "px"); lg.style.setProperty("--ty", (dy * 20).toFixed(1) + "px");
      lg.style.setProperty("--ry", (dx * 14).toFixed(1) + "deg"); lg.style.setProperty("--rx", (-dy * 12).toFixed(1) + "deg");
    }, { passive: true });
  }
})();
