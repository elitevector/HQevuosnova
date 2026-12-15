// Защита от кликджекинга: GitHub Pages не даёт задать заголовок frame-ancestors, поэтому страница прячется,
// если открыта внутри чужой рамки, и пытается вырваться на верхний уровень.
(function () {
  if (window.top === window.self) return;
  document.documentElement.style.display = "none";
  try { window.top.location = window.self.location.href; } catch (e) {}
})();
