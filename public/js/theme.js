/* Tema, sayfa çizilmeden önce uygulanır (yanıp sönmeyi önler) */
(function () {
  var t = "dark";
  try { t = localStorage.getItem("unixai.theme") || t; } catch (e) {}
  document.documentElement.setAttribute("data-theme", t);
})();
