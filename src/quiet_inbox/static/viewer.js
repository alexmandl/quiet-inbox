/* quiet-inbox local viewer. Defense in depth: links are checked again in the
   browser and only http and https URLs stay clickable. */
(function () {
  "use strict";
  var toggle = document.getElementById("theme-toggle");
  var themeKey = "quiet-inbox-theme";
  var system = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)");
  var theme;
  try {
    var saved = window.localStorage.getItem(themeKey);
    if (saved === "light" || saved === "dark") { theme = saved; }
  } catch (e) { /* Storage may be disabled. */ }

  function darkMode() {
    return theme ? theme === "dark" : Boolean(system && system.matches);
  }

  function showTheme() {
    if (theme) { document.documentElement.setAttribute("data-theme", theme); }
    toggle.setAttribute("aria-pressed", String(darkMode()));
  }

  if (toggle) {
    showTheme();
    toggle.hidden = false;
    if (system && system.addEventListener) { system.addEventListener("change", showTheme); }
    toggle.addEventListener("click", function () {
      theme = darkMode() ? "light" : "dark";
      showTheme();
      try {
        window.localStorage.setItem(themeKey, theme);
      } catch (e) { /* Keep this page's choice even without storage. */ }
    });
  }

  var SAFE_PROTOCOL = /^https?:$/i;
  var ABSOLUTE_HTTP = /^https?:\/\//i;

  function isSafe(href) {
    if (href === null || href === undefined) { return false; }
    try {
      var u = new URL(String(href), window.location.href);
      return SAFE_PROTOCOL.test(u.protocol);
    } catch (e) {
      return false;
    }
  }

  function harden(a) {
    var href = a.getAttribute("href");
    if (href === null) { return; }
    if (!isSafe(href)) {
      a.removeAttribute("href");
      return;
    }
    // Links inside an email body must be absolute http(s) URLs.
    if (a.closest && a.closest(".body") && !ABSOLUTE_HTTP.test(String(href).trim())) {
      a.removeAttribute("href");
      return;
    }
    var u = new URL(href, window.location.href);
    if (u.origin !== window.location.origin) {
      a.setAttribute("rel", "noopener noreferrer nofollow");
      a.setAttribute("target", "_blank");
    }
  }

  Array.prototype.forEach.call(document.querySelectorAll("a[href]"), harden);

  Array.prototype.forEach.call(document.querySelectorAll("[data-gmail-url]"), function (el) {
    var v = el.getAttribute("data-gmail-url");
    var ok = false;
    try {
      var u = new URL(String(v));
      ok = u.protocol === "https:" && u.hostname === "mail.google.com";
    } catch (e) {
      ok = false;
    }
    if (ok) {
      el.setAttribute("href", v);
      el.setAttribute("rel", "noopener noreferrer");
      el.setAttribute("target", "_blank");
    } else {
      el.removeAttribute("href");
    }
  });

  document.addEventListener("click", function (ev) {
    var a = ev.target && ev.target.closest ? ev.target.closest("a") : null;
    if (a && a.hasAttribute("href") && !isSafe(a.getAttribute("href"))) {
      ev.preventDefault();
      a.removeAttribute("href");
    }
  }, true);

  Array.prototype.forEach.call(document.querySelectorAll("form[data-confirm]"), function (f) {
    f.addEventListener("submit", function (ev) {
      if (!window.confirm(f.getAttribute("data-confirm"))) { ev.preventDefault(); }
    });
  });
})();
