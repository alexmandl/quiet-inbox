/* Exercise the viewer with a minimal DOM and simulated storage failures. */
function check(value) {
  if (!value) { throw new Error("Unexpected viewer theme"); }
}

function loadViewer(saved, unavailable) {
  var button = {
    hidden: true,
    setAttribute: function (name, value) { this[name] = value; },
    addEventListener: function (name, handler) { this[name] = handler; }
  };
  var media = {
    matches: true,
    addEventListener: function (name, handler) { this[name] = handler; }
  };
  var state = { media: media, button: button };
  var document = {
    getElementById: function (id) { return id === "theme-toggle" ? button : null; },
    documentElement: { setAttribute: function (name, value) { state[name] = value; } },
    querySelectorAll: function () { return []; },
    addEventListener: function () {}
  };
  var window = {
    matchMedia: function () { return media; },
    get localStorage() {
      if (unavailable) { throw new Error("Storage disabled"); }
      return {
        getItem: function (key) { return key === "quiet-inbox-theme" ? saved : null; },
        setItem: function (key, value) { state[key] = value; }
      };
    }
  };
  /* viewer */
  return state;
}

[null, "invalid"].forEach(function (saved) {
  var view = loadViewer(saved, false);
  check(!view.button.hidden && !view["data-theme"] && view.button["aria-pressed"] === "true");
  view.media.matches = false;
  view.media.change();
  check(view.button["aria-pressed"] === "false" && !view["quiet-inbox-theme"]);
  view.button.click();
  check(view["data-theme"] === "dark" && view["quiet-inbox-theme"] === "dark");
  view.media.change();
  check(view.button["aria-pressed"] === "true");
  view.button.click();
  check(view["data-theme"] === "light" && view["quiet-inbox-theme"] === "light");
});
check(loadViewer("light", false)["data-theme"] === "light");
var blocked = loadViewer(null, true);
blocked.button.click();
check(blocked["data-theme"] === "light" && !blocked["quiet-inbox-theme"]);
