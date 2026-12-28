// Home Pulse: apply the saved light/dark choice before the page paints (no flash).
// Loaded as a file, not inline, so the strict Content-Security-Policy stays intact.
// ?theme=dark or ?theme=light in the address sets and remembers a choice.
(function () {
  try {
    var asked = new URLSearchParams(window.location.search).get("theme");
    if (asked === "dark" || asked === "light") window.localStorage.setItem("hp-theme", asked);
    if (window.localStorage.getItem("hp-theme") === "dark") {
      document.documentElement.classList.add("dark");
    }
  } catch (error) {
    // Storage can be blocked (private mode); light is the default.
  }
})();
