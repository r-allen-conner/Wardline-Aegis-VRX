// Theme and text size, saved in this browser. To add a palette, add one line to THEMES.
(function () {
  // name: [label, background, cards, border, text, secondary text, brand, second accent, text on brand]
  var THEMES = {
    "shield-dark":  ["Enterprise Shield (dark)", "#090D16", "#111827", "#1E293B", "#F1F5F9", "#94A3B8", "#3B82F6", "#38BDF8", "#FFFFFF"],
    "shield-light": ["Enterprise Shield (light)", "#F8FAFC", "#FFFFFF", "#E2E8F0", "#0F172A", "#475569", "#1D4ED8", "#0284C7", "#FFFFFF"],
    "amber":  ["Warm Obsidian & Amber", "#121110", "#1C1A18", "#35312C", "#F5F2EB", "#A39E93", "#D97706", "#2DD4BF", "#121110"],
    "mint":   ["Slate-Olive & Mint", "#0E1311", "#161E1B", "#2B3732", "#F0F5F2", "#8FA399", "#10B981", "#818CF8", "#0E1311"],
    "plum":   ["Plum & Lavender", "#130F17", "#1D1724", "#382D45", "#F5F2F8", "#A196B0", "#A855F7", "#38BDF8", "#FFFFFF"],
    "copper": ["Graphite & Copper", "#131314", "#1C1C1E", "#36363A", "#F4F4F5", "#9E9EA4", "#E06D44", "#34D399", "#131314"],
    "coral":  ["Teal-Slate & Coral", "#0B1416", "#122023", "#243B40", "#F0F6F7", "#8CA3A8", "#F47265", "#FBBF24", "#0B1416"],
    "lime":   ["Smoked Bronze & Lime", "#141310", "#1F1D18", "#3A372E", "#F6F5F0", "#A3A095", "#A3E635", "#38BDF8", "#141310"]
  };
  var SIZES = { "0.9": "Small", "1": "Normal", "1.15": "Large", "1.3": "Extra large" };
  var VARS = ["--bg", "--surface", "--border", "--text", "--text-muted", "--accent", "--accent2", "--on-accent"];
  var root = document.documentElement;

  function read(key, fallback) { try { return localStorage.getItem(key) || fallback; } catch (e) { return fallback; } }
  function save(key, value) { try { localStorage.setItem(key, value); } catch (e) {} }

  function apply(key) {
    var t = THEMES[key];
    VARS.forEach(function (v, i) { if (t) root.style.setProperty(v, t[i + 1]); else root.style.removeProperty(v); });
    if (t) root.dataset.theme = key; else delete root.dataset.theme;
  }
  function resize(value) { root.style.zoom = SIZES[value] ? value : "1"; }

  apply(read("aegis-theme", ""));
  resize(read("aegis-size", "1"));

  function picker(title, options, current, onChange) {
    var label = document.createElement("label");
    label.textContent = title;
    var select = document.createElement("select");
    options.forEach(function (o) { select.add(new Option(o[1], o[0])); });
    select.value = current;
    select.onchange = function () { onChange(select.value); };
    label.appendChild(select);
    return label;
  }

  document.addEventListener("DOMContentLoaded", function () {
    var nav = document.querySelector(".aegis-nav");
    if (!nav) return;
    var menu = document.createElement("details");
    menu.name = "menu";
    menu.innerHTML = "<summary>Theme</summary><div class='drop aegis-theme-drop'></div>";
    var drop = menu.querySelector("div");
    var themes = [["", "Wardline Dark (default)"]].concat(Object.keys(THEMES).map(function (k) { return [k, THEMES[k][0]]; }));
    drop.appendChild(picker("Theme", themes, read("aegis-theme", ""), function (v) { save("aegis-theme", v); apply(v); }));
    var sizes = ["0.9", "1", "1.15", "1.3"].map(function (k) { return [k, SIZES[k]]; });
    drop.appendChild(picker("Text size", sizes, read("aegis-size", "1"), function (v) { save("aegis-size", v); resize(v); }));
    nav.insertBefore(menu, nav.querySelector('a[href="/logout"]'));
  });
})();
