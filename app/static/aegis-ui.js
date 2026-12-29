// Shared layout touches and colour coding for every page.
(function () {
  var path = location.pathname;
  document.body.dataset.path = path;

  if (!document.querySelector(".container")) {
    var box = document.createElement("div");
    box.className = "container";
    Array.from(document.body.children).forEach(function (el) {
      if (!/^(HEADER|SCRIPT|STYLE|LINK)$/.test(el.tagName)) box.appendChild(el);
    });
    document.body.appendChild(box);
  }

  var colours = {
    "critical": "badge-critical", "high": "badge-high", "medium": "badge-medium", "low": "badge-low",
    "kev+": "badge-red", "kev-": "badge-grey",
    "on track": "badge-green", "at risk": "badge-amber", "overdue": "badge-red", "closed": "badge-grey",
    "open": "badge-blue", "in progress": "badge-amber", "exception": "badge-amber", "pending": "badge-amber",
    "approved": "badge-green", "verified closed": "badge-green", "active": "badge-green",
    "rejected": "badge-red", "denied": "badge-red", "disabled": "badge-red"
  };
  document.querySelectorAll("td").forEach(function (td) {
    if (td.querySelector("a,button,input,select,form,.badge")) return;
    var word = td.textContent.trim(), tone = colours[word.toLowerCase()];
    if (/^\d{4}-\d\d-\d\d/.test(word)) td.style.whiteSpace = "nowrap";
    var table = td.closest("table"), head = table.querySelectorAll("th")[td.cellIndex];
    if (head && head.textContent.trim().toUpperCase() === "KEV" && (word === "Yes" || word === "No")) {
      tone = word === "Yes" ? "badge-red" : "badge-grey";
      word = word === "Yes" ? "KEV+" : "KEV-";
    }
    if (!tone) return;
    var badge = document.createElement("span");
    badge.className = "badge " + tone;
    badge.textContent = word;
    td.textContent = "";
    td.appendChild(badge);
  });

  document.querySelectorAll("td a").forEach(function (a) {
    var word = a.textContent.trim();
    if (!/^(Delete|Assess|Assess \u2192|Write-up|Verify)$/.test(word)) return;
    a.classList.add("aegis-action");
    if (word === "Delete") a.classList.add("aegis-danger");
    Array.from(a.parentNode.childNodes).forEach(function (n) {
      if (n.nodeType === 3 && n.textContent.trim() === "\u00b7") n.textContent = " ";
    });
  });

  document.querySelectorAll("button:not(.btn)").forEach(function (b) {
    var word = b.textContent.trim();
    if (/delete|factory reset|^deny|^reject/i.test(word)) b.classList.add("aegis-danger");
    else if (/^approve/i.test(word)) b.classList.add("aegis-ok");
  });

  document.querySelectorAll("form").forEach(function (form) {
    if (form.closest(".card, .manage, td") || form.querySelector("table")) return;
    var fields = form.querySelectorAll("input:not([type=hidden]), select, textarea");
    if (fields.length < 3) return;
    form.classList.add("aegis-panel");
    var simple = Array.from(form.children).every(function (el) { return /^(INPUT|SELECT|TEXTAREA|BUTTON)$/.test(el.tagName); });
    if (simple && fields.length >= 4) form.classList.add("aegis-grid");
  });

  var tones = { "overdue": "tone-red", "critical / high": "tone-orange", "verified closed": "tone-green",
    "pending exceptions": "tone-amber", "approved exceptions": "tone-green" };
  document.querySelectorAll(".card > .metric").forEach(function (m) {
    var label = m.parentNode.querySelector(".label");
    var tone = label && tones[label.textContent.trim().toLowerCase()];
    if (tone) m.parentNode.classList.add(tone);
  });
})();

// Ask before logging out.
(function () {
  var link = document.querySelector('a[href="/logout"]');
  if (!link || !window.HTMLDialogElement) return;
  var box = document.createElement("dialog");
  box.className = "aegis-logout";
  box.innerHTML = "<h3>Log out?</h3><p>Are you sure you want to log out of Wardline Aegis VRX?</p>" +
    "<form method='dialog'><button class='btn btn-secondary' value='no' autofocus>Cancel</button>" +
    "<button class='btn btn-danger' value='yes'>Log out</button></form>";
  document.body.appendChild(box);
  box.addEventListener("close", function () { if (box.returnValue === "yes") location.href = "/logout"; });
  link.addEventListener("click", function (e) { e.preventDefault(); box.returnValue = ""; box.showModal(); });
})();
