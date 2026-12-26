/* KRYPTIK waiting indicator. Whenever a page shows a line such as "Searching…" or "This takes about 20 seconds", this adds a moving
   bar and a seconds counter, so people can see it is working. It watches the page for those lines, so every tool gets it without edits. */
(function () {
  "use strict";
  var START = /^(Searching|Checking|Asking|Looking|Loading|Fetching|Reading|Hashing|Working|Querying|Collecting|Building|Analys|Analyz|Scanning|Finding|Getting|Resolving|Testing|Connecting|Listing|Sending|Waiting|Opening|Taking)/i;
  var END = /(…|\.\.\.)\s*$/;
  function check(p) {
    if (!p || p.__ld || (p.closest && p.closest(".ld"))) return;
    var t = (p.textContent || "").trim(); if (!t || t.length > 260) return;
    var m = t.match(/about (\d+) seconds/i);
    if ((START.test(t) && END.test(t)) || (m && START.test(t))) begin(p, t, m ? +m[1] : 0);
  }
  function begin(p, t, expect) {
    p.__ld = 1;
    var msg = t.replace(/\s*This takes about \d+ seconds\.?/i, "").replace(/\s*(…|\.\.\.)\s*$/, "").trim();
    var wrap = document.createElement("div"); wrap.className = "ld"; wrap.setAttribute("role", "status");
    wrap.innerHTML = '<div class="ld-top"><span class="ld-msg"></span><span class="ld-s"><b>0</b> s' + (expect ? " of about " + expect : "") + '</span></div><div class="ld-bar' + (expect ? " det" : "") + '"><i></i></div><div class="ld-note">&nbsp;</div>';
    wrap.querySelector(".ld-msg").textContent = msg;
    p.style.display = "none"; p.parentNode.insertBefore(wrap, p.nextSibling);
    var t0 = Date.now(), sec = wrap.querySelector(".ld-s b"), bar = wrap.querySelector(".ld-bar i"), note = wrap.querySelector(".ld-note");
    var timer = setInterval(function () {
      if (!wrap.isConnected || !p.isConnected || (p.textContent || "").trim() !== t) { clearInterval(timer); if (wrap.parentNode) wrap.remove(); if (p.isConnected) p.style.display = ""; return; }
      var s = (Date.now() - t0) / 1000; sec.textContent = Math.floor(s);
      if (expect) bar.style.width = Math.min(95, s / expect * 100) + "%";
      note.textContent = s > 40 ? "This is taking longer than usual. You can wait, or try again in a minute." : s > 12 ? "Still working. Some public services are slow." : "\u00a0";
    }, 250);
  }
  function scan(root) {
    if (!root || root.nodeType !== 1) return;
    if (root.matches && root.matches("p.muted")) check(root);
    [].forEach.call(root.querySelectorAll ? root.querySelectorAll("p.muted") : [], check);
  }
  function start() {
    scan(document.body);
    new MutationObserver(function (ms) { ms.forEach(function (m) { if (m.type === "childList") m.addedNodes.forEach(scan); else if (m.type === "characterData" && m.target.parentElement) check(m.target.parentElement.closest("p.muted")); }); })
      .observe(document.body, { childList: true, subtree: true, characterData: true });
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start); else start();
})();
