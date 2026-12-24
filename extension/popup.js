/* KRYPTIK Quick Check popup. All page text is built with textContent, never innerHTML. */
(function () {
  "use strict";
  var api = typeof browser !== "undefined" ? browser : chrome;
  var CFG = window.KRYPTIK_CONFIG, CHK = window.KryptikCheck, USE = window.KryptikUsage;
  var $ = function (id) { return document.getElementById(id); };
  var store = { get: function (k) { return api.storage.local.get(k); }, set: function (o) { return api.storage.local.set(o); } };
  var busy = false;

  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function card(title, cls) { var c = el("div", "card" + (cls ? " " + cls : "")); if (title) c.appendChild(el("h3", null, title)); return c; }
  function link(text, href) { var a = el("a", null, text); a.href = href; a.target = "_blank"; a.rel = "noopener noreferrer"; return a; }

  function showLeft(st) { $("left").textContent = st.left + " of " + st.limit + " left today"; }
  function showPaywall(st) {
    $("out").textContent = ""; $("paywall").hidden = false;
    $("pw-text").textContent = "You have used all " + st.limit + " free checks for today. The counter resets tomorrow." + (CFG.upgradeUrl ? " Upgrade for more." : "");
    var b = $("pw-btn");
    if (CFG.upgradeUrl) { b.href = CFG.upgradeUrl; b.hidden = false; } else { b.hidden = true; b.removeAttribute("href"); }
  }

  function scannerLinks(r) {
    var h = encodeURIComponent(r.host), box = el("div", "links");
    if (r.type === "ip") {
      box.appendChild(link("urlscan.io", "https://urlscan.io/ip/" + h));
      box.appendChild(link("VirusTotal", "https://www.virustotal.com/gui/ip-address/" + h));
    } else {
      box.appendChild(link("urlscan.io", "https://urlscan.io/domain/" + h));
      box.appendChild(link("VirusTotal", "https://www.virustotal.com/gui/" + (r.type === "url" ? "search/" + encodeURIComponent(r.input) : "domain/" + h)));
    }
    return box;
  }

  function render(r) {
    var out = $("out"); out.textContent = "";
    if (r.error) { out.appendChild(el("p", "warn", r.error)); return; }

    var v = card(null, "verdict " + r.verdict);
    v.appendChild(el("div", "v", r.verdictLabel));
    v.appendChild(el("div", "target", r.input));
    if (r.signals.length) {
      var ul = el("ul"); v.appendChild(ul); ul.style.marginTop = "8px";
      r.signals.forEach(function (s) { var li = el("li"); li.appendChild(el("span", "sev " + s.sev, s.sev)); li.appendChild(document.createTextNode(s.text)); ul.appendChild(li); });
    } else v.appendChild(el("p", "muted", "No warning signs in the sources we can reach. That is not a guarantee the target is safe."));
    if (r.confidenceNote) v.appendChild(el("p", "warn", r.confidenceNote));
    out.appendChild(v);

    if (r.type !== "ip" || r.ports.length) {
      var pc = card("Open ports" + (r.ips.length && r.type !== "ip" ? " on " + r.ips[0] : ""));
      if (r.ports.length) {
        var box = el("div", "ports");
        r.ports.slice(0, 24).forEach(function (p) { box.appendChild(el("span", "pill" + (p.risky ? " risky" : ""), p.port + (p.name ? " " + p.name : ""))); });
        pc.appendChild(box);
        if (r.ports.length > 24) pc.appendChild(el("p", "muted", "and " + (r.ports.length - 24) + " more"));
      } else pc.appendChild(el("p", "muted", "None recorded by Shodan InternetDB."));
      out.appendChild(pc);
    }

    var facts = card("Details"), dl = el("dl", "kv"); facts.appendChild(dl);
    function row(k, val) { if (!val) return; dl.appendChild(el("dt", null, k)); dl.appendChild(el("dd", null, val)); }
    if (r.type !== "ip") row("Domain age", r.age ? r.age.created + " (" + r.age.days + " days)" : "unknown");
    if (r.type !== "ip" && r.ips.length) row("Resolves to", r.ips.join(", "));
    if (r.blocklists.checked) {
      var n = r.blocklists.listed.length;
      row("Blocklists", n ? "Listed on " + r.blocklists.listed.join(", ") : "Not listed on " + (r.blocklists.checked - r.blocklists.failed - r.blocklists.refused) + " of " + r.blocklists.checked + " checked");
    }
    if (r.network) { row("Location", [r.network.city, r.network.country].filter(Boolean).join(", ")); row("Network", [r.network.asn ? "AS" + r.network.asn : "", r.network.org].filter(Boolean).join(" ")); }
    if (r.ranges && r.ranges.length) row("Range", r.ranges.join(", "));
    if (r.vulns.length) row("Known CVEs", r.vulns.slice(0, 5).join(", ") + (r.vulns.length > 5 ? " +" + (r.vulns.length - 5) : ""));
    out.appendChild(facts);
    if (!dl.childNodes.length) facts.remove();

    if (r.notes.length) { var nc = card("Notes"); r.notes.forEach(function (t) { nc.appendChild(el("p", "muted", t)); }); out.appendChild(nc); }

    var more = card("Go deeper");
    var full = el("div", "links"); full.appendChild(link("Full KRYPTIK lookup", CFG.lookupBase + encodeURIComponent(r.host)));
    more.appendChild(full);
    more.appendChild(el("p", "muted", "This tool does not open the page or run a sandbox. For a remote scan or detonation, use an outside service (opens only when you click):"));
    more.appendChild(scannerLinks(r));
    out.appendChild(more);
  }

  function run(value) {
    if (busy) return;
    var parsed = CHK.parseInput(value);
    $("paywall").hidden = true;
    if (parsed.error) { render({ error: parsed.error }); return; }   // invalid input does not use up a check
    busy = true; $("go").disabled = true;
    USE.consume(store, CFG.dailyFreeChecks).then(function (st) {
      showLeft(st);
      if (!st.ok) { showPaywall(st); return; }
      var out = $("out"); out.textContent = ""; out.appendChild(el("p", "spin", "Checking public sources…"));
      return CHK.check(parsed, { fetch: window.fetch.bind(window) }).then(render);
    }).catch(function () { $("out").textContent = ""; $("out").appendChild(el("p", "warn", "Something went wrong. Try again.")); })
      .then(function () { busy = false; $("go").disabled = false; });
  }

  $("f").addEventListener("submit", function (e) { e.preventDefault(); run($("q").value); });
  $("priv").addEventListener("click", function (e) { e.preventDefault(); $("privacy").hidden = false; });
  $("priv-close").addEventListener("click", function () { $("privacy").hidden = true; });
  if (location.search.indexOf("tab") > -1 || window.innerWidth > 500) document.body.classList.add("tab");

  USE.status(store, CFG.dailyFreeChecks).then(showLeft);
  // A value sent from the right click menu is checked right away, then cleared.
  store.get("kq_pending").then(function (o) {
    var v = o && o.kq_pending;
    if (v) { $("q").value = v; return api.storage.local.remove("kq_pending").then(function () { run(v); }); }
  });
})();
