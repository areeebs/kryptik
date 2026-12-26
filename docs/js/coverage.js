/* KRYPTIK coverage: import your own detection rules (Sentinel, Defender, Google SecOps, Sigma) and see
   which ATT&CK techniques they cover, where the gaps are, which hunts are done and which indicators you block.
   Everything is read in the browser and kept in this browser's storage. Nothing is uploaded. */
(function () {
  "use strict";
  var C = window.Charts, esc = C.esc, fmt = C.fmt;
  var KEY = "kryptik_cov";
  var SRC = { sentinel: "Microsoft Sentinel", defender: "Microsoft Defender XDR", secops: "Google SecOps", sigma: "Sigma or other" };

  function loadState() { try { var s = JSON.parse(localStorage.getItem(KEY) || "null"); if (s && s.sets) return s; } catch (e) { } return { sets: [], hunts: {}, blocked: [] }; }
  var CO = { "United States": /\b(United States|U\.S\.|US-based|American)\b/, "United Kingdom": /\b(United Kingdom|U\.K\.|Britain|British|\bUK\b)/, "Canada": /\bCanad/, "Australia": /\bAustralia/, "India": /\bIndia\b|Indian\b/, "Pakistan": /\bPakistan/, "Sri Lanka": /Sri Lanka/, "China": /\bChina\b|Chinese/, "Japan": /\bJapan/, "South Korea": /South Korea/, "Taiwan": /\bTaiwan/, "Singapore": /\bSingapore/, "Germany": /\bGerman/, "France": /\bFrance\b|French\b/, "Italy": /\bItal(y|ian)/, "Spain": /\bSpain\b|Spanish/, "Netherlands": /Netherlands|Dutch/, "Poland": /\bPoland|Polish/, "Ukraine": /\bUkrain/, "Russia": /\bRussia/, "Turkey": /\bTurk(ey|ish)/, "Israel": /\bIsrael/, "Saudi Arabia": /Saudi/, "United Arab Emirates": /\bUAE\b|United Arab Emirates|Emirates/, "Qatar": /\bQatar/, "Egypt": /\bEgypt/, "Iran": /\bIran/, "South Africa": /South Africa/, "Nigeria": /\bNigeria/, "Kenya": /\bKenya/, "Brazil": /\bBrazil/, "Mexico": /\bMexic/, "Argentina": /\bArgentin/, "Indonesia": /\bIndonesia/, "Philippines": /\bPhilippin/, "Vietnam": /\bVietnam/, "Thailand": /\bThai/, "Malaysia": /\bMalaysia/, "Bangladesh": /\bBangladesh/ };
  var PLAT = [["Windows", "Windows"], ["Linux", "Linux"], ["macOS", "macOS"], ["ESXi", "VMware ESXi"], ["Office Suite", "Microsoft 365 or Office"], ["Identity Provider", "Entra ID, Okta or other sign in"], ["SaaS", "SaaS apps"], ["IaaS", "Cloud servers (AWS, Azure, GCP)"], ["Containers", "Containers or Kubernetes"], ["Network Devices", "Firewalls, VPNs and routers"]];
  var VEND = ["Microsoft", "Cisco", "Fortinet", "Ivanti", "Palo Alto Networks", "Citrix", "VMware", "Apple", "Google", "Atlassian", "Oracle", "SonicWall", "F5", "Apache"];
  var S = loadState();
  function save() { try { localStorage.setItem(KEY, JSON.stringify(S)); return true; } catch (e) { return false; } }

  /* ---------- parsing ---------- */
  function techsIn(text, known) {
    var out = {}, m, re = /\bt(\d{4})(\.\d{3})?\b/gi;
    while ((m = re.exec(text))) { var id = "T" + m[1] + (m[2] || ""); if (known[id]) out[id] = 1; }
    return Object.keys(out);
  }
  function parse(text, name, source, known) {
    var rules = [], t = text.trim();
    function add(n, enabled, blob) { rules.push({ n: String(n || name).slice(0, 140), e: enabled !== false, t: techsIn(blob, known) }); }
    if (/^[\[{]/.test(t)) {
      try {
        var j = JSON.parse(t);
        (function walk(o) {
          if (!o || typeof o !== "object") return;
          if (Array.isArray(o)) { o.forEach(walk); return; }
          var p = o.properties && typeof o.properties === "object" ? o.properties : o;
          var title = p.displayName || p.name || p.ruleName || o.displayName;
          var looksRule = typeof title === "string" && (o.properties ? /alertRules|analytics|rules/i.test(String(o.type || o.kind || "")) || p.query || p.queryText || p.techniques || p.tactics : (p.isEnabled !== undefined || p.queryCondition || p.techniques || p.detectionAction || p.query));
          if (looksRule) { add(title, p.enabled !== undefined ? p.enabled : p.isEnabled, JSON.stringify(p)); return; }
          Object.keys(o).forEach(function (k) { walk(o[k]); });
        })(j);
        if (rules.length) return rules;
      } catch (e) { }
    }
    if (/^\s*rule\s+[\w-]+\s*\{/m.test(text)) {
      var parts = text.split(/^\s*rule\s+(?=[\w-]+\s*\{)/m).slice(1);
      parts.forEach(function (c) { add(c.match(/^([\w-]+)/)[1], true, c); });
      if (rules.length) return rules;
    }
    var title = (text.match(/^\s*(?:title|displayName|name)\s*:\s*["']?(.+?)["']?\s*$/m) || [])[1];
    add(title || name, !/^\s*status\s*:\s*(deprecated|unsupported)/mi.test(text) && !/^\s*enabled\s*:\s*false/mi.test(text), text);
    return rules;
  }

  /* ---------- derived numbers ---------- */
  function covered(D) {
    var cov = {}, rulesBy = {}, total = 0, enabled = 0, untagged = 0, disabled = 0;
    S.sets.forEach(function (st) {
      st.rules.forEach(function (r) {
        total++; if (r.e) enabled++; else disabled++;
        if (!r.t.length) untagged++;
        if (!r.e) return;
        r.t.forEach(function (id) {
          cov[id] = (cov[id] || 0) + 1; (rulesBy[id] = rulesBy[id] || []).push(r.n);
          var par = id.split(".")[0]; if (par !== id) cov[par] = (cov[par] || 0) + 1;
        });
      });
    });
    return { cov: cov, rulesBy: rulesBy, total: total, enabled: enabled, untagged: untagged, disabled: disabled };
  }
  function normIoc(s) { return String(s).trim().toLowerCase().replace(/^https?:\/\//, "").replace(/[\/\s]+$/, ""); }

  /* ---------- view ---------- */
  function render(ctx) {
    var D = ctx.D, IDX = ctx.IDX, view = ctx.view, toast = ctx.toast, download = ctx.download;
    var known = {}; D.techniques.forEach(function (t) { known[t.id] = t; });
    var parents = D.techniques.filter(function (t) { return !t.sub; });
    var order = D.summary.tactic_order;

    function ruleN(id) { var b = (D.community.by_technique || {})[id] || {}; return (b.sigma || []).length + (b.sentinel || []).length; }
    function hasHunt(id) { return !!(D.hunts.techniques[id] || D.hunts.techniques[id.split(".")[0]]); }

    function draw() {
      var cv = covered(D), cov = cv.cov, hasData = S.sets.length > 0;
      var parentsCov = parents.filter(function (t) { return cov[t.id]; }).length;
      var pctCov = parents.length ? Math.round(parentsCov / parents.length * 100) : 0;
      var hunts = Object.keys(D.hunts.techniques), done = hunts.filter(function (h) { return S.hunts[h]; }).length;
      var bset = {}; S.blocked.forEach(function (b) { bset[b] = 1; });
      var iocCov = D.iocs.filter(function (i) { return bset[normIoc(i.v)]; }).length;
      var top = D.iocs.filter(function (i) { return i.b === "critical" || i.b === "high"; });
      var topCov = top.filter(function (i) { return bset[normIoc(i.v)]; }).length;

      var html = '<div class="ph"><h1>My coverage</h1><p>Bring in the detection rules you already run in Microsoft Sentinel, Defender or Google SecOps. KRYPTIK maps them to ATT&amp;CK, shows what your rules do not cover, and points you to the techniques real actors use most. Files are read in your browser and stay in this browser only.</p></div>';

      html += '<div class="kpis">' +
        kpi(fmt(cv.total), "rules imported", cv.enabled + " enabled") +
        kpi(parentsCov + " / " + parents.length, "techniques covered", pctCov + "% of the matrix") +
        kpi(fmt(cv.untagged), "rules with no ATT&CK tag", "cannot be mapped") +
        kpi(done + " / " + hunts.length, "starter hunts completed", "tracked below") +
        kpi(top.length ? Math.round(topCov / top.length * 100) + "%" : "0%", "critical and high indicators blocked", fmt(topCov) + " of " + fmt(top.length)) + "</div>";

      html += '<div class="grid g21 mt"><div class="card"><header><h2>Import your rules</h2><span class="muted">stays in this browser</span></header>' +
        '<ol class="muted" style="margin:4px 0 14px 18px;line-height:1.7"><li>Choose the platform your rules come from.</li><li>Export your detection rules from that platform (the steps are below), then click <b>Choose files</b> or drop the files here. You can also paste the text.</li><li>KRYPTIK reads them in your browser, maps them to ATT&amp;CK and shows which techniques you cover and which gaps remain. Nothing is uploaded.</li></ol>' + '<div class="filters"><select id="c-src">' + Object.keys(SRC).map(function (k) { return '<option value="' + k + '">' + SRC[k] + "</option>"; }).join("") + '</select><label class="btn" style="cursor:pointer">Choose files<input type="file" id="c-file" multiple accept=".json,.yaml,.yml,.yaral,.txt,.kql,.csv" hidden></label><button class="btn pri" id="c-go">Import pasted text</button></div>' +
        '<div class="drop" id="c-drop">Drop rule files here, or paste rules below<textarea id="c-paste" rows="4" placeholder="Paste exported JSON, YAML or YARA-L rules" style="display:block;width:100%;margin-top:12px;background:rgba(16,7,11,.8);border:1px solid var(--line2);color:var(--ink);padding:10px;font:12px/1.4 ui-monospace,Menlo,monospace"></textarea></div>' +
        '<details class="how" open><summary>How to export from each tool</summary><div class="muted" style="margin-top:10px;line-height:1.6">' +
        '<b>Microsoft Sentinel.</b> Analytics, select your rules, Export. Or with the Azure CLI: <code>az sentinel alert-rule list -g RESOURCE_GROUP --workspace-name WORKSPACE &gt; rules.json</code><br>' +
        '<b>Microsoft Defender XDR.</b> Custom detection rules through Graph: <code>az rest --method get --url https://graph.microsoft.com/beta/security/rules/detectionRules &gt; defender.json</code>. Defender rules often carry no ATT&amp;CK field, so we only count techniques named in the rule text.<br>' +
        '<b>Google SecOps.</b> Rules, export the YARA-L files, or paste them. We read technique IDs in the meta section, for example <code>mitre_attack_technique = "T1059"</code>.<br>' +
        '<b>Sigma.</b> Any rule with <code>attack.t1059.001</code> style tags is read.<br>' +
        "A static page cannot sign in to your tenant without sending your tokens through it, so KRYPTIK imports exports instead of calling your APIs.</div></details></div>" +
        '<div class="card"><header><h2>Imported</h2>' + (hasData ? '<a href="#" id="c-clear">Clear all</a>' : "") + "</header>" +
        (hasData ? S.sets.map(function (st, i) { return '<div class="rule"><b>' + esc(st.file) + '</b><span class="muted">' + esc(SRC[st.source] || st.source) + " · " + st.rules.length + ' rules</span><a href="#" data-rm="' + i + '">remove</a></div>'; }).join("") : '<p class="muted">Nothing imported yet. Until you add rules, the matrix below shows every technique as a gap.</p>') + "</div></div>";

      /* tactic bars + matrix */
      html += '<div class="grid g12 mt"><div class="card"><header><h2>Coverage by tactic</h2></header>' + order.map(function (tac) {
        var l = parents.filter(function (t) { return t.tactics.indexOf(tac) >= 0; }), n = l.filter(function (t) { return cov[t.id]; }).length, p = l.length ? n / l.length * 100 : 0;
        return '<div class="cbar"><span>' + esc(IDX.names[tac] || tac) + '</span><i><u style="width:' + p.toFixed(1) + '%"></u></i><b>' + n + "/" + l.length + "</b></div>";
      }).join("") + '</div><div class="card"><header><h2>Where to focus</h2><span class="muted">techniques actors use most that no rule of yours covers</span></header>' + gaps() + "</div></div>";

      html += foryou(cv, cov, hasData);
      html += '<div class="card mt"><header><h2>Your matrix</h2><span class="muted"><span class="sw cov"></span> covered &nbsp; <span class="sw gapx"></span> used by 3 or more actors and not covered &nbsp; grey: not covered, fewer actors</span></header><div class="hm" id="cm">' + order.map(function (tac) {
        var l = parents.filter(function (t) { return t.tactics.indexOf(tac) >= 0; }).sort(function (a, b) { return b.actors - a.actors; });
        return '<div class="hm-row"><div class="hm-lab"><b>' + esc(IDX.names[tac] || tac) + "</b><span>" + l.filter(function (t) { return cov[t.id]; }).length + "/" + l.length + '</span></div><div class="hm-cells">' + l.map(function (t) {
          var c = cov[t.id], tip = c ? c + " rule(s) cover this" : t.actors + " actors use this, no rule of yours covers it";
          return '<a class="hm-c' + (c ? " cov" : t.actors >= 3 ? " gapx" : "") + '" href="#/hunts/' + esc(t.id) + '" data-tip="' + esc(t.id + " " + t.name + ": " + tip) + '" aria-label="' + esc(t.name + ", " + tip) + '">' + esc(t.id) + "</a>";
        }).join("") + "</div></div>";
      }).join("") + "</div></div>";

      /* hunts */
      var hrows = hunts.map(function (id) { var h = D.hunts.techniques[id], t = known[id]; return { id: id, name: h.name, tac: h.tactic, actors: t ? t.actors : 0, gap: !cov[id.split(".")[0]] && !cov[id] }; })
        .sort(function (a, b) { return (b.gap - a.gap) || (b.actors - a.actors); });
      html += '<div class="grid g2 mt"><div class="card"><header><h2>Hunts</h2><span class="muted">tick a hunt when you have run it</span></header><div style="max-height:420px;overflow:auto">' + hrows.map(function (h) {
        return '<label class="chk' + (S.hunts[h.id] ? " done" : "") + '"><input type="checkbox" data-h="' + esc(h.id) + '"' + (S.hunts[h.id] ? " checked" : "") + '><b style="flex:1">' + esc(h.name) + '</b><span class="mono muted">' + esc(h.id) + "</span>" + (h.gap ? '<span class="sev high">no rule</span>' : "") + '<a href="#/hunts/' + esc(h.id) + '">open</a></label>';
      }).join("") + "</div></div>";

      /* iocs */
      var unc = top.filter(function (i) { return !bset[normIoc(i.v)]; });
      html += '<div class="card"><header><h2>Indicators</h2><span class="muted">' + fmt(S.blocked.length) + " you block</span></header>" +
        '<p class="muted">Paste or upload the IPs, domains and URLs you already block. We compare them with KRYPTIK\'s ' + fmt(top.length) + " critical and high indicators.</p>" +
        '<div class="filters"><label class="btn" style="cursor:pointer">Upload list<input type="file" id="b-file" accept=".txt,.csv,.json" hidden></label><button class="btn" id="b-go">Add pasted</button><button class="btn" id="b-dl"' + (unc.length ? "" : " disabled") + ">Download what you are missing</button></div>" +
        '<textarea id="b-paste" rows="3" placeholder="One indicator per line" style="width:100%;background:rgba(16,7,11,.8);border:1px solid var(--line2);color:var(--ink);padding:10px;font:12px/1.4 ui-monospace,Menlo,monospace"></textarea>' +
        '<div style="margin-top:12px">' + unc.slice(0, 8).map(function (i) { return '<div class="gap"><span class="n">' + i.s + '</span><b class="mono" style="flex:1;overflow:hidden;text-overflow:ellipsis">' + esc(i.v) + '</b><span class="sev ' + esc(i.b) + '">' + esc(i.b) + "</span></div>"; }).join("") + (unc.length ? "" : '<p class="muted">Every critical and high indicator is on your list.</p>') + "</div></div></div>";

      view.innerHTML = html;
      wire();
    }

    /* ---------- built for you: weigh the gaps by who you are and what you run ---------- */
    function foryou(cv, cov, hasData) {
      var P = S.profile = S.profile || { ind: "", co: "", plat: [], vend: [] };
      var inds = {}; D.actors.forEach(function (a) { (a.industries || []).forEach(function (i) { inds[i[0]] = 1; }); });
      var head = '<div class="card mt" id="fy"><header><h2>Built for you</h2><span class="muted">tell us who you are and what you run, and the gaps are ranked for you</span></header>' +
        '<div class="filters"><label class="muted">Industry <select id="p-ind"><option value="">Any</option>' + Object.keys(inds).sort().map(function (i) { return "<option" + (P.ind === i ? " selected" : "") + ">" + esc(i) + "</option>"; }).join("") + '</select></label>' +
        '<label class="muted">Country <select id="p-co"><option value="">Any</option>' + Object.keys(CO).sort().map(function (c) { return "<option" + (P.co === c ? " selected" : "") + ">" + esc(c) + "</option>"; }).join("") + "</select></label></div>" +
        '<div class="muted" style="margin:10px 0 4px">What you run</div><div class="tags" id="p-plat">' + PLAT.map(function (x) { return '<button type="button" class="pill' + (P.plat.indexOf(x[0]) >= 0 ? " on" : "") + '" data-pl="' + esc(x[0]) + '">' + esc(x[1]) + "</button>"; }).join("") + "</div>" +
        '<div class="muted" style="margin:10px 0 4px">Vendors whose products you use</div><div class="tags" id="p-vend">' + VEND.map(function (v) { return '<button type="button" class="pill' + (P.vend.indexOf(v) >= 0 ? " on" : "") + '" data-vd="' + esc(v) + '">' + esc(v) + "</button>"; }).join("") + "</div>";
      if (!hasData) return head + '<p class="muted" style="margin-top:14px">Import your rules above, then this section shows what to fix first.</p></div>';
      var re = CO[P.co] || null, plat = P.plat, vend = P.vend;
      function targets(a) { return (!P.ind || (a.industries || []).some(function (i) { return i[0] === P.ind; })); }
      function names(a) { return !!re && re.test((a.report || a.desc || "")); }
      var rel = D.actors.filter(function (a) { return (!P.ind && !re) || targets(a) && P.ind || names(a) && re; });
      var kevBy = {}; D.kev.forEach(function (k) { if (k.tech && (!vend.length || vend.indexOf(k.vendor) >= 0)) (kevBy[k.tech] = kevBy[k.tech] || []).push(k); });
      var rows = parents.map(function (t) {
        if (cov[t.id]) return null;
        if (plat.length && !(t.platforms || []).some(function (x) { return plat.indexOf(x) >= 0; })) return null;
        var using = (IDX.techActors[t.id] || []).concat([]); (D.techniques || []).forEach(function (u) { if (u.sub && u.id.indexOf(t.id + ".") === 0) (IDX.techActors[u.id] || []).forEach(function (a) { if (using.indexOf(a) < 0) using.push(a); }); });
        var a1 = using.filter(function (a) { return P.ind && targets(a); }).length, a2 = using.filter(names).length, kv = kevBy[t.id] || [], rn = kv.filter(function (k) { return k.ransom; }).length;
        var score = using.length + 3 * a1 + 3 * a2 + 4 * kv.length + 3 * rn + (hasHunt(t.id) ? 1 : 0);
        return score > 0 ? { t: t, n: using.length, a1: a1, a2: a2, kv: kv, rn: rn, score: score } : null;
      }).filter(Boolean).sort(function (a, b) { return b.score - a.score; }).slice(0, 10);
      var out = head + '<h3 style="margin:18px 0 8px">Fix these first</h3>';
      out += rows.length ? rows.map(function (r, i) {
        var why = [r.n + " actor" + (r.n === 1 ? "" : "s") + " use it"];
        if (P.ind && r.a1) why.push(r.a1 + " target " + P.ind.toLowerCase());
        if (P.co && r.a2) why.push(r.a2 + " name " + P.co);
        if (r.kv.length) why.push(r.kv.length + " known exploited flaw" + (r.kv.length === 1 ? "" : "s") + (vend.length ? " in your vendors" : "") + (r.rn ? ", " + r.rn + " used by ransomware" : ""));
        why.push(hasHunt(r.t.id) ? "starter hunt ready" : "no starter hunt yet");
        return '<div class="gap"><span class="n">' + (i + 1) + '</span><div style="flex:1;min-width:0"><a href="#/hunts/' + esc(r.t.id) + '"><b>' + esc(r.t.name) + '</b></a> <span class="mono muted">' + esc(r.t.id) + '</span><div class="muted" style="font-size:12.5px">' + esc(why.join(", ")) + "</div></div></div>";
      }).join("") : '<p class="muted">Nothing left that matches your profile. Widen the filters to see more.</p>';
      // actors that fit the profile, and how much of their playbook you already catch
      var acts = rel.map(function (a) { var ts = a.techniques.filter(function (x) { return x.indexOf(".") < 0 || true; }), c = ts.filter(function (x) { return cov[x] || cov[x.split(".")[0]]; }).length; return { a: a, c: c, n: ts.length, p: ts.length ? Math.round(c / ts.length * 100) : 0 }; })
        .filter(function (x) { return x.n >= 5; }).sort(function (x, y) { return x.p - y.p || y.n - x.n; }).slice(0, 6);
      if ((P.ind || P.co) && acts.length) out += '<h3 style="margin:20px 0 8px">Actors that fit you, least covered first</h3>' + acts.map(function (x) { return '<div class="gap"><span class="n">' + x.p + '%</span><div style="flex:1;min-width:0"><a href="#/actors/' + esc(x.a.id) + '"><b>' + esc(x.a.name) + '</b></a><div class="muted" style="font-size:12.5px">your rules catch ' + x.c + " of its " + x.n + " techniques" + (x.a.origin ? ", based in " + esc(x.a.origin) : "") + "</div></div></div>"; }).join("");
      else if (!P.ind && !P.co) out += '<p class="muted" style="margin-top:14px">Pick an industry or country to also see which actors fit you and how much of their playbook your rules catch.</p>';
      // health of the rules themselves
      var once = Object.keys(cov).filter(function (id) { return id.indexOf(".") < 0 && cov[id] === 1; }).length, tw = order.map(function (tac) { var l = parents.filter(function (t) { return t.tactics.indexOf(tac) >= 0; }); return { n: IDX.names[tac] || tac, p: l.length ? l.filter(function (t) { return cov[t.id]; }).length / l.length : 1 }; }).sort(function (a, b) { return a.p - b.p; })[0];
      var weak = [];
      if (cv.disabled) weak.push(cv.disabled + " imported rule" + (cv.disabled === 1 ? " is" : "s are") + " switched off, so they protect nothing");
      if (cv.untagged) weak.push(cv.untagged + " rule" + (cv.untagged === 1 ? " has" : "s have") + " no ATT&CK tag, so we cannot tell what they cover");
      if (once) weak.push(once + " technique" + (once === 1 ? " is" : "s are") + " watched by a single rule, so one broken rule leaves a blind spot");
      if (tw && tw.p < .5) weak.push("your weakest stage is " + tw.n + ", with " + Math.round(tw.p * 100) + "% of its techniques covered");
      out += '<h3 style="margin:20px 0 8px">Weak spots in your rules</h3>' + (weak.length ? "<ul class=\"muted\" style=\"margin:0 0 0 18px;line-height:1.7\">" + weak.map(function (w) { return "<li>" + esc(w) + "</li>"; }).join("") + "</ul>" : '<p class="muted">Nothing stands out.</p>');
      return out + "</div>";
    }
    function kpi(b, l, s) { return '<div class="kpi"><b>' + esc(b) + "</b><span>" + esc(l) + '</span><span class="muted" style="font-size:12px">' + esc(s) + "</span></div>"; }
    function gaps() {
      var cov = covered(D).cov;
      var g = parents.filter(function (t) { return !cov[t.id] && t.actors > 0; }).sort(function (a, b) { return b.actors - a.actors; }).slice(0, 12);
      if (!g.length) return '<p class="muted">No gaps among techniques that actors use.</p>';
      return g.map(function (t) {
        return '<div class="gap"><span class="n">' + t.actors + '</span><div style="flex:1;min-width:0"><a href="#/hunts/' + esc(t.id) + '"><b>' + esc(t.name) + '</b></a><div class="muted" style="font-size:12.5px">' + esc(t.id) + " · " + (hasHunt(t.id) ? "starter hunt ready" : "no starter hunt") + " · " + ruleN(t.id) + " community rules</div></div></div>";
      }).join("");
    }

    function readFiles(files, cb) {
      Array.prototype.forEach.call(files, function (f) {
        if (f.size > 25e6) { toast(f.name + " is too large"); return; }
        var r = new FileReader(); r.onload = function () { cb(String(r.result), f.name); }; r.readAsText(f);
      });
    }
    function addRules(text, name) {
      var src = document.getElementById("c-src").value, rules = parse(text, name, src, known);
      if (!rules.length) { toast("No rules found in " + name); return; }
      S.sets.push({ file: name, source: src, at: Date.now(), rules: rules });
      if (!save()) toast("Imported, but this browser would not store it"); else toast(rules.length + " rule" + (rules.length > 1 ? "s" : "") + " imported");
      draw();
    }
    function wire() {
      var pi = document.getElementById("p-ind"), pc = document.getElementById("p-co");
      function keep() { save(); var y = window.scrollY; draw(); window.scrollTo(0, y); }
      if (pi) pi.onchange = function () { S.profile.ind = pi.value; keep(); };
      if (pc) pc.onchange = function () { S.profile.co = pc.value; keep(); };
      Array.prototype.forEach.call(view.querySelectorAll("[data-pl]"), function (b) { b.onclick = function () { var l = S.profile.plat, i = l.indexOf(b.dataset.pl); if (i < 0) l.push(b.dataset.pl); else l.splice(i, 1); keep(); }; });
      Array.prototype.forEach.call(view.querySelectorAll("[data-vd]"), function (b) { b.onclick = function () { var l = S.profile.vend, i = l.indexOf(b.dataset.vd); if (i < 0) l.push(b.dataset.vd); else l.splice(i, 1); keep(); }; });
      var f = document.getElementById("c-file"); f.onchange = function () { readFiles(f.files, addRules); };
      document.getElementById("c-go").onclick = function () { var v = document.getElementById("c-paste").value; if (v.trim()) addRules(v, "pasted rules"); else toast("Paste some rules first"); };
      var d = document.getElementById("c-drop");
      ["dragover", "dragenter"].forEach(function (e) { d.addEventListener(e, function (ev) { ev.preventDefault(); d.classList.add("over"); }); });
      ["dragleave", "drop"].forEach(function (e) { d.addEventListener(e, function () { d.classList.remove("over"); }); });
      d.addEventListener("drop", function (ev) { ev.preventDefault(); readFiles(ev.dataTransfer.files, addRules); });
      Array.prototype.forEach.call(view.querySelectorAll("[data-rm]"), function (a) { a.onclick = function (ev) { ev.preventDefault(); S.sets.splice(+a.dataset.rm, 1); save(); draw(); }; });
      var cl = document.getElementById("c-clear"); if (cl) cl.onclick = function (ev) { ev.preventDefault(); if (confirm("Remove all imported rules from this browser?")) { S.sets = []; save(); draw(); } };
      Array.prototype.forEach.call(view.querySelectorAll("[data-h]"), function (c) { c.onchange = function () { if (c.checked) S.hunts[c.dataset.h] = 1; else delete S.hunts[c.dataset.h]; save(); var y = window.scrollY; draw(); window.scrollTo(0, y); }; });
      function addBlocked(text) {
        var seen = {}; S.blocked.forEach(function (b) { seen[b] = 1; });
        text.split(/[\r\n,;]+/).forEach(function (l) { var n = normIoc(l.replace(/^["']|["']$/g, "")); if (n && n.length < 300 && !seen[n]) { seen[n] = 1; S.blocked.push(n); } });
        if (S.blocked.length > 150000) S.blocked.length = 150000;
        save(); toast(fmt(S.blocked.length) + " indicators on your list"); draw();
      }
      document.getElementById("b-go").onclick = function () { var v = document.getElementById("b-paste").value; if (v.trim()) addBlocked(v); };
      var bf = document.getElementById("b-file"); bf.onchange = function () { readFiles(bf.files, addBlocked); };
      document.getElementById("b-dl").onclick = function () {
        var bset = {}; S.blocked.forEach(function (b) { bset[b] = 1; });
        var l = D.iocs.filter(function (i) { return (i.b === "critical" || i.b === "high") && !bset[normIoc(i.v)]; });
        download("kryptik_missing_indicators.csv", "indicator,type,score,severity\n" + l.map(function (i) { return [i.v, i.t, i.s, i.b].map(function (x) { var s = String(x); return /^[=+\-@]/.test(s) ? "'" + s : s; }).join(","); }).join("\n"), "text/csv");
        toast(fmt(l.length) + " indicators exported");
      };
    }
    draw();
  }
  window.Coverage = { render: render };
})();
