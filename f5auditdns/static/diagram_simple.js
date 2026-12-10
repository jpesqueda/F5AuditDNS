/* F5AuditDNS simple diagram: details panel, Wide IP selection, objects marked
 * for deletion and exports. The MOP is built in the browser by F5Planner
 * (diagram_planner.js, a port of the Python planner) from the JSON blobs that
 * diagram_data.py writes into the page.
 */
"use strict";

/* ------------------------------------------------------------------ page */
if (typeof document !== "undefined") {
  (function () {
    var DATA = JSON.parse(document.getElementById("f5data").textContent);
    var PLAN = JSON.parse(document.getElementById("f5plan").textContent);
    var boxes = Array.prototype.slice.call(document.querySelectorAll("input.sel"));
    var esc = function (t) { return String(t).replace(/[&<>"]/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]; }); };
    var now = function () { return new Date().toISOString().slice(0, 16).replace("T", " ") + " UTC"; };
    var stamp = function () { return new Date().toISOString().slice(0, 16).replace(/[-:]/g, "").replace("T", "_"); };
    var KINDS = { w: "Wide IP", p: "Pool", m: "Pool member", v: "Virtual server", s: "GTM server" };
    var known = {};
    PLAN.wideips.forEach(function (w) { known[w.id] = true; });
    PLAN.pools.forEach(function (p) { known[p.id] = true; });
    PLAN.members.forEach(function (m) { known[m.id] = m; });
    PLAN.virtuals.forEach(function (r) { known["v|" + r[0] + "|" + r[1]] = true; });
    PLAN.servers.forEach(function (r) { known["s|" + r[0]] = true; });

    /* ---- objects marked for deletion (kept per device/snapshot in this browser) */
    var STORE = "f5auditdns-marks|" + DATA.device + "|" + DATA.snapshot;
    // an exported copy (window.F5_EXPORT_MARKS) starts with its own marks and never writes to storage
    var marks = [];
    if (window.F5_EXPORT_MARKS) { marks = window.F5_EXPORT_MARKS.slice(); } else {
      try { marks = JSON.parse(localStorage.getItem(STORE) || "[]").filter(function (id) { return known[id]; }); } catch (e) { marks = []; }
    }
    function save() {
      if (window.F5_EXPORT_MARKS) { return; }
      try { localStorage.setItem(STORE, JSON.stringify(marks)); } catch (e) { /* storage not available */ }
    }
    function isMarked(id) { return marks.indexOf(id) >= 0; }
    function label(id) {
      var parts = id.split("|"), kind = parts[0];
      if (kind === "w" || kind === "p") { return KINDS[kind] + " " + parts.slice(2).join("|") + " [" + parts[1].toUpperCase() + "]"; }
      if (kind === "m") { return "Member " + parts[3] + " of pool " + parts[2]; }
      if (kind === "v") { return "Virtual server " + parts[2] + " on " + parts[1]; }
      return KINDS[kind] + " " + parts.slice(1).join("|");
    }
    /* An object the plan already deletes cannot be marked again: either the IP-list plan
     * deletes it (DELETE / REMOVE label) or the current selection and marks do. */
    var covered = {}, live = {}, base = {};
    function blockedWhy(id) {
      if (isMarked(id)) { return ""; }
      if (DATA.actions && DATA.actions[id]) { return "Already DELETE in the plan of the IP list: tick its Wide IP to include it in the MOP"; }
      return "";
    }
    function planFor(markList) {
      var s = selection(markList);
      return F5Planner.plan(PLAN, s.sel);
    }
    function setMarks(ids, on) {
      var added = [];
      ids.forEach(function (id) {
        if (!known[id]) { return; }
        var i = marks.indexOf(id);
        if (on && i < 0 && !blockedWhy(id)) { marks.push(id); added.push(id); }
        if (!on && i >= 0) { marks.splice(i, 1); }
      });
      // every mark stays exactly as the user set it: nothing is added or removed on its own
      save(); refresh();
    }
    window.toggleMark = function (id) { setMarks([id], !isMarked(id)); if (panel.classList.contains("open")) { reopen(); } };

    /* ---- selection -> planner input */
    function selected() { return boxes.filter(function (b) { return b.checked; }).map(function (b) { return +b.dataset.g; }); }
    function selection(markList) {
      var mk = markList || marks;
      var pools = [], orphan = [], wips = [];
      selected().forEach(function (g) {
        var grp = DATA.groups[g];
        (grp.pool_ids || []).forEach(function (pid) { if (pools.indexOf(pid) < 0) { pools.push(pid); } });
        if (grp.kind === "w") { wips.push(grp.title); }
        if (grp.kind === "v" && grp.server && orphan.indexOf(grp.server) < 0) { orphan.push(grp.server); }
      });
      var of = function (k) { return mk.filter(function (id) { return id.charAt(0) === k; }); };
      return {
        wideips: wips,
        sel: { pools: pools, orphan_servers: orphan, del_pools: of("p"), del_wideips: of("w"), del_members: of("m"),
               del_virtuals: of("v"), del_servers: of("s").map(function (id) { return id.slice(2); }) }
      };
    }

    /* Groups that show an object (a marked virtual server is shown by its pool members). */
    var groupsOf = {};
    document.querySelectorAll(".group").forEach(function (grp) {
      var box = grp.querySelector("input.sel");
      if (!box) { return; }
      var g = +box.dataset.g;
      grp.querySelectorAll(".node[data-id]").forEach(function (n) {
        var ids = [n.dataset.id];
        if (known[n.dataset.id] && known[n.dataset.id].vs) { ids.push(known[n.dataset.id].vs); }
        ids.forEach(function (id) { var l = groupsOf[id] || (groupsOf[id] = []); if (l.indexOf(g) < 0) { l.push(g); } });
      });
    });

    /* ---- summary cards: the IP-list totals when nothing is selected, otherwise the selection's */
    var SUMMARY = document.querySelector(".summary"), SUMMARY_HTML = SUMMARY ? SUMMARY.innerHTML : "";
    var short = function (path) { return String(path).split("/").pop(); };
    function card(css, title, items) {
      var lis = items.slice(0, 500).map(function (i) { return "<li>" + esc(i) + "</li>"; }).join("");
      var more = items.length ? "<details><summary>show list</summary><ul>" + lis + "</ul></details>" : "";
      return '<div class="card ' + css + '"><b>' + items.length + "</b>" + esc(title) + more + "</div>";
    }
    function renderCards() {
      if (!SUMMARY) { return; }
      if (!selected().length && !marks.length) { SUMMARY.innerHTML = SUMMARY_HTML; return; }
      var pl = F5Planner.plan(PLAN, selection().sel), out = [];
      var of = function (list, action) { return list.filter(function (x) { return x.action === action; }); };
      out.push(card("del", "Wide IPs to delete", of(pl.wideips, "DELETE").map(function (w) { return w.wideip.path; })));
      out.push(card("mod", "Wide IPs that stay (a pool is removed)", of(pl.wideips, "DETACH").map(function (w) {
        return w.wideip.path + "  \u2190  " + w.detach.map(function (r) { return short(r[5]); }).join(", ");
      })));
      out.push(card("del", "Pools to delete", of(pl.pools, "DELETE").map(function (pa) { return pa.pool.path; })));
      out.push(card("keep", "Pools that stay (members are removed)", of(pl.pools, "KEEP").map(function (pa) {
        return pa.pool.path + "  (" + pa.remaining.length + " left)";
      })));
      out.push(card("del", "Pool members to remove", pl.members.map(function (ma) {
        return ma.member.endpoint + "  " + ma.member.name;
      })));
      out.push(card("del", "GSLB virtual servers to remove", pl.virtuals.map(function (va) {
        return va.virtual.server + "  " + va.virtual.name + "  (" + va.virtual.endpoint + ")" + (va.pools.length ? "" : "  - no pool");
      })));
      out.push(card("info", "IPs not referenced in GTM", PLAN.meta.not_found || []));
      if (pl.servers.length) { out.push(card("del", "GTM servers to delete", pl.servers.map(function (sv) { return sv.server; }))); }
      if (pl.empty_servers.length) {
        out.push(card("mod", "GTM servers left without virtual servers (not deleted)", pl.empty_servers.slice()));
      }
      var review = of(pl.pools, "REVIEW").map(function (pa) { return pa.pool.path + ": " + pa.reasons.join("; "); })
        .concat(of(pl.wideips, "REVIEW").map(function (wa) { return wa.wideip.path + ": " + wa.reasons.join("; "); }));
      if (review.length) { out.push(card("mod", "Manual review", review)); }
      SUMMARY.innerHTML = out.join("");
    }

    /* Colours: the IP-list plan keeps its own colours (drawn by Python). Only the objects you
     * mark by hand turn purple, labelled DELETE. What their removal implies (a pool left with
     * fewer members, a Wide IP left without pools) is explained in the side panel, not painted. */
    var PURPLE = { fill: "#f5f3ff", stroke: "#7c3aed" };
    function paint() {
      document.querySelectorAll(".node[data-id]").forEach(function (n) {
        var id = n.dataset.id, rect = n.querySelector("rect"), badge = n.querySelector(".badge");
        if (!rect) { return; }
        if (n.dataset.of === undefined) {
          n.dataset.of = rect.getAttribute("fill"); n.dataset.os = rect.getAttribute("stroke");
          n.dataset.ob = badge ? badge.textContent : ""; n.dataset.oc = badge ? badge.getAttribute("fill") : "";
        }
        // a member is also marked when you mark its virtual server by hand (the VS is drawn on the member)
        var vsOf = known[id] && known[id].vs, marked = isMarked(id) || (!!vsOf && isMarked(vsOf));
        n.classList.toggle("live", marked);
        if (marked) {
          rect.setAttribute("fill", PURPLE.fill); rect.setAttribute("stroke", PURPLE.stroke);
          if (badge) { badge.textContent = "DELETE"; badge.setAttribute("fill", PURPLE.stroke); }
        } else {
          rect.setAttribute("fill", n.dataset.of); rect.setAttribute("stroke", n.dataset.os);
          if (badge) { badge.textContent = n.dataset.ob; badge.setAttribute("fill", n.dataset.oc); }
        }
      });
    }

    function refresh() {
      var sel = selected();
      var withMarks = planFor(marks);
      covered = F5Planner.deletedIds(withMarks);
      live = F5Planner.labels(withMarks);
      base = F5Planner.labels(planFor([]));
      paint();
      renderCards();
      document.getElementById("selcount").textContent = sel.length + " selected";
      var mk = document.getElementById("btn-marks");
      ["btn-mop", "btn-report", "btn-xlsx"].forEach(function (id) {
        var b = document.getElementById(id);
        if (b) { b.disabled = !sel.length && !marks.length; }
      });
      mk.textContent = "Delete list (" + marks.length + ")"; mk.classList.toggle("has", marks.length > 0);
      boxes.forEach(function (b) { b.closest(".group").classList.toggle("picked", b.checked); });
      document.querySelectorAll(".node[data-id]").forEach(function (n) { n.classList.toggle("marked", isMarked(n.dataset.id)); });
      document.querySelectorAll(".markbtn").forEach(function (b) {
        var ids = JSON.parse(b.dataset.marks);
        var on = ids.every(isMarked), why = ids.map(blockedWhy).filter(Boolean);
        b.classList.toggle("on", on);
        b.disabled = !on && why.length === ids.length;
        b.title = b.disabled ? why[0] : on ? "Click to unmark" : "Add to the delete list";
      });
    }

    // Each box selects only its own group: the planner adds what depends on it (for example the
    // other Wide IPs that must drop a pool that is deleted), and keeps what is still used elsewhere.
    // The box only adds the group's pools to the scope of the MOP (its members are matched by IP).
    // It never changes the delete list: each object is marked on its own.
    boxes.forEach(function (box) {
      box.addEventListener("change", function () {
        refresh();
        if (panel.classList.contains("open")) { reopen(); }
      });
    });
    window.clearAll = function () {
      boxes.forEach(function (b) { b.checked = false; });
      marks = []; save(); refresh();
      if (panel.classList.contains("open")) { reopen(); }
    };
    window.selectVisible = function (on) {
      boxes.forEach(function (b) {
        var g = b.closest(".group");
        if (!on || (!g.classList.contains("hidden") && !g.classList.contains("finding"))) { b.checked = !!on; }
      });
      refresh();
    };
    document.querySelectorAll(".markbtn").forEach(function (b) {
      b.addEventListener("click", function (e) {
        e.preventDefault();
        var ids = JSON.parse(b.dataset.marks);
        setMarks(ids, !ids.every(isMarked));
      });
    });

    function download(name, text) {
      var a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
      a.download = name;
      document.body.appendChild(a); a.click();
      setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 500);
    }
    function scope(s) {
      var wips = s.wideips, bits = [];
      if (wips.length) { bits.push("selection of " + wips.length + " Wide IP(s) from the diagram: " + wips.join(", ")); }
      selection().sel.orphan_servers.forEach(function (srv) { bits.push("virtual servers without pool on " + srv); });
      if (marks.length) { bits.push(marks.length + " object(s) marked for deletion in the diagram"); }
      return bits.join("; ");
    }

    window.exportMop = function () {
      var s = selection();
      download("MOP_F5DNS_selection_" + stamp() + ".txt", F5Planner.buildMop(PLAN, s.sel, now(), scope(s)));
    };

    window.exportReport = function () {
      var s = selection();
      var text = F5Planner.report(PLAN, F5Planner.plan(PLAN, s.sel), { device: DATA.device, selected: selected().length, marks: marks });
      download((DATA.device || "F5DNS") + "_selection-report_" + stamp() + ".txt", text);
    };

    /* Export diagram: a copy of this page with only the selected Wide IPs and the marks inside them */
    window.exportDiagram = function () {
      var on = {}; selected().forEach(function (g) { on[g] = true; });
      if (!selected().length) { alert("Select at least one Wide IP group first."); return; }
      var doc = document.documentElement.cloneNode(true);
      var kept = [];
      doc.querySelectorAll(".group").forEach(function (el) {
        var box = el.querySelector("input.sel[data-g]");
        if (!box || !on[+box.dataset.g]) { el.parentNode.removeChild(el); return; }
        box.setAttribute("checked", "");
        kept.push(el);
      });
      // keep only the marks whose object is drawn in a kept group
      var inKept = {};
      kept.forEach(function (el) { el.querySelectorAll("[data-id]").forEach(function (n) { inKept[n.dataset.id] = true; }); });
      var exportMarks = marks.filter(function (id) { return inKept[id]; });
      var init = document.createElement("script");
      init.textContent = "window.F5_EXPORT_MARKS = " + JSON.stringify(exportMarks).split("<").join("\\u003c") + ";";
      doc.querySelector("head").insertBefore(init, doc.querySelector("head").firstChild);
      var title = doc.querySelector("title");
      if (title) { title.textContent = (title.textContent || "") + " (selection)"; }
      var text = "<!DOCTYPE html>\n" + doc.outerHTML;
      var a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([text], { type: "text/html;charset=utf-8" }));
      a.download = (DATA.device || "F5DNS") + "_F5DNS_diagram_selection_" + stamp() + ".html";
      document.body.appendChild(a); a.click();
      setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 500);
    };

    /* Export Excel: the user picks the decom workbook; a copy with only the selection is written. */
    var picker = document.getElementById("xlsx-file");
    window.exportExcel = function () {
      if (typeof DecompressionStream === "undefined" || typeof CompressionStream === "undefined") {
        alert("This browser cannot write .xlsx files. Use a current Edge, Chrome or Firefox.");
        return;
      }
      // the browser may only read a file the user picks: explain which one, then open the picker
      current = "__xlsx__";
      var name = (DATA.device || "<hostname>") + "_F5auditdns.xlsx";
      open('<div class="kind">Export Excel</div><h2>Selection copy of the decom workbook</h2>' +
        "<p>Pick the workbook that <code>decom</code> wrote next to this diagram: <b>" + esc(name) + "</b>.</p>" +
        "<p>A copy is downloaded with only the rows of the selected Wide IPs and the objects in the delete list " +
        "(same colours, yellow IPs and filters). The original file is not changed and nothing leaves this computer.</p>" +
        '<p><button type="button" class="primary" id="xlsx-pick">Choose ' + esc(name) + "…</button></p>" +
        '<p id="xlsx-status" style="font-size:12px;color:#64748b"></p>');
      document.getElementById("xlsx-pick").onclick = function () { picker.value = ""; picker.click(); };
    };
    picker.addEventListener("change", function () {
      var file = picker.files && picker.files[0];
      if (!file) { return; }
      var s = selection(), pl = F5Planner.plan(PLAN, s.sel);
      var extra = [["", ""], ["Selection export", "Exported from the diagram on " + now() + " (read only)"],
                   ["Scope", scope(s) || "-"],
                   ["Note", "The metrics above describe the whole device. Other sheets keep only the rows of the selection; " +
                            "Collection Health and Cleanup Procedure are copied unchanged."]];
      var status = document.getElementById("xlsx-status");
      if (status) { status.textContent = "Reading " + file.name + "…"; }
      file.arrayBuffer().then(function (buf) {
        return F5Xlsx.filterWorkbook(buf, F5Planner.excelScope(PLAN, pl), extra);
      }).then(function (res) {
        if (res.host && DATA.device && res.host !== DATA.device &&
            !confirm("This workbook is for " + res.host + ", but the diagram is for " + DATA.device + ". Export anyway?")) { return; }
        var a = document.createElement("a");
        a.href = URL.createObjectURL(res.blob);
        a.download = (DATA.device || "F5DNS") + "_F5auditdns_selection_" + stamp() + ".xlsx";
        document.body.appendChild(a); a.click();
        setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 500);
        if (status) {
          status.textContent = "Done: " + a.download + " — " + res.sheets.filter(function (x) { return x[2] && x[1] !== x[2]; })
            .map(function (x) { return x[0] + " " + x[1] + "/" + x[2]; }).join(", ");
        }
      }).catch(function (e) { if (status) { status.textContent = ""; } alert("Export Excel failed: " + e.message); });
    });

    /* ---- side panel: node details or the delete list */
    var panel = document.getElementById("panel"), current = null;
    function open(html) {
      // keep the header (filter, export buttons) usable: the panel starts below it
      var top = document.querySelector("header").offsetHeight;
      panel.style.top = top + "px"; panel.style.height = "calc(100% - " + top + "px)";
      panel.querySelector(".body").innerHTML = html; panel.classList.add("open"); document.body.classList.add("panel-open");
    }
    function reopen() {
      if (current === "__marks__") { window.showMarks(); } else if (current && current !== "__xlsx__") { showNode(current); }
    }
    window.closePanel = function () {
      current = null; panel.classList.remove("open"); document.body.classList.remove("panel-open");
      document.querySelectorAll(".node.active").forEach(function (n) { n.classList.remove("active"); });
    };
    function markButton(id, text) {
      var why = blockedWhy(id);
      if (why) { return '<button type="button" disabled title="' + esc(why) + '">' + esc(why) + "</button> "; }
      return '<button type="button" class="' + (isMarked(id) ? "" : "mark") + '" data-toggle="' + esc(id) + '">' +
        esc(isMarked(id) ? "Unmark (" + text + ")" : "Mark for deletion: " + text) + "</button> ";
    }
    function showNode(id) {
      var info = DATA.info[id];
      if (!info) { return; }
      current = id;
      document.querySelectorAll(".node.active").forEach(function (n) { n.classList.remove("active"); });
      document.querySelectorAll('.node[data-id="' + CSS.escape(id) + '"]').forEach(function (n) { n.classList.add("active"); });
      var rows = info.rows.map(function (r) {
        return "<tr><th>" + esc(r[0] === "Plan" ? "Plan (IP list only)" : r[0]) + "</th><td>" + esc(r[1]).replace(/\n/g, "<br>") + "</td></tr>";
      }).join("");
      var kind = id.charAt(0), buttons = "";
      if (known[id]) { buttons += markButton(id, KINDS[kind].toLowerCase()); }
      if (kind === "m" && known[id] && known[known[id].vs]) { buttons += markButton(known[id].vs, "its virtual server"); }
      var hint = kind === "w" ? "Its pools are deleted too when no other Wide IP uses them."
        : kind === "s" ? "All its virtual servers are removed first (and the pool members that use them)."
        : kind === "p" ? "The pool is detached from its Wide IPs and deleted. The Wide IPs stay, even without pools, unless you mark them too."
        : kind === "v" ? "Pool members that use it are removed first; their pools stay, even empty, unless you mark them." : kind === "m" ? "Only this member is removed; the pool stays, even empty, unless you mark it." : "";
      var lv = live[id], liveLine = "";
      if (lv) {
        liveLine = '<p style="font-size:12px;background:#f5f3ff;border-left:4px solid #7c3aed;padding:6px 8px">' +
          "<b>With your selection and delete list: " + esc(lv[0]) + "</b><br>" + esc(lv[1]) + "</p>";
      }
      open('<div class="kind">' + esc(info.kind) + "</div><h2>" + esc(info.title) + "</h2>" + liveLine +
        (buttons ? '<p>' + buttons + '</p><p style="font-size:12px;color:#64748b">' + esc(hint) + "</p>" : "") +
        "<table>" + rows + "</table>" +
        (info.raw ? "<details><summary>REST properties</summary><pre>" + esc(info.raw) + "</pre></details>" : ""));
    }
    window.showMarks = function () {
      current = "__marks__";
      var s = selection(), pl = F5Planner.plan(PLAN, s.sel);
      var count = function (items, action) { return items.filter(function (x) { return !action || x.action === action; }).length; };
      var review = count(pl.pools, "REVIEW") + count(pl.wideips, "REVIEW");
      var empties = PLAN.pools.filter(function (p) { return !p.members.length; }).map(function (p) { return p.id; });
      var list = marks.map(function (id) {
        return "<li><span>" + esc(label(id)) + '</span><a data-toggle="' + esc(id) + '" title="Unmark">✕</a></li>';
      }).join("");
      open('<div class="kind">Delete list</div><h2>' + marks.length + " object(s) marked</h2>" +
        "<p>" + '<button type="button" id="mark-empty">Mark all empty pools (' + empties.length + ")</button> " +
        (marks.length ? '<button type="button" id="mark-clear">Clear the list</button>' : "") + "</p>" +
        (list ? '<ul class="marks" style="list-style:none;padding:0">' + list + "</ul>"
              : '<p style="color:#64748b">Double-click a box in the diagram to mark it for deletion (double-click again to unmark), or use the buttons in the group headers. ' +
                'Turn on "Cleanup findings" to see empty pools, Wide IPs without pools and unused objects.</p>') +
        '<div class="preview"><b>Export MOP preview</b> (selected Wide IPs + this list)<br>' +
        "Pool members removed: " + pl.members.length + "<br>Wide IPs deleted: " + count(pl.wideips, "DELETE") +
        " · pool removed from Wide IP: " + count(pl.wideips, "DETACH") + "<br>Pools deleted: " + count(pl.pools, "DELETE") +
        " · pools that stay: " + count(pl.pools, "KEEP") + "<br>Virtual servers removed: " + pl.virtuals.length +
        " · GTM servers deleted: " + pl.servers.length +
        (review ? '<br><b style="color:#9a3412">Manual review: ' + review + "</b> (blocked by topology, distributed-app or iRule; listed in the MOP)" : "") +
        "</div>");
      var me = document.getElementById("mark-empty"), mc = document.getElementById("mark-clear");
      if (me) { me.onclick = function () { setMarks(empties, true); window.showMarks(); }; me.disabled = !empties.some(function (id) { return !blockedWhy(id); }); }
      if (mc) { mc.onclick = function () { setMarks(marks.slice(), false); window.showMarks(); }; }
    };
    panel.addEventListener("click", function (e) {
      var t = e.target.closest("[data-toggle]");
      if (t) { window.toggleMark(t.dataset.toggle); }
    });
    document.querySelectorAll(".node[data-id]").forEach(function (node) {
      // the details panel waits briefly, so a double click does not open it and shift the diagram
      var clickTimer = null;
      node.addEventListener("click", function () {
        clearTimeout(clickTimer);
        clickTimer = setTimeout(function () { showNode(node.dataset.id); }, 250);
      });
      // double click marks the object for deletion, or unmarks it when it is already marked
      node.addEventListener("dblclick", function (e) {
        e.preventDefault();
        clearTimeout(clickTimer);
        var id = node.dataset.id;
        if (!known[id]) { return; }
        if (!isMarked(id) && blockedWhy(id)) { showNode(id); return; }
        window.toggleMark(id);
      });
    });
    document.addEventListener("keydown", function (e) { if (e.key === "Escape") { window.closePanel(); } });
    refresh();
  })();
}
