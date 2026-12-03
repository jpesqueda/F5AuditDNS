/* F5AuditDNS simple diagram: details panel, Wide IP selection and exports.
 * All content comes from the JSON blob written by diagram_data.py; this file
 * only displays it and concatenates the selected pieces.
 * renderMop() is a line-by-line port of mop.render_mop() (tests compare both).
 */
"use strict";

var FENCE = "```";
var BKP_WIDEIP = "/var/tmp/bkp_wideip.txt";
var BKP_POOL = "/var/tmp/bkp_pool.txt";
var BKP_SERVER = "/var/tmp/bkp_server.txt";

function mergeParts(parts) {
  var merged = {};
  parts.forEach(function (part) {
    Object.keys(part).forEach(function (key) {
      var value = part[key];
      if (Array.isArray(value)) { merged[key] = (merged[key] || []).concat(value); }
      else { merged[key] = (merged[key] || 0) + value; }
    });
  });
  return merged;
}

function renderMop(meta, parts, selection) {
  var p = mergeParts(parts);
  var get = function (k) { return p[k] || []; };
  var uniq = function (k) { return get(k).filter(function (x, i, a) { return a.indexOf(x) === i; }); };
  var out = [];
  var push = function (lines) { Array.prototype.push.apply(out, lines); };
  var block = function (lines) { push([FENCE].concat(lines.length ? lines : ["# Not applicable to this change"], [FENCE, ""])); };
  var chunks = function (items) {
    var lines = [];
    items.forEach(function (chunk, i) { if (i) { lines.push(""); } lines = lines.concat(chunk); });
    return lines;
  };
  var indent = function (items) { return items.length ? items.map(function (x) { return "  " + x; }) : ["  (none)"]; };

  push(["MOP - IP decommission on BIG-IP DNS (GTM)", "=".repeat(60),
        "Device: " + meta.host, "Snapshot: " + meta.snapshot, "Change: " + meta.change,
        "Generated: " + meta.generated + " by F5AuditDNS (offline, nothing was executed)"]);
  if (selection) { out.push("Scope: " + selection); }
  push(["", "Summary",
        "- IPs in the list: " + meta.ips_total + "  (found in GTM: " + meta.ips_found + ")",
        "- Pool members to remove: " + (p.members || 0),
        "- Wide IPs to delete completely: " + get("wip_delete").length,
        "- Wide IPs that stay (only a pool is removed): " + get("wip_detach").length,
        "- Pools to delete completely: " + get("pool_delete").length,
        "- Pools that stay (only members are removed): " + get("pool_keep").length,
        "- GSLB virtual servers to remove from GTM servers: " + (p.vs_count || 0)]);
  if (get("review").length) {
    push(["", "MANUAL REVIEW (not included in the delete commands):"].concat(get("review").map(function (r) { return "- " + r; })));
  }
  if (meta.not_found.length) { push(["", "IPs not referenced in GTM (no DNS change needed):", "  " + meta.not_found.join(", ")]); }
  if (meta.warnings.length) { push(["", "Warnings:"].concat(meta.warnings.map(function (w) { return "- " + w; }))); }
  push(["", "Notes",
        "- Run on ONE BIG-IP DNS of the sync group; the other members receive the change by sync.",
        "- Order: Wide IP -> pool from Wide IP -> members -> pool. BIG-IP does not allow deleting a pool",
        "  that is still assigned to a Wide IP.",
        "", "Wide IPs to delete:"]);
  push(indent(get("wip_delete")));
  out.push("Wide IPs that stay (the listed pool is removed):");
  push(indent(get("wip_detach")));
  out.push("Pools to delete:");
  push(indent(get("pool_delete")));
  out.push("Pools that stay (members are removed):");
  push(indent(get("pool_keep")));
  out.push("Virtual servers to remove (GTM server, virtual server, destination):");
  push(indent(get("vs_list")));
  if (uniq("empty_srv").length) {
    push(["GTM servers left without virtual servers (NOT deleted by this MOP; delete them only if the",
          "device itself was retired: tmsh delete gtm server <server>):"]);
    push(uniq("empty_srv").map(function (x) { return "  " + x; }));
  }
  push(["", "", "Procedure"]);

  var ucs = meta.cid ? "pre_change_" + meta.cid + ".ucs" : "pre_change.ucs";
  var lines = ["tmsh save sys ucs /var/local/ucs/" + ucs];
  get("bkp_wip").forEach(function (c, i) { lines.push(c + " " + (i === 0 ? ">" : ">>") + " " + BKP_WIDEIP); });
  get("bkp_pool").forEach(function (c, i) { lines.push(c + " " + (i === 0 ? ">" : ">>") + " " + BKP_POOL); });
  uniq("bkp_srv").forEach(function (c, i) { lines.push(c + " " + (i === 0 ? ">" : ">>") + " " + BKP_SERVER); });
  push(["1. Backups", ""]); block(lines);
  push(["2. Verify Wide IP", ""]); block(get("s2"));
  push(["3. Verify iRules", ""]); block(get("s3w").concat(get("s3p")));
  push(["4. Delete Wide IP (only if the whole Wide IP is deleted)", ""]); block(get("s4"));
  push(["5. Remove pool from Wide IP (the Wide IP stays and only one pool is removed)", ""]); block(get("s5"));
  push(["6. Remove pool members (partial or full)", ""]); block(get("s6"));
  push(["7. Verify pool", ""]); block(get("s7"));
  push(["8. Delete Pool (only if fully deleted)", ""]); block(chunks(get("s8")));
  push(["8.B Remove virtual servers from GTM server (after step 6 and 8: no pool member may use them)", ""]);
  block(chunks(get("s8b")));
  push(["9. Save config", ""]); block(["tmsh save sys config"]);

  push(["10.A Rollback (commands)",
        "The order is the reverse of the deletion: pool -> members -> Wide IP. Values (LB mode, order, etc.)",
        "were taken from the REST snapshot; compare them with the step 1 backup before running them.",
        "Step 0: Re-add virtual servers to GTM server (before the members of step 2)", ""]);
  block(get("r0"));
  push(["Step 1: Create pool", ""]);
  block(get("r1"));
  push(["Step 2: Add members", ""]); block(chunks(get("r2")));
  push(["Step 3: Create Wide IP / reassign pool", ""]);
  lines = ["# Scenario A (the Wide IP was deleted):"].concat(get("r3a").length ? get("r3a") : ["# (none)"]);
  lines = lines.concat(["", "# Scenario B (the Wide IP still exists, only the pool was removed):"],
                       get("r3b").length ? get("r3b") : ["# (none)"]);
  lines = lines.concat([""], get("r3l"));
  block(lines);
  push(["Step 4: Save and validate", ""]); block(["tmsh save sys config"].concat(get("r4w"), get("r4p"), uniq("r4s")));
  var keepOnly = p.keep_only || 0;
  push(["Scenario C (only members were removed): step 2 and step 4 are enough." +
        (keepOnly ? " Applies to " + keepOnly + " pool(s) that stay." : ""), ""]);

  push(["10.B Rollback - If possible (if the backup files exist)", ""]);
  lines = [];
  if (get("bkp_srv").length) { lines.push("tmsh load sys config verify merge file " + BKP_SERVER, "tmsh load sys config merge file " + BKP_SERVER); }
  if (get("bkp_pool").length) { lines.push("tmsh load sys config verify merge file " + BKP_POOL, "tmsh load sys config merge file " + BKP_POOL); }
  if (get("bkp_wip").length) { lines.push("tmsh load sys config verify merge file " + BKP_WIDEIP, "tmsh load sys config merge file " + BKP_WIDEIP); }
  block(lines.concat(["tmsh save sys config"]));
  return out.join("\n").replace(/\s+$/, "") + "\n";
}

if (typeof module !== "undefined") { module.exports = { renderMop: renderMop }; }

/* ------------------------------------------------------------------ page */
if (typeof document !== "undefined") {
  (function () {
    var DATA = JSON.parse(document.getElementById("f5data").textContent);
    var boxes = Array.prototype.slice.call(document.querySelectorAll("input.sel"));
    var esc = function (t) { return String(t).replace(/[&<>"]/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]; }); };
    var now = function () { return new Date().toISOString().slice(0, 16).replace("T", " ") + " UTC"; };
    var stamp = function () { return new Date().toISOString().slice(0, 16).replace(/[-:]/g, "").replace("T", "_"); };

    function selected() { return boxes.filter(function (b) { return b.checked; }).map(function (b) { return +b.dataset.g; }); }

    function refresh() {
      var sel = selected();
      document.getElementById("selcount").textContent = sel.length + " selected";
      ["btn-mop", "btn-report"].forEach(function (id) { var b = document.getElementById(id); if (b) { b.disabled = !sel.length; } });
      boxes.forEach(function (b) { b.closest(".group").classList.toggle("picked", b.checked); });
    }

    // Wide IPs of one change unit share pools: select / clear them together.
    boxes.forEach(function (box) {
      box.addEventListener("change", function () {
        var unit = DATA.groups[+box.dataset.g].unit;
        if (unit !== null && unit !== undefined) {
          boxes.forEach(function (other) { if (DATA.groups[+other.dataset.g].unit === unit) { other.checked = box.checked; } });
        }
        refresh();
      });
    });
    window.selectVisible = function (on) {
      boxes.forEach(function (b) { if (!on || !b.closest(".group").classList.contains("hidden")) { b.checked = !!on; } });
      if (on) { boxes.forEach(function (b) { if (b.checked) { b.dispatchEvent(new Event("change")); } }); }
      refresh();
    };

    function download(name, text) {
      var a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
      a.download = name;
      document.body.appendChild(a); a.click();
      setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 500);
    }

    window.exportMop = function () {
      var units = [];
      selected().forEach(function (g) { var u = DATA.groups[g].unit; if (u !== null && units.indexOf(u) < 0) { units.push(u); } });
      units.sort(function (a, b) { return a - b; });
      var wips = [];
      units.forEach(function (u) { wips = wips.concat(DATA.units[u].wideips); });
      var meta = Object.assign({}, DATA.meta, { generated: now() });
      var text = renderMop(meta, units.map(function (u) { return DATA.units[u].parts; }),
                           "selection of " + wips.length + " Wide IP(s) from the diagram: " + wips.join(", "));
      download("MOP_F5DNS_selection_" + stamp() + ".txt", text);
    };

    window.exportReport = function () {
      var sel = selected();
      var lines = ["F5AuditDNS - selection report", "Device: " + DATA.device, "Snapshot: " + DATA.snapshot,
                   "Generated: " + now() + " (offline, read only)", "Selected: " + sel.length, ""];
      sel.forEach(function (g) { lines.push("  - " + DATA.groups[g].title); });
      lines.push("");
      sel.forEach(function (g) { lines.push(DATA.groups[g].report); lines.push(""); });
      download((DATA.device || "F5DNS") + "_selection_report_" + stamp() + ".txt", lines.join("\n"));
    };

    // Details panel.
    var panel = document.getElementById("panel");
    window.closePanel = function () { panel.classList.remove("open"); document.body.classList.remove("panel-open");
      document.querySelectorAll(".node.active").forEach(function (n) { n.classList.remove("active"); }); };
    document.querySelectorAll(".node[data-id]").forEach(function (node) {
      node.addEventListener("click", function () {
        var info = DATA.info[node.dataset.id];
        if (!info) { return; }
        document.querySelectorAll(".node.active").forEach(function (n) { n.classList.remove("active"); });
        document.querySelectorAll('.node[data-id="' + CSS.escape(node.dataset.id) + '"]').forEach(function (n) { n.classList.add("active"); });
        var rows = info.rows.map(function (r) {
          return "<tr><th>" + esc(r[0]) + "</th><td>" + esc(r[1]).replace(/\n/g, "<br>") + "</td></tr>";
        }).join("");
        panel.querySelector(".body").innerHTML =
          '<div class="kind">' + esc(info.kind) + "</div><h2>" + esc(info.title) + "</h2><table>" + rows + "</table>" +
          (info.raw ? "<details><summary>REST properties</summary><pre>" + esc(info.raw) + "</pre></details>" : "");
        panel.classList.add("open"); document.body.classList.add("panel-open");
      });
    });
    document.addEventListener("keydown", function (e) { if (e.key === "Escape") { window.closePanel(); } });
    refresh();
  })();
}
