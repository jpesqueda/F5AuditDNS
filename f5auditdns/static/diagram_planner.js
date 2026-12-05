/* F5AuditDNS in-browser planner.
 *
 * Line-by-line port of decom.build_plan(), mop.mop_parts() and mop.render_mop()
 * so the diagram can build a MOP for any selection (Wide IPs of the IP list
 * plus objects marked for deletion). Commands that need REST attributes come
 * pre-rendered from Python (diagram_data.planner_data). Tests run this file in
 * Node and compare its output with Python byte for byte: keep both in step.
 */
"use strict";

var F5Planner = (function () {
  var DELETE = "DELETE", DETACH = "DETACH", KEEP = "KEEP", REVIEW = "REVIEW";
  var BKP_WIDEIP = "/var/tmp/bkp_wideip.txt", BKP_POOL = "/var/tmp/bkp_pool.txt", BKP_SERVER = "/var/tmp/bkp_server.txt";
  var NA = "# Not applicable to this change";

  function shortName(path) { var parts = String(path).split("/"); return parts[parts.length - 1]; }
  function uniq(items) { return items.filter(function (x, i) { return items.indexOf(x) === i; }); }
  function setOf(items) { var s = {}; (items || []).forEach(function (x) { s[x] = true; }); return s; }

  function index(D) {
    if (D._ix) { return D._ix; }
    var ix = { W: {}, P: {}, M: {}, V: [], Vid: {}, S: [], Sid: {} };
    D.wideips.forEach(function (w) { ix.W[w.id] = w; });
    D.pools.forEach(function (p) { ix.P[p.id] = p; });
    D.members.forEach(function (m) { ix.M[m.id] = m; });
    D.virtuals.forEach(function (r) {
      var v = { id: "v|" + r[0] + "|" + r[1], server: r[0], name: r[1], ipaddr: r[2], endpoint: r[3], opts: r[4], ip: r[5],
                health: r[6] || "-", state: r[7] || "enabled" };
      ix.V.push(v); ix.Vid[v.id] = v;
    });
    D.servers.forEach(function (r) {
      var s = { id: "s|" + r[0], path: r[0], vs_total: r[1], discovery: r[2], create: r[3] };
      ix.S.push(s); ix.Sid[s.path] = s;
    });
    D._ix = ix;
    return ix;
  }

  /* sel: {pools: [pool ids] or null, orphan_servers: [server paths] or null,
   *       del_pools, del_wideips, del_members, del_virtuals: [ids], del_servers: [server paths]} */
  function plan(D, sel) {
    var ix = index(D);
    var selPools = sel.pools ? setOf(sel.pools) : null;
    var orphan = sel.orphan_servers ? setOf(sel.orphan_servers) : null;
    var selDelPools = setOf(sel.del_pools), selDelWips = setOf(sel.del_wideips), delMembers = setOf(sel.del_members);
    var delServers = setOf(sel.del_servers);
    var out = { members: [], pools: [], wideips: [], virtuals: [], servers: [], empty_servers: [],
                warnings: D.meta.warnings.slice() };

    // 0) explicit deletions, expanded: server -> its VSs; Wide IP -> pools nobody else uses
    var delVirtuals = setOf(sel.del_virtuals);
    ix.V.forEach(function (v) { if (delServers[v.server]) { delVirtuals[v.id] = true; } });
    var delPools = setOf(sel.del_pools);
    Object.keys(selDelWips).sort().forEach(function (wid) {
      (ix.W[wid].refs || []).forEach(function (ref) {
        var pool = ix.P[ref[0]];
        if (pool && pool.users.every(function (u) { return selDelWips[u]; })) { delPools[ref[0]] = true; }
      });
    });
    var blockedPools = {};
    Object.keys(delPools).forEach(function (pid) { if (ix.P[pid].hard.length) { blockedPools[pid] = true; } });

    // 1) members. Objects removed by hand never delete their parent on their own: a pool or
    // Wide IP left empty that way stays, unless it is marked too.
    var removed = {}, byHand = {};
    D.pools.forEach(function (pool) {
      pool.members.forEach(function (mid) {
        var m = ix.M[mid], source = null;
        var byIp = !!(m.ip && (!selPools || selPools[pool.id]));
        if (!byIp && (delMembers[mid] || delVirtuals[m.vs] || (delPools[pool.id] && !blockedPools[pool.id]))) { byHand[mid] = true; }
        if (byIp) { source = m.ip; }
        else if (delMembers[mid]) { source = "selected in the diagram"; }
        else if (delVirtuals[m.vs]) { source = "its virtual server " + m.virtual + " is deleted"; }
        else if (delPools[pool.id] && !blockedPools[pool.id]) { source = "pool " + pool.path + " is deleted"; }
        if (source !== null) { removed[mid] = source; out.members.push({ member: m, pool: pool, source: source }); }
      });
    });

    // 2) pools
    var actions = {}, order = [];
    D.pools.forEach(function (pool) {
      var gone = pool.members.filter(function (mid) { return removed[mid] !== undefined; });
      if (!gone.length && !delPools[pool.id]) { return; }
      var pa = { pool: pool, removed: gone.map(function (mid) { return ix.M[mid]; }),
                 remaining: pool.members.filter(function (mid) { return removed[mid] === undefined; }),
                 action: KEEP, reasons: [] };
      if (delPools[pool.id]) {
        if (pool.hard.length) { pa.action = REVIEW; pa.reasons = pool.hard.concat(["selected for deletion"]); }
        else {
          pa.action = DELETE;
          pa.reasons = [selDelPools[pool.id] ? "selected for deletion" : "only used by deleted Wide IP(s)"]
            .concat(pool.soft.map(function (r) { return r + " - check step 3"; }));
        }
      } else if (!pa.remaining.length && gone.some(function (mid) { return byHand[mid]; })) {
        pa.reasons = ["Left without members: it stays because it was not selected for deletion"];
      } else if (!pa.remaining.length) {
        if (pool.hard.length || pool.soft.length) { pa.action = REVIEW; pa.reasons = pool.hard.concat(pool.soft); }
        else { pa.action = DELETE; }
      }
      actions[pool.id] = pa; order.push(pool.id);
    });

    // 3) Wide IPs - iterate until stable
    var blocked = {}, wipActions;
    for (;;) {
      var deleting = {}, changed = false;
      order.forEach(function (pid) { if (actions[pid].action === DELETE) { deleting[pid] = true; } });
      wipActions = [];
      D.wideips.forEach(function (w) {
        var refs = w.refs || [];
        var detach = refs.filter(function (r) { return deleting[r[0]]; });
        var explicit = !!selDelWips[w.id];
        if (!detach.length && !explicit) { return; }
        var wa = { wideip: w, detach: detach, remaining: refs.filter(function (r) { return !deleting[r[0]]; }),
                   action: DETACH, reasons: [] };
        var kept = !explicit && !wa.remaining.length && detach.some(function (r) { return delPools[r[0]]; });
        if (kept) {
          wa.reasons = ["Left without pools: it stays because it was not selected for deletion"];
        } else if (explicit || !wa.remaining.length) {
          var block = explicit ? w.hard.slice() : w.hard.concat(w.soft);
          if (block.length) {
            wa.action = REVIEW; wa.reasons = block.concat(explicit ? ["selected for deletion"] : []);
            blocked[w.id] = wa;
            detach.forEach(function (r) {
              var pa = actions[r[0]];
              pa.action = REVIEW; pa.reasons.push("Pool of Wide IP " + w.path + ", which is under review");
            });
            wa.detach = []; wa.remaining = refs.slice();
            if (detach.length) { changed = true; }
          } else {
            wa.action = DELETE;
            if (explicit) { wa.reasons = ["selected for deletion"].concat(w.soft.map(function (r) { return r + " - check step 3"; })); }
          }
        } else if (wa.remaining.every(function (r) { return r[1] === "LAST_RESORT"; })) {
          wa.reasons.push("Only the last-resort pool remains");
        }
        wipActions.push(wa);
      });
      if (!changed) { break; }
    }
    out.pools = order.map(function (pid) { return actions[pid]; });
    var byWip = {};
    wipActions.forEach(function (wa) { byWip[wa.wideip.id] = wa; });
    Object.keys(blocked).forEach(function (wid) { if (!byWip[wid]) { byWip[wid] = blocked[wid]; } });
    out.wideips = D.wideips.filter(function (w) { return byWip[w.id]; }).map(function (w) { return byWip[w.id]; });

    // 4) GSLB virtual servers
    var stillUsed = {};
    D.members.forEach(function (m) { if (removed[m.id] === undefined) { stillUsed[m.vs] = true; } });
    var usedBy = {};
    out.members.forEach(function (ma) {
      var list = usedBy[ma.member.vs] || (usedBy[ma.member.vs] = []);
      if (list.indexOf(ma.pool.id) < 0) { list.push(ma.pool.id); }
    });
    ix.V.forEach(function (v) {
      if (stillUsed[v.id]) { return; }
      var source;
      if (delVirtuals[v.id]) { source = delServers[v.server] ? "GTM server is deleted" : "selected in the diagram"; }
      else if (v.ip && (usedBy[v.id] || !orphan || orphan[v.server])) { source = v.ip; }
      else { return; }
      out.virtuals.push({ virtual: v, pools: usedBy[v.id] || [], source: source });
    });

    // 5) GTM servers
    var removedPerServer = {};
    out.virtuals.forEach(function (va) { removedPerServer[va.virtual.server] = (removedPerServer[va.virtual.server] || 0) + 1; });
    ix.S.forEach(function (s) { if (delServers[s.path]) { out.servers.push({ server: s.path, create: s.create, action: DELETE }); } });
    ix.S.forEach(function (s) {
      if (!removedPerServer[s.path]) { return; }
      if (!delServers[s.path] && removedPerServer[s.path] === s.vs_total) { out.empty_servers.push(s.path); }
      if (s.discovery.indexOf("enabled") === 0) {
        out.warnings.push("GTM server " + s.path + " has virtual-server-discovery '" + s.discovery + "': " +
          (s.discovery === "enabled" ? "iQuery may have removed these virtual servers already; " : "") +
          "check the first command of step 10.");
      }
    });
    return out;
  }

  function wref(w) { return w.rr + " " + w.path; }
  function pref(p) { return p.rr + " " + p.path; }
  function refOpts(r) { return "order " + r[2] + (r[3] !== 1 ? " ratio " + r[3] : ""); }

  function wideipChange(wa) {
    var w = wa.wideip;
    if (wa.action === DELETE) { return ["tmsh delete gtm wideip " + wref(w)]; }
    var cmds = [];
    var pools = wa.detach.filter(function (r) { return r[1] === "POOL"; }).map(function (r) { return r[5]; });
    var cname = wa.detach.filter(function (r) { return r[1] === "CNAME_POOL"; }).map(function (r) { return r[5]; });
    if (pools.length) { cmds.push("tmsh modify gtm wideip " + wref(w) + " pools delete { " + pools.join(" ") + " }"); }
    if (cname.length) { cmds.push("tmsh modify gtm wideip " + wref(w) + " pools-cname delete { " + cname.join(" ") + " }"); }
    if (wa.detach.some(function (r) { return r[1] === "LAST_RESORT"; })) { cmds.push("tmsh modify gtm wideip " + wref(w) + " last-resort-pool none"); }
    return cmds;
  }

  function reattach(wa) {
    var w = wa.wideip, cmds = [];
    var pools = wa.detach.filter(function (r) { return r[1] === "POOL"; });
    var cname = wa.detach.filter(function (r) { return r[1] === "CNAME_POOL"; });
    var spec = function (r) { return r[5] + " { " + refOpts(r) + " }"; };
    if (pools.length) { cmds.push("tmsh modify gtm wideip " + wref(w) + " pools add { " + pools.map(spec).join(" ") + " }"); }
    if (cname.length) { cmds.push("tmsh modify gtm wideip " + wref(w) + " pools-cname add { " + cname.map(spec).join(" ") + " }"); }
    wa.detach.forEach(function (r) { if (r[1] === "LAST_RESORT") { cmds.push("tmsh modify gtm wideip " + wref(w) + " last-resort-pool " + r[4] + " " + r[5]); } });
    return cmds;
  }

  function flat(lists) { return [].concat.apply([], lists); }

  function mopParts(D, pl) {
    var ix = index(D);
    var with_ = function (items, action) { return items.filter(function (x) { return x.action === action; }); };
    var wipDelete = with_(pl.wideips, DELETE), wipDetach = with_(pl.wideips, DETACH);
    var touched = wipDelete.concat(wipDetach), poolDelete = with_(pl.pools, DELETE), pools = pl.pools;
    var servers = uniq(pl.virtuals.map(function (va) { return va.virtual.server; }).concat(pl.servers.map(function (s) { return s.server; })));
    var s3w = [];
    touched.forEach(function (wa) {
      var names = uniq(wa.detach.map(function (r) { return shortName(r[5]); }).concat([wa.wideip.fqdn]));
      s3w.push('tmsh list gtm rule | grep -i -E "' + names.join("|") + '"', "tmsh list gtm wideip " + wref(wa.wideip) + " rules");
    });
    var r2 = [];
    pools.forEach(function (pa) {
      var members = pa.action === DELETE ? pa.pool.members.map(function (mid) { return ix.M[mid]; }) : pa.removed;
      if (members.length) {
        r2.push(members.map(function (m) { return m.add; }).concat(["tmsh list gtm pool " + pref(pa.pool) + " members"]));
      }
    });
    var keepOnly = with_(pools, KEEP).filter(function (pa) {
      return !touched.some(function (wa) { return wa.detach.some(function (r) { return r[0] === pa.pool.id; }); });
    });
    return {
      members: pl.members.length,
      wip_delete: wipDelete.map(function (wa) { return wa.wideip.path; }),
      wip_detach: wipDetach.map(function (wa) {
        return wa.wideip.path + "  <-  remove " + wa.detach.map(function (r) { return shortName(r[5]); }).join(", ") +
          (wa.remaining.length ? "" : "  [no pools left]");
      }),
      pool_delete: poolDelete.map(function (pa) { return pa.pool.path; }),
      pool_keep: with_(pools, KEEP).map(function (pa) { return pa.pool.path + "  (" + pa.remaining.length + " left)"; }),
      review: with_(pools, REVIEW).map(function (pa) { return "Pool " + pa.pool.path + ": " + pa.reasons.join("; "); })
        .concat(with_(pl.wideips, REVIEW).map(function (wa) { return "Wide IP " + wa.wideip.path + ": " + wa.reasons.join("; "); })),
      vs_list: pl.virtuals.map(function (va) {
        return va.virtual.server + "  " + va.virtual.name + "  (" + va.virtual.endpoint + ")" + (va.pools.length ? "" : "  [not used by any pool]");
      }),
      srv_delete: with_(pl.servers, DELETE).map(function (s) { return s.server; }),
      empty_srv: pl.empty_servers.slice(),
      bkp_wip: touched.map(function (wa) { return "tmsh list gtm wideip " + wref(wa.wideip); }),
      bkp_pool: pools.map(function (pa) { return "tmsh list gtm pool " + pref(pa.pool); }),
      bkp_srv: servers.map(function (s) { return "tmsh list gtm server " + s; }),
      s2: flat(touched.map(function (wa) { return ["tmsh list gtm wideip " + wref(wa.wideip) + " all-properties", "tmsh show gtm wideip " + wref(wa.wideip) + " detail"]; })),
      s3w: s3w,
      s3p: poolDelete.map(function (pa) { return 'tmsh list gtm wideip one-line | grep -w "' + shortName(pa.pool.path) + '"'; }),
      s4: flat(wipDelete.map(wideipChange)),
      s5: flat(wipDetach.map(function (wa) { return wideipChange(wa).concat(["tmsh list gtm wideip " + wref(wa.wideip) + " pools"]); })),
      s6: pools.filter(function (pa) { return pa.removed.length; }).map(function (pa) {
        return "tmsh modify gtm pool " + pref(pa.pool) + " members delete { " + pa.removed.map(function (m) { return m.name; }).join(" ") + " }";
      }),
      s7: flat(pools.map(function (pa) { return ["tmsh list gtm pool " + pref(pa.pool) + " all-properties", "tmsh show gtm pool " + pref(pa.pool) + " detail"]; })),
      s8: poolDelete.map(function (pa) {
        var n = shortName(pa.pool.path);
        return ['tmsh list gtm wideip one-line | grep -w "' + n + '"', 'tmsh list gtm rule | grep -w "' + n + '"'];
      }),
      s9: poolDelete.map(function (pa) { return "tmsh delete gtm pool " + pref(pa.pool); }),
      vs: pl.virtuals.map(function (va) { return [va.virtual.server, va.virtual.name, va.virtual.ipaddr.indexOf(":") >= 0 ? "aaaa" : "a"]; }),
      r0s: with_(pl.servers, DELETE).map(function (s) { return s.create; }),
      r0: pl.virtuals.map(function (va) { return "tmsh modify gtm server " + va.virtual.server + " virtual-servers add { " + va.virtual.name + " { " + va.virtual.opts + " } }"; }),
      r1: poolDelete.map(function (pa) { return pa.pool.create; }),
      r2: r2,
      r3a: wipDelete.map(function (wa) { return wa.wideip.create; }),
      r3b: flat(wipDetach.map(reattach)),
      r3l: touched.map(function (wa) { return "tmsh list gtm wideip " + wref(wa.wideip) + " pools"; }),
      r4w: touched.map(function (wa) { return "tmsh show gtm wideip " + wref(wa.wideip) + " detail"; }),
      r4p: pools.map(function (pa) { return "tmsh show gtm pool " + pref(pa.pool) + " detail"; }),
      r4s: servers.map(function (s) { return "tmsh list gtm server " + s + " virtual-servers"; }),
      keep_only: keepOnly.length
    };
  }

  function renderMop(meta, p, selection) {
    var get = function (k) { return p[k] || []; };
    var out = [];
    var push = function (lines) { Array.prototype.push.apply(out, lines); };
    var blanks = function (n) { var b = []; for (var i = 0; i < n; i++) { b.push(""); } return b; };
    var section = function (title, lines, gap) { push([title, ""].concat(lines.length ? lines : [NA], blanks(gap || 1))); };
    var chunks = function (items) {
      var lines = [];
      items.forEach(function (chunk, i) { if (i) { lines.push(""); } lines = lines.concat(chunk); });
      return lines;
    };
    var listing = function (title, items) {
      push([title].concat(items.length ? items.map(function (x) { return "  " + x; }) : ["  (none)"], [""]));
    };

    push(["MOP - IP decommission on BIG-IP DNS (GTM)", "=".repeat(60),
          "Device: " + meta.host, "Snapshot: " + meta.snapshot, "Change: " + meta.change]);
    if (selection) { out.push("Scope: " + selection); }
    push(["", "Summary",
          "- IPs in the list: " + meta.ips_total + "  (found in GTM: " + meta.ips_found + ")",
          "- Pool members to remove: " + (p.members || 0),
          "- Wide IPs to delete completely: " + get("wip_delete").length,
          "- Wide IPs that stay (only a pool is removed): " + get("wip_detach").length,
          "- Pools to delete completely: " + get("pool_delete").length,
          "- Pools that stay (only members are removed): " + get("pool_keep").length,
          "- GSLB virtual servers to remove from GTM servers: " + get("vs").length]);
    if (get("srv_delete").length) { out.push("- GTM servers to delete: " + get("srv_delete").length); }
    if (get("review").length) { push(["", "MANUAL REVIEW (not included in the delete commands):"].concat(get("review").map(function (r) { return "- " + r; }))); }
    if (meta.not_found.length) { push(["", "IPs not referenced in GTM (no DNS change needed):", "  " + meta.not_found.join(", ")]); }
    if (meta.warnings.length) { push(["", "Warnings:"].concat(meta.warnings.map(function (w) { return "- " + w; }))); }
    push(["", "Notes",
          "- Run on ONE BIG-IP DNS of the sync group; the other members receive the change by sync.",
          "- Order: Wide IP -> pool from Wide IP -> members -> pool -> virtual servers. BIG-IP does not allow",
          "  deleting a pool that is still assigned to a Wide IP, nor a virtual server still used by a pool.",
          "", ""]);
    listing("Wide IPs to delete:", get("wip_delete"));
    listing("Wide IPs that stay (the listed pool is removed):", get("wip_detach"));
    listing("Pools to delete:", get("pool_delete"));
    listing("Pools that stay (members are removed):", get("pool_keep"));
    listing("Virtual servers to remove (GTM server, virtual server, destination):", get("vs_list"));
    if (get("srv_delete").length) { listing("GTM servers to delete (selected; their virtual servers are removed first):", get("srv_delete")); }
    if (get("empty_srv").length) {
      listing("GTM servers left without virtual servers (NOT deleted; delete them only if the device itself was retired):", get("empty_srv"));
    }

    var ucs = meta.cid ? "pre_change_" + meta.cid : "pre_change";
    push(["Procedure", "1. Backups", "--", "tmsh save sys ucs /var/local/ucs/" + ucs + ".ucs"]);
    [[get("bkp_wip"), BKP_WIDEIP], [get("bkp_pool"), BKP_POOL], [get("bkp_srv"), BKP_SERVER]].forEach(function (pair) {
      if (pair[0].length) {
        out.push("--");
        pair[0].forEach(function (c, i) { out.push(c + " " + (i === 0 ? ">" : ">>") + " " + pair[1]); });
      }
    });
    out.push("");
    section("2. Verify Wide IP", get("s2"));
    section("3. Verify iRules", get("s3w").concat(get("s3p")));
    section("4. Delete Wide IP (only if the whole Wide IP is deleted)", get("s4"));
    section("5. Remove pool from Wide IP (the Wide IP stays and only one pool is removed)", get("s5"));
    section("6. Remove pool members (partial or full)", get("s6"));
    section("7. Verify pool", get("s7"), 2);
    section("8. Verify pool references", chunks(get("s8")), 2);
    section("9. Remove pool", get("s9"), 2);
    var groups = [], byServer = {};
    get("vs").forEach(function (item) {
      if (!byServer[item[0]]) { byServer[item[0]] = []; groups.push(item[0]); }
      byServer[item[0]].push(item);
    });
    var s10 = groups.map(function (srv) {
      return ["tmsh list gtm server " + srv + " virtual-server-discovery"].concat(byServer[srv].map(function (it) {
        return "tmsh list gtm pool " + it[2] + ' one-line | grep -w "' + shortName(it[1]) + '"   # expected: no output';
      }));
    });
    section("10. Verify virtual servers references", chunks(s10), 2);
    var s11 = groups.map(function (srv) {
      return "tmsh modify gtm server " + srv + " virtual-servers delete { " + byServer[srv].map(function (it) { return it[1]; }).join(" ") + " }";
    });
    get("srv_delete").forEach(function (srv) {
      s11.push("tmsh list gtm server " + srv + " virtual-servers   # expected: no virtual servers", "tmsh delete gtm server " + srv);
    });
    section("11. Remove virtual servers from GTM server (after steps 6 and 9: no pool member may use them)", s11, 2);
    section("12. Save config", ["tmsh save sys config"]);

    push(["=".repeat(61), "13.A Rollback (commands)",
          "The order is the reverse of the deletion: virtual servers -> pool -> members -> Wide IP. Values",
          "(LB mode, order, etc.) were taken from the REST snapshot; compare them with the step 1 backup first.",
          "Step 0: Re-create GTM servers and re-add virtual servers (before the members of step 2)", "", ""]);
    var r0 = get("r0s").concat(get("r0"));
    push(r0.length ? r0 : [NA]);
    push(["", ""]);
    section("Step 1: Create pool", get("r1"), 2);
    section("Step 2: Add members", chunks(get("r2")), 2);
    var lines = ["# Scenario A (the Wide IP was deleted):"].concat(get("r3a").length ? get("r3a") : ["# (none)"]);
    lines = lines.concat(["", "# Scenario B (the Wide IP still exists, only the pool was removed):"], get("r3b").length ? get("r3b") : ["# (none)"]);
    lines = lines.concat([""], get("r3l"));
    section("Step 3: Create Wide IP / reassign pool", lines, 2);
    section("Step 4: Save and validate", ["tmsh save sys config"].concat(get("r4w"), get("r4p"), get("r4s")), 2);
    var keepOnly = p.keep_only || 0;
    push(["Scenario C (only members were removed): step 2 and step 4 are enough." +
          (keepOnly ? " Applies to " + keepOnly + " pool(s) that stay." : ""), ""]);
    lines = [];
    [[get("bkp_srv"), BKP_SERVER], [get("bkp_pool"), BKP_POOL], [get("bkp_wip"), BKP_WIDEIP]].forEach(function (pair) {
      if (pair[0].length) { lines.push("tmsh load sys config verify merge file " + pair[1], "tmsh load sys config merge file " + pair[1]); }
    });
    section("13.B Rollback - If possible (if the backup files exist)", lines.concat(["tmsh save sys config"]));
    return out.join("\n").replace(/\s+$/, "") + "\n";
  }

  /* One call: selection -> MOP text. */
  function buildMop(D, sel, generated, scope) {
    var pl = plan(D, sel);
    var meta = Object.assign({}, D.meta, { generated: generated, warnings: pl.warnings });
    return renderMop(meta, mopParts(D, pl), scope);
  }

  /* ---------------------------------------------------- selection scope */
  /* Objects a selection is about: every Wide IP the plan touches (with all its pools,
   * members and their virtual servers), plus removed virtual servers and GTM servers.
   * Used by the report tree and by Export Excel. */
  function scope(D, pl) {
    var ix = index(D), W = {}, P = {}, M = {}, V = {}, S = {}, ips = {};
    pl.wideips.forEach(function (wa) { W[wa.wideip.id] = true; });
    pl.pools.forEach(function (pa) { P[pa.pool.id] = true; pa.pool.users.forEach(function (u) { W[u] = true; }); });
    Object.keys(W).forEach(function (wid) { (ix.W[wid].refs || []).forEach(function (r) { if (ix.P[r[0]]) { P[r[0]] = true; } }); });
    Object.keys(P).forEach(function (pid) { ix.P[pid].members.forEach(function (mid) { M[mid] = true; }); });
    Object.keys(M).forEach(function (mid) { if (ix.Vid[ix.M[mid].vs]) { V[ix.M[mid].vs] = true; } });
    pl.virtuals.forEach(function (va) { V[va.virtual.id] = true; S[va.virtual.server] = true; ips[va.virtual.ipaddr] = true; });
    pl.servers.forEach(function (s) { S[s.server] = true; });
    pl.members.forEach(function (ma) { var v = ix.Vid[ma.member.vs]; if (v) { ips[v.ipaddr] = true; } });
    var keep = function (list, set) { return list.filter(function (x) { return set[x.id]; }); };
    return { wideips: keep(D.wideips, W), pools: keep(D.pools, P), members: M,
             virtuals: ix.V.filter(function (v) { return V[v.id]; }), servers: ix.S.filter(function (s) { return S[s.path]; }),
             ips: Object.keys(ips).sort() };
  }

  /* Plain lists of names for F5Xlsx.filterWorkbook. */
  function excelScope(D, pl) {
    var ix = index(D), sc = scope(D, pl);
    var objects = [];
    sc.wideips.forEach(function (w) { objects.push(w.path); });
    sc.pools.forEach(function (p) { objects.push(p.path); });
    Object.keys(sc.members).forEach(function (mid) { objects.push(ix.M[mid].name); });
    // GTM servers: those of every virtual server in the scope (rows for context), plus deleted ones
    var servers = uniq(sc.virtuals.map(function (v) { return v.server; }).concat(sc.servers.map(function (s) { return s.path; })));
    objects = objects.concat(servers);
    return { wideips: sc.wideips.map(function (w) { return w.path; }), pools: sc.pools.map(function (p) { return p.path; }),
             virtuals: sc.virtuals.map(function (v) { return v.server + "|" + v.name; }),
             servers: servers, objects: objects, ips: sc.ips };
  }

  /* ------------------------------------------------------- export report */
  /* info: {device, selected (number of ticked groups), marks: [node ids]} */
  function report(D, pl, info) {
    var ix = index(D), sc = scope(D, pl), out = [];
    var byW = {}, byP = {}, gone = {}, vsGone = {};
    pl.wideips.forEach(function (wa) { byW[wa.wideip.id] = wa; });
    pl.pools.forEach(function (pa) { byP[pa.pool.id] = pa; });
    pl.members.forEach(function (ma) { gone[ma.member.id] = true; });
    pl.virtuals.forEach(function (va) { vsGone[va.virtual.id] = true; });
    var count = function (items, action) { return items.filter(function (x) { return x.action === action; }).length; };
    var marks = info.marks || [];
    var ofKind = function (k) { return marks.filter(function (id) { return id.charAt(0) === k; }); };
    var vsLine = function (v, tag) {
      return "Virtual Server: " + v.server + ":" + v.name + " -- " + v.endpoint + " -- " + v.health + " / " + v.state + " -- [" + tag + "]";
    };
    var poolPlan = function (pool) {
      var pa = byP[pool.id];
      if (!pa) { return pool.members.length ? "NO CHANGE" : "NO CHANGE (EMPTY pool: mark it in the diagram to delete it)"; }
      if (pa.action === KEEP) { return "KEEP (members " + pool.members.length + " -> " + pa.remaining.length + ")"; }
      return pa.action === REVIEW ? "MANUAL REVIEW (" + pa.reasons.join("; ") + ")" : pa.action;
    };
    var memberLines = function (pool, pad) {
      if (!pool.members.length) { return [pad + "└── Pool Members: (none)"]; }
      var lines = [pad + "└── Pool Members:"];
      pool.members.forEach(function (mid, i) {
        var m = ix.M[mid], last = i === pool.members.length - 1;
        lines.push(pad + "    " + (last ? "└── " : "├── ") + m.name + " -- " + m.endpoint + " [" + m.health + " / " + m.state + "] -- Plan: " +
                   (gone[mid] ? "DELETE" : "KEEP"));
      });
      return lines;
    };

    out.push("F5AuditDNS - selection report", "Device: " + info.device, "Selected: " + info.selected, "",
             "Summary",
             "- IPs: " + sc.ips.length + " in this selection  (list: " + D.meta.ips_total + ", found in GTM: " + D.meta.ips_found + ")",
             "- Pool members to remove: " + pl.members.length,
             "- Wide IPs to delete completely: " + count(pl.wideips, DELETE),
             "- Wide IPs that stay (only a pool is removed): " + count(pl.wideips, DETACH),
             "- Pools to delete completely: " + count(pl.pools, DELETE),
             "- Pools that stay (only members are removed): " + count(pl.pools, KEEP),
             "- GSLB virtual servers to remove from GTM servers: " + pl.virtuals.length);
    if (pl.servers.length) { out.push("- GTM servers to delete: " + pl.servers.length); }
    var review = pl.pools.filter(function (pa) { return pa.action === REVIEW; }).map(function (pa) { return "Pool " + pa.pool.path + ": " + pa.reasons.join("; "); })
      .concat(pl.wideips.filter(function (wa) { return wa.action === REVIEW; }).map(function (wa) { return "Wide IP " + wa.wideip.path + ": " + wa.reasons.join("; "); }));
    if (review.length) { out.push("- Manual review (not deleted): " + review.length); }
    out.push("");

    var section = function (title, ids, line) {
      out.push(title + ": " + ids.length);
      ids.forEach(function (id) { out.push("  - " + line(id)); });
      out.push("");
    };
    var tail = function (id, n) { return id.split("|").slice(n).join("|"); };
    section("Wide IPs marked for deletion", ofKind("w"), function (id) { return tail(id, 2) + " [" + id.split("|")[1].toUpperCase() + "]"; });
    section("Pools marked for deletion", ofKind("p"), function (id) { return tail(id, 2) + " [" + id.split("|")[1].toUpperCase() + "]"; });
    if (ofKind("m").length) {
      section("Pool members marked for deletion", ofKind("m"), function (id) {
        var m = ix.M[id]; return m.name + " -- " + m.endpoint + " (pool " + ix.P[m.pool].path + ")";
      });
    }
    section("Virtual servers marked for deletion", ofKind("v"), function (id) { return vsLine(ix.Vid[id], "REMOVE"); });
    if (ofKind("s").length) {
      section("GTM servers marked for deletion", ofKind("s"), function (id) {
        var s = ix.Sid[id.slice(2)]; return s.path + " (" + s.vs_total + " virtual server(s))";
      });
    }
    if (review.length) {
      out.push("Manual review (not included in the delete commands):");
      review.forEach(function (r) { out.push("  - " + r); });
      out.push("");
    }

    out.push("", "=".repeat(78), "Dependency Tree", "");
    sc.wideips.forEach(function (w) {
      var wa = byW[w.id], act = "NO CHANGE (only pool members change)";
      if (wa) {
        act = wa.action === DETACH ? "REMOVE POOL (" + wa.detach.map(function (r) { return shortName(r[5]); }).join(", ") + ")"
          : wa.action === REVIEW ? "MANUAL REVIEW (" + wa.reasons.join("; ") + ")" : wa.action;
      }
      out.push("Wide IP: " + w.path + " [" + w.rr.toUpperCase() + "]  Plan: " + act,
               "├── State : " + w.health, "├── LB    : " + w.lb, "├── iRule : " + w.rules, "│");
      var rank = function (r) { return (r[1] === "LAST_RESORT" ? 1e9 : r[1] === "CNAME_POOL" ? 1e6 : 0) + r[2]; };
      var refs = (w.refs || []).filter(function (r) { return ix.P[r[0]]; }).sort(function (a, b) { return rank(a) - rank(b); });
      if (!refs.length) { out.push("└── Pools: (none)", ""); return; }
      out.push("└── Pools:");
      refs.forEach(function (r, i) {
        var pool = ix.P[r[0]], last = i === refs.length - 1;
        var where = r[1] === "LAST_RESORT" ? "[Last resort]" : "[Order " + r[2] + (r[1] === "CNAME_POOL" ? ", CNAME" : "") + "]";
        out.push("    " + (last ? "└── " : "├── ") + where + " " + pool.path + " (LB: " + pool.lb + " | Members: " +
                 pool.members.length + ") -- Plan: " + poolPlan(pool));
        Array.prototype.push.apply(out, memberLines(pool, last ? "        " : "    │   "));
        if (!last) { out.push("    │"); }
      });
      out.push("");
    });
    sc.pools.filter(function (pool) { return !pool.users.length; }).forEach(function (pool) {
      out.push("Pool: " + pool.path + " [" + pool.rr.toUpperCase() + "]  (no Wide IP)  Plan: " + poolPlan(pool),
               "├── LB    : " + pool.lb, "│");
      Array.prototype.push.apply(out, memberLines(pool, ""));
      out.push("");
    });
    var deleted = {};
    pl.servers.forEach(function (s) { deleted[s.server] = true; });
    sc.servers.forEach(function (s) {
      var removed = sc.virtuals.filter(function (v) { return v.server === s.path && vsGone[v.id]; });
      out.push("GTM server: " + s.path + "  Plan: " + (deleted[s.path] ? "DELETE" : "KEEP") +
               "  (virtual servers: " + s.vs_total + " -> " + (s.vs_total - removed.length) + ")");
      if (!removed.length) { out.push("└── Virtual servers removed: (none)", ""); return; }
      out.push("└── Virtual servers removed:");
      removed.forEach(function (v, i) {
        out.push("    " + (i === removed.length - 1 ? "└── " : "├── ") + v.name + " -- " + v.endpoint + " [" + v.health + " / " +
                 v.state + "] -- Plan: REMOVE");
      });
      out.push("");
    });
    return out.join("\n").replace(/\s+$/, "") + "\n";
  }

  /* Ids of the objects a plan deletes (to refuse marking them again). */
  function deletedIds(pl) {
    var out = {};
    pl.wideips.forEach(function (wa) { if (wa.action === DELETE) { out[wa.wideip.id] = true; } });
    pl.pools.forEach(function (pa) { if (pa.action === DELETE) { out[pa.pool.id] = true; } });
    pl.members.forEach(function (ma) { out[ma.member.id] = true; });
    pl.virtuals.forEach(function (va) { out[va.virtual.id] = true; });
    pl.servers.forEach(function (s) { out["s|" + s.server] = true; });
    return out;
  }

  /* Plan label and reason per object id, for the diagram colours and the side panel. */
  function labels(pl) {
    var out = {};
    var why = function (src) { return src && src.indexOf(" (line ") > 0 ? "IP in the list: " + src : src; };
    pl.members.forEach(function (ma) { out[ma.member.id] = ["DELETE", why(ma.source)]; });
    pl.virtuals.forEach(function (va) { out[va.virtual.id] = ["DELETE", why(va.source)]; });
    pl.servers.forEach(function (s) { out["s|" + s.server] = ["DELETE", "selected for deletion"]; });
    pl.pools.forEach(function (pa) {
      var r = pa.reasons.length ? pa.reasons.join("; ") : pa.action === DELETE ? "all its members are removed"
        : "members " + pa.pool.members.length + " -> " + pa.remaining.length;
      out[pa.pool.id] = [pa.action, r];
    });
    pl.wideips.forEach(function (wa) {
      var r = wa.reasons.length ? wa.reasons.join("; ") : wa.action === DELETE ? "all its pools are deleted"
        : "pool removed: " + wa.detach.map(function (x) { return shortName(x[5]); }).join(", ");
      out[wa.wideip.id] = [wa.action === DETACH ? "REMOVE POOL" : wa.action, r];
    });
    return out;
  }

  return { plan: plan, mopParts: mopParts, renderMop: renderMop, buildMop: buildMop,
           scope: scope, excelScope: excelScope, report: report, deletedIds: deletedIds, labels: labels };
})();

if (typeof module !== "undefined") { module.exports = F5Planner; }
