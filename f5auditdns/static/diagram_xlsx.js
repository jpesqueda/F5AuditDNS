/* F5AuditDNS: copy of the decom workbook limited to the diagram selection.
 *
 * The browser cannot read files next to the page, so the user picks the workbook
 * that `decom` wrote (<hostname>_F5auditdns.xlsx). Rows are filtered directly in
 * the sheet XML, so every style (yellow IPs, status colours, widths, filters) is
 * kept exactly as Python wrote it. No library is needed: the .xlsx (zip) is read
 * and written here with the browser's DecompressionStream / CompressionStream.
 */
"use strict";

var F5Xlsx = (function () {
  /* ---------------------------------------------------------------- zip */
  var CRC_TABLE = (function () {
    var t = new Uint32Array(256);
    for (var n = 0; n < 256; n++) {
      var c = n;
      for (var k = 0; k < 8; k++) { c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; }
      t[n] = c >>> 0;
    }
    return t;
  })();
  function crc32(bytes) {
    var c = 0xFFFFFFFF;
    for (var i = 0; i < bytes.length; i++) { c = CRC_TABLE[(c ^ bytes[i]) & 0xFF] ^ (c >>> 8); }
    return (c ^ 0xFFFFFFFF) >>> 0;
  }
  function pipe(bytes, stream) {
    return new Response(new Blob([bytes]).stream().pipeThrough(stream)).arrayBuffer()
      .then(function (b) { return new Uint8Array(b); });
  }

  function readZip(buf) {
    var u8 = new Uint8Array(buf), dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
    var eocd = -1;
    for (var i = u8.length - 22; i >= Math.max(0, u8.length - 65557); i--) {
      if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
    }
    if (eocd < 0) { throw new Error("This file is not an .xlsx workbook."); }
    var count = dv.getUint16(eocd + 10, true), pos = dv.getUint32(eocd + 16, true), entries = [];
    for (var e = 0; e < count; e++) {
      if (dv.getUint32(pos, true) !== 0x02014b50) { throw new Error("Damaged .xlsx (central directory)."); }
      var method = dv.getUint16(pos + 10, true), crc = dv.getUint32(pos + 16, true);
      var csize = dv.getUint32(pos + 20, true), usize = dv.getUint32(pos + 24, true);
      var nlen = dv.getUint16(pos + 28, true), xlen = dv.getUint16(pos + 30, true), clen = dv.getUint16(pos + 32, true);
      var local = dv.getUint32(pos + 42, true);
      var name = new TextDecoder().decode(u8.subarray(pos + 46, pos + 46 + nlen));
      var start = local + 30 + dv.getUint16(local + 26, true) + dv.getUint16(local + 28, true);
      entries.push({ name: name, method: method, crc: crc, usize: usize, raw: u8.subarray(start, start + csize) });
      pos += 46 + nlen + xlen + clen;
    }
    return entries;
  }
  function inflate(entry) {
    if (entry.method === 0) { return Promise.resolve(entry.raw); }
    if (entry.method !== 8) { return Promise.reject(new Error("Unsupported compression in " + entry.name)); }
    return pipe(entry.raw, new DecompressionStream("deflate-raw"));
  }
  function writeZip(entries) {
    var enc = new TextEncoder(), parts = [], central = [], offset = 0;
    var now = new Date();
    var time = (now.getHours() << 11) | (now.getMinutes() << 5) | (now.getSeconds() >> 1);
    var date = ((now.getFullYear() - 1980) << 9) | ((now.getMonth() + 1) << 5) | now.getDate();
    entries.forEach(function (e) {
      var name = enc.encode(e.name), h = new DataView(new ArrayBuffer(30));
      h.setUint32(0, 0x04034b50, true); h.setUint16(4, 20, true); h.setUint16(8, e.method, true);
      h.setUint16(10, time, true); h.setUint16(12, date, true); h.setUint32(14, e.crc, true);
      h.setUint32(18, e.raw.length, true); h.setUint32(22, e.usize, true); h.setUint16(26, name.length, true);
      parts.push(new Uint8Array(h.buffer), name, e.raw);
      var c = new DataView(new ArrayBuffer(46));
      c.setUint32(0, 0x02014b50, true); c.setUint16(4, 20, true); c.setUint16(6, 20, true); c.setUint16(10, e.method, true);
      c.setUint16(12, time, true); c.setUint16(14, date, true); c.setUint32(16, e.crc, true);
      c.setUint32(20, e.raw.length, true); c.setUint32(24, e.usize, true); c.setUint16(28, name.length, true);
      c.setUint32(42, offset, true);
      central.push(new Uint8Array(c.buffer), name);
      offset += 30 + name.length + e.raw.length;
    });
    var size = central.reduce(function (n, p) { return n + p.length; }, 0);
    var end = new DataView(new ArrayBuffer(22));
    end.setUint32(0, 0x06054b50, true); end.setUint16(8, entries.length, true); end.setUint16(10, entries.length, true);
    end.setUint32(12, size, true); end.setUint32(16, offset, true);
    return new Blob(parts.concat(central, [new Uint8Array(end.buffer)]), {
      type: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" });
  }

  /* ---------------------------------------------------------------- xml */
  function unescapeXml(t) {
    return t.replace(/&(lt|gt|amp|quot|apos|#\d+|#x[0-9a-fA-F]+);/g, function (m, g) {
      return { lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" }[g] ||
        String.fromCodePoint(g.charAt(1) === "x" ? parseInt(g.slice(2), 16) : parseInt(g.slice(1), 10));
    });
  }
  function escapeXml(t) {
    return String(t).replace(/[&<>"]/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]; });
  }
  function sharedStrings(xml) {
    var out = [];
    (xml || "").replace(/<si>([\s\S]*?)<\/si>/g, function (_, si) {
      var text = "";
      si.replace(/<t(?:\s[^>]*)?>([\s\S]*?)<\/t>/g, function (__, t) { text += t; return ""; });
      out.push(unescapeXml(text));
      return "";
    });
    return out;
  }
  function cellValues(rowXml, strings) {
    var cells = {};
    rowXml.replace(/<c r="([A-Z]+)\d+"([^>]*?)(?:\/>|>([\s\S]*?)<\/c>)/g, function (_, col, attrs, body) {
      var type = (/\st="([^"]+)"/.exec(attrs) || [])[1], value = "";
      if (body) {
        if (type === "inlineStr") {
          body.replace(/<t(?:\s[^>]*)?>([\s\S]*?)<\/t>/g, function (__, t) { value += unescapeXml(t); return ""; });
        } else {
          var v = /<v>([\s\S]*?)<\/v>/.exec(body);
          value = v ? (type === "s" ? strings[+v[1]] : unescapeXml(v[1])) : "";
        }
      }
      cells[col] = value === undefined ? "" : String(value);
      return "";
    });
    return cells;
  }
  function inlineRow(r, values) {
    return '<row r="' + r + '">' + values.map(function (v, i) {
      return '<c r="' + String.fromCharCode(65 + i) + r + '" t="inlineStr"><is><t xml:space="preserve">' + escapeXml(v) + "</t></is></c>";
    }).join("") + "</row>";
  }

  /* ------------------------------------------------------------- filter */
  /* scope: {wideips, pools, virtuals ("server|vs"), servers, objects, ips} arrays of strings.
   * Returns a predicate for the sheet, or null to copy the sheet unchanged. */
  function rowFilter(header, scope) {
    var col = function () {
      for (var i = 0; i < arguments.length; i++) { if (header[arguments[i]]) { return header[arguments[i]]; } }
      return null;
    };
    var S = {};
    Object.keys(scope).forEach(function (k) { S[k] = {}; scope[k].forEach(function (x) { S[k][x] = true; }); });
    var wip = col("Wide IP"), pool = col("Pool", "GSLB Pool");
    var srv = col("Server", "GSLB Server"), vs = col("Virtual Server", "GSLB Virtual Server");
    var obj = col("Object", "Object Name"), term = col("Search Term"), ip = col("IP");
    var vsHit = function (c) { return !!(srv && vs && S.virtuals[c[srv] + "|" + c[vs]]); };
    if (wip || pool) {
      return function (c) {
        return !!((wip && S.wideips[c[wip]]) || (pool && S.pools[c[pool]]) || (!(pool && c[pool]) && vsHit(c)));
      };
    }
    if (srv && vs) { return vsHit; }
    if (srv) { return function (c) { return !!S.servers[c[srv]]; }; }
    if (obj) { return function (c) { return !!S.objects[String(c[obj]).trim()]; }; }
    if (term) { return function (c) { return !!S.ips[c[term]]; }; }
    if (ip) { return function (c) { return !!S.ips[c[ip]]; }; }
    return null;
  }

  function filterSheet(xml, strings, scope, extra) {
    var start = xml.indexOf("<sheetData"), end = xml.indexOf("</sheetData>");
    if (start < 0) { return { xml: xml, kept: 0, total: 0, changed: false }; }
    var open = xml.indexOf(">", start) + 1;
    if (xml.charAt(open - 2) === "/") { return { xml: xml, kept: 0, total: 0, changed: false }; }   // <sheetData/>
    var rows = xml.slice(open, end).match(/<row[\s>][\s\S]*?<\/row>|<row[^>]*\/>/g) || [];
    if (!rows.length) { return { xml: xml, kept: 0, total: 0, changed: false }; }
    var headCells = cellValues(rows[0], strings), header = {};
    Object.keys(headCells).forEach(function (letter) { if (headCells[letter]) { header[headCells[letter]] = letter; } });
    var keep = header.Metric ? null : rowFilter(header, scope);
    var out = [rows[0]], n = 1;
    if (keep) {
      for (var i = 1; i < rows.length; i++) {
        if (keep(cellValues(rows[i], strings))) {
          n += 1;
          out.push(rows[i].replace(/^<row r="\d+"/, '<row r="' + n + '"').replace(/(<c r="[A-Z]+)\d+"/g, "$1" + n + '"'));
        }
      }
    } else {
      out = rows.slice();
      n = rows.length;
    }
    if (header.Metric && extra) {               // Summary: say what this copy contains
      extra.forEach(function (values) { n += 1; out.push(inlineRow(n, values)); });
    }
    if (!keep && !(header.Metric && extra)) { return { xml: xml, kept: rows.length - 1, total: rows.length - 1, changed: false }; }
    var last = Math.max(n, 1), body = xml.slice(0, open) + out.join("") + xml.slice(end);
    body = body.replace(/(<dimension ref="[A-Z]+\d+:[A-Z]+)\d+"/, "$1" + last + '"')
               .replace(/(<autoFilter ref="[A-Z]+\d+:[A-Z]+)\d+"/, "$1" + last + '"')
               .replace(/(sqref="[A-Z]+2:[A-Z]+)\d+"/g, "$1" + Math.max(last, 2) + '"');
    return { xml: body, kept: n - 1, total: rows.length - 1, changed: true };
  }

  /* bytes of the decom workbook -> Promise<{blob, host, sheets: [[name, kept, total]]}> */
  function filterWorkbook(buf, scope, extraSummary) {
    var entries = readZip(buf), byName = {};
    entries.forEach(function (e) { byName[e.name] = e; });
    var text = function (name) {
      return byName[name] ? inflate(byName[name]).then(function (b) { return new TextDecoder().decode(b); }) : Promise.resolve("");
    };
    var dec = {};
    return Promise.all(["xl/workbook.xml", "xl/_rels/workbook.xml.rels", "xl/sharedStrings.xml"].map(text)).then(function (r) {
      var strings = sharedStrings(r[2]), rels = {}, sheets = [];
      r[1].replace(/<Relationship\b[^>]*>/g, function (tag) {
        var id = (/\bId="([^"]+)"/.exec(tag) || [])[1], target = (/\bTarget="([^"]+)"/.exec(tag) || [])[1];
        if (id && target) { rels[id] = target.charAt(0) === "/" ? target.slice(1) : "xl/" + target.replace(/^\.\//, ""); }
        return "";
      });
      r[0].replace(/<sheet\b[^>]*>/g, function (tag) {
        var name = unescapeXml((/\bname="([^"]+)"/.exec(tag) || [])[1] || "");
        var rid = (/\br:id="([^"]+)"/.exec(tag) || [])[1];
        if (rels[rid]) { sheets.push([name, rels[rid]]); }
        return "";
      });
      var host = "", report = [];
      return sheets.reduce(function (p, sheet) {
        return p.then(function () { return text(sheet[1]); }).then(function (xml) {
          if (sheet[0] === "Summary") {        // the device of this workbook, to check it matches the diagram
            (xml.match(/<row[\s>][\s\S]*?<\/row>/g) || []).forEach(function (row) {
              var c = cellValues(row, strings);
              if (c.A === "Host") { host = c.B; }
            });
          }
          var res = filterSheet(xml, strings, scope, sheet[0] === "Summary" ? extraSummary : null);
          report.push([sheet[0], res.kept, res.total]);
          if (res.changed) { dec[sheet[1]] = new TextEncoder().encode(res.xml); }
        });
      }, Promise.resolve()).then(function () {
        return entries.reduce(function (p, e) {
          return p.then(function (list) {
            if (!dec[e.name]) { list.push(e); return list; }
            var data = dec[e.name];
            return pipe(data, new CompressionStream("deflate-raw")).then(function (raw) {
              list.push({ name: e.name, method: 8, crc: crc32(data), usize: data.length, raw: raw });
              return list;
            });
          });
        }, Promise.resolve([])).then(function (list) {
          return { blob: writeZip(list), host: host, sheets: report };
        });
      });
    });
  }

  return { filterWorkbook: filterWorkbook, readZip: readZip, crc32: crc32 };
})();

if (typeof module !== "undefined") { module.exports = F5Xlsx; }
