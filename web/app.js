"use strict";

let S = null;
let toastTimer = null;
let termLog = [];
let termHistory = [];
let termHistPos = 0;
let pingResult = null;
let pingForm = { address: "10.0.2.2", count: "4" };
let logFilter = "";
let prevIfaceBytes = {};
let prevIfaceTime = 0;
let prevTraffic = null;
let trafficTimer = null;
let addMode = null;
let exportText = null;
let exportLoading = false;

const $ = (sel) => document.querySelector(sel);

function esc(value) {
  return String(value === undefined || value === null ? "" : value)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

function q(value) {
  return '"' + String(value).replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';
}

function fmtDuration(sec) {
  sec = Math.max(0, Math.floor(Number(sec) || 0));
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d) return d + "d " + h + "h";
  if (h) return h + "h " + m + "m";
  if (m) return m + "m " + (sec % 60) + "s";
  return sec + "s";
}

function fmtExpires(epoch) {
  const n = Number(epoch);
  if (!n || n <= 0) return "never";
  const left = n - Math.floor(Date.now() / 1000);
  return left > 0 ? fmtDuration(left) : "expired";
}

function fmtSpeed(mbps) {
  const n = Number(mbps) || 0;
  if (n <= 0) return "-";
  return n >= 1000 ? (n / 1000).toFixed(n % 1000 ? 1 : 0) + " Gbps" : n + " Mbps";
}

function fmtBytes(value) {
  let n = Number(value) || 0;
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let u = 0;
  while (n >= 1024 && u < units.length - 1) { n /= 1024; u++; }
  return (u === 0 ? n : n.toFixed(n >= 10 ? 1 : 2)) + " " + units[u];
}

function fmtBps(value) {
  const v = Math.max(0, Number(value) || 0);
  if (v >= 1000000) return (v / 1000000).toFixed(1) + " Mbps";
  if (v >= 1000) return (v / 1000).toFixed(1) + " kbps";
  return Math.round(v) + " bps";
}

function updateIfaceRates(ifaces) {
  const now = Date.now();
  const dt = prevIfaceTime ? (now - prevIfaceTime) / 1000 : 0;
  (ifaces || []).forEach((i) => {
    const rx = Number(i.rxBytes) || 0;
    const tx = Number(i.txBytes) || 0;
    const prev = prevIfaceBytes[i.name];
    if (prev && dt > 0.05) {
      i.rxRate = Math.max(0, (rx - prev.rx) * 8 / dt);
      i.txRate = Math.max(0, (tx - prev.tx) * 8 / dt);
    } else {
      i.rxRate = 0;
      i.txRate = 0;
    }
    prevIfaceBytes[i.name] = { rx: rx, tx: tx };
  });
  prevIfaceTime = now;
}

function updateTraffic(ifaces) {
  let rx = 0, tx = 0;
  (ifaces || []).forEach((i) => { rx += Number(i.rxBytes) || 0; tx += Number(i.txBytes) || 0; });
  const now = Date.now();
  let rxRate = 0, txRate = 0;
  if (prevTraffic && now > prevTraffic.t) {
    const dt = (now - prevTraffic.t) / 1000;
    rxRate = Math.max(0, (rx - prevTraffic.rx) * 8 / dt);
    txRate = Math.max(0, (tx - prevTraffic.tx) * 8 / dt);
  }
  prevTraffic = { rx: rx, tx: tx, t: now };
  const el = $("#status");
  if (el) el.innerHTML = "Tx: " + fmtBps(txRate) + "<br>Rx: " + fmtBps(rxRate);
}

function showToast(message, kind) {
  const el = $("#toast");
  if (!el) return;
  el.textContent = message;
  el.className = "toast" + (kind === "error" ? " error" : "");
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, 4500);
}

function ifaceOptions(selected) {
  return (S.interfaces || []).map((i) =>
    '<option value="' + esc(i.name) + '"' +
    (i.name === selected ? " selected" : "") + ">" + esc(i.name) +
    "</option>").join("");
}

function bridgeOptions(selected) {
  return (S.interfaces || []).filter((i) => i.type === "bridge").map((i) =>
    '<option value="' + esc(i.name) + '"' +
    (i.name === selected ? " selected" : "") + ">" + esc(i.name) + "</option>").join("");
}

function netmaskFromCidr(addr) {
  const m = String(addr || "").match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)$/);
  if (!m) return "-";
  const p = Number(m[5]);
  if (p < 0 || p > 32) return "-";
  const mask = p === 0 ? 0 : (0xFFFFFFFF << (32 - p)) >>> 0;
  const oct = [(mask >>> 24) & 255, (mask >>> 16) & 255, (mask >>> 8) & 255, mask & 255];
  return oct.join(".") + " (/" + p + ")";
}

function networkFromCidr(addr) {
  const m = String(addr || "").match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)$/);
  if (!m) return "-";
  const ip = ((Number(m[1]) << 24) | (Number(m[2]) << 16) | (Number(m[3]) << 8) | Number(m[4])) >>> 0;
  const p = Number(m[5]);
  const mask = p === 0 ? 0 : (0xFFFFFFFF << (32 - p)) >>> 0;
  const net = (ip & mask) >>> 0;
  return [(net >>> 24) & 255, (net >>> 16) & 255, (net >>> 8) & 255, net & 255].join(".");
}

async function api(path, opts) {
  const r = await fetch(path, opts || {});
  if (r.status === 401) {
    location.href = "/login";
    throw new Error("not logged in");
  }
  const text = await r.text();
  let data;
  try { data = JSON.parse(text); } catch (e) { data = { ok: false, error: text }; }
  if (!r.ok) throw new Error(data.error || ("HTTP " + r.status));
  return data;
}

async function execRaw(cmd) {
  const body = new URLSearchParams({ cmd: cmd });
  const result = await api("/api/exec", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: body.toString()
  });
  if (!result.ok) {
    const msg = String(result.output || result.error || "Command rejected")
      .replace(/^failure:\s*/i, "").trim().split("\n")[0];
    throw new Error(msg || "The router rejected the command.");
  }
  return result;
}

async function exec(cmd) {
  if (!cmd) return;
  await execRaw(cmd);
  await load();
}

/* --------------------------------------------------------------- menu */
const MENU = [
  { label: "Search", icon: "Find", route: "search" },
  { label: "Interfaces", icon: "Interfaces", route: "interfaces/interface" },
  { label: "Bridge", icon: "Bridge", route: "bridges/bridge" },
  { label: "IP", icon: "IP", children: [
    { label: "ARP", route: "arp" },
    { label: "Addresses", route: "addresses" },
    { label: "DHCP Client", route: "dhcp-client/list" },
    { label: "DHCP Server", route: "dhcp-server/server" },
    { label: "DNS", route: "dns/settings" },
    { label: "Firewall", route: "firewall/filter" },
    { label: "Pool", route: "pools" },
    { label: "Routes", route: "routes/list" },
    { label: "IPv6 Addresses", route: "ipv6/addresses" },
    { label: "IPv6 Routes", route: "ipv6/routes" }
  ]},
  { label: "System", icon: "System", children: [
    { label: "Export", route: "system/export" },
    { label: "Identity", route: "system/identity" },
    { label: "License", route: "system/license" },
    { label: "NTP Client", route: "system/ntp" },
    { label: "Password", route: "system/password" },
    { label: "Resources", route: "system/resources" },
    { label: "Update", route: "system/update" },
    { label: "Users", route: "users" }
  ]},
  { label: "Log", icon: "Log", route: "logs" },
  { label: "Tools", icon: "Tools", children: [
    { label: "Ping", route: "ping" }
  ]}
];

function renderMenu() {
  const html = MENU.map((item) => {
    if (!item.children) {
      return '<li><span class="group"><a href="#' + esc(item.route) + '" data-route="' + esc(item.route) +
        '" role="menuitem" tabindex="-1"><span class="icon icon-' + esc(item.icon) +
        '"></span><span class="text" data-name="' + esc(item.label) + '"><span>' + esc(item.label) + "</span></span></a></span></li>";
    }
    const id = "id_" + item.label.replace(/[^A-Za-z0-9]/g, "_");
    const children = item.children.map((c) =>
      '<li role="presentation"><a href="#' + esc(c.route) + '" data-route="' + esc(c.route) +
      '" role="menuitem" tabindex="-1" data-name="' + esc(c.label) + '"><span>' + esc(c.label) + "</span></a></li>").join("");
    return '<li class="parent"><span class="group"><button type="button" aria-expanded="false" aria-haspopup="true" id="' + esc(id) +
      '" aria-controls="' + esc(id) + '-sublist" role="menuitem" tabindex="-1"><span class="icon icon-' + esc(item.icon) +
      '"></span><span class="text" data-name="' + esc(item.label) + '"><span>' + esc(item.label) + '</span></span></button><ul role="menu" class="level-2" id="' + esc(id) +
      '-sublist">' + children + "</ul></span></li>";
  }).join("");
  $("#nav-menu-list").innerHTML = html;
}

const DEFAULT_TABS = {
  interfaces: "interface", bridges: "bridge", firewall: "filter", dns: "settings",
  routes: "list", "dhcp-server": "server", "dhcp-client": "list",
  pools: "pools", users: "users", logs: "log", arp: "arp"
};

const ALIASES = {
  "Quick_Set": "dashboard", "WebFig": "interfaces/interface", "Terminal": "terminal",
  "Interfaces": "interfaces/interface", "IP:Addresses": "addresses", "IP:Routes": "routes/list",
  "IP:Pool": "pools", "IP:ARP": "arp", "IP:DNS": "dns/settings", "IP:DNS.Static": "dns/static",
  "IP:DNS.Cache": "dns/cache", "IP:DHCP_Server": "dhcp-server/server",
  "IP:DHCP_Client": "dhcp-client/list", "IP:Firewall": "firewall/filter",
  "Bridge": "bridges/bridge", "System:Identity": "system/identity",
  "System:Password": "system/password", "System:NTP_Client": "system/ntp",
  "System:Resources": "system/resources", "System:Users": "users", "Log": "logs",
  "System:License": "system/license", "System:Update": "system/update",
  "System:Package_Update": "system/update",
  "Tools:Ping": "ping", "nat": "firewall/nat", "routes/all": "routes/list"
};

function routeInfo() {
  let raw = (location.hash || "#dashboard").replace(/^#/, "") || "dashboard";
  try { raw = decodeURIComponent(raw); } catch (e) { /* keep raw */ }
  if (ALIASES[raw]) raw = ALIASES[raw];
  const cut = raw.indexOf("/");
  const page = cut === -1 ? raw : raw.slice(0, cut);
  let tab = cut === -1 ? (DEFAULT_TABS[page] || "") : raw.slice(cut + 1);
  if (page === "vlans") tab = "vlan";
  if (page === "ping") tab = "ping";
  if (page === "terminal") tab = "";
  if (page === "dashboard") tab = "";
  return { page: page, tab: tab, raw: raw };
}

function currentMenuRoute(info) {
  const p = info.page, t = info.tab;
  if (p === "dashboard") return "";
  if (p === "search") return "search";
  if (p === "interfaces" || p === "vlans") return "interfaces/interface";
  if (p === "bridges") return "bridges/bridge";
  if (p === "addresses") return "addresses";
  if (p === "routes") return "routes/list";
  if (p === "ipv6") return "ipv6/addresses";
  if (p === "pools") return "pools";
  if (p === "arp") return "arp";
  if (p === "dns") return "dns/settings";
  if (p === "dhcp-server") return "dhcp-server/server";
  if (p === "dhcp-client") return "dhcp-client/list";
  if (p === "firewall") return "firewall/filter";
  if (p === "ping") return "ping";
  if (p === "system") return "system/" + (t || "identity");
  if (p === "users") return "users";
  if (p === "logs") return "logs";
  return "";
}

function navActive() {
  const info = routeInfo();
  const route = currentMenuRoute(info);
  document.querySelectorAll("#nav-menu-list [aria-current]").forEach((el) => el.removeAttribute("aria-current"));
  document.querySelectorAll("#nav-menu-list li.parent").forEach((li) => {
    li.classList.remove("active");
    const btn = li.querySelector(":scope > .group > button");
    if (btn) {
      btn.setAttribute("aria-expanded", "false");
      btn.removeAttribute("aria-current");
    }
  });
  if (route) {
    const child = Array.from(document.querySelectorAll("#nav-menu-list ul.level-2 a[data-route]"))
      .find((a) => a.dataset.route === route);
    if (child) {
      const li = child.closest("li.parent");
      const btn = li ? li.querySelector(":scope > .group > button") : null;
      if (btn) btn.setAttribute("aria-current", "page");
    } else {
      const direct = Array.from(document.querySelectorAll("#nav-menu-list > li > .group > a[data-route]"))
        .find((a) => a.dataset.route === route);
      if (direct) direct.setAttribute("aria-current", "page");
    }
  }
  const appQuick = $("#id_Quick_Set"), appAdv = $("#id_WebFig"), appTerm = $("#id_Terminal");
  const setApp = (el, on) => {
    if (!el) return;
    el.setAttribute("aria-checked", on ? "true" : "false");
    el.classList.toggle("active", on);
  };
  setApp(appQuick, info.page === "dashboard");
  setApp(appAdv, info.page !== "dashboard" && info.page !== "terminal");
  setApp(appTerm, info.page === "terminal");
  const page = $("#page");
  if (page) {
    page.className = "grid" + (info.page === "dashboard" ? " grid-quickset" : "") +
      (info.page === "terminal" ? " grid-terminal" : "");
  }
}

/* --------------------------------------------------------------- widgets */
function acc(title, body, folded) {
  return '<section class="acc' + (folded ? " folded" : "") + '"><h2 class="acc-title"><button type="button" data-acc aria-expanded="' +
    (folded ? "false" : "true") + '"><span>' + esc(title) + '</span></button></h2><div class="acc-cont"><fieldset role="none">' +
    body + "</fieldset></div></section>";
}

function accBody(body, folded) {
  return '<section class="acc' + (folded ? " folded" : "") + '"><div class="acc-cont"><fieldset role="none">' + body + "</fieldset></div></section>";
}

function sep() {
  return '<div class="f-item-sep"></div>';
}

function fItem(label, control, labelClass) {
  return '<div class="f-item"><label><span' + (labelClass ? ' class="' + esc(labelClass) + '"' : "") + '>' + esc(label) + '</span></label><div class="extra"></div><div class="f-row"><fieldset class="f-col">' +
    control + "</fieldset></div></div>";
}

function roItem(label, value) {
  return fItem(label, '<span class="rovalue">' + esc(value === undefined || value === null || value === "" ? "-" : value) + "</span>");
}

function switchControl(name, checked, id) {
  return '<div class="check"><input class="switch" type="checkbox" id="' + esc(id || name) + '" name="' + esc(name) + '"' +
    (checked ? " checked" : "") + '><label for="' + esc(id || name) + '">' + esc(name) + "</label></div>";
}

function formPage(o) {
  const confirm = o.confirmHtml !== undefined ? o.confirmHtml :
    '<div class="form--confirm"><div></div><div><button type="submit" class="btn btn-dark-green">' +
    esc(o.ok || "Apply") + "</button></div></div>";
  return '<div class="form--item-width' + (o.cls ? " " + o.cls : "") + '">' +
    '<div class="form--titlebar">' +
      '<div id="title-icon" class="wndw--titlebar--icon icon icon-' + esc(o.icon || "IP") + '"></div>' +
      '<ul class="breadcrumbs"><li><h1 id="title"><span>' + esc(o.title) + '</span></h1></li><li id="itemname">' + esc(o.itemname || "") + "</li></ul>" +
      '<div id="adv-placeholder"></div>' +
      '<button class="btn btn-icon btn-FormSwitch" data-action-btn="expand" title="Expand form"><span class="icon"></span></button>' +
    "</div>" +
    '<div class="wndw--tools d-lg-none hide-empty"></div>' +
    '<div id="alert" class="alert"></div>' +
    '<div class="content">' +
      '<form class="panel" data-action="' + esc(o.action || "") + '"' + (o.formAttrs || "") + ">" +
        '<div id="form-content" class="form--panel-scroll custom-scrollbar" autocomplete="off">' +
          '<div class="d-flex gap-inner-base align-items-center"><div id="statusbar" class="form--statusbar">' + (o.status ? (/^</.test(o.status) ? o.status : "<span>" + esc(o.status) + "</span>") : "") + "</div></div>" +
          '<div class="form--items"><div id="itemList" class="acc-list">' + (o.sectionsHtml || "") + "</div></div>" +
        "</div>" +
        confirm +
      "</form>" +
      (o.rightToolbar || "") +
    "</div>" +
  "</div>";
}

function rightToolbar(sections) {
  if (!sections || !sections.length) return "";
  return '<div class="toolbar d-none d-lg-block hide-empty">' + sections.map((s) => {
    const items = (s.items || []).map((it) => {
      if (it.href) {
        return '<li><a class="btn w-100" href="' + esc(it.href) + '"><span>' + esc(it.label) + "</span></a></li>";
      }
      return '<li><button type="button" class="btn w-100"' + (it.disabled ? " disabled" : "") +
        ' data-action-btn="' + esc(it.action || "") + '" data-msg="' + esc(it.msg || "") + '"><span>' + esc(it.label) + "</span></button></li>";
    }).join("");
    return '<section class="hide-empty"><div class="d-flex gap-inner-xs align-items-center"><span class="icon icon-' +
      esc(s.icon || "Action") + '"></span><h2>' + esc(s.title) + '</h2></div><div class="focus-flash"><ul role="toolbar" aria-orientation="vertical">' +
      items + "</ul></div></section>";
  }).join("") + "</div>";
}

const COL_WIDTHS = {
  "Name": 100, "List": 90, "Type": 120, "Actual MTU": 70, "L2 MTU": 50, "Tx": 120, "Rx": 120,
  "Tx Packet (p/s)": 100, "Rx Packet (p/s)": 100, "FP Tx": 120, "FP Rx": 120,
  "FP Tx Packet (p/s)": 100, "FP Rx Packet (p/s)": 100, "MAC Address": 120, "Speed": 80,
  "Duplex": 60, "VLAN ID": 60, "Interface": 100, "MTU": 60, "Members": 150,
  "Address": 120, "Network": 120, "Dst. Address": 120, "Gateway": 120, "Distance": 70,
  "Check Gateway": 110,
  "Routing Table": 90, "Pref. Source": 100, "Addresses": 150, "Next Pool": 100,
  "IP Address": 120, "Bridge Port": 100, "Host Name": 120, "Status": 90,
  "Regexp": 80, "Value": 150, "TTL (s)": 70, "TTL": 60, "Data": 150,
  "Relay": 60, "Lease Time": 80, "Address Pool": 100, "Add ARP For Leases": 100,
  "DNS Server": 120, "Domain": 100, "NTP Server": 120, "Expires After": 100,
  "Use Peer DNS": 80, "Add Default Route": 100, "Action": 80, "Chain": 80,
  "Src. Address": 120, "Dst. Address": 120, "Src. Address List": 100, "Dst. Address List": 100,
  "Protocol": 70, "Src. Port": 70, "Dst. Port": 70, "Any. Port": 70,
  "In. Interface": 90, "Out. Interface": 90, "In. Interface List": 100, "Out. Interface List": 100,
  "Bytes": 80, "Packets": 80, "To Addresses": 120, "Group": 80, "Allowed Address": 120,
  "Last Logged In": 120, "Time": 100, "Buffer": 80, "Topics": 100, "Message": 400,
  "Menu": 100, "Description": 300, "Priority": 60, "Path Cost": 70, "Horizon": 60
};

function th(label, opts) {
  opts = opts || {};
  if (label === "Select") return '<th width="30" title="Select"><input type="checkbox" tabindex="0" title="Select all" data-select-all></th>';
  if (label === "Status") return '<th width="30" title="Status"><div><i class="rsl" draggable="true"></i><i class="rsr" draggable="true"></i></div></th>';
  if (label === "Comment") return '<th width="107" title="Comment" data-name="comment" class="sort comment"><div><i class="rsl"></i><button class="switch" type="button" tabindex="-1"></button><button class="cell-btn" type="button" tabindex="-1">Comment</button><i class="rsr"></i></div></th>';
  if (label === "Record order") return '<th width="40" title="Record order" class="sort"><div><i class="rsl"></i><button class="cell-btn" type="button" tabindex="-1">#</button><i class="rsr"></i></div></th>';
  if (label === "") return '<th width="100%">&nbsp;<div><i class="rsl"></i></div></th>';
  const width = opts.width || COL_WIDTHS[label] || 100;
  return '<th class="sort' + (opts.asc ? " sort-ascend" : "") + '" title="' + esc(label) + '" width="' + width + '"' +
    (opts.asc ? ' aria-sort="ascending"' : "") + '><div><i class="rsl"></i><button class="cell-btn" type="button" tabindex="-1">' +
    esc(label) + '</button><i class="rsr"></i></div></th>';
}

function rowHtml(cells, opts) {
  opts = opts || {};
  const cls = [opts.disabled ? "disabled" : "", opts.selected ? "selected" : ""].filter(Boolean).join(" ");
  return "<tbody" + (cls ? ' class="' + cls + '"' : "") + ' data-index="' + opts.index + '"><tr>' +
    '<td title="Select row"><input type="checkbox" tabindex="-1" data-select="' + opts.index + '"></td>' +
    '<td><span class="flags" title="' + esc(opts.flagsTitle || "") + '"><span>' + esc(opts.flags || "") + "</span></span></td>" +
    (opts.order !== undefined ? '<td class="order">' + esc(opts.order) + "</td>" : "") +
    (opts.noComment ? "" : '<td class="comment" title="' + esc(opts.comment || "") + '">' + esc(opts.comment || "") + '</td>') +
    cells.map((c) => "<td>" + c + "</td>").join("") +
    "<td></td></tr></tbody>";
}

function newSelect(options) {
  if (!options || !options.length) return "";
  if (options.length === 1) {
    return '<button type="button" class="btn btn-icon-txt" data-add="' + esc(options[0].key) +
      '"><span class="icon icon-New"></span>New</button>';
  }
  return '<div class="select-wrap"><select tabindex="-1" data-add-select><option value="">New</option>' +
    options.map((o) => '<option value="' + esc(o.key) + '">' + esc(o.label) + "</option>").join("") +
    '</select><button type="button" class="btn btn-icon-txt" tabindex="-1"><span class="icon icon-New"></span>New</button></div>';
}

function tableWindow(o) {
  const tabs = o.tabs || [];
  const tabsHtml = tabs.map((t) =>
    '<li><a href="#' + esc(tabHash(o.page, t.id)) + '" role="tab" aria-selected="' + (t.id === o.activeTab ? "true" : "false") +
    '" class="btn btn-white' + (t.id === o.activeTab ? " tabs-active" : "") + '" data-tab="' + esc(t.id) +
    '" tabindex="-1">' + esc(t.label) + "</a></li>").join("");
  const baseAttrs = o.base ? ' data-base="' + esc(o.base) + '"' : "";
  const acts = o.actions || (o.base ? { enable: true, disable: true, remove: true } : {});
  const items = [];
  const ns = newSelect(o.newOptions);
  if (ns) items.push('<li id="new-button">' + ns + "</li>");
  if (acts.enable) items.push('<li><button id="enable-btn" class="btn btn-icon-txt"' + baseAttrs + ' disabled><span class="icon-bg bg-green" title="Enable"><span class="icon icon-xs icon-Play_12x12-rev"></span></span>Enable</button></li>');
  if (acts.disable) items.push('<li><button id="disable-btn" class="btn btn-icon-txt"' + baseAttrs + ' disabled><span class="icon-bg bg-dark" title="Disable"><span class="icon icon-xs icon-Pause_12x12-rev"></span></span>Disable</button></li>');
  if (acts.remove) items.push('<li><button id="remove-btn" class="btn btn-icon-txt"' + baseAttrs + ' disabled><span class="icon-bg bg-red" title="Remove"><span class="icon icon-xs icon-Close_12x12-rev"></span></span>Remove</button></li>');
  if (acts.move) items.push('<li><button id="move-btn" class="btn btn-icon-txt"' + baseAttrs + ' disabled><span class="icon icon-xs icon-MoveVertical"></span>Move</button></li>');
  const controls = items.join("");
  const headersHtml = (o.headers || []).map((h, i) => th(h, { asc: i === 3 })).join("");
  const table = '<table id="main-table" class="table focus-flash comment-std" role="grid"><thead><tr>' +
    headersHtml + "</tr></thead>" + (o.rowsHtml || "") + "</table>";
  const splash = o.rowsHtml ? "" :
    '<div class="splash"><div class="splash-content"><p><span class="icon icon-New"></span></p><h2>' +
    esc(o.empty || "No entries to show") + "</h2><p>Table has no data</p></div></div>";
  return '<div class="wndw">' +
    '<div id="titlebar" class="wndw--titlebar bg-medium">' +
      '<div class="d-flex gap-inner-sm align-items-center min-w-0 grow-1">' +
        '<div class="d-inline-flex align-items-center">' +
          '<div id="title-icon" class="wndw--titlebar--icon icon icon-' + esc(o.icon || "System") + '"></div>' +
          '<h1 id="title" class="wndw--titlebar--title"><span>' + esc(o.title) + "</span></h1>" +
        "</div>" +
        '<div id="tab-container" class="min-w-0"' + (tabs.length <= 1 ? " hidden" : "") + '>' +
          '<nav class="tabs-nav d-none d-lg-block"><ul id="tabs" class="tabs" role="tablist">' + tabsHtml + "</ul></nav>" +
        "</div>" +
      "</div>" +
    "</div>" +
    '<div class="wndw--tools">' +
      (controls ? '<ul id="controls" role="toolbar" aria-label="Table tools" class="f-row focus-flash">' + controls + "</ul>" : "") +
      '<div class="d-flex gap-inner-sm align-items-center grow-1">' +
        '<div id="statusbar" class="statusbar">' + esc(String(o.status || "").replace(/\b1 items\b/g, "1 item").replace(/\b1 entries\b/g, "1 entry")) + "</div>" +
        (o.filterInput || "") +
      "</div>" +
    "</div>" +
    '<div class="content" role="tabpanel">' +
      '<div role="none" class="panel">' + table + splash + "</div>" +
      (o.rightToolbar || "") +
    "</div>" +
  "</div>";
}

function tabHash(page, tab) {
  if (page === "interfaces") return "interfaces/" + tab;
  if (page === "bridges") return "bridges/" + tab;
  if (page === "firewall") return "firewall/" + tab;
  if (page === "dns") return "dns/" + tab;
  if (page === "dhcp-server") return "dhcp-server/" + tab;
  if (page === "system") return "system/" + tab;
  if (page === "vlans") return "vlans";
  if (page === "routes") return "routes/list";
  if (page === "dhcp-client") return "dhcp-client/" + tab;
  if (page === "pools") return "pools/" + tab;
  if (page === "users") return "users/" + tab;
  if (page === "arp") return "arp";
  return page;
}

/* --------------------------------------------------------------- pages */
function renderQuickSet() {
  const ifaces = S.interfaces || [];
  const addr = (S.addresses || []).find((a) => !a.disabled && !a.dynamic) ||
    (S.addresses || []).find((a) => !a.disabled) || (S.addresses || [])[0];
  const defRoutes = (S.routes || []).filter((r) => r.dst === "0.0.0.0/0" && !r.disabled)
    .sort((a, b) => (Number(a.distance) || 1) - (Number(b.distance) || 1));
  const route = defRoutes.find((r) => r.active !== false) || defRoutes[0] || (S.routes || [])[0];
  const d = S.dns || {};
  const up = ifaces.filter((i) => i.up && !i.disabled).length;
  const active = up > 0;
  const netmask = addr ? netmaskFromCidr(addr.address) : "-";
  const gateway = route ? route.gateway : "-";
  const mac = ifaces[0] ? ifaces[0].mac : "-";
  const sections =
    acc("Internet",
      roItem("IP Address", addr ? addr.address.split("/")[0] : "-") + sep() +
      roItem("Netmask", netmask) + sep() +
      roItem("Gateway", gateway) + sep() +
      roItem("MAC Address", mac)) +
    acc("System",
      fItem("Router Identity", '<input type="text" name="name" value="' + esc(S.identity || "") + '" required>') + sep() +
      roItem("Board Name", S.board) + sep() +
      roItem("Version", S.version) + sep() +
      roItem("Uptime", fmtDuration(S.uptime)) + sep() +
      fItem("", '<div class="d-flex gap-inner-sm flex-wrap"><a class="btn" href="#system/password">Password...</a></div>'));
  return '<div class="form--item-width">' +
    '<div class="form--titlebar">' +
      '<div id="title-icon" class="wndw--titlebar--icon icon icon-Quick_Set"></div>' +
      '<ul class="breadcrumbs"><li><h1 id="title"><span>Quick Set</span></h1></li><li id="itemname"></li></ul>' +
      '<div id="adv-placeholder"></div>' +
      '<button class="btn btn-icon btn-FormSwitch" data-action-btn="expand" title="Expand form"><span class="icon"></span></button>' +
    "</div>" +
    '<div class="wndw--tools d-lg-none hide-empty"></div>' +
    '<div id="alert" class="alert"></div>' +
    '<div class="content">' +
      '<form class="panel" data-action="quickset-set">' +
        '<div id="form-content" class="form--panel-scroll custom-scrollbar" autocomplete="off">' +
          '<div class="d-flex gap-inner-base align-items-center"><div id="statusbar" class="form--statusbar"><span class="' + (active ? "" : "disabled") + '">' + (active ? "active" : "inactive") + "</span></div></div>" +
          '<div class="form--items"><div id="itemList" class="acc-list">' + sections + "</div></div>" +
        "</div>" +
        '<div class="form--confirm"><div></div><div><button type="submit" class="btn btn-dark-green">Apply Configuration</button></div></div>' +
      "</form>" +
    "</div>" +
  "</div>";
}

function ifaceIcon(i) {
  return /ether/i.test(String(i.type || "")) || /^ether/i.test(i.name) ? "icon-Ethernet_12x12" : "icon-Interface_12x12";
}

function ifaceType(i) {
  const t = String(i.type || "").toLowerCase();
  if (t === "ethernet" || t === "ether") return "Ethernet";
  if (t === "loopback") return "Loopback";
  if (t === "bridge") return "Bridge";
  if (t === "vlan") return "VLAN";
  return i.type || "";
}

function rateSpan(kind, name, value) {
  return '<span data-rate-iface="' + esc(name) + '" data-rate-kind="' + kind + '">' + esc(fmtBps(value)) + "</span>";
}

function renderInterfaces(tab) {
  const all = S.interfaces || [];
  const eth = all.filter((i) => /ether/i.test(String(i.type || "")) || /^ether/i.test(i.name));
  const vlans = all.filter((i) => i.type === "vlan");
  const tabs = [
    { id: "interface", label: "Interface" },
    { id: "ethernet", label: "Ethernet" },
    { id: "vlan", label: "VLAN" }
  ];
  let activeTab = tab || "interface";
  if (!tabs.some((t) => t.id === activeTab)) activeTab = "interface";
  let headers, rowsHtml = "", base = "/interface";
  let actions = { enable: true, disable: true, remove: true };
  let newOptions = [{ key: "bridge", label: "Bridge" }, { key: "vlan", label: "VLAN" }];
  let status = all.length + " items";
  if (activeTab === "interface") {
    headers = ["Select", "Status", "Name", "Type", "Actual MTU", "Tx", "Rx", ""];
    rowsHtml = all.map((i, n) => rowHtml([
      '<span class="icon icon-tbl ' + ifaceIcon(i) + '"></span>' + esc(i.name),
      esc(ifaceType(i)), esc(i.mtu || ""), rateSpan("tx", i.name, i.txRate), rateSpan("rx", i.name, i.rxRate)
    ], {
      index: i.i !== undefined ? i.i : n, disabled: !!i.disabled, noComment: true,
      flags: i.disabled ? "X" : (i.up ? "R" : ""),
      flagsTitle: i.disabled ? "disabled" : (i.up ? "running" : "not running")
    })).join("");
  } else if (activeTab === "ethernet") {
    headers = ["Select", "Status", "Name", "MAC Address", "Speed", "Duplex", "Tx", "Rx", ""];
    rowsHtml = eth.map((i, n) => rowHtml([
      '<span class="icon icon-tbl icon-Ethernet_12x12"></span>' + esc(i.name),
      esc(i.mac || ""), esc(fmtSpeed(i.speed)), esc(i.speed > 0 ? (i.duplex ? "full" : "half") : "-"),
      rateSpan("tx", i.name, i.txRate), rateSpan("rx", i.name, i.rxRate)
    ], {
      index: i.i !== undefined ? i.i : n, disabled: !!i.disabled, noComment: true,
      flags: i.disabled ? "X" : (i.up ? "R" : ""),
      flagsTitle: i.disabled ? "disabled" : (i.up ? "running" : "not running")
    })).join("");
    newOptions = [];
    actions = { enable: true, disable: true };
    status = eth.length + " items";
  } else {
    headers = ["Select", "Status", "Name", "VLAN ID", "Interface", "MTU", "MAC Address", ""];
    rowsHtml = vlans.map((v, n) => rowHtml([
      '<span class="icon icon-tbl icon-Interface_12x12"></span>' + esc(v.name),
      esc(v.vlanId || ""), esc(v.parent || ""), esc(v.mtu || ""), esc(v.mac || "")
    ], {
      index: v.i !== undefined ? v.i : n, disabled: !!v.disabled, noComment: true,
      flags: v.disabled ? "X" : (v.up ? "R" : ""),
      flagsTitle: v.disabled ? "disabled" : (v.up ? "running" : "not running")
    })).join("");
    base = "/interface vlan";
    newOptions = [{ key: "vlan", label: "VLAN" }];
    status = vlans.length + " items";
  }
  return tableWindow({
    page: "interfaces", title: "Interface List", icon: "Interfaces", tabs: tabs, activeTab: activeTab,
    headers: headers, rowsHtml: rowsHtml, base: base, newOptions: newOptions, status: status,
    actions: actions, empty: "No entries to show"
  });
}

function renderVlans() {
  return renderInterfaces("vlan");
}

function renderBridges(tab) {
  const bridges = (S.interfaces || []).filter((i) => i.type === "bridge");
  const ports = S.bridgePorts || [];
  const tabs = [{ id: "bridge", label: "Bridge" }, { id: "ports", label: "Ports" }];
  let activeTab = tab || "bridge";
  if (!tabs.some((t) => t.id === activeTab)) activeTab = "bridge";
  let headers, rowsHtml = "", base = "/interface bridge";
  let newOptions = [{ key: "bridge", label: "Bridge" }];
  let status = bridges.length + " items";
  if (activeTab === "bridge") {
    headers = ["Select", "Status", "Name", "L2 MTU", "Tx", "Rx", "MAC Address", ""];
    rowsHtml = bridges.map((b, n) => rowHtml([
      '<span class="icon icon-tbl icon-Bridge_12x12"></span>' + esc(b.name),
      esc(b.mtu || ""), rateSpan("tx", b.name, b.txRate), rateSpan("rx", b.name, b.rxRate), esc(b.mac || "")
    ], {
      index: b.i !== undefined ? b.i : n, disabled: !!b.disabled, noComment: true,
      flags: b.disabled ? "X" : (b.up ? "R" : ""),
      flagsTitle: b.disabled ? "disabled" : (b.up ? "running" : "not running")
    })).join("");
  } else {
    headers = ["Select", "Status", "Interface", "Bridge", ""];
    rowsHtml = ports.map((p, n) => rowHtml([
      esc(p.iface || ""), esc(p.bridge || "")
    ], {
      index: p.i !== undefined ? p.i : n, disabled: !!p.disabled, noComment: true,
      flags: p.disabled ? "X" : "", flagsTitle: p.disabled ? "disabled" : ""
    })).join("");
    base = "/interface bridge port";
    newOptions = [{ key: "bridge-port", label: "Bridge Port" }];
    status = ports.length + " items";
  }
  return tableWindow({
    page: "bridges", title: "Bridge", icon: "Bridge", tabs: tabs, activeTab: activeTab,
    headers: headers, rowsHtml: rowsHtml, base: base, newOptions: newOptions, status: status,
    empty: "No entries to show"
  });
}

function renderAddresses() {
  const rows = (S.addresses || []).map((a, n) => rowHtml([
    '<span class="icon icon-tbl icon-IP_12x12"></span>' + esc(a.address),
    esc(networkFromCidr(a.address)), esc(a.iface)
  ], {
    index: a.i !== undefined ? a.i : n, disabled: !!a.disabled, noComment: true,
    flags: a.disabled ? "X" : (a.dynamic ? "D" : ""),
    flagsTitle: a.disabled ? "disabled" : (a.dynamic ? "dynamic" : "static")
  })).join("");
  return tableWindow({
    page: "addresses", title: "Address List", icon: "IP",
    tabs: [{ id: "list", label: "Address List" }], activeTab: "list",
    headers: ["Select", "Status", "Address", "Network", "Interface", ""],
    rowsHtml: rows, base: "/ip address", newOptions: [{ key: "address", label: "Address" }],
    status: (S.addresses || []).length + " items", empty: "No entries to show"
  });
}

function renderRoutes() {
  const routes = S.routes || [];
  const rows = routes.map((r, n) => {
    let flag = "", flagTitle = "";
    if (r.disabled) { flag = "X"; flagTitle = "disabled"; }
    else if (r.dynamic) { flag = "D"; flagTitle = "dynamic"; }
    else if (r.blackhole) { flag = "B"; flagTitle = "blackhole"; }
    else if (r.active) { flag = "A"; flagTitle = "active"; }
    else { flag = "I"; flagTitle = (r.checkGateway === "ping" && r.reachable === false) ? "gateway unreachable" : "inactive"; }
    return rowHtml([
      esc(r.dst), esc(r.blackhole ? "blackhole" : (r.gateway || "")), esc(r.distance),
      esc(r.checkGateway || ""), esc(r.iface || "")
    ], {
      index: r.i !== undefined ? r.i : n, disabled: !!r.disabled,
      flags: flag, flagsTitle: flagTitle, comment: r.comment || ""
    });
  }).join("");
  return tableWindow({
    page: "routes", title: "Route List", icon: "IP",
    tabs: [{ id: "list", label: "Routes" }], activeTab: "list",
    headers: ["Select", "Status", "Comment", "Dst. Address", "Gateway", "Distance", "Check Gateway", "Interface", ""],
    rowsHtml: rows, base: "/ip route", newOptions: [{ key: "route", label: "Route" }],
    status: routes.length + " items", empty: "No entries to show"
  });
}

function renderIpv6Addresses() {
  const addrs = S.ipv6Addrs || [];
  const rows = addrs.map((a, n) => rowHtml([
    esc(a.address), esc(a.iface), a.slaac ? "yes" : "no"
  ], { index: a.i !== undefined ? a.i : n, disabled: !!a.disabled, comment: a.comment || "" })).join("");
  return tableWindow({
    page: "ipv6", title: "IPv6 Address List", icon: "IP",
    tabs: [{ id: "addresses", label: "Addresses" }], activeTab: "addresses",
    headers: ["Select", "Status", "Comment", "Address", "Interface", "SLAAC", ""],
    rowsHtml: rows, base: "/ipv6 address", newOptions: [{ key: "address", label: "Address" }],
    status: addrs.length + " items", empty: "No entries to show"
  });
}

function renderIpv6Routes() {
  const routes = S.ipv6Routes || [];
  const rows = routes.map((r, n) => rowHtml([
    esc(r.dst), esc(r.gateway || ""), esc(r.distance), esc(r.iface || "")
  ], { index: r.i !== undefined ? r.i : n, disabled: !!r.disabled, comment: r.comment || "" })).join("");
  return tableWindow({
    page: "ipv6", title: "IPv6 Route List", icon: "IP",
    tabs: [{ id: "routes", label: "Routes" }], activeTab: "routes",
    headers: ["Select", "Status", "Comment", "Dst. Address", "Gateway", "Distance", "Interface", ""],
    rowsHtml: rows, base: "/ipv6 route", newOptions: [{ key: "route", label: "Route" }],
    status: routes.length + " items", empty: "No entries to show"
  });
}

function renderPools() {
  const pools = S.pools || [];
  const rowsHtml = pools.map((p, n) => rowHtml([
    esc(p.name), esc(p.ranges)
  ], {
    index: p.i !== undefined ? p.i : n, disabled: !!p.disabled,
    flags: p.disabled ? "X" : "", flagsTitle: p.disabled ? "disabled" : "",
    comment: p.comment || ""
  })).join("");
  return tableWindow({
    page: "pools", title: "IP Pool", icon: "IP", tabs: [], activeTab: "",
    headers: ["Select", "Status", "Comment", "Name", "Addresses", ""],
    rowsHtml: rowsHtml, base: "/ip pool", newOptions: [{ key: "pool", label: "Pool" }],
    status: pools.length + " items", empty: "No entries to show"
  });
}

function renderArp() {
  const rows = (S.arp || []).map((a, n) => rowHtml([
    esc(a.ip), esc(a.mac || ""), esc(a.device || ""),
    a.complete ? "reachable" : "incomplete"
  ], {
    index: n, noComment: true, flags: a.complete ? "C" : "", flagsTitle: a.complete ? "complete" : "incomplete"
  })).join("");
  return tableWindow({
    page: "arp", title: "ARP List", icon: "IP",
    tabs: [{ id: "arp", label: "ARP List" }], activeTab: "arp",
    headers: ["Select", "Status", "IP Address", "MAC Address", "Interface", "Status", ""],
    rowsHtml: rows, newOptions: [],
    status: (S.arp || []).length + " items", empty: "No entries to show",
    rightToolbar: rightToolbar([{ title: "Actions", icon: "Action", items: [{ label: "Refresh", action: "refresh" }] }])
  });
}

function renderDns(tab) {
  const d = S.dns || {};
  const activeTab = tab || "settings";
  if (activeTab === "static") {
    const rows = (S.dnsStatic || []).map((r, n) => rowHtml([
      esc(r.name), "A", esc(r.address), esc(r.ttl)
    ], {
      index: r.i !== undefined ? r.i : n, disabled: !!r.disabled, order: n,
      flags: r.disabled ? "X" : "", flagsTitle: r.disabled ? "disabled" : "",
      comment: r.comment || ""
    })).join("");
    return tableWindow({
      page: "dns", title: "DNS", icon: "IP", tabs: [], activeTab: "",
      headers: ["Select", "Status", "Record order", "Comment", "Name", "Type", "Value", "TTL (s)", ""],
      rowsHtml: rows, base: "/ip dns static", newOptions: [{ key: "dns-static", label: "Static DNS Entry" }],
      status: (S.dnsStatic || []).length + " items", empty: "No entries to show"
    });
  }
  if (activeTab === "cache") {
    const rows = (S.dnsCache || []).map((c, n) => rowHtml([
      esc(c.name), esc(c.type), esc(c.data || ""), esc(c.ttl)
    ], { index: n, noComment: true })).join("");
    return tableWindow({
      page: "dns", title: "DNS", icon: "IP", tabs: [], activeTab: "",
      headers: ["Select", "Status", "Name", "Type", "Data", "TTL", ""],
      rowsHtml: rows, status: (S.dnsCache || []).length + " items", empty: "No entries to show"
    });
  }
  const sections =
    accBody(
      fItem("Servers", '<input type="text" name="servers" value="' + esc((d.servers || []).join(",")) + '" placeholder="10.0.2.3">') +
      roItem("Dynamic Servers", (d.dynamicServers || []).join(", ") || "") +
      fItem("Allow Remote Requests", '<div class="check"><input class="switch" type="checkbox" id="dns-allow" name="allow"' + (d.allowRemote ? " checked" : "") + '><label for="dns-allow">Allow Remote Requests</label></div>') +
      fItem("Cache Size", '<input type="number" name="cache" min="8" max="128" value="' + esc(d.cacheSize || 128) + '">') +
      fItem("Enabled", '<div class="check"><input class="switch" type="checkbox" id="dns-enabled" name="enabled"' + (d.enabled ? " checked" : "") + '><label for="dns-enabled">Enabled</label></div>'));
  return formPage({
    title: "Settings", icon: "IP", action: "dns-set", sectionsHtml: sections, ok: "Apply",
    status: (d.cacheUsed || 0) + " cache entries",
        rightToolbar: rightToolbar([
      { title: "Configuration", icon: "Configuration", items: [
        { label: "Static", href: "#dns/static" }, { label: "Cache", href: "#dns/cache" }
      ]}
    ])
  });
}

function renderDhcpServer(tab) {
  const servers = S.dhcpServers || [];
  const leases = S.leases || [];
  const networks = S.dhcpNetworks || [];
  const tabs = [
    { id: "server", label: "DHCP" }, { id: "networks", label: "Networks" },
    { id: "leases", label: "Leases" }
  ];
  let activeTab = tab || "server";
  if (!tabs.some((t) => t.id === activeTab)) activeTab = "server";
  let headers, rowsHtml = "", base = "/ip dhcp-server";
  let newOptions = [{ key: "dhcp-server", label: "DHCP Server" }];
  let status = servers.length + " items", actions;
  if (activeTab === "server") {
    headers = ["Select", "Status", "Interface", "Lease Time", "Address Pool", ""];
    rowsHtml = servers.map((s, n) => rowHtml([
      esc(s.interface), esc(s.leaseTime || "") + "s", esc(s.pool)
    ], {
      index: s.i !== undefined ? s.i : n, disabled: !!s.disabled, noComment: true,
      flags: s.disabled ? "X" : "", flagsTitle: s.disabled ? "disabled" : ""
    })).join("");
  } else if (activeTab === "networks") {
    headers = ["Select", "Status", "Comment", "Address", "Gateway", "DNS Server", "Domain", "NTP Server", ""];
    rowsHtml = networks.map((nw, n) => rowHtml([
      esc(nw.address), esc(nw.gateway || ""), esc(nw.dns || ""), esc(nw.domain || ""), esc(nw.ntp || "")
    ], {
      index: nw.i !== undefined ? nw.i : n, disabled: !!nw.disabled,
      flags: nw.disabled ? "X" : "", flagsTitle: nw.disabled ? "disabled" : "",
      comment: nw.comment || ""
    })).join("");
    base = "/ip dhcp-server network";
    newOptions = [{ key: "dhcp-network", label: "Network" }];
    status = networks.length + " items";
  } else {
    headers = ["Select", "Status", "Address", "MAC Address", "Host Name", "Status", "Expires After", ""];
    rowsHtml = leases.map((l, n) => rowHtml([
      esc(l.address), esc(l.mac), esc(l.hostname || ""), esc(l.status || ""), esc(fmtExpires(l.expires))
    ], {
      index: l.i !== undefined ? l.i : n, noComment: true,
      flags: l.status === "bound" ? "R" : (l.status === "static" ? "S" : ""),
      flagsTitle: l.status || ""
    })).join("");
    base = "/ip dhcp-server lease";
    newOptions = [{ key: "dhcp-lease", label: "Static Lease" }];
    status = leases.length + " items";
    actions = { remove: true };
  }
  return tableWindow({
    page: "dhcp-server", title: "DHCP Server", icon: "IP", tabs: tabs, activeTab: activeTab,
    headers: headers, rowsHtml: rowsHtml, base: base, newOptions: newOptions, status: status,
    actions: actions, empty: "No entries to show"
  });
}

function renderDhcpClient() {
  const clients = S.dhcpClients || [];
  const rowsHtml = clients.map((c, n) => rowHtml([
    esc(c.interface), esc(c.address || ""), esc(c.gateway || ""), esc(c.dns || "")
  ], {
    index: c.i !== undefined ? c.i : n, disabled: !!c.disabled, noComment: true,
    flags: c.disabled ? "X" : (c.status === "bound" ? "R" : ""),
    flagsTitle: c.status || (c.disabled ? "disabled" : "")
  })).join("");
  return tableWindow({
    page: "dhcp-client", title: "DHCP Client", icon: "IP", tabs: [], activeTab: "",
    headers: ["Select", "Status", "Interface", "IP Address", "Gateway", "DNS", ""],
    rowsHtml: rowsHtml, base: "/ip dhcp-client", newOptions: [{ key: "dhcp-client", label: "DHCP Client" }],
    status: clients.length + " items", empty: "No entries to show"
  });
}

function renderFirewall(tab) {
  const filter = S.firewall || [];
  const nat = S.nat || [];
  const lists = S.addrLists || [];
  const tabs = [
    { id: "filter", label: "Filter Rules" }, { id: "nat", label: "NAT" },
    { id: "address-lists", label: "Address Lists" }
  ];
  let activeTab = tab || "filter";
  if (!tabs.some((t) => t.id === activeTab)) activeTab = "filter";
  let headers, rowsHtml = "", base = "/ip firewall filter";
  let newOptions = [{ key: "firewall", label: "Filter Rule" }, { key: "nat", label: "NAT Rule" }];
  let status = filter.length + " items", actions = { enable: true, disable: true, remove: true, move: true };
  if (activeTab === "filter") {
    headers = ["Select", "Status", "Record order", "Action", "Chain", "Src. Address", "Dst. Address", "Src. Address List", "Dst. Address List", "Protocol", "Dst. Port", "In. Interface", "Out. Interface", "Connection State", ""];
    rowsHtml = filter.map((f, n) => rowHtml([
      esc(f.action), esc(f.chain), esc(f.src || ""), esc(f.dst || ""), esc(f.srcList || ""), esc(f.dstList || ""),
      esc(f.proto || ""), esc(f.dstPort || ""), esc(f.inIf || ""), esc(f.outIf || ""), esc(f.connState || "")
    ], {
      index: f.i !== undefined ? f.i : n, disabled: !!f.disabled, noComment: true, order: n,
      flags: f.disabled ? "X" : "", flagsTitle: f.disabled ? "disabled" : ""
    })).join("");
  } else if (activeTab === "nat") {
    headers = ["Select", "Status", "Record order", "Action", "Chain", "Src. Address", "Dst. Address", "Src. Address List", "Dst. Address List", "Protocol", "Dst. Port", "In. Interface", "Out. Interface", "To Addresses", "To Ports", ""];
    rowsHtml = nat.map((r, n) => rowHtml([
      esc(r.action), esc(r.chain), esc(r.src || ""), esc(r.dst || ""), esc(r.srcList || ""), esc(r.dstList || ""),
      esc(r.proto || ""), esc(r.dstPort || ""), esc(r.inIf || ""), esc(r.outIf || ""), esc(r.toAddr || ""), esc(r.toPort || "")
    ], {
      index: r.i !== undefined ? r.i : n, disabled: !!r.disabled, noComment: true, order: n,
      flags: r.disabled ? "X" : "", flagsTitle: r.disabled ? "disabled" : ""
    })).join("");
    base = "/ip firewall nat";
    status = nat.length + " items";
  } else {
    headers = ["Select", "Status", "Comment", "List", "Address", ""];
    rowsHtml = lists.map((e, n) => rowHtml([
      esc(e.list || ""), esc(e.address || "")
    ], {
      index: e.i !== undefined ? e.i : n, disabled: !!e.disabled,
      flags: e.disabled ? "X" : "", flagsTitle: e.disabled ? "disabled" : "",
      comment: e.comment || ""
    })).join("");
    base = "/ip firewall address-list";
    newOptions = [{ key: "addr-list", label: "Address List Entry" }];
    actions = { enable: true, disable: true, remove: true };
    status = lists.length + " items";
  }
  return tableWindow({
    page: "firewall", title: "Firewall", icon: "IP", tabs: tabs, activeTab: activeTab,
    headers: headers, rowsHtml: rowsHtml, base: base, newOptions: newOptions, status: status,
    actions: actions, empty: "No entries to show"
  });
}

function renderUsers() {
  const users = S.users || [];
  const rowsHtml = users.map((u, n) => rowHtml([
    esc(u.name), esc(u.group)
  ], {
    index: u.i !== undefined ? u.i : n, disabled: !!u.disabled, noComment: true,
    flags: u.disabled ? "X" : "", flagsTitle: u.disabled ? "disabled" : ""
  })).join("");
  return tableWindow({
    page: "users", title: "User List", icon: "System", tabs: [], activeTab: "",
    headers: ["Select", "Status", "Name", "Group", ""],
    rowsHtml: rowsHtml, base: "/user", newOptions: [{ key: "user", label: "User" }],
    status: users.length + " items", empty: "No entries to show"
  });
}

function parseLogLine(line) {
  const s = String(line || "");
  const m = s.match(/^(\d{1,2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$/);
  if (m) return { time: m[1], topics: m[2], message: m[3] };
  return { time: "", topics: "", message: s };
}

function logRowsHtml() {
  const q = logFilter.trim().toLowerCase();
  const lines = (S.logs || []).filter((line) => !q || String(line).toLowerCase().indexOf(q) !== -1);
  return lines.map((line, n) => {
    const p = parseLogLine(line);
    return rowHtml([esc(p.time), esc(p.topics), esc(p.message)], { index: n, noComment: true, order: n });
  }).join("");
}

function renderLogs() {
  const rowsHtml = logRowsHtml();
  const filterInput = '<input id="log-filter" class="tool-input" placeholder="Filter" value="' + esc(logFilter) + '">';
  return tableWindow({
    page: "logs", title: "Log", icon: "Log", tabs: [{ id: "log", label: "Log" }], activeTab: "log",
    headers: ["Select", "Status", "Record order", "Time", "Topics", "Message", ""],
    rowsHtml: rowsHtml, status: (S.logs || []).length + " entries", empty: "No entries to show",
    filterInput: filterInput,
    rightToolbar: rightToolbar([{ title: "Actions", icon: "Action", items: [{ label: "Refresh", action: "refresh" }] }])
  });
}

function renderPing() {
  const sections =
    acc("General",
      fItem("Ping To", '<input type="text" name="address" value="' + esc(pingForm.address) + '" placeholder="10.0.2.2" required>') + sep() +
      fItem("Packet Count", '<input type="number" name="count" min="1" max="100" value="' + esc(pingForm.count) + '">')) +
    acc("Output",
      '<div class="f-item"><label><span>Result</span></label><div class="f-row"><fieldset class="f-col">' +
      (pingResult ? '<pre class="ping-output' + (pingResult.ok ? "" : " term-err") + '">' + esc(pingResult.output || "(no output)") + "</pre>" :
        '<span class="rovalue">Press Start to send ICMP echo requests.</span>') +
      "</fieldset></div></div>");
  return formPage({
    title: "Ping", icon: "Tools", action: "ping-run", sectionsHtml: sections, ok: "Start",
    status: pingResult ? (pingResult.ok ? "finished" : "failed") : ""
  });
}

function renderSystem(tab) {
  const activeTab = tab || "identity";
  if (activeTab === "password") {
    const sections = accBody(
      roItem("User", S.user || "admin") + sep() +
      fItem("New Password", '<input type="password" name="password" autocomplete="new-password" required>') +
      fItem("Confirm Password", '<input type="password" name="confirm" autocomplete="new-password" required>'));
    return formPage({
      title: "Change Now", icon: "System", action: "password-set", sectionsHtml: sections,
      confirmHtml: '<div class="form--confirm"><div><a class="btn btn-red" href="#dashboard">Cancel</a></div><div><button type="submit" class="btn btn-dark-green">Change Now</button></div></div>'
    });
  }
  if (activeTab === "ntp") {
    const ntp = S.ntp || {};
    const sections = accBody(
      fItem("Enabled", '<div class="check"><input class="switch" type="checkbox" id="ntp-enabled" name="enabled"' + (ntp.enabled ? " checked" : "") + '><label for="ntp-enabled">Enabled</label></div>') +
      fItem("NTP Servers", '<input type="text" name="servers" value="' + esc((ntp.servers || []).join(",")) + '" placeholder="10.0.2.2">') + sep() +
      roItem("Status", ntp.status || "disabled") + sep() +
      roItem("Synced", ntp.synced ? "yes" : "no") + sep() +
      roItem("Synced Server", ntp.server || "") + sep() +
      roItem("Synced Stratum", ntp.stratum || "") + sep() +
      roItem("Last Sync", ntp.lastSync || ""));
    return formPage({
      title: "NTP Client", icon: "System", action: "ntp-set", sectionsHtml: sections, ok: "Apply"
    });
  }
  if (activeTab === "resources") {
    const r = S.resources || {};
    const sections = accBody(
      roItem("Uptime", fmtDuration(S.uptime)) + sep() +
      roItem("Free Memory", fmtBytes(r.memFree)) + sep() +
      roItem("Total Memory", fmtBytes(r.memTotal)) + sep() +
      roItem("CPU", r.cpu || "") + sep() +
      roItem("CPU Count", r.cpuCount || 0) + sep() +
      roItem("CPU Load", (r.cpuLoad || 0) + "%") + sep() +
      roItem("Free HDD Space", fmtBytes(r.diskFree)) + sep() +
      roItem("Total HDD Size", fmtBytes(r.diskTotal)) + sep() +
      roItem("Architecture Name", r.arch || "") + sep() +
      roItem("Board Name", S.board || "") + sep() +
      roItem("Version", S.version || ""));
    return formPage({
      title: "Resources", icon: "System", action: "refresh", sectionsHtml: sections,
      confirmHtml: '<div class="form--confirm"><div></div><div><button type="submit" class="btn btn-dark-green">Refresh</button></div></div>'
    });
  }
  if (activeTab === "license") {
    const l = S.license || {};
    const feats = (l.features || []).join(", ");
    const access = l.access || "locked";
    const accessTxt = access === "trial" ? "Trial (24h)" :
      access === "licensed" ? "Licensed" : "Locked (import a license)";
    const rem = Number(l.trialRemaining || 0);
    const remTxt = access === "trial" ?
      (Math.floor(rem / 3600) + "h " + Math.floor((rem % 3600) / 60) + "m " + (rem % 60) + "s") : "-";
    const sections = accBody(
      roItem("Status", l.status) + sep() +
      roItem("Access", accessTxt) + sep() +
      roItem("Software ID", l.hwid) + sep() +
      roItem("License ID", l.id) + sep() +
      roItem("Holder", l.holder) + sep() +
      roItem("Level", l.level) + sep() +
      roItem("Effective Level", l.effectiveLevel) + sep() +
      (access === "trial" ? roItem("Trial Remaining", remTxt) + sep() : "") +
      roItem("Features", feats || "-") + sep() +
      roItem("Licensed Hardware", l.licensedHw) + sep() +
      roItem("Issued", l.issued) + sep() +
      roItem("Expires", l.expires) +
      (l.error ? sep() + roItem("Error", l.error) : "") + sep() +
      fItem("License Key", '<textarea name="key" rows="4" spellcheck="false" autocomplete="off" placeholder="Paste a license key (RW1....) or load a license file below" style="width:100%;font-family:monospace"></textarea>' +
        '<div style="margin-top:8px;display:flex;gap:8px;align-items:center;flex-wrap:wrap">' +
        '<label for="license-file" class="btn" style="margin:0;cursor:pointer">Load from file...</label>' +
        '<input type="file" id="license-file" accept=".lic,.txt,.key,.rw1,text/plain" style="max-width:100%">' +
        '<span id="license-file-status" class="rovalue"></span></div>') + sep() +
      fItem("Revocation Token", '<textarea name="revkey" rows="3" spellcheck="false" autocomplete="off" placeholder="Paste a revocation token (RW-REV1....) or load a revocation file below" style="width:100%;font-family:monospace"></textarea>' +
        '<div style="margin-top:8px;display:flex;gap:8px;align-items:center;flex-wrap:wrap">' +
        '<label for="revoke-file" class="btn" style="margin:0;cursor:pointer">Load from file...</label>' +
        '<input type="file" id="revoke-file" accept=".rev,.txt,.key,.rw1,text/plain" style="max-width:100%">' +
        '<span id="revoke-file-status" class="rovalue"></span></div>'));
    return formPage({
      title: "License", icon: "System", action: "license-import", sectionsHtml: sections,
      status: l.status || "",
      confirmHtml: '<div class="form--confirm"><div style="display:flex;gap:8px;flex-wrap:wrap"><button type="button" class="btn btn-red" data-cmd="/system license remove">Remove</button><button type="button" id="license-revoke-btn" class="btn btn-red">Apply Revocation</button></div><div><button type="submit" class="btn btn-dark-green">Import</button></div></div>'
    });
  }
  if (activeTab === "update") {
    const u = S.update || {};
    const notes = u.notes || "";
    const sections = accBody(
      roItem("Channel", "stable") + sep() +
      roItem("Installed Version", u.current) + sep() +
      roItem("Latest Version", u.latest) + sep() +
      roItem("Status", u.status) + sep() +
      roItem("Last Check", u.lastCheck) + sep() +
      roItem("Updates", "Free for everyone") + sep() +
      roItem("Staged Update", u.staged ? (u.stagedVersion + " (" + u.stagedStatus + ")") : "no") +
      (u.error ? sep() + roItem("Error", u.error) : "") +
      (u.releaseUrl ? sep() + fItem("Release", '<span class="rovalue"><a href="' + esc(u.releaseUrl) + '" target="_blank" rel="noopener">' + esc(u.releaseUrl) + "</a></span>") : "") +
      (notes ? sep() + fItem("Release Notes", '<pre style="white-space:pre-wrap;margin:0;font-family:inherit">' + esc(notes) + "</pre>") : ""));
    return formPage({
      title: "Update", icon: "System", action: "update-check", sectionsHtml: sections,
      status: u.status || "",
      confirmHtml: '<div class="form--confirm"><div><button type="button" class="btn btn-red" data-cmd="/system package update install"' + (u.canInstall ? "" : " disabled") + '>Install</button></div><div><button type="submit" class="btn btn-dark-green">Check For Updates</button></div></div>'
    });
  }
  if (activeTab === "export") {
    if (exportText === null && !exportLoading) {
      exportLoading = true;
      fetch("/api/export").then((r) => r.text()).then((t) => {
        exportText = t; exportLoading = false;
        if (routeInfo().page === "system" && routeInfo().tab === "export") render();
      }).catch(() => { exportText = ""; exportLoading = false; });
    }
    const sections = accBody(
      '<div class="f-item"><label><span>Export</span></label><div class="f-row"><fieldset class="f-col">' +
      '<textarea name="export" rows="18" readonly style="width:100%;font-family:monospace">' + esc(exportText === null ? "Loading..." : exportText) + "</textarea>" +
      "</fieldset></div></div>");
    return formPage({
      title: "Export", icon: "System", action: "", sectionsHtml: sections,
      confirmHtml: '<div class="form--confirm"><div></div><div><a class="btn btn-dark-green" href="/api/export">Download</a></div></div>'
    });
  }
  const sections = accBody(
    fItem("Identity", '<input type="text" name="name" value="' + esc(S.identity || "") + '" required>'));
  return formPage({
    title: "Identity", icon: "System", action: "identity-set", sectionsHtml: sections, ok: "Apply"
  });
}

function renderTerminal() {
  const prompt = "[admin@" + ((S && S.identity) || "RouterWR") + "]";
  const entries = termLog.map((e) =>
    '<div class="term-entry"><div class="term-cmd">' + esc(e.prompt) + " &gt; " + esc(e.cmd) + "</div>" +
    (e.output ? '<pre class="term-out' + (e.ok ? "" : " term-err") + '">' + esc(e.output) + "</pre>" : "") +
    "</div>").join("");
  return '<div class="terminal" id="terminal-panel" tabindex="0">' +
    '<div class="terminal-output" id="term-output">' + entries + "</div>" +
    '<form data-action="terminal" class="terminal-line">' +
    '<span class="terminal-prompt">' + esc(prompt) + " &gt;</span>" +
    '<input name="cmd" id="term-input" autocomplete="off" spellcheck="false" autofocus required>' +
    "</form></div>";
}

async function runTerminal(cmd) {
  cmd = String(cmd || "").trim();
  if (!cmd) return;
  const prompt = "[admin@" + ((S && S.identity) || "RouterWR") + "]";
  termHistory.push(cmd);
  termHistPos = termHistory.length;
  let res;
  try {
    const body = new URLSearchParams({ cmd: cmd });
    res = await api("/api/exec", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: body.toString()
    });
  } catch (e) {
    res = { ok: false, output: e.message };
  }
  termLog.push({ prompt: prompt, cmd: cmd, output: res.output || "", ok: res.ok });
  if (termLog.length > 200) termLog.shift();
  await load();
}

const SEARCH_INDEX = [
  { title: "Quick Set", route: "dashboard", menu: "Quick Set", desc: "Router identity and current IPv4 address, gateway and interface summary", keywords: "system identity quick set" },
  { title: "Interfaces", route: "interfaces/interface", menu: "Interfaces", desc: "Interface list: type, MTU, MAC, speed, duplex, traffic, enable and disable", keywords: "ether ethernet traffic rx tx speed duplex loopback" },
  { title: "Bridge", route: "bridges/bridge", menu: "Bridge", desc: "Bridge list and bridge ports", keywords: "bridge port ports br" },
  { title: "VLAN", route: "vlans", menu: "Interfaces", desc: "VLAN interfaces: parent, VLAN ID, running and disabled", keywords: "vlan 802.1q tag" },
  { title: "Addresses", route: "addresses", menu: "IP", desc: "IPv4 addresses on interfaces", keywords: "ip address ipv4" },
  { title: "Routes", route: "routes/list", menu: "IP", desc: "IPv4 static, connected and blackhole routes with distance, check-gateway, interface and comment", keywords: "ip route gateway dst distance check-gateway ping failover multi-wan blackhole interface" },
  { title: "Pool", route: "pools", menu: "IP", desc: "IP address pools used by DHCP servers", keywords: "pool pools dhcp range ranges address" },
  { title: "ARP", route: "arp", menu: "IP", desc: "Kernel ARP table: IP, MAC, interface and complete flag", keywords: "arp neighbour neighbor mac" },
  { title: "DNS", route: "dns/settings", menu: "IP", desc: "DNS server settings, static records, upstream servers and cache", keywords: "dns cache resolver server static" },
  { title: "DHCP Server", route: "dhcp-server/server", menu: "IP", desc: "DHCP servers, networks, leases and static leases", keywords: "dhcp server network lease pool gateway dns domain" },
  { title: "DHCP Client", route: "dhcp-client/list", menu: "IP", desc: "DHCP clients and received address, gateway and DNS", keywords: "dhcp client" },
  { title: "Firewall", route: "firewall/filter", menu: "IP", desc: "Filter rules: chain, action, protocol, addresses, address lists, ports and interfaces", keywords: "firewall filter rules nat masquerade dst-nat address-list" },
  { title: "NAT", route: "firewall/nat", menu: "IP", desc: "NAT rules: chain, action, addresses, address lists, protocol, ports, interfaces, to-addresses and to-ports", keywords: "nat masquerade src-nat dst-nat port forwarding firewall" },
  { title: "Address Lists", route: "firewall/address-lists", menu: "IP", desc: "Firewall address lists: list name, IPv4 address or prefix and comment", keywords: "firewall address-list address list src-address-list dst-address-list" },
  { title: "Users", route: "users", menu: "System", desc: "RouterWR users and enabled state", keywords: "user users password group admin" },
  { title: "Ping", route: "ping", menu: "Tools", desc: "Send ICMP echo requests from the router and view the output", keywords: "ping icmp echo tool tools network test" },
  { title: "Password", route: "system/password", menu: "System", desc: "Change the login password for the current user", keywords: "password change account user security" },
  { title: "Log", route: "logs", menu: "Log", desc: "RouterWR system log", keywords: "log logs events" },
  { title: "NTP Client", route: "system/ntp", menu: "System", desc: "NTP client: enabled, servers, sync status and last sync", keywords: "ntp client time clock sync server" },
  { title: "Resources", route: "system/resources", menu: "System", desc: "CPU, memory, disk, uptime and version", keywords: "system resource resources cpu memory disk clock" },
  { title: "Export", route: "system/export", menu: "System", desc: "Export the running configuration", keywords: "system export configuration backup" },
  { title: "License", route: "system/license", menu: "System", desc: "Router license status, software id, features and key import", keywords: "system license key software-id hwid upgrade update" },
  { title: "Update", route: "system/update", menu: "System", desc: "Check for RouterWR updates and install the latest release", keywords: "system update upgrade package version release check-for-updates" },
  { title: "Terminal", route: "terminal", menu: "Terminal", desc: "RouterWR command line interface", keywords: "terminal cli console command" }
];
let searchQuery = "";

function searchTable() {
  const q = searchQuery.trim().toLowerCase();
  const hits = SEARCH_INDEX.filter((e) =>
    !q || (e.title + " " + e.menu + " " + e.desc + " " + e.keywords).toLowerCase().indexOf(q) !== -1);
  const rows = hits.map((e, n) => rowHtml([
    '<a href="#' + esc(e.route) + '">' + esc(e.title) + "</a>", esc(e.menu), esc(e.desc)
  ], { index: n, noComment: true })).join("");
  return '<table id="main-table" class="table focus-flash comment-std" role="grid"><thead><tr>' +
    th("Select") + th("Status") + th("Name") + th("Menu") + th("Description") + th("") +
    "</tr></thead>" + rows + "</table>";
}

function renderSearch() {
  const body = '<div class="search-page"><div class="search-field">' +
    '<input id="search-input" type="search" placeholder="Search settings" autocomplete="off" value="' + esc(searchQuery) + '">' +
    '</div><div id="search-results">' + searchTable() + "</div></div>";
  return '<div class="wndw"><div id="titlebar" class="wndw--titlebar bg-medium"><div class="d-flex gap-inner-sm align-items-center min-w-0 grow-1"><div class="d-inline-flex align-items-center"><div id="title-icon" class="wndw--titlebar--icon icon icon-Find"></div><h1 id="title" class="wndw--titlebar--title"><span>Search</span></h1></div></div></div><div class="content" role="tabpanel"><div role="none" class="panel">' + body + "</div></div></div>";
}

/* --------------------------------------------------------------- add forms */
function addFormDef(key) {
  const forms = {
    address: { title: "New Address", icon: "IP", action: "address-add", fields:
      fItem("Address", '<input type="text" name="address" placeholder="192.168.88.1/24" required>') +
      fItem("Interface", '<select name="iface">' + ifaceOptions("") + "</select>") },
    route: { title: "New Route", icon: "IP", action: "route-add", fields:
      fItem("Dst. Address", '<input type="text" name="dst" value="0.0.0.0/0" placeholder="0.0.0.0/0" required>') +
      fItem("Gateway", '<input type="text" name="gateway" placeholder="10.0.2.2">') +
      fItem("Interface", '<select name="iface"><option value="">any</option>' + ifaceOptions("") + "</select>") +
      fItem("Distance", '<input type="number" name="distance" min="1" max="255" value="1">') +
      fItem("Check Gateway", '<select name="checkGateway"><option value="none">none</option><option value="ping">ping</option></select>') +
      fItem("Blackhole", '<div class="check"><input class="switch" type="checkbox" id="route-blackhole" name="blackhole"><label for="route-blackhole">Blackhole</label></div>') +
      fItem("Comment", '<input type="text" name="comment" placeholder="">') },
    firewall: { title: "New Firewall Rule", icon: "IP", action: "firewall-add", fields:
      fItem("Chain", '<select name="chain"><option>input</option><option>forward</option><option>output</option></select>') +
      fItem("Action", '<select name="action"><option>accept</option><option>drop</option><option>reject</option></select>') +
      fItem("Protocol", '<select name="proto"><option value="">any</option><option>tcp</option><option>udp</option><option>icmp</option></select>') +
      fItem("Src. Address", '<input type="text" name="src" placeholder="0.0.0.0/0">') +
      fItem("Dst. Address", '<input type="text" name="dst" placeholder="0.0.0.0/0">') +
      fItem("Src. Address List", '<input type="text" name="srcList" placeholder="lan">') +
      fItem("Dst. Address List", '<input type="text" name="dstList" placeholder="blocked">') +
      fItem("Dst. Port", '<input type="text" name="port" placeholder="80">') +
      fItem("Connection State", '<input type="text" name="connState" placeholder="established,related">') },
    "addr-list": { title: "New Address List Entry", icon: "IP", action: "addr-list-add", fields:
      fItem("List", '<input type="text" name="list" placeholder="blocked" required>') +
      fItem("Address", '<input type="text" name="address" placeholder="192.168.88.10" required>') +
      fItem("Comment", '<input type="text" name="comment" placeholder="">') },
    nat: { title: "New NAT Rule", icon: "IP", action: "nat-add", fields:
      fItem("Chain", '<select name="chain"><option value="srcnat">srcnat</option><option value="dstnat">dstnat</option></select>') +
      fItem("Action", '<select name="action"><option value="masquerade">masquerade</option><option value="src-nat">src-nat</option><option value="dst-nat">dst-nat</option></select>') +
      fItem("Src. Address", '<input type="text" name="src" placeholder="192.168.88.0/24">') +
      fItem("Dst. Address", '<input type="text" name="dst" placeholder="0.0.0.0/0">') +
      fItem("Src. Address List", '<input type="text" name="srcList" placeholder="lan">') +
      fItem("Dst. Address List", '<input type="text" name="dstList" placeholder="blocked">') +
      fItem("Protocol", '<select name="proto"><option value="">any</option><option>tcp</option><option>udp</option><option>icmp</option></select>') +
      fItem("Dst. Port", '<input type="text" name="dstPort" placeholder="8080">') +
      fItem("In. Interface", '<select name="inIf"><option value="">any</option>' + ifaceOptions("") + "</select>") +
      fItem("Out. Interface", '<select name="outIf"><option value="">any</option>' + ifaceOptions("") + "</select>") +
      fItem("To Addresses", '<input type="text" name="toAddr" placeholder="192.168.88.10">') +
      fItem("To Ports", '<input type="text" name="toPort" placeholder="80">') },
    pool: { title: "New Pool", icon: "IP", action: "pool-add", fields:
      fItem("Name", '<input type="text" name="name" placeholder="lanpool" required>') +
      fItem("Ranges", '<input type="text" name="ranges" placeholder="192.168.88.100-192.168.88.150" required>') },
    "dns-static": { title: "New Static DNS Entry", icon: "IP", action: "dns-static-add", fields:
      fItem("Name", '<input type="text" name="name" placeholder="router.lan" required>') +
      fItem("Address", '<input type="text" name="address" placeholder="192.168.88.1" required>') +
      fItem("TTL", '<input type="number" name="ttl" min="1" max="604800" value="3600">') },
    "dhcp-server": { title: "New DHCP Server", icon: "IP", action: "dhcp-server-add", fields:
      fItem("Interface", '<select name="iface">' + ifaceOptions("") + "</select>") +
      fItem("Address Pool", '<input type="text" name="pool" placeholder="lanpool" required>') +
      fItem("Lease Time", '<input type="text" name="lease" value="10m">') },
    "dhcp-network": { title: "New DHCP Network", icon: "IP", action: "dhcp-network-add", fields:
      fItem("Address", '<input type="text" name="address" placeholder="192.168.88.0/24" required>') +
      fItem("Gateway", '<input type="text" name="gateway" placeholder="192.168.88.1">') +
      fItem("DNS Server", '<input type="text" name="dns" placeholder="192.168.88.1">') +
      fItem("Domain", '<input type="text" name="domain" placeholder="lan">') +
      fItem("NTP Server", '<input type="text" name="ntp" placeholder="192.168.88.1">') },
    "dhcp-lease": { title: "New Static Lease", icon: "IP", action: "dhcp-lease-add", fields:
      fItem("Address", '<input type="text" name="address" placeholder="192.168.88.100" required>') +
      fItem("MAC Address", '<input type="text" name="mac" placeholder="52:54:00:aa:bb:cc" required>') +
      fItem("Host Name", '<input type="text" name="hostname" placeholder="client1">') },
    "dhcp-client": { title: "New DHCP Client", icon: "IP", action: "dhcp-client-add", fields:
      fItem("Interface", '<select name="iface">' + ifaceOptions("") + "</select>") +
      fItem("Add Default Route", '<div class="check"><input class="switch" type="checkbox" id="dc-route" name="route" checked><label for="dc-route">Add Default Route</label></div>') +
      fItem("Use Peer DNS", '<div class="check"><input class="switch" type="checkbox" id="dc-dns" name="dns" checked><label for="dc-dns">Use Peer DNS</label></div>') },
    bridge: { title: "New Bridge", icon: "Bridge", action: "bridge-add", fields:
      fItem("Name", '<input type="text" name="name" placeholder="br1" required>') },
    "bridge-port": { title: "New Bridge Port", icon: "Bridge", action: "bridge-port-add", fields:
      fItem("Bridge", '<select name="bridge">' + bridgeOptions("") + "</select>") +
      fItem("Interface", '<select name="iface">' + ifaceOptions("") + "</select>") },
    vlan: { title: "New VLAN", icon: "Interfaces", action: "vlan-add", fields:
      fItem("Name", '<input type="text" name="name" placeholder="vlan10" required>') +
      fItem("Interface", '<select name="parent">' + ifaceOptions("") + "</select>") +
      fItem("VLAN ID", '<input type="number" name="vlan" min="1" max="4094" placeholder="10" required>') },
    user: { title: "New User", icon: "System", action: "user-add", fields:
      fItem("Name", '<input type="text" name="name" placeholder="operator" required>') +
      fItem("Group", '<select name="group"><option value="full">full</option><option value="write">write</option><option value="read">read</option></select>') +
      fItem("Password", '<input type="password" name="password" autocomplete="new-password">') }
  };
  return forms[key] || { title: "New Entry", icon: "System", action: "noop", fields:
    '<div class="f-item"><label><span>Info</span></label><div class="f-row"><fieldset class="f-col"><span class="rovalue">This feature is not available in RouterWR.</span></fieldset></div></div>' };
}

function renderAddForm(def) {
  const sections = accBody(def.fields);
  return formPage({
    title: def.title, icon: def.icon, action: def.action, sectionsHtml: sections,
    confirmHtml: '<div class="form--confirm"><div><button type="button" class="btn btn-red" data-cancel-add>Cancel</button></div><div><button type="submit" class="btn btn-dark-green">OK</button></div></div>'
  });
}

/* --------------------------------------------------------------- render */
function render() {
  const info = routeInfo();
  navActive();
  const c = $("#content");
  if (addMode) {
    c.innerHTML = renderAddForm(addMode);
  } else {
    let html;
    switch (info.page) {
      case "dashboard": html = renderQuickSet(); break;
      case "search": html = renderSearch(); break;
      case "interfaces": html = renderInterfaces(info.tab); break;
      case "vlans": html = renderVlans(); break;
      case "bridges": html = renderBridges(info.tab); break;
      case "addresses": html = renderAddresses(); break;
      case "routes": html = renderRoutes(); break;
      case "ipv6":
        if (info.tab === "routes") html = renderIpv6Routes();
        else html = renderIpv6Addresses();
        break;
      case "pools": html = renderPools(); break;
      case "arp": html = renderArp(); break;
      case "dns": html = renderDns(info.tab); break;
      case "dhcp-server": html = renderDhcpServer(info.tab); break;
      case "dhcp-client": html = renderDhcpClient(); break;
      case "firewall": html = renderFirewall(info.tab); break;
      case "ping": html = renderPing(); break;
      case "system": html = renderSystem(info.tab); break;
      case "users": html = renderUsers(); break;
      case "logs": html = renderLogs(); break;
      case "terminal": html = renderTerminal(); break;
      default: html = renderQuickSet();
    }
    if (S && S.defaultPassword) {
      html = '<div class="alert" role="alert" style="margin:0.5rem">Security warning: an administrator account has no password. <a href="#system/password" style="color:#fff;text-decoration:underline">Set a password</a>.</div>' + html;
    }
    c.innerHTML = html;
  }
  const startup = $("#startup");
  if (startup) startup.hidden = true;
  bindContent();
}

function selectedIndices() {
  return Array.from(document.querySelectorAll("#main-table [data-select]:checked"))
    .map((cb) => Number(cb.dataset.select)).sort((a, b) => a - b);
}

function updateToolbarState() {
  const n = selectedIndices().length;
  ["#enable-btn", "#disable-btn", "#remove-btn", "#move-btn"].forEach((sel) => {
    const b = $(sel);
    if (b) b.disabled = n === 0 || !b.dataset.base;
  });
}

async function runSelection(op) {
  const btn = $(op === "enable" ? "#enable-btn" : op === "disable" ? "#disable-btn" : op === "remove" ? "#remove-btn" : "#move-btn");
  if (!btn || !btn.dataset.base) return;
  const base = btn.dataset.base;
  let idx = selectedIndices();
  if (!idx.length) return;
  const cmds = [];
  if (op === "enable" || op === "disable") {
    idx.forEach((i) => cmds.push(base + " " + op + " " + i));
  } else if (op === "remove") {
    idx.slice().sort((a, b) => b - a).forEach((i) => cmds.push(base + " remove " + i));
  } else if (op === "move") {
    const i = idx[0];
    const target = i > 0 ? i - 1 : i + 1;
    cmds.push(base + " move " + i + " destination=" + target);
  }
  try {
    for (const cmd of cmds) await execRaw(cmd);
    await load();
  } catch (e) {
    showToast(e.message, "error");
    await load().catch(() => {});
  }
}

function bindContent() {
  const c = $("#content");
  c.onclick = (ev) => {
    const cmd = ev.target.closest("[data-cmd]");
    if (cmd) {
      ev.preventDefault();
      exec(cmd.dataset.cmd).catch((e) => showToast(e.message, "error"));
      return;
    }
    const add = ev.target.closest("[data-add]");
    if (add) {
      ev.preventDefault();
      addMode = addFormDef(add.dataset.add);
      render();
      return;
    }
    const cancelAdd = ev.target.closest("[data-cancel-add]");
    if (cancelAdd) {
      ev.preventDefault();
      addMode = null;
      render();
      return;
    }
    const tab = ev.target.closest("[data-tab]");
    if (tab) {
      ev.preventDefault();
      const info = routeInfo();
      const hash = "#" + tabHash(info.page, tab.dataset.tab);
      if (location.hash === hash) render();
      else location.hash = hash;
      return;
    }
    const accBtn = ev.target.closest("[data-acc]");
    if (accBtn) {
      const sec = accBtn.closest(".acc");
      if (sec) {
        sec.classList.toggle("folded");
        accBtn.setAttribute("aria-expanded", sec.classList.contains("folded") ? "false" : "true");
      }
      return;
    }
    const act = ev.target.closest("[data-action-btn]");
    if (act) {
      const a = act.dataset.actionBtn;
      if (a === "refresh") { load().catch((e) => showToast(e.message, "error")); return; }
      if (a === "expand") {
        document.body.classList.toggle("serve--form-full");
        return;
      }
      if (act.dataset.msg) showToast(act.dataset.msg);
      return;
    }
    const go = ev.target.closest("[data-goto]");
    if (go) {
      location.hash = "#" + go.dataset.goto;
      return;
    }
  };
  c.onchange = (ev) => {
    const sel = ev.target.closest("[data-select]");
    if (sel) {
      const tb = sel.closest("tbody");
      if (tb) tb.classList.toggle("selected", sel.checked);
      updateToolbarState();
      return;
    }
    const all = ev.target.closest("[data-select-all]");
    if (all) {
      c.querySelectorAll("#main-table [data-select]").forEach((cb) => {
        cb.checked = all.checked;
        const tb = cb.closest("tbody");
        if (tb) tb.classList.toggle("selected", all.checked);
      });
      updateToolbarState();
      return;
    }
    const addSel = ev.target.closest("[data-add-select]");
    if (addSel) {
      if (addSel.value) {
        addMode = addFormDef(addSel.value);
        render();
      }
      return;
    }
    const lf = ev.target.closest("#log-filter");
    if (lf) {
      logFilter = lf.value;
      const box = c.querySelector("#main-table");
      if (box) {
        const tbody = box.querySelectorAll("tbody");
        tbody.forEach((x) => x.remove());
        const tmp = document.createElement("div");
        tmp.innerHTML = logRowsHtml();
        Array.from(tmp.children).forEach((x) => box.appendChild(x));
      }
    }
  };
  c.onsubmit = (ev) => {
    ev.preventDefault();
    handleForm(ev.target).catch((e) => showToast(e.message, "error"));
  };
  const enable = $("#enable-btn"), disable = $("#disable-btn"), remove = $("#remove-btn"), move = $("#move-btn");
  if (enable) enable.onclick = () => runSelection("enable");
  if (disable) disable.onclick = () => runSelection("disable");
  if (remove) remove.onclick = () => runSelection("remove");
  if (move) move.onclick = () => runSelection("move");
  const si = c.querySelector("#search-input");
  if (si) {
    si.oninput = () => {
      searchQuery = si.value;
      const r = c.querySelector("#search-results");
      if (r) r.innerHTML = searchTable();
    };
    if (!si.value) setTimeout(() => { if (document.activeElement !== si) si.focus(); }, 0);
  }
  const lfFile = c.querySelector("#license-file");
  if (lfFile) {
    lfFile.onchange = () => {
      const f = lfFile.files && lfFile.files[0];
      if (!f) return;
      const reader = new FileReader();
      reader.onload = () => {
        const ta = c.querySelector('textarea[name="key"]');
        const st = c.querySelector("#license-file-status");
        if (ta) ta.value = String(reader.result || "").trim();
        if (st) st.textContent = "Loaded " + f.name + " (" + f.size + " bytes)";
      };
      reader.onerror = () => showToast("Cannot read " + f.name, "error");
      reader.readAsText(f);
    };
  }
  const rvFile = c.querySelector("#revoke-file");
  if (rvFile) {
    rvFile.onchange = () => {
      const f = rvFile.files && rvFile.files[0];
      if (!f) return;
      const reader = new FileReader();
      reader.onload = () => {
        const ta = c.querySelector('textarea[name="revkey"]');
        const st = c.querySelector("#revoke-file-status");
        if (ta) ta.value = String(reader.result || "").trim();
        if (st) st.textContent = "Loaded " + f.name + " (" + f.size + " bytes)";
      };
      reader.onerror = () => showToast("Cannot read " + f.name, "error");
      reader.readAsText(f);
    };
  }
  const rvBtn = c.querySelector("#license-revoke-btn");
  if (rvBtn) {
    rvBtn.onclick = async () => {
      const ta = c.querySelector('textarea[name="revkey"]');
      const key = String(ta ? ta.value : "").replace(/\s+/g, "");
      if (!key) { showToast("Paste a revocation token or load a revocation file first.", "error"); return; }
      try {
        await execRaw("/system license revoke key=" + key);
        showToast("Revocation applied.");
        await load();
      } catch (e) { showToast(e.message, "error"); }
    };
  }
  const lf = c.querySelector("#log-filter");
  if (lf) {
    lf.oninput = () => {
      logFilter = lf.value;
      const box = c.querySelector("#main-table");
      if (box) {
        box.querySelectorAll("tbody").forEach((x) => x.remove());
        const tmp = document.createElement("div");
        tmp.innerHTML = logRowsHtml();
        Array.from(tmp.children).forEach((x) => box.appendChild(x));
      }
    };
  }
  const ti = c.querySelector("#term-input");
  if (ti) {
    setTimeout(() => {
      ti.focus();
      const panel = c.querySelector("#terminal-panel");
      if (panel) panel.scrollTop = panel.scrollHeight;
    }, 0);
    ti.onkeydown = (ev) => {
      if (ev.key === "ArrowUp") {
        ev.preventDefault();
        if (termHistory.length) {
          termHistPos = Math.max(0, termHistPos - 1);
          ti.value = termHistory[termHistPos] || "";
        }
      } else if (ev.key === "ArrowDown") {
        ev.preventDefault();
        if (termHistPos < termHistory.length - 1) {
          termHistPos++;
          ti.value = termHistory[termHistPos] || "";
        } else {
          termHistPos = termHistory.length;
          ti.value = "";
        }
      }
    };
  }
}

async function handleForm(form) {
  const d = Object.fromEntries(new FormData(form));
  const action = form.dataset.action;
  let cmd = "";
  if (action === "address-add") {
    cmd = "/ip address add address=" + q(d.address) + " interface=" + q(d.iface);
  } else if (action === "route-add") {
    cmd = "/ip route add dst-address=" + q(d.dst || "0.0.0.0/0");
    if (d.gateway) cmd += " gateway=" + q(d.gateway);
    if (d.iface) cmd += " interface=" + q(d.iface);
    cmd += " distance=" + q(d.distance || "1");
    if (d.checkGateway && d.checkGateway !== "none") cmd += " check-gateway=" + q(d.checkGateway);
    if (form.querySelector("[name=blackhole]") && form.querySelector("[name=blackhole]").checked) cmd += " blackhole=yes";
    if (d.comment) cmd += " comment=" + q(d.comment);
  } else if (action === "dhcp-server-add") {
    cmd = "/ip dhcp-server add interface=" + q(d.iface) + " pool=" + q(d.pool) +
      " gateway=" + q(d.gateway || "") + " dns-server=" + q(d.dns || "") +
      " lease-time=" + q(d.lease || "10m");
  } else if (action === "dhcp-network-add") {
    cmd = "/ip dhcp-server network add address=" + q(d.address) +
      (d.gateway ? " gateway=" + q(d.gateway) : "") +
      (d.dns ? " dns-server=" + q(d.dns) : "") +
      (d.domain ? " domain=" + q(d.domain) : "") +
      (d.ntp ? " ntp-server=" + q(d.ntp) : "");
  } else if (action === "dhcp-lease-add") {
    cmd = "/ip dhcp-server lease add address=" + q(d.address) + " mac-address=" + q(d.mac) +
      (d.hostname ? " hostname=" + q(d.hostname) : "");
  } else if (action === "dhcp-client-add") {
    cmd = "/ip dhcp-client add interface=" + q(d.iface) +
      " add-default-route=" + (form.querySelector("[name=route]").checked ? "yes" : "no") +
      " use-peer-dns=" + (form.querySelector("[name=dns]").checked ? "yes" : "no");
  } else if (action === "dns-set") {
    cmd = "/ip dns set enabled=" + (form.querySelector("[name=enabled]").checked ? "yes" : "no") +
      " allow-remote-requests=" + (form.querySelector("[name=allow]").checked ? "yes" : "no") +
      " servers=" + q(d.servers || "") + " cache-size=" + q(d.cache || "128");
  } else if (action === "firewall-add") {
    cmd = "/ip firewall filter add chain=" + q(d.chain) + " action=" + q(d.action) +
      (d.proto ? " protocol=" + q(d.proto) : "") +
      (d.src ? " src-address=" + q(d.src) : "") +
      (d.dst ? " dst-address=" + q(d.dst) : "") +
      (d.srcList ? " src-address-list=" + q(d.srcList) : "") +
      (d.dstList ? " dst-address-list=" + q(d.dstList) : "") +
      (d.port ? " dst-port=" + q(d.port) : "") +
      (d.connState ? " connection-state=" + q(d.connState) : "");
  } else if (action === "addr-list-add") {
    cmd = "/ip firewall address-list add list=" + q(d.list) + " address=" + q(d.address) +
      (d.comment ? " comment=" + q(d.comment) : "");
  } else if (action === "pool-add") {
    cmd = "/ip pool add name=" + q(d.name) + " ranges=" + q(d.ranges);
  } else if (action === "dns-static-add") {
    cmd = "/ip dns static add name=" + q(d.name) + " address=" + q(d.address) +
      (d.ttl ? " ttl=" + q(d.ttl) : "");
  } else if (action === "ntp-set") {
    cmd = "/system ntp client set enabled=" +
      (form.querySelector("[name=enabled]").checked ? "yes" : "no") +
      " servers=" + q(d.servers || "");
  } else if (action === "identity-set" || action === "quickset-set") {
    cmd = "/system identity set name=" + q(d.name);
  } else if (action === "license-import") {
    const key = String(d.key || "").replace(/\s+/g, "");
    if (!key) throw new Error("Paste a license key or load a license file first.");
    cmd = "/system license import key=" + key;
  } else if (action === "update-check") {
    cmd = "/system package update check-for-updates";
  } else if (action === "bridge-add") {
    cmd = "/interface bridge add name=" + q(d.name);
  } else if (action === "bridge-port-add") {
    cmd = "/interface bridge port add bridge=" + q(d.bridge) + " interface=" + q(d.iface);
  } else if (action === "vlan-add") {
    cmd = "/interface vlan add name=" + q(d.name) + " interface=" + q(d.parent) + " vlan-id=" + q(d.vlan);
  } else if (action === "nat-add") {
    cmd = "/ip firewall nat add chain=" + q(d.chain) + " action=" + q(d.action) +
      (d.src ? " src-address=" + q(d.src) : "") +
      (d.dst ? " dst-address=" + q(d.dst) : "") +
      (d.srcList ? " src-address-list=" + q(d.srcList) : "") +
      (d.dstList ? " dst-address-list=" + q(d.dstList) : "") +
      (d.proto ? " protocol=" + q(d.proto) : "") +
      (d.dstPort ? " dst-port=" + q(d.dstPort) : "") +
      (d.inIf ? " in-interface=" + q(d.inIf) : "") +
      (d.outIf ? " out-interface=" + q(d.outIf) : "") +
      (d.toAddr ? " to-addresses=" + q(d.toAddr) : "") +
      (d.toPort ? " to-ports=" + q(d.toPort) : "");
  } else if (action === "user-add") {
    cmd = "/user add name=" + q(d.name) + " group=" + q(d.group || "full") +
      (d.password ? " password=" + q(d.password) : "");
  } else if (action === "password-set") {
    if (!d.password || d.password !== d.confirm) throw new Error("Passwords do not match.");
    const me = (S.users || []).find((u) => u.name === (S.user || "admin"));
    const target = me ? me.i : 0;
    cmd = "/user set " + target + " password=" + q(d.password);
  } else if (action === "ping-run") {
    pingForm = { address: d.address || "", count: d.count || "4" };
    const pingCmd = "/ping address=" + q(d.address) + (d.count ? " count=" + q(d.count) : "");
    const res = await api("/api/exec", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ cmd: pingCmd }).toString()
    });
    pingResult = { ok: res.ok, output: res.output || "" };
    render();
    return;
  } else if (action === "terminal") {
    await runTerminal(d.cmd || "");
    return;
  } else if (action === "refresh") {
    await load();
    return;
  } else if (action === "noop") {
    addMode = null;
    render();
    return;
  }
  if (cmd) {
    await exec(cmd);
    if (addMode) { addMode = null; render(); }
    if (action === "password-set") showToast("Password changed for " + (S.user || "admin") + ".");
    if (action === "license-import") showToast("License imported.");
  }
}

async function load() {
  S = await api("/api/state");
  const ifaces = S.interfaces || [];
  updateIfaceRates(ifaces);
  const id = $("#identity");
  if (id) id.textContent = S.identity || "RouterWR";
  updateTraffic(ifaces);
  render();
}

// Lightweight periodic refresh: the traffic counters only change when
// /api/state is polled, so without this the Tx/Rx readouts stay at 0 bps.
// Only the counters and rate cells are touched, never a full re-render, so
// focused inputs, forms and the terminal keep their state.
async function pollTraffic() {
  if (!S || document.hidden) return;
  try {
    const st = await api("/api/state");
    S.interfaces = st.interfaces || [];
    updateIfaceRates(S.interfaces);
    updateTraffic(S.interfaces);
    document.querySelectorAll("[data-rate-iface]").forEach((el) => {
      const name = el.getAttribute("data-rate-iface");
      const i = S.interfaces.find((x) => x.name === name);
      if (!i) return;
      el.textContent = fmtBps(el.getAttribute("data-rate-kind") === "tx" ? i.txRate : i.rxRate);
    });
  } catch (e) {
    // keep the last known values; 401 is handled inside api()
  }
}

function init() {
  renderMenu();
  const menuSwitch = $("#MenuSwitch");
  if (menuSwitch) {
    menuSwitch.onclick = () => {
      const minimized = document.body.classList.toggle("serve--menu-minimized");
      const nav = $("#nav-menu");
      if (nav) nav.hidden = minimized;
      menuSwitch.setAttribute("aria-pressed", minimized ? "true" : "false");
    };
  }
  const burger = $("#Burger");
  if (burger) {
    burger.onclick = () => {
      const nav = $("#mobile-nav");
      if (nav) nav.classList.toggle("open");
      burger.setAttribute("aria-pressed", nav && nav.classList.contains("open") ? "true" : "false");
    };
  }
  const gm = $("#genMenuButton"), gw = $("#genMenuWrap");
  if (gm && gw) {
    gm.onclick = (ev) => {
      ev.stopPropagation();
      const open = gw.classList.toggle("show");
      gm.setAttribute("aria-expanded", open ? "true" : "false");
    };
  }
  const showPass = $("#show-passwords");
  if (showPass) {
    showPass.onchange = () => {
      document.querySelectorAll('input[type="password"]').forEach((inp) => {
        inp.type = showPass.checked ? "text" : "password";
      });
    };
  }
  const menu = $("#nav-menu");
  if (menu) {
    menu.onclick = (ev) => {
      const parentBtn = ev.target.closest("li.parent button");
      if (parentBtn) {
        ev.preventDefault();
        const li = parentBtn.closest("li.parent");
        const was = li.classList.contains("active");
        document.querySelectorAll("#nav-menu-list li.parent.active").forEach((x) => {
          if (x !== li) {
            x.classList.remove("active");
            const b = x.querySelector(":scope > .group > button");
            if (b) b.setAttribute("aria-expanded", "false");
          }
        });
        li.classList.toggle("active", !was);
        parentBtn.setAttribute("aria-expanded", !was ? "true" : "false");
        return;
      }
      const link = ev.target.closest("a[data-route]");
      if (link) {
        addMode = null;
        document.querySelectorAll("#nav-menu-list li.parent.active").forEach((x) => {
          x.classList.remove("active");
          const b = x.querySelector(":scope > .group > button");
          if (b) b.setAttribute("aria-expanded", "false");
        });
      }
    };
  }
  document.addEventListener("click", (ev) => {
    if (gw && !ev.target.closest("#genMenuWrap")) {
      gw.classList.remove("show");
      gm.setAttribute("aria-expanded", "false");
    }
    if (!ev.target.closest("#nav-menu-list li.parent")) {
      document.querySelectorAll("#nav-menu-list li.parent.active").forEach((x) => {
        x.classList.remove("active");
        const b = x.querySelector(":scope > .group > button");
        if (b) b.setAttribute("aria-expanded", "false");
      });
    }
  });
  window.addEventListener("hashchange", () => { addMode = null; if (S) render(); });
  load().then(() => {
    if (!trafficTimer) trafficTimer = setInterval(pollTraffic, 2000);
  }).catch((e) => {
    $("#content").innerHTML = '<div class="wndw"><div class="wndw--titlebar bg-medium"><h1 id="title" class="wndw--titlebar--title"><span>RouterWR</span></h1></div><div class="content"><div class="panel"><div class="unsupported">Cannot load state: ' + esc(e.message) + "</div></div></div></div>";
    const startup = $("#startup");
    if (startup) startup.hidden = true;
  });
}

init();
