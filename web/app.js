"use strict";

let S = null;
let toastTimer = null;
let vtState = {
  lines: [[]],
  row: 0,
  col: 0,
  fg: 0,
  bold: false,
  esc: 0,
  buf: "",
  opened: false,
  opening: false,
  closed: false,
  queue: Promise.resolve(),
  pending: ""
};
let pingResult = null;
let pingForm = { address: "10.0.2.2", count: "4" };
let toolResults = { traceroute: null, dns: null, wol: null };
let toolForm = {
  traceroute: { address: "", hops: "30", count: "3" },
  dns: { name: "", type: "A", server: "" },
  wol: { mac: "", iface: "", address: "255.255.255.255" }
};
let logFilter = "";
let prevIfaceBytes = {};
let prevIfaceTime = 0;
let prevTraffic = null;
let trafficTimer = null;
let addMode = null;
let exportText = null;
let exportLoading = false;
let licenseKey = "";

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

function optionSetSelect(name) {
  const sets = (S.dhcpOptionSets || []).filter((o) => !o.disabled);
  return '<select name="' + esc(name) + '"><option value="">(none)</option>' +
    sets.map((o) => '<option value="' + esc(o.name) + '">' + esc(o.name) + "</option>").join("") +
    "</select>";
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

async function execRaw(cmd, wantState) {
  const body = new URLSearchParams({ cmd: cmd });
  if (wantState) body.set("state", "1");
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

function applyState(st) {
  S = st;
  const ifaces = S.interfaces || [];
  updateIfaceRates(ifaces);
  const id = $("#identity");
  if (id) id.textContent = S.identity || "RouterWR";
  updateTraffic(ifaces);
  render();
}

/* One round-trip per action: the router runs the command and returns the
 * fresh state in the same JSON response. */
async function exec(cmd) {
  if (!cmd) return;
  const res = await execRaw(cmd, true);
  if (res && res.state) applyState(res.state);
  else await load();
  // WireGuard devices are opened/closed by a background thread, so refresh
  // once more shortly after a command to pick up the live running state.
  if (routeInfo().page === "wireguard") {
    setTimeout(() => {
      if (!addMode && routeInfo().page === "wireguard") load().catch(() => {});
    }, 500);
  }
}

/* --------------------------------------------------------------- menu */
const MENU = [
  { label: "Search", icon: "Find", route: "search" },
  { label: "Interfaces", icon: "Interfaces", route: "interfaces/interface" },
  { label: "Bridge", icon: "Bridge", route: "bridges/bridge" },
  { label: "WireGuard", icon: "Interfaces", route: "wireguard/interface" },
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
    { label: "IPv6 Routes", route: "ipv6/routes" },
    { label: "IPv6 Neighbors", route: "ipv6/neighbors" },
    { label: "IPv6 ND", route: "ipv6/nd" },
    { label: "IPv6 DHCP Client", route: "ipv6/dhcp-client" },
    { label: "IPv6 DHCP Server", route: "ipv6/dhcp-server" },
    { label: "IPv6 Firewall", route: "ipv6/firewall/filter" }
  ]},
  { label: "System", icon: "System", children: [
    { label: "Backup", route: "system/backup" },
    { label: "Export", route: "system/export" },
    { label: "Identity", route: "system/identity" },
    { label: "License", route: "system/license" },
    { label: "Logging", route: "system/logging" },
    { label: "NTP Client", route: "system/ntp" },
    { label: "NTP Server", route: "system/ntp-server" },
    { label: "Password", route: "system/password" },
    { label: "Resources", route: "system/resources" },
    { label: "Scheduler", route: "system/scheduler" },
    { label: "SNMP", route: "system/snmp" },
    { label: "SSH", route: "system/ssh" },
    { label: "Update", route: "system/update" },
    { label: "Users", route: "users" },
    { label: "Web", route: "system/web" }
  ]},
  { label: "Log", icon: "Log", route: "logs" },
  { label: "Tools", icon: "Tools", children: [
    { label: "Ping", route: "ping" },
    { label: "Traceroute", route: "traceroute" },
    { label: "DNS Lookup", route: "dns-lookup" },
    { label: "Wake-on-LAN", route: "wol" },
    { label: "Netwatch", route: "netwatch" }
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
  interfaces: "interface", bridges: "bridge", wireguard: "interface", firewall: "filter", dns: "settings",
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
  "System:NTP_Server": "system/ntp-server",
  "System:Resources": "system/resources", "System:Users": "users", "Log": "logs",
  "System:License": "system/license", "System:Update": "system/update",
  "System:Package_Update": "system/update", "System:Logging": "system/logging",
  "System:Logging.Actions": "system/logging-actions", "System:Backup": "system/backup",
  "System:Scheduler": "system/scheduler", "System:SNMP": "system/snmp",
  "System:SSH": "system/ssh", "System:Web": "system/web",
  "Tools:Ping": "ping", "Tools:Traceroute": "traceroute", "Tools:DNS_Lookup": "dns-lookup",
  "Tools:DNS Lookup": "dns-lookup", "Tools:Wake-on-LAN": "wol", "Tools:WOL": "wol",
  "Tools:Netwatch": "netwatch",
  "nat": "firewall/nat", "routes/all": "routes/list"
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
  if (p === "wireguard") return "wireguard/interface";
  if (p === "addresses") return "addresses";
  if (p === "routes") return "routes/list";
  if (p === "ipv6") {
    if (t === "routes") return "ipv6/routes";
    if (t === "neighbors") return "ipv6/neighbors";
    if (t === "nd") return "ipv6/nd";
    if (t === "dhcp-client") return "ipv6/dhcp-client";
    if (t === "dhcp-server") return "ipv6/dhcp-server";
    if (String(t).indexOf("firewall") === 0) return "ipv6/firewall/filter";
    return "ipv6/addresses";
  }
  if (p === "pools") return "pools";
  if (p === "arp") return "arp";
  if (p === "dns") return "dns/settings";
  if (p === "dhcp-server") return "dhcp-server/server";
  if (p === "dhcp-client") return "dhcp-client/list";
  if (p === "firewall") return "firewall/filter";
  if (p === "ping") return "ping";
  if (p === "traceroute") return "traceroute";
  if (p === "dns-lookup") return "dns-lookup";
  if (p === "wol") return "wol";
  if (p === "netwatch") return "netwatch";
  if (p === "system") {
    if (t === "logging-actions") return "system/logging";
    return "system/" + (t || "identity");
  }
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
  "Menu": 100, "Description": 300, "Priority": 60, "Path Cost": 70, "Horizon": 60,
  "Interval": 80, "Next Run": 130, "Last Run": 130, "Runs": 50, "On Event": 240,
  "Remote Address": 130, "Syslog Facility": 100, "Prefix": 90, "Creation Time": 140,
  "Topics": 170, "Action": 90,
  "Host": 120, "State": 70, "Since": 80, "Up": 45, "Down": 45, "Checks": 55,
  "Last Check": 130, "Up Script": 200, "Down Script": 200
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
  if (page === "wireguard") return "wireguard/" + tab;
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
  if (page === "ipv6") return "ipv6/" + tab;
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

function wgEndpointText(p) {
  if (p.currentEndpoint) return p.currentEndpoint;
  if (p.endpointAddress) {
    const a = String(p.endpointAddress);
    return (a.indexOf(":") !== -1 ? "[" + a + "]" : a) + ":" + (p.endpointPort || 0);
  }
  return "";
}

function wgHandshakeText(ts) {
  if (!ts) return "never";
  const d = Math.max(0, Math.floor(Date.now() / 1000) - ts);
  if (d < 60) return d + "s ago";
  if (d < 3600) return Math.floor(d / 60) + "m" + (d % 60) + "s ago";
  return Math.floor(d / 3600) + "h" + Math.floor((d % 3600) / 60) + "m ago";
}

function renderWg(tab) {
  const ifs = S.wgIfs || [];
  const peers = S.wgPeers || [];
  const tabs = [
    { id: "interface", label: "WireGuard" },
    { id: "peers", label: "Peers" }
  ];
  let activeTab = tab || "interface";
  if (!tabs.some((t) => t.id === activeTab)) activeTab = "interface";
  let headers, rowsHtml = "", base = "/interface wireguard";
  let actions = { enable: true, disable: true, remove: true };
  let newOptions = [{ key: "wireguard", label: "WireGuard" }];
  let status = ifs.length + " items";
  if (activeTab === "interface") {
    headers = ["Select", "Status", "Name", "Listen Port", "MTU", "Public Key", "Private Key", "Comment", ""];
    rowsHtml = ifs.map((w, n) => rowHtml([
      '<span class="icon icon-tbl icon-Interface_12x12"></span>' + esc(w.name),
      esc(w.listenPort), esc(w.mtu), esc(w.publicKey || ""), esc(w.privateKey || "")
    ], {
      index: w.i !== undefined ? w.i : n, disabled: !!w.disabled,
      flags: w.disabled ? "X" : (w.active ? "R" : ""),
      flagsTitle: w.disabled ? "disabled" : (w.active ? "running" : "not running"),
      comment: w.comment || ""
    })).join("");
  } else {
    headers = ["Select", "Status", "Interface", "Public Key", "Preshared Key", "Allowed Address", "Endpoint", "Keepalive", "Last Handshake", "Rx", "Tx", "Comment", ""];
    rowsHtml = peers.map((p, n) => rowHtml([
      esc(p.interface), esc(p.publicKey || ""), esc(p.presharedKey || ""),
      esc(p.allowedAddress || ""), esc(wgEndpointText(p)),
      esc(p.persistentKeepalive ? p.persistentKeepalive + "s" : ""),
      esc(wgHandshakeText(p.lastHandshake)),
      esc(fmtBytes(p.rxBytes || 0)), esc(fmtBytes(p.txBytes || 0))
    ], {
      index: p.i !== undefined ? p.i : n, disabled: !!p.disabled,
      flags: p.disabled ? "X" : (p.lastHandshake ? "R" : ""),
      flagsTitle: p.disabled ? "disabled" : (p.lastHandshake ? "handshake ok" : "no handshake"),
      comment: p.comment || ""
    })).join("");
    base = "/interface wireguard peers";
    newOptions = [{ key: "wg-peer", label: "WireGuard Peer" }];
    status = peers.length + " items";
  }
  return tableWindow({
    page: "wireguard", title: "WireGuard", icon: "Interfaces", tabs: tabs, activeTab: activeTab,
    headers: headers, rowsHtml: rowsHtml, base: base, newOptions: newOptions, status: status,
    actions: actions, empty: "No entries to show"
  });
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
  ], {
    index: a.i !== undefined ? a.i : n, disabled: !!a.disabled, comment: a.comment || "",
    flags: a.disabled ? "X" : "A", flagsTitle: a.disabled ? "disabled" : "active"
  })).join("");
  return tableWindow({
    page: "ipv6", title: "IPv6 Address List", icon: "IP",
    tabs: [{ id: "addresses", label: "Addresses" }], activeTab: "addresses",
    headers: ["Select", "Status", "Comment", "Address", "Interface", "SLAAC", ""],
    rowsHtml: rows, base: "/ipv6 address", newOptions: [{ key: "ipv6-address", label: "Address" }],
    status: addrs.length + " items", empty: "No entries to show"
  });
}

function renderIpv6Routes() {
  const routes = S.ipv6Routes || [];
  const rows = routes.map((r, n) => {
    let flag = "", flagTitle = "";
    if (r.disabled) { flag = "X"; flagTitle = "disabled"; }
    else if (r.dynamic) { flag = "D"; flagTitle = "dynamic"; }
    else if (r.active) { flag = "A"; flagTitle = "active"; }
    else { flag = "I"; flagTitle = (r.checkGateway === "ping" && r.reachable === false) ? "gateway unreachable" : "inactive"; }
    return rowHtml([
      esc(r.dst), esc(r.gateway || ""), esc(r.distance), esc(r.checkGateway === "ping" ? "ping" : ""), esc(r.iface || "")
    ], {
      index: r.i !== undefined ? r.i : n, disabled: !!r.disabled, comment: r.comment || "",
      flags: flag, flagsTitle: flagTitle
    });
  }).join("");
  return tableWindow({
    page: "ipv6", title: "IPv6 Route List", icon: "IP",
    tabs: [{ id: "routes", label: "Routes" }], activeTab: "routes",
    headers: ["Select", "Status", "Comment", "Dst. Address", "Gateway", "Distance", "Check Gateway", "Interface", ""],
    rowsHtml: rows, base: "/ipv6 route", newOptions: [{ key: "ipv6-route", label: "Route" }],
    status: routes.length + " items", empty: "No entries to show"
  });
}

function renderIpv6Nd() {
  const list = S.ipv6Nd || [];
  const rows = list.map((d, n) => rowHtml([
    esc(d.iface), esc(d.prefix || "(dhcp-pd)"), esc(d.raInterval), esc(d.raLifetime),
    esc(d.hopLimit), esc(d.mtu || ""), d.managed ? "yes" : "no", d.other ? "yes" : "no",
    esc(d.dns || ""), esc(d.dnsDomain || ""), esc(d.preference), esc(d.sent)
  ], {
    index: d.i !== undefined ? d.i : n, disabled: !!d.disabled, comment: d.comment || "",
    flags: d.disabled ? "X" : (d.sent > 0 ? "A" : "I"),
    flagsTitle: d.disabled ? "disabled" : (d.sent > 0 ? "sending router advertisements" : "waiting")
  })).join("");
  return tableWindow({
    page: "ipv6", title: "IPv6 ND", icon: "IP",
    tabs: [{ id: "nd", label: "ND" }], activeTab: "nd",
    headers: ["Select", "Status", "Comment", "Interface", "Prefix", "RA Interval", "RA Lifetime", "Hop Limit", "MTU", "Managed", "Other", "RDNSS", "DNSSL", "Preference", "Sent", ""],
    rowsHtml: rows, base: "/ipv6 nd", newOptions: [{ key: "ipv6-nd", label: "ND" }],
    status: list.length + " items", empty: "No entries to show"
  });
}

function renderIpv6DhcpClient() {
  const list = S.ipv6DhcpClients || [];
  const rows = list.map((c, n) => rowHtml([
    esc(c.interface), esc(c.request || ""), esc(c.prefixIface || ""), esc(c.status || ""),
    esc(c.address || ""), esc(c.prefix || ""), c.expires ? (c.expires + "s") : ""
  ], {
    index: c.i !== undefined ? c.i : n, disabled: !!c.disabled, comment: c.comment || "",
    flags: c.disabled ? "X" : (c.status === "bound" ? "" : "I"),
    flagsTitle: c.disabled ? "disabled" : (c.status || "")
  })).join("");
  return tableWindow({
    page: "ipv6", title: "IPv6 DHCP Client", icon: "IP",
    tabs: [{ id: "dhcp-client", label: "DHCP Client" }], activeTab: "dhcp-client",
    headers: ["Select", "Status", "Comment", "Interface", "Request", "Prefix Interface", "Status", "Address", "Prefix", "Expires", ""],
    rowsHtml: rows, base: "/ipv6 dhcp-client", newOptions: [{ key: "ipv6-dhcp-client", label: "DHCP Client" }],
    status: list.length + " items", empty: "No entries to show"
  });
}

function renderIpv6DhcpServer(tab) {
  const servers = S.ipv6DhcpServers || [];
  const leases = S.ipv6DhcpLeases || [];
  const tabs = [{ id: "dhcp-server", label: "DHCP Server" }, { id: "lease", label: "Leases" }];
  const activeTab = tab === "lease" ? "lease" : "dhcp-server";
  let headers, rowsHtml, base, newOptions, status, actions;
  if (activeTab === "lease") {
    headers = ["Select", "Status", "Address", "DUID", "IAID", "Interface", "Hostname", "Expires After", ""];
    rowsHtml = leases.map((l, n) => rowHtml([
      esc(l.address), esc(l.duid || ""), esc(l.iaid), esc(l.iface || ""),
      esc(l.hostname || ""), fmtExpires(l.expires)
    ], {
      index: l.i !== undefined ? l.i : n, noComment: true,
      flags: "R", flagsTitle: "bound"
    })).join("");
    base = "/ipv6 dhcp-server lease";
    newOptions = [];
    actions = {};
    status = leases.length + " items";
  } else {
    headers = ["Select", "Status", "Comment", "Interface", "Prefix", "Range", "DNS Server", "Lease Time", "Preferred", "Rapid", "Stateless", "Leases", ""];
    rowsHtml = servers.map((s, n) => rowHtml([
      esc(s.interface), esc(s.prefix), esc(s.range || "(default)"), esc(s.dns || ""),
      esc(s.leaseTime) + "s",
      esc(s.preferredLifetime ? s.preferredLifetime + "s" : "auto"),
      s.rapidCommit ? "yes" : "no", s.stateless ? "yes" : "no",
      esc(s.leases || 0)
    ], {
      index: s.i !== undefined ? s.i : n, disabled: !!s.disabled, comment: s.comment || "",
      flags: s.disabled ? "X" : (s.leases > 0 ? "A" : ""),
      flagsTitle: s.disabled ? "disabled" : (s.leases > 0 ? "active leases" : "waiting for clients")
    })).join("");
    base = "/ipv6 dhcp-server";
    newOptions = [{ key: "ipv6-dhcp-server", label: "DHCP Server" }];
    status = servers.length + " items";
  }
  return tableWindow({
    page: "ipv6", title: "IPv6 DHCP Server", icon: "IP",
    tabs: tabs, activeTab: activeTab,
    headers: headers, rowsHtml: rowsHtml, base: base, newOptions: newOptions,
    status: status, actions: actions, empty: "No entries to show"
  });
}

function renderIpv6Neighbors() {
  const neigh = S.ipv6Neighbors || [];
  const rows = neigh.map((n, k) => rowHtml([
    esc(n.address), esc(n.mac || ""), esc(n.state || ""), esc(n.iface || "")
  ], { index: n.i !== undefined ? n.i : k, noComment: true })).join("");
  return tableWindow({
    page: "ipv6", title: "IPv6 Neighbor List", icon: "IP",
    tabs: [{ id: "neighbors", label: "Neighbors" }], activeTab: "neighbors",
    headers: ["Select", "Status", "Address", "MAC Address", "State", "Interface", ""],
    rowsHtml: rows, base: "/ipv6 neighbor", status: neigh.length + " items", empty: "No entries to show"
  });
}

function renderIpv6Firewall(tab) {
  const filter = S.ipv6Filters || [];
  const nat = S.ipv6Nats || [];
  const tabs = [
    { id: "firewall/filter", label: "Filter Rules" },
    { id: "firewall/nat", label: "NAT" }
  ];
  const activeTab = tab === "firewall/nat" ? "firewall/nat" : "firewall/filter";
  let headers, rowsHtml, base, newOptions, status;
  if (activeTab === "firewall/nat") {
    headers = ["Select", "Status", "Record order", "Chain", "Action", "Src. Address", "Dst. Address", "Protocol", "Dst. Port", "In. Interface", "Out. Interface", "To Addresses", "Comment", ""];
    rowsHtml = nat.map((r, n) => rowHtml([
      esc(r.chain), esc(r.action), esc(r.src || ""), esc(r.dst || ""), esc(r.proto || ""),
      esc(r.dstPort || ""), esc(r.inIf || ""), esc(r.outIf || ""), esc(r.toAddr || ""), esc(r.comment || "")
    ], {
      index: r.i !== undefined ? r.i : n, disabled: !!r.disabled, noComment: true, order: n,
      flags: r.disabled ? "X" : "", flagsTitle: r.disabled ? "disabled" : ""
    })).join("");
    base = "/ipv6 firewall nat";
    newOptions = [{ key: "ipv6-nat", label: "NAT Rule" }];
    status = nat.length + " items";
  } else {
    headers = ["Select", "Status", "Record order", "Chain", "Action", "Src. Address", "Dst. Address", "Protocol", "Dst. Port", "In. Interface", "Out. Interface", "Connection State", "Comment", ""];
    rowsHtml = filter.map((f, n) => rowHtml([
      esc(f.chain), esc(f.action), esc(f.src || ""), esc(f.dst || ""), esc(f.proto || ""),
      esc(f.dstPort || ""), esc(f.inIf || ""), esc(f.outIf || ""), esc(f.connState || ""), esc(f.comment || "")
    ], {
      index: f.i !== undefined ? f.i : n, disabled: !!f.disabled, noComment: true, order: n,
      flags: f.disabled ? "X" : "", flagsTitle: f.disabled ? "disabled" : ""
    })).join("");
    base = "/ipv6 firewall filter";
    newOptions = [{ key: "ipv6-filter", label: "Filter Rule" }];
    status = filter.length + " items";
  }
  return tableWindow({
    page: "ipv6", title: "IPv6 Firewall", icon: "IP",
    tabs: tabs, activeTab: activeTab,
    headers: headers, rowsHtml: rowsHtml, base: base,
    newOptions: newOptions,
    actions: { enable: true, disable: true, remove: true, move: true },
    status: status, empty: "No entries to show"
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
      esc(r.name), esc(r.type || "A"), esc(r.address), esc(r.ttl)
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
      fItem("Servers", '<input type="text" name="servers" value="' + esc((d.servers || []).join(",")) + '" placeholder="10.0.2.3 or 2001:db8::53">') +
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
  const options = S.dhcpOptions || [];
  const optionSets = S.dhcpOptionSets || [];
  const relays = S.dhcpRelays || [];
  const tabs = [
    { id: "server", label: "DHCP" }, { id: "networks", label: "Networks" },
    { id: "options", label: "Options" }, { id: "option-sets", label: "Option Sets" },
    { id: "leases", label: "Leases" }, { id: "relay", label: "Relay" }
  ];
  let activeTab = tab || "server";
  if (!tabs.some((t) => t.id === activeTab)) activeTab = "server";
  let headers, rowsHtml = "", base = "/ip dhcp-server";
  let newOptions = [{ key: "dhcp-server", label: "DHCP Server" }];
  let status = servers.length + " items", actions;
  if (activeTab === "server") {
    headers = ["Select", "Status", "Interface", "Lease Time", "Address Pool", "Option Set", ""];
    rowsHtml = servers.map((s, n) => rowHtml([
      esc(s.interface), esc(s.leaseTime || "") + "s", esc(s.pool), esc(s.optionSet || "")
    ], {
      index: s.i !== undefined ? s.i : n, disabled: !!s.disabled, noComment: true,
      flags: s.disabled ? "X" : "", flagsTitle: s.disabled ? "disabled" : ""
    })).join("");
  } else if (activeTab === "networks") {
    headers = ["Select", "Status", "Comment", "Address", "Gateway", "DNS Server", "Domain", "NTP Server", "Option Set", ""];
    rowsHtml = networks.map((nw, n) => rowHtml([
      esc(nw.address), esc(nw.gateway || ""), esc(nw.dns || ""), esc(nw.domain || ""), esc(nw.ntp || ""),
      esc(nw.optionSet || "")
    ], {
      index: nw.i !== undefined ? nw.i : n, disabled: !!nw.disabled,
      flags: nw.disabled ? "X" : "", flagsTitle: nw.disabled ? "disabled" : "",
      comment: nw.comment || ""
    })).join("");
    base = "/ip dhcp-server network";
    newOptions = [{ key: "dhcp-network", label: "Network" }];
    status = networks.length + " items";
  } else if (activeTab === "options") {
    headers = ["Select", "Status", "Comment", "Name", "Code", "Value", ""];
    rowsHtml = options.map((o, n) => rowHtml([
      esc(o.name), esc(o.code), esc(o.value || "")
    ], {
      index: o.i !== undefined ? o.i : n, disabled: !!o.disabled,
      flags: o.disabled ? "X" : "", flagsTitle: o.disabled ? "disabled" : "",
      comment: o.comment || ""
    })).join("");
    base = "/ip dhcp-server option";
    newOptions = [{ key: "dhcp-option", label: "Option" }];
    status = options.length + " items";
  } else if (activeTab === "option-sets") {
    headers = ["Select", "Status", "Comment", "Name", "Options", ""];
    rowsHtml = optionSets.map((o, n) => rowHtml([
      esc(o.name), esc(o.options || "")
    ], {
      index: o.i !== undefined ? o.i : n, disabled: !!o.disabled,
      flags: o.disabled ? "X" : "", flagsTitle: o.disabled ? "disabled" : "",
      comment: o.comment || ""
    })).join("");
    base = "/ip dhcp-server option sets";
    newOptions = [{ key: "dhcp-option-set", label: "Option Set" }];
    status = optionSets.length + " items";
  } else if (activeTab === "relay") {
    headers = ["Select", "Status", "Comment", "Name", "Interface", "DHCP Server", "Local Address", ""];
    rowsHtml = relays.map((r, n) => rowHtml([
      esc(r.name), esc(r.interface), esc(r.dhcpServer || ""), esc(r.localAddress || "")
    ], {
      index: r.i !== undefined ? r.i : n, disabled: !!r.disabled,
      flags: r.disabled ? "X" : "", flagsTitle: r.disabled ? "disabled" : "",
      comment: r.comment || ""
    })).join("");
    base = "/ip dhcp-relay";
    newOptions = [{ key: "dhcp-relay", label: "DHCP Relay" }];
    status = relays.length + " items";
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

function renderLogging(tab) {
  const lg = S.logging || {};
  const rules = lg.rules || [];
  const actions = lg.actions || [];
  const tabs = [{ id: "logging", label: "Rules" }, { id: "logging-actions", label: "Actions" }];
  const activeTab = tab === "logging-actions" ? "logging-actions" : "logging";
  let headers, rowsHtml, base, newOptions, status;
  const acts = { enable: true, disable: true, remove: true };
  if (activeTab === "logging") {
    headers = ["Select", "Status", "Comment", "Topics", "Action", "Prefix", ""];
    rowsHtml = rules.map((r, n) => rowHtml([
      esc(r.topics), esc(r.action), esc(r.prefix || "")
    ], {
      index: r.i !== undefined ? r.i : n, disabled: !!r.disabled,
      flags: r.disabled ? "X" : "", flagsTitle: r.disabled ? "disabled" : "",
      comment: r.comment || ""
    })).join("");
    base = "/system logging";
    newOptions = [{ key: "log-rule", label: "Logging Rule" }];
    status = rules.length + " items" + (lg.fileSize !== undefined ? " · log file " + fmtBytes(lg.fileSize) + " / " + fmtBytes(lg.fileMax) : "");
  } else {
    headers = ["Select", "Status", "Comment", "Name", "Target", "Remote Address", "Syslog Facility", ""];
    rowsHtml = actions.map((a, n) => rowHtml([
      esc(a.name), esc(a.target), esc(a.remoteAddress || ""), esc(a.facility || "")
    ], {
      index: a.i !== undefined ? a.i : n, disabled: !!a.disabled,
      flags: a.disabled ? "X" : "", flagsTitle: a.disabled ? "disabled" : "",
      comment: a.comment || ""
    })).join("");
    base = "/system logging action";
    newOptions = [{ key: "log-action", label: "Logging Action" }];
    status = actions.length + " items";
  }
  return tableWindow({
    page: "system", title: "Logging", icon: "Log", tabs: tabs, activeTab: activeTab,
    headers: headers, rowsHtml: rowsHtml, base: base, newOptions: newOptions,
    actions: acts, status: status, empty: "No entries to show"
  });
}

function renderScheduler() {
  const list = S.scheduler || [];
  const rowsHtml = list.map((s, n) => rowHtml([
    esc(s.name), esc(s.intervalText || s.interval), esc(s.nextIn >= 0 ? fmtDuration(s.nextIn) : "-"),
    esc(s.lastRun || "-"), esc(s.runs || 0), esc(s.onEvent || "")
  ], {
    index: s.i !== undefined ? s.i : n, disabled: !!s.disabled,
    flags: s.disabled ? "X" : "", flagsTitle: s.disabled ? "disabled" : "",
    comment: s.comment || ""
  })).join("");
  return tableWindow({
    page: "system", title: "Scheduler", icon: "System", tabs: [], activeTab: "",
    headers: ["Select", "Status", "Comment", "Name", "Interval", "Next Run", "Last Run", "Runs", "On Event", ""],
    rowsHtml: rowsHtml, base: "/system scheduler", newOptions: [{ key: "scheduler", label: "Scheduled Task" }],
    actions: { enable: true, disable: true, remove: true },
    status: list.length + " items", empty: "No entries to show"
  });
}

function renderBackup() {
  const list = S.backups || [];
  const rowsHtml = list.map((b, n) => rowHtml([
    esc(b.name), esc(fmtBytes(b.size)), esc(b.created || ""),
    '<button type="button" class="btn" data-cmd="/system backup load name=' + esc(b.name) + '">Restore</button>'
  ], {
    index: n, noComment: true
  })).join("");
  return tableWindow({
    page: "system", title: "Backup", icon: "System", tabs: [], activeTab: "",
    headers: ["Select", "Status", "Name", "Size", "Creation Time", ""],
    rowsHtml: rowsHtml, base: "/system backup", newOptions: [{ key: "backup", label: "Backup" }],
    actions: { remove: true }, status: list.length + " items", empty: "No entries to show"
  });
}

function renderNetwatch() {
  const list = S.netwatch || [];
  const rowsHtml = list.map((w, n) => rowHtml([
    esc(w.host), esc(w.status || "unknown"), esc(w.since || "-"),
    esc(w.intervalText || w.interval), esc(w.lastCheck || "-"),
    esc(w.checks || 0), esc(w.up || 0), esc(w.down || 0),
    esc(w.upScript || ""), esc(w.downScript || "")
  ], {
    index: w.i !== undefined ? w.i : n, disabled: !!w.disabled,
    flags: w.disabled ? "X" : w.status === "up" ? "U" : w.status === "down" ? "D" : "",
    flagsTitle: w.disabled ? "disabled" : w.status === "up" ? "up" : w.status === "down" ? "down" : "",
    comment: w.comment || ""
  })).join("");
  return tableWindow({
    page: "netwatch", title: "Netwatch", icon: "Tools", tabs: [], activeTab: "",
    headers: ["Select", "Status", "Comment", "Host", "State", "Since", "Interval", "Last Check", "Checks", "Up", "Down", "Up Script", "Down Script", ""],
    rowsHtml: rowsHtml, base: "/tool netwatch", newOptions: [{ key: "netwatch", label: "Netwatch Entry" }],
    actions: { enable: true, disable: true, remove: true },
    status: list.length + " items", empty: "No entries to show"
  });
}

function renderSnmp() {
  const snmp = S.snmp || {};
  const sections = accBody(
    fItem("Enabled", '<div class="check"><input class="switch" type="checkbox" id="snmp-enabled" name="enabled"' + (snmp.enabled ? " checked" : "") + '><label for="snmp-enabled">Enabled</label></div>') +
    fItem("Port", '<input type="number" name="port" min="1" max="65535" value="' + esc(snmp.port || 161) + '">') + sep() +
    fItem("Community", '<input type="text" name="community" value="' + esc(snmp.community || "public") + '" placeholder="public">') + sep() +
    fItem("Contact", '<input type="text" name="contact" value="' + esc(snmp.contact || "") + '" placeholder="admin@example.com">') + sep() +
    fItem("Location", '<input type="text" name="location" value="' + esc(snmp.location || "") + '" placeholder="Server room">') + sep() +
    roItem("Agent", "SNMPv2c read-only · UDP " + (snmp.port || 161)));
  return formPage({
    title: "SNMP", icon: "System", action: "snmp-set", sectionsHtml: sections, ok: "Apply"
  });
}

function durStr(sec) {
  sec = Math.floor(Number(sec) || 0);
  if (sec <= 0) return "never";
  if (sec % 86400 === 0) return (sec / 86400) + "d";
  if (sec % 3600 === 0) return (sec / 3600) + "h";
  if (sec % 60 === 0) return (sec / 60) + "m";
  return sec + "s";
}

function renderWeb() {
  const w = S.web || {};
  const cert = w.certificate || {};
  const ttl = Number(w.sessionTimeout) || 0;
  const curTtl = durStr(ttl);
  const ttlOpts = ["never", "5m", "15m", "30m", "1h", "4h", "12h", "1d", "7d"];
  if (ttlOpts.indexOf(curTtl) === -1) ttlOpts.unshift(curTtl);
  const ttlSel = '<select name="sessionTimeout">' + ttlOpts.map((v) =>
    '<option value="' + esc(v) + '"' + (v === curTtl ? " selected" : "") + ">" + esc(v) + "</option>").join("") + "</select>";
  const httpsStatus = w.httpsEnabled ? (w.httpsActive ? "running" : "starting") : "stopped";
  const settings = accBody(
    fItem("HTTPS Enabled", '<div class="check"><input class="switch" type="checkbox" id="web-https" name="httpsEnabled"' + (w.httpsEnabled ? " checked" : "") + '><label for="web-https">Enabled</label></div>') +
    fItem("HTTPS Port", '<input type="number" name="httpsPort" min="1" max="65535" value="' + esc(w.httpsPort || 443) + '">') + sep() +
    fItem("Redirect HTTP to HTTPS", '<div class="check"><input class="switch" type="checkbox" id="web-redirect" name="redirectHttp"' + (w.redirectHttp ? " checked" : "") + '><label for="web-redirect">Enabled</label></div>') + sep() +
    fItem("Session Timeout", ttlSel) + sep() +
    roItem("HTTP Port", w.httpPort || 80) + sep() +
    fItem("HTTPS Status", '<span class="rovalue" id="web-https-status">' + esc(httpsStatus) + "</span>") + sep() +
    roItem("TLS Version", "TLS 1.3"));
  const certSection = acc("Certificate",
    roItem("Certificate Present", cert.present ? "yes" : "no") + sep() +
    roItem("Subject", cert.subject || "-") + sep() +
    roItem("Serial", cert.serial || "-") + sep() +
    roItem("Not Before", cert.notBefore || "-") + sep() +
    roItem("Not After", cert.notAfter || "-") + sep() +
    roItem("Key", cert.present ? ((cert.keyAlg || "") + " (" + (cert.keyBits || 0) + " bits)") : "-") + sep() +
    roItem("Fingerprint (SHA-256)", cert.fingerprint || "-") + sep() +
    fItem("Action", '<button type="button" class="btn btn-red" data-cmd="/system web certificate add">Regenerate Self-Signed Certificate</button>'));
  return formPage({
    title: "Web", icon: "System", action: "web-set",
    sectionsHtml: settings + certSection, ok: "Apply",
    status: "HTTP " + (w.httpPort || 80) + " · HTTPS " + httpsStatus
  });
}

function sshKeyTable(keys) {
  if (!keys.length) return '<span class="rovalue">No authorized keys. Use New to add a public key.</span>';
  const rows = keys.map((k) => {
    const full = String(k.key || "");
    const short = full.length > 28 ? full.slice(0, 24) + "..." : full;
    return "<tr><td>" + esc(k.i) + "</td><td>" + esc(k.user) + "</td><td>" + esc(k.type) + '</td><td title="' + esc(full) + '">' + esc(short) +
      "</td><td>" + esc(k.comment || "") + "</td><td>" + (k.disabled ? "disabled" : "enabled") + '</td><td style="white-space:nowrap">' +
      '<button type="button" class="btn" data-cmd="/system ssh key ' + (k.disabled ? "enable" : "disable") + " " + k.i + '">' + (k.disabled ? "Enable" : "Disable") + "</button> " +
      '<button type="button" class="btn btn-red" data-cmd="/system ssh key remove ' + k.i + '">Remove</button></td></tr>';
  }).join("");
  return '<table class="table" style="table-layout:auto"><thead><tr><th>#</th><th>User</th><th>Type</th><th>Key</th><th>Comment</th><th>Status</th><th></th></tr></thead><tbody>' + rows + "</tbody></table>";
}

function renderSsh() {
  const s = S.ssh || {};
  const keys = s.keys || [];
  const status = s.enabled ? (s.active ? "running" : "starting") : "stopped";
  const sections = accBody(
    fItem("Enabled", '<div class="check"><input class="switch" type="checkbox" id="ssh-enabled" name="enabled"' + (s.enabled ? " checked" : "") + '><label for="ssh-enabled">Enabled</label></div>') +
    fItem("Port", '<input type="number" name="port" min="1" max="65535" value="' + esc(s.port || 22) + '">') + sep() +
    fItem("Password Authentication", '<div class="check"><input class="switch" type="checkbox" id="ssh-pwauth" name="passwordAuth"' + (s.passwordAuth ? " checked" : "") + '><label for="ssh-pwauth">Enabled</label></div>') + sep() +
    fItem("Public Key Authentication", '<div class="check"><input class="switch" type="checkbox" id="ssh-pkauth" name="publicKeyAuth"' + (s.publicKeyAuth ? " checked" : "") + '><label for="ssh-pkauth">Enabled</label></div>') + sep() +
    fItem("Status", '<span class="rovalue" id="ssh-status">' + esc(status) + "</span>") + sep() +
    fItem("Host Key", '<span class="rovalue" id="ssh-hostkey">' + esc(s.hostKeyReady ? "ready (ECDSA P-256)" : "not generated") + "</span>")) +
    acc("Authorized Keys",
      '<div class="d-flex gap-inner-sm align-items-center" style="margin-bottom:8px">' +
      '<button type="button" class="btn btn-icon-txt" data-add="ssh-key"><span class="icon icon-New"></span>New</button>' +
      '<span class="rovalue">' + keys.length + " / 16 keys</span></div>" + sshKeyTable(keys));
  return formPage({
    title: "SSH", icon: "System", action: "ssh-set", sectionsHtml: sections, ok: "Apply",
    status: "SSH " + status + " · TCP " + (s.port || 22)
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

function toolOutput(result, hint) {
  return acc("Output",
    '<div class="f-item"><label><span>Result</span></label><div class="f-row"><fieldset class="f-col">' +
    (result ? '<pre class="ping-output' + (result.ok ? "" : " term-err") + '">' + esc(result.output || "(no output)") + "</pre>" :
      '<span class="rovalue">' + esc(hint) + "</span>") +
    "</fieldset></div></div>");
}

function renderTraceroute() {
  const f = toolForm.traceroute;
  const res = toolResults.traceroute;
  const sections =
    acc("General",
      fItem("Address", '<input type="text" name="address" value="' + esc(f.address) + '" placeholder="1.1.1.1 or example.com" required>') + sep() +
      fItem("Hop Limit", '<input type="number" name="hops" min="1" max="64" value="' + esc(f.hops) + '">') + sep() +
      fItem("Probes per Hop", '<input type="number" name="count" min="1" max="10" value="' + esc(f.count) + '">')) +
    toolOutput(res, "Press Start to trace the network path to a host.");
  return formPage({
    title: "Traceroute", icon: "Tools", action: "traceroute-run", sectionsHtml: sections, ok: "Start",
    status: res ? (res.ok ? "finished" : "failed") : ""
  });
}

function renderDnsLookup() {
  const f = toolForm.dns;
  const res = toolResults.dns;
  const types = ["A", "AAAA", "CNAME", "MX", "NS", "PTR", "SRV", "TXT"];
  const sections =
    acc("General",
      fItem("Name", '<input type="text" name="name" value="' + esc(f.name) + '" placeholder="example.com" required>') + sep() +
      fItem("Type", '<select name="type">' + types.map((t) =>
        '<option value="' + t + '"' + (t === f.type ? " selected" : "") + ">" + t + "</option>").join("") + "</select>") + sep() +
      fItem("Server", '<input type="text" name="server" value="' + esc(f.server) + '" placeholder="configured DNS servers">')) +
    toolOutput(res, "Press Start to resolve a DNS name from the router.");
  return formPage({
    title: "DNS Lookup", icon: "Tools", action: "dns-lookup-run", sectionsHtml: sections, ok: "Start",
    status: res ? (res.ok ? "finished" : "failed") : ""
  });
}

function renderWol() {
  const f = toolForm.wol;
  const res = toolResults.wol;
  const sections =
    acc("General",
      fItem("MAC Address", '<input type="text" name="mac" value="' + esc(f.mac) + '" placeholder="AA:BB:CC:DD:EE:FF" required>') + sep() +
      fItem("Interface", '<input type="text" name="iface" value="' + esc(f.iface) + '" placeholder="any (e.g. ether1 / bridge1)">') + sep() +
      fItem("Broadcast Address", '<input type="text" name="address" value="' + esc(f.address) + '" placeholder="255.255.255.255">')) +
    toolOutput(res, "Press Start to send a Wake-on-LAN magic packet.");
  return formPage({
    title: "Wake-on-LAN", icon: "Tools", action: "wol-run", sectionsHtml: sections, ok: "Start",
    status: res ? (res.ok ? "sent" : "failed") : ""
  });
}

function renderSystem(tab) {
  const activeTab = tab || "identity";
  if (activeTab === "logging" || activeTab === "logging-actions") return renderLogging(activeTab);
  if (activeTab === "scheduler") return renderScheduler();
  if (activeTab === "backup") return renderBackup();
  if (activeTab === "snmp") return renderSnmp();
  if (activeTab === "web") return renderWeb();
  if (activeTab === "ssh") return renderSsh();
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
      fItem("NTP Servers", '<input type="text" name="servers" value="' + esc((ntp.servers || []).join(",")) + '" placeholder="10.0.2.2 or 2001:db8::123">') + sep() +
      roItem("Status", ntp.status || "disabled") + sep() +
      roItem("Synced", ntp.synced ? "yes" : "no") + sep() +
      roItem("Synced Server", ntp.server || "") + sep() +
      roItem("Synced Stratum", ntp.stratum || "") + sep() +
      roItem("Last Sync", ntp.lastSync || ""));
    return formPage({
      title: "NTP Client", icon: "System", action: "ntp-set", sectionsHtml: sections, ok: "Apply"
    });
  }
  if (activeTab === "ntp-server") {
    const ntp = S.ntp || {};
    const stratum = ntp.stratum > 0 ? (ntp.stratum >= 15 ? 15 : ntp.stratum + 1) : 3;
    const status = ntp.serverEnabled ? (ntp.serverActive ? "running" : "starting") : "stopped";
    const sections = accBody(
      fItem("Enabled", '<div class="check"><input class="switch" type="checkbox" id="ntps-enabled" name="enabled"' + (ntp.serverEnabled ? " checked" : "") + '><label for="ntps-enabled">Enabled</label></div>') + sep() +
      roItem("Status", status) + sep() +
      roItem("Port", "123 (UDP)") + sep() +
      roItem("Stratum", ntp.serverEnabled ? stratum : 0) + sep() +
      roItem("Requests Served", ntp.serverRequests || 0) + sep() +
      roItem("Time Source", ntp.synced ? ("NTP client synced (" + (ntp.server || "") + ")") : "local clock"));
    return formPage({
      title: "NTP Server", icon: "System", action: "ntp-server-set", sectionsHtml: sections, ok: "Apply"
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
      fItem("License File", '<div class="d-flex gap-inner-sm flex-wrap align-items-center">' +
        '<label for="license-file" class="btn btn-icon-txt" style="cursor:pointer"><span class="icon icon-xs icon-File_12x12"></span><span>Load from file...</span></label>' +
        '<input type="file" id="license-file" class="d-none" accept=".lic,.txt,.key,.rw1,text/plain">' +
        '<span id="license-file-status" class="rovalue"></span></div>'));
    return formPage({
      title: "License", icon: "System", action: "license-import", sectionsHtml: sections,
      status: l.status || "",
      confirmHtml: '<div class="form--confirm"><div style="display:flex;gap:8px;flex-wrap:wrap"><button type="button" class="btn btn-red" data-cmd="/system license remove">Remove</button></div><div><button type="submit" class="btn btn-dark-green">Import</button></div></div>'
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

function vtReset() {
  vtState.lines = [[]];
  vtState.row = 0;
  vtState.col = 0;
  vtState.fg = 0;
  vtState.bold = false;
  vtState.esc = 0;
  vtState.buf = "";
  vtState.closed = false;
}

function vtApplySgr(params) {
  const parts = params ? params.split(";") : ["0"];
  for (let i = 0; i < parts.length; i++) {
    const n = parseInt(parts[i] || "0", 10);
    if (n === 0) { vtState.fg = 0; vtState.bold = false; }
    else if (n === 1) { vtState.bold = true; }
    else if (n === 22) { vtState.bold = false; }
    else if ((n >= 30 && n <= 37) || (n >= 90 && n <= 97)) { vtState.fg = n; }
    else if (n === 39) { vtState.fg = 0; }
  }
}

function vtFeed(str) {
  if (!str) return;
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    const code = ch.charCodeAt(0);
    if (vtState.esc === 1) {
      if (ch === "[") { vtState.esc = 2; vtState.buf = ""; }
      else { vtState.esc = 0; }
      continue;
    }
    if (vtState.esc === 2) {
      if ((code >= 48 && code <= 57) || ch === ";" || ch === "?") {
        vtState.buf += ch;
        continue;
      }
      const param = vtState.buf;
      vtState.esc = 0;
      vtState.buf = "";
      if (ch === "m") {
        vtApplySgr(param);
      } else if (ch === "K") {
        const ln = vtState.lines[vtState.row];
        if (ln) ln.length = Math.min(ln.length, vtState.col);
      } else if (ch === "J") {
        if (param === "2" || param === "3") {
          vtState.lines = [[]];
          vtState.row = 0;
          vtState.col = 0;
        }
      } else if (ch === "H" || ch === "f") {
        vtState.row = 0;
        vtState.col = 0;
      } else if (ch === "C") {
        const n = Math.max(1, parseInt(param || "1", 10));
        vtState.col += n;
      } else if (ch === "D") {
        const n = Math.max(1, parseInt(param || "1", 10));
        vtState.col = Math.max(0, vtState.col - n);
      }
      continue;
    }
    if (code === 27) { vtState.esc = 1; continue; }
    if (ch === "\r") { vtState.col = 0; continue; }
    if (ch === "\n") {
      vtState.row++;
      while (vtState.lines.length <= vtState.row) vtState.lines.push([]);
      if (vtState.lines.length > 1000) {
        const drop = vtState.lines.length - 1000;
        vtState.lines.splice(0, drop);
        vtState.row -= drop;
      }
      continue;
    }
    if (ch === "\b") { vtState.col = Math.max(0, vtState.col - 1); continue; }
    if (code < 32) continue;
    while (vtState.lines.length <= vtState.row) vtState.lines.push([]);
    const ln = vtState.lines[vtState.row];
    while (ln.length < vtState.col) ln.push({ ch: " ", fg: 0, bold: false });
    ln[vtState.col] = { ch: ch, fg: vtState.fg, bold: vtState.bold };
    vtState.col++;
  }
}

function vtCellClass(fg, bold, isCur) {
  let c = "";
  if (fg) c += " vt-c" + fg;
  if (bold) c += " vt-b";
  if (isCur) c += " t-cursor";
  return c.trim();
}

function vtRenderHtml() {
  let html = "";
  for (let r = 0; r < vtState.lines.length; r++) {
    const ln = vtState.lines[r];
    const isRow = r === vtState.row && !vtState.closed;
    let out = "";
    let curCls = null, buf = "";
    const flush = () => {
      if (!buf) return;
      out += curCls ? '<span class="' + curCls + '">' + esc(buf) + "</span>" : esc(buf);
      buf = "";
    };
    const maxC = isRow ? Math.max(ln.length, vtState.col + 1) : ln.length;
    for (let c = 0; c < maxC; c++) {
      const cell = ln[c] || { ch: " ", fg: 0, bold: false };
      const cls = vtCellClass(cell.fg, cell.bold, isRow && c === vtState.col);
      if (cls !== curCls) {
        flush();
        curCls = cls;
      }
      buf += cell.ch;
    }
    flush();
    html += '<div class="vt-line">' + (out || "&nbsp;") + "</div>";
  }
  return html;
}

function vtPaint() {
  const screen = $("#vt-screen");
  const panel = $("#terminal-panel");
  if (!screen || !panel) return;
  screen.innerHTML = vtRenderHtml();
  panel.scrollTop = panel.scrollHeight;
}

async function vtOpen() {
  if (vtState.opening) return;
  vtState.opening = true;
  vtReset();
  try {
    const res = await api("/api/term", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: "op=open"
    });
    vtState.opened = true;
    vtFeed(res.data || "");
    vtState.closed = !!res.closed;
  } catch (e) {
    vtFeed("\r\n\x1b[31m" + e.message + "\x1b[0m\r\n");
  } finally {
    vtState.opening = false;
    vtPaint();
  }
}

function vtSend(bytes) {
  if (!bytes || vtState.closed) return;
  vtState.pending += bytes;
  vtState.queue = vtState.queue.then(async () => {
    const chunk = vtState.pending;
    if (!chunk) return;
    vtState.pending = "";
    try {
      const body = new URLSearchParams({ op: "in", d: chunk });
      const res = await api("/api/term", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: body.toString()
      });
      vtFeed(res.data || "");
      vtState.closed = !!res.closed;
      vtPaint();
      if (res.exec) {
        try { S = await api("/api/state"); updateChrome(); } catch (_) {}
      }
    } catch (e) {
      vtFeed("\r\n\x1b[31m" + e.message + "\x1b[0m\r\n");
      vtPaint();
    }
  });
}

function renderTerminal() {
  return '<div class="terminal" id="terminal-panel" tabindex="0" role="textbox" aria-label="RouterWR Terminal">' +
    '<div class="vt-screen" id="vt-screen">' + vtRenderHtml() + "</div></div>" +
    '<div class="terminal-hint">Press Shift + Tab to leave the terminal</div>';
}

const SEARCH_INDEX = [
  { title: "Quick Set", route: "dashboard", menu: "Quick Set", desc: "Router identity and current IPv4 address, gateway and interface summary", keywords: "system identity quick set" },
  { title: "Interfaces", route: "interfaces/interface", menu: "Interfaces", desc: "Interface list: type, MTU, MAC, speed, duplex, traffic, enable and disable", keywords: "ether ethernet traffic rx tx speed duplex loopback" },
  { title: "Bridge", route: "bridges/bridge", menu: "Bridge", desc: "Bridge list and bridge ports", keywords: "bridge port ports br" },
  { title: "VLAN", route: "vlans", menu: "Interfaces", desc: "VLAN interfaces: parent, VLAN ID, running and disabled", keywords: "vlan 802.1q tag" },
  { title: "WireGuard", route: "wireguard/interface", menu: "WireGuard", desc: "WireGuard interfaces and peers: keys, listen port, allowed addresses, endpoints, keepalive, handshake and traffic", keywords: "wireguard vpn tunnel peer noise wg keys handshake allowed-address endpoint keepalive" },
  { title: "Addresses", route: "addresses", menu: "IP", desc: "IPv4 addresses on interfaces", keywords: "ip address ipv4" },
  { title: "Routes", route: "routes/list", menu: "IP", desc: "IPv4 static, connected and blackhole routes with distance, check-gateway, interface and comment", keywords: "ip route gateway dst distance check-gateway ping failover multi-wan blackhole interface" },
  { title: "Pool", route: "pools", menu: "IP", desc: "IP address pools used by DHCP servers", keywords: "pool pools dhcp range ranges address" },
  { title: "ARP", route: "arp", menu: "IP", desc: "Kernel ARP table: IP, MAC, interface and complete flag", keywords: "arp neighbour neighbor mac" },
  { title: "DNS", route: "dns/settings", menu: "IP", desc: "DNS server settings (IPv4/IPv6), allow-remote-requests, static records (A, AAAA, CNAME, NS, MX, TXT, PTR, SRV), upstream servers and cache", keywords: "dns cache resolver server static ipv6 ptr srv allow-remote-requests" },
  { title: "DHCP Server", route: "dhcp-server/server", menu: "IP", desc: "DHCP servers, networks, options, option sets, relays and leases", keywords: "dhcp server network option option set relay lease pool gateway dns domain bootfile pxe" },
  { title: "DHCP Client", route: "dhcp-client/list", menu: "IP", desc: "DHCP clients and received address, gateway and DNS", keywords: "dhcp client" },
  { title: "Firewall", route: "firewall/filter", menu: "IP", desc: "Filter rules: chain, action, protocol, addresses, address lists, ports and interfaces", keywords: "firewall filter rules nat masquerade dst-nat address-list" },
  { title: "NAT", route: "firewall/nat", menu: "IP", desc: "NAT rules: chain, action, addresses, address lists, protocol, ports, interfaces, to-addresses and to-ports", keywords: "nat masquerade src-nat dst-nat port forwarding firewall" },
  { title: "Address Lists", route: "firewall/address-lists", menu: "IP", desc: "Firewall address lists: list name, IPv4 address or prefix and comment", keywords: "firewall address-list address list src-address-list dst-address-list" },
  { title: "IPv6 Addresses", route: "ipv6/addresses", menu: "IP", desc: "Static IPv6 addresses applied to interfaces in the kernel", keywords: "ipv6 address addresses dual-stack slaac" },
  { title: "IPv6 Routes", route: "ipv6/routes", menu: "IP", desc: "Static IPv6 routes with gateway, interface, distance and active state", keywords: "ipv6 route routes gateway ::/0 default" },
  { title: "IPv6 Neighbors", route: "ipv6/neighbors", menu: "IP", desc: "Live IPv6 neighbor discovery (NDP) table: address, MAC, state and interface", keywords: "ipv6 neighbor neighbors ndp discovery mac" },
  { title: "IPv6 Firewall", route: "ipv6/firewall/filter", menu: "IP", desc: "IPv6 filter rules: chain, action, protocol, addresses, ports, interfaces and connection state", keywords: "ipv6 firewall filter rules icmpv6 ip6tables" },
  { title: "IPv6 ND", route: "ipv6/nd", menu: "IP", desc: "IPv6 Router Advertisement / SLAAC: prefix, intervals, lifetimes, hop limit, MTU, M/O flags and preference", keywords: "ipv6 nd router advertisement ra slaac prefix autonomous on-link" },
  { title: "IPv6 DHCP Client", route: "ipv6/dhcp-client", menu: "IP", desc: "DHCPv6 client with IA_NA address and IA_PD prefix delegation, bind status, DNS and expiry", keywords: "ipv6 dhcp client dhcpv6 ia_na ia_pd prefix delegation pd" },
  { title: "IPv6 DHCP Server", route: "ipv6/dhcp-server", menu: "IP", desc: "DHCPv6 server with stateful IA_NA addresses, stateless DNS and active leases", keywords: "ipv6 dhcp server dhcpv6 dhcp6 ia_na lease rapid-commit stateless dhcp-server" },
  { title: "NAT66", route: "ipv6/firewall/nat", menu: "IP", desc: "IPv6 NAT rules: masquerade, src-nat, dst-nat with addresses, ports and interfaces", keywords: "ipv6 nat nat66 masquerade src-nat dst-nat firewall" },
  { title: "Users", route: "users", menu: "System", desc: "RouterWR users and enabled state", keywords: "user users password group admin" },
  { title: "Ping", route: "ping", menu: "Tools", desc: "Send ICMP echo requests from the router and view the output", keywords: "ping icmp echo tool tools network test" },
  { title: "Traceroute", route: "traceroute", menu: "Tools", desc: "Trace the network path to a host hop by hop with per-hop loss and latency", keywords: "traceroute trace hops ttl path tool tools diagnostic" },
  { title: "DNS Lookup", route: "dns-lookup", menu: "Tools", desc: "Resolve a name from the router for A, AAAA, CNAME, MX, NS, PTR, SRV and TXT records", keywords: "dns lookup resolve nslookup dig mx txt aaaa srv ptr tool tools" },
  { title: "Wake-on-LAN", route: "wol", menu: "Tools", desc: "Send a Wake-on-LAN magic packet to a MAC address on the LAN", keywords: "wol wake on lan magic packet mac boot tool tools" },
  { title: "Password", route: "system/password", menu: "System", desc: "Change the login password for the current user", keywords: "password change account user security" },
  { title: "Log", route: "logs", menu: "Log", desc: "RouterWR system log", keywords: "log logs events" },
  { title: "NTP Client", route: "system/ntp", menu: "System", desc: "NTP client: enabled, IPv4/IPv6 servers, sync status and last sync", keywords: "ntp client time clock sync server ipv6" },
  { title: "NTP Server", route: "system/ntp-server", menu: "System", desc: "NTP server on UDP 123: enabled, status, stratum and served requests", keywords: "ntp server time clock sync stratum 123" },
  { title: "Resources", route: "system/resources", menu: "System", desc: "CPU, memory, disk, uptime and version", keywords: "system resource resources cpu memory disk clock" },
  { title: "Export", route: "system/export", menu: "System", desc: "Export the running configuration", keywords: "system export configuration backup" },
  { title: "Logging", route: "system/logging", menu: "System", desc: "Logging rules and actions: topics, action target (memory, disk, remote syslog), prefix", keywords: "system logging log rules actions syslog remote disk memory topics prefix" },
  { title: "Scheduler", route: "system/scheduler", menu: "System", desc: "Scheduled tasks: interval, on-event command, runs and next run", keywords: "system scheduler schedule cron task timer on-event interval" },
  { title: "Backup", route: "system/backup", menu: "System", desc: "Save, list, restore and remove configuration backups", keywords: "system backup save restore load configuration" },
  { title: "SNMP", route: "system/snmp", menu: "System", desc: "Read-only SNMPv2c agent: enabled, port, community, contact and location", keywords: "system snmp v2c community agent mib monitoring port 161" },
  { title: "Web", route: "system/web", menu: "System", desc: "Management web server: HTTPS, ports, HTTP to HTTPS redirect, session timeout and TLS certificate", keywords: "system web https tls ssl certificate redirect session timeout http port 443" },
  { title: "SSH", route: "system/ssh", menu: "System", desc: "SSH server: enabled, port, password and public key authentication, authorized keys and host key", keywords: "system ssh server shell cli public key authorized ed25519 ecdsa rsa host key port 22" },
  { title: "Netwatch", route: "netwatch", menu: "Tools", desc: "Monitor hosts with periodic ICMP probes, up/down scripts and status history", keywords: "tool tools netwatch monitor host ping icmp up down script availability" },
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
    "ipv6-address": { title: "New IPv6 Address", icon: "IP", action: "ipv6-address-add", fields:
      fItem("Address", '<input type="text" name="address" placeholder="2001:db8::1/64" required>') +
      fItem("Interface", '<select name="iface">' + ifaceOptions("") + "</select>") +
      fItem("SLAAC", '<select name="slaac"><option value="no">no</option><option value="yes">yes</option></select>') +
      fItem("Comment", '<input type="text" name="comment" placeholder="">') },
    "ipv6-route": { title: "New IPv6 Route", icon: "IP", action: "ipv6-route-add", fields:
      fItem("Dst. Address", '<input type="text" name="dst" value="::/0" placeholder="::/0" required>') +
      fItem("Gateway", '<input type="text" name="gateway" placeholder="2001:db8::2">') +
      fItem("Interface", '<select name="iface"><option value="">any</option>' + ifaceOptions("") + "</select>") +
      fItem("Distance", '<input type="number" name="distance" min="1" max="255" value="1">') +
      fItem("Check Gateway", '<select name="checkGateway"><option value="none">none</option><option value="ping">ping</option></select>') +
      fItem("Comment", '<input type="text" name="comment" placeholder="">') },
    "ipv6-nd": { title: "New IPv6 ND", icon: "IP", action: "ipv6-nd-add", fields:
      fItem("Interface", '<select name="iface">' + ifaceOptions("") + "</select>") +
      fItem("Prefix", '<input type="text" name="prefix" placeholder="2001:db8:1::/64 (empty = from DHCPv6-PD)">') +
      fItem("RA Interval", '<input type="number" name="raInterval" min="3" max="1800" value="30">') +
      fItem("RA Lifetime", '<input type="number" name="raLifetime" min="0" max="9000" value="1800">') +
      fItem("Hop Limit", '<input type="number" name="hopLimit" min="1" max="255" value="64">') +
      fItem("MTU", '<input type="number" name="mtu" min="0" max="65535" value="0">') +
      fItem("Managed Address Configuration", '<select name="managed"><option value="no">no</option><option value="yes">yes</option></select>') +
      fItem("Other Configuration", '<select name="other"><option value="no">no</option><option value="yes">yes</option></select>') +
      fItem("Reachable Time", '<input type="number" name="reachableTime" min="0" value="0">') +
      fItem("Retransmit Time", '<input type="number" name="retransTime" min="0" value="0">') +
      fItem("Prefix Valid Lifetime", '<input type="number" name="validLifetime" min="0" value="2592000">') +
      fItem("Prefix Preferred Lifetime", '<input type="number" name="preferredLifetime" min="0" value="604800">') +
      fItem("Autonomous", '<select name="autonomous"><option value="yes">yes</option><option value="no">no</option></select>') +
      fItem("On-Link", '<select name="onLink"><option value="yes">yes</option><option value="no">no</option></select>') +
      fItem("Preference", '<select name="preference"><option>medium</option><option>high</option><option>low</option></select>') +
      fItem("DNS Server", '<input type="text" name="dnsServer" placeholder="2001:db8:1::53 (RDNSS)">') +
      fItem("DNS Domain", '<input type="text" name="dnsDomain" placeholder="lan.example (DNSSL)">') +
      fItem("Comment", '<input type="text" name="comment" placeholder="">') },
    "ipv6-dhcp-server": { title: "New IPv6 DHCP Server", icon: "IP", action: "ipv6-dhcp-server-add", fields:
      fItem("Interface", '<select name="iface">' + ifaceOptions("") + "</select>") +
      fItem("Prefix", '<input type="text" name="prefix" placeholder="2001:db8:1::/64" required>') +
      fItem("Range", '<input type="text" name="range" placeholder="::1000-::2000 (empty = default pool)">') +
      fItem("DNS Server", '<input type="text" name="dns" placeholder="2001:db8:1::53 (comma separated)">') +
      fItem("Lease Time", '<input type="text" name="lease" value="1h" placeholder="1h">') +
      fItem("Preferred Lifetime", '<input type="text" name="preferred" placeholder="0 (auto = 80% of lease)">') +
      fItem("Rapid Commit", '<select name="rapid"><option value="no">no</option><option value="yes">yes</option></select>') +
      fItem("Stateless (DNS only)", '<select name="stateless"><option value="no">no</option><option value="yes">yes</option></select>') +
      fItem("Comment", '<input type="text" name="comment" placeholder="">') },
    "ipv6-dhcp-client": { title: "New IPv6 DHCP Client", icon: "IP", action: "ipv6-dhcp-client-add", fields:
      fItem("Interface", '<select name="iface">' + ifaceOptions("") + "</select>") +
      fItem("Request", '<select name="request"><option value="address,prefix">address,prefix</option><option value="address">address</option><option value="prefix">prefix</option></select>') +
      fItem("Prefix Interface", '<select name="prefixIface"><option value="">none</option>' + ifaceOptions("") + "</select>") +
      fItem("Comment", '<input type="text" name="comment" placeholder="">') },
    "ipv6-nat": { title: "New IPv6 NAT Rule", icon: "IP", action: "ipv6-nat-add", fields:
      fItem("Chain", '<select name="chain"><option value="srcnat">srcnat</option><option value="dstnat">dstnat</option></select>') +
      fItem("Action", '<select name="action"><option value="masquerade">masquerade</option><option value="src-nat">src-nat</option><option value="dst-nat">dst-nat</option></select>') +
      fItem("Src. Address", '<input type="text" name="src" placeholder="2001:db8:1::/64">') +
      fItem("Dst. Address", '<input type="text" name="dst" placeholder="2001:db8::/32">') +
      fItem("Protocol", '<select name="proto"><option value="">any</option><option>tcp</option><option>udp</option><option>icmpv6</option></select>') +
      fItem("Dst. Port", '<input type="text" name="port" placeholder="80">') +
      fItem("In. Interface", '<select name="inIf"><option value="">any</option>' + ifaceOptions("") + "</select>") +
      fItem("Out. Interface", '<select name="outIf"><option value="">any</option>' + ifaceOptions("") + "</select>") +
      fItem("To Addresses", '<input type="text" name="toAddr" placeholder="2001:db8::5">') +
      fItem("Comment", '<input type="text" name="comment" placeholder="">') },
    "ipv6-filter": { title: "New IPv6 Firewall Rule", icon: "IP", action: "ipv6-filter-add", fields:
      fItem("Chain", '<select name="chain"><option>input</option><option>forward</option><option>output</option></select>') +
      fItem("Action", '<select name="action"><option>accept</option><option>drop</option><option>reject</option></select>') +
      fItem("Protocol", '<select name="proto"><option value="">any</option><option>tcp</option><option>udp</option><option>icmpv6</option></select>') +
      fItem("Src. Address", '<input type="text" name="src" placeholder="2001:db8::/32">') +
      fItem("Dst. Address", '<input type="text" name="dst" placeholder="2001:db8:1::/64">') +
      fItem("Dst. Port", '<input type="text" name="port" placeholder="80">') +
      fItem("In. Interface", '<select name="inIf"><option value="">any</option>' + ifaceOptions("") + "</select>") +
      fItem("Out. Interface", '<select name="outIf"><option value="">any</option>' + ifaceOptions("") + "</select>") +
      fItem("Connection State", '<input type="text" name="connState" placeholder="established,related">') +
      fItem("Comment", '<input type="text" name="comment" placeholder="">') },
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
      fItem("Type", '<select name="type">' +
        '<option value="A">A</option><option value="AAAA">AAAA</option>' +
        '<option value="CNAME">CNAME</option><option value="NS">NS</option>' +
        '<option value="MX">MX</option><option value="TXT">TXT</option>' +
        '<option value="PTR">PTR</option><option value="SRV">SRV</option></select>') +
      fItem("Address", '<input type="text" name="address" placeholder="192.168.88.1 / 2001:db8::1 / host / &quot;10 mail.lan&quot; / &quot;10 20 443 host.lan&quot; / text" required>') +
      fItem("TTL", '<input type="number" name="ttl" min="1" max="604800" value="3600">') },
    "dhcp-server": { title: "New DHCP Server", icon: "IP", action: "dhcp-server-add", fields:
      fItem("Interface", '<select name="iface">' + ifaceOptions("") + "</select>") +
      fItem("Address Pool", '<input type="text" name="pool" placeholder="lanpool" required>') +
      fItem("Lease Time", '<input type="text" name="lease" value="10m">') +
      fItem("Option Set", optionSetSelect("optSet")) },
    "dhcp-network": { title: "New DHCP Network", icon: "IP", action: "dhcp-network-add", fields:
      fItem("Address", '<input type="text" name="address" placeholder="192.168.88.0/24" required>') +
      fItem("Gateway", '<input type="text" name="gateway" placeholder="192.168.88.1">') +
      fItem("DNS Server", '<input type="text" name="dns" placeholder="192.168.88.1">') +
      fItem("Domain", '<input type="text" name="domain" placeholder="lan">') +
      fItem("NTP Server", '<input type="text" name="ntp" placeholder="192.168.88.1">') +
      fItem("Option Set", optionSetSelect("optSet")) },
    "dhcp-option": { title: "New DHCP Option", icon: "IP", action: "dhcp-option-add", fields:
      fItem("Name", '<input type="text" name="name" placeholder="bootfile-url" required>') +
      fItem("Code", '<input type="number" name="code" min="1" max="254" placeholder="66" required>') +
      fItem("Value", '<input type="text" name="value" placeholder="tftp.lan or 0x0104c0a85801" required>') +
      fItem("Comment", '<input type="text" name="comment" placeholder="">') },
    "dhcp-option-set": { title: "New DHCP Option Set", icon: "IP", action: "dhcp-option-set-add", fields:
      fItem("Name", '<input type="text" name="name" placeholder="pxe-boot" required>') +
      fItem("Options", '<input type="text" name="options" placeholder="bootfile-url,bootfile-name" required>') +
      fItem("Comment", '<input type="text" name="comment" placeholder="">') },
    "dhcp-relay": { title: "New DHCP Relay", icon: "IP", action: "dhcp-relay-add", fields:
      fItem("Name", '<input type="text" name="name" placeholder="relay-lan" required>') +
      fItem("Interface", '<select name="iface">' + ifaceOptions("") + "</select>") +
      fItem("DHCP Server", '<input type="text" name="server" placeholder="10.0.0.2" required>') +
      fItem("Local Address", '<input type="text" name="local" placeholder="10.0.0.1">') +
      fItem("Comment", '<input type="text" name="comment" placeholder="">') },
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
    wireguard: { title: "New WireGuard Interface", icon: "Interfaces", action: "wireguard-add", fields:
      fItem("Name", '<input type="text" name="name" placeholder="wg0" maxlength="15" required>') +
      fItem("Listen Port", '<input type="number" name="listenPort" min="1" max="65535" value="13231">') +
      fItem("MTU", '<input type="number" name="mtu" min="576" max="9000" value="1420">') +
      fItem("Private Key", '<input type="text" name="privateKey" placeholder="leave empty to generate a key">') +
      fItem("Comment", '<input type="text" name="comment" placeholder="">') },
    "wg-peer": { title: "New WireGuard Peer", icon: "Interfaces", action: "wg-peer-add", fields:
      fItem("Interface", '<select name="iface">' + ((S.wgIfs || []).map((w) =>
        '<option value="' + esc(w.name) + '">' + esc(w.name) + "</option>").join("") || '<option value="">(no WireGuard interface)</option>') + "</select>") +
      fItem("Public Key", '<input type="text" name="publicKey" placeholder="peer public key (base64, 44 chars)" required>') +
      fItem("Preshared Key", '<input type="text" name="presharedKey" placeholder="optional">') +
      fItem("Allowed Address", '<input type="text" name="allowedAddress" placeholder="10.0.0.2/32, fd00::2/128">') +
      fItem("Endpoint Address", '<input type="text" name="endpointAddress" placeholder="198.51.100.2 or 2001:db8::2">') +
      fItem("Endpoint Port", '<input type="number" name="endpointPort" min="1" max="65535" placeholder="51820">') +
      fItem("Persistent Keepalive", '<input type="text" name="persistentKeepalive" placeholder="25s (empty = off)">') +
      fItem("Comment", '<input type="text" name="comment" placeholder="">') },
    user: { title: "New User", icon: "System", action: "user-add", fields:
      fItem("Name", '<input type="text" name="name" placeholder="operator" required>') +
      fItem("Group", '<select name="group"><option value="full">full</option><option value="write">write</option><option value="read">read</option></select>') +
      fItem("Password", '<input type="password" name="password" autocomplete="new-password">') },
    "log-rule": { title: "New Logging Rule", icon: "Log", action: "log-rule-add", fields:
      fItem("Topics", '<input type="text" name="topics" placeholder="info,warning,error or dhcp" required>') +
      fItem("Action", '<select name="action">' + ((S.logging || {}).actions || []).map((a) =>
        '<option value="' + esc(a.name) + '">' + esc(a.name) + "</option>").join("") + "</select>") +
      fItem("Prefix", '<input type="text" name="prefix" placeholder="">') +
      fItem("Comment", '<input type="text" name="comment" placeholder="">') },
    "log-action": { title: "New Logging Action", icon: "Log", action: "log-action-add", fields:
      fItem("Name", '<input type="text" name="name" placeholder="remote" required>') +
      fItem("Target", '<select name="target"><option value="memory">memory</option><option value="disk">disk</option><option value="remote">remote</option></select>') +
      fItem("Remote Address", '<input type="text" name="remoteAddress" placeholder="192.168.88.10:514">') +
      fItem("Syslog Facility", '<select name="facility"><option value="local0">local0</option><option value="local1">local1</option><option value="local2">local2</option><option value="local3">local3</option><option value="local4">local4</option><option value="local5">local5</option><option value="local6">local6</option><option value="local7">local7</option><option value="user">user</option><option value="daemon">daemon</option></select>') +
      fItem("Disabled", switchControl("disabled", false, "logact-disabled")) +
      fItem("Comment", '<input type="text" name="comment" placeholder="">') },
    scheduler: { title: "New Scheduled Task", icon: "System", action: "scheduler-add", fields:
      fItem("Name", '<input type="text" name="name" placeholder="backup-nightly" required>') +
      fItem("Interval", '<input type="text" name="interval" value="1h" placeholder="1h, 30m, 1d" required>') +
      fItem("On Event", '<input type="text" name="onEvent" placeholder="/system backup save name=auto" required>') +
      fItem("Comment", '<input type="text" name="comment" placeholder="">') },
    backup: { title: "New Backup", icon: "System", action: "backup-save", fields:
      fItem("Name", '<input type="text" name="name" placeholder="before-upgrade" required>') },
    "ssh-key": { title: "New SSH Key", icon: "System", action: "ssh-key-add", fields:
      fItem("User", '<select name="user">' + ((S.users || []).map((u) =>
        '<option value="' + esc(u.name) + '">' + esc(u.name) + "</option>").join("") || '<option value="">(no users)</option>') + "</select>") +
      fItem("Public Key", '<textarea name="key" rows="3" placeholder="ssh-ed25519 AAAA... comment" required></textarea>') +
      fItem("Comment", '<input type="text" name="comment" placeholder="">') +
      fItem("Disabled", switchControl("disabled", false, "sshkey-disabled")) },
    netwatch: { title: "New Netwatch Entry", icon: "Tools", action: "netwatch-add", fields:
      fItem("Host", '<input type="text" name="host" placeholder="10.0.2.2 or gateway.example" required>') +
      fItem("Interval", '<input type="text" name="interval" value="30s" placeholder="30s, 1m, 5m" required>') +
      fItem("Up Script", '<input type="text" name="upScript" placeholder="/system logging action add name=hostup target=disk">') +
      fItem("Down Script", '<input type="text" name="downScript" placeholder="/system logging action add name=hostdown target=disk">') +
      fItem("Comment", '<input type="text" name="comment" placeholder="">') }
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
      case "wireguard": html = renderWg(info.tab); break;
      case "addresses": html = renderAddresses(); break;
      case "routes": html = renderRoutes(); break;
      case "ipv6":
        if (info.tab === "routes") html = renderIpv6Routes();
        else if (info.tab === "neighbors") html = renderIpv6Neighbors();
        else if (info.tab === "nd") html = renderIpv6Nd();
        else if (info.tab === "dhcp-client") html = renderIpv6DhcpClient();
        else if (info.tab === "dhcp-server" || info.tab === "lease") html = renderIpv6DhcpServer(info.tab);
        else if (String(info.tab).indexOf("firewall") === 0) html = renderIpv6Firewall(info.tab);
        else html = renderIpv6Addresses();
        break;
      case "pools": html = renderPools(); break;
      case "arp": html = renderArp(); break;
      case "dns": html = renderDns(info.tab); break;
      case "dhcp-server": html = renderDhcpServer(info.tab); break;
      case "dhcp-client": html = renderDhcpClient(); break;
      case "firewall": html = renderFirewall(info.tab); break;
      case "ping": html = renderPing(); break;
      case "traceroute": html = renderTraceroute(); break;
      case "dns-lookup": html = renderDnsLookup(); break;
      case "wol": html = renderWol(); break;
      case "netwatch": html = renderNetwatch(); break;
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
        const st = c.querySelector("#license-file-status");
        licenseKey = String(reader.result || "").trim();
        if (st) st.textContent = licenseKey ? ("Loaded " + f.name + " (" + f.size + " bytes)") : ("Empty file: " + f.name);
      };
      reader.onerror = () => showToast("Cannot read " + f.name, "error");
      reader.readAsText(f);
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
  const panel = c.querySelector("#terminal-panel");
  if (panel) {
    if (!vtState.opened || vtState.closed) vtOpen();
    else vtPaint();
    setTimeout(() => { panel.focus(); panel.classList.add("focused"); panel.scrollTop = panel.scrollHeight; }, 0);
    panel.addEventListener("focus", () => panel.classList.add("focused"));
    panel.addEventListener("blur", () => panel.classList.remove("focused"));
    panel.addEventListener("click", () => {
      const sel = window.getSelection ? String(window.getSelection()) : "";
      if (!sel) panel.focus();
    });
    panel.addEventListener("paste", (ev) => {
      const txt = (ev.clipboardData || window.clipboardData).getData("text");
      if (txt) { ev.preventDefault(); vtSend(txt.replace(/\r?\n/g, "\r")); }
    });
    panel.onkeydown = (ev) => {
      if (ev.key === "Tab" && ev.shiftKey) {
        ev.preventDefault();
        panel.blur();
        const hdrBtn = $("#id_Terminal") || $("#id_WebFig");
        if (hdrBtn) hdrBtn.focus();
        return;
      }
      if (vtState.closed) {
        if (ev.key === "Enter") { ev.preventDefault(); vtOpen(); }
        return;
      }
      if (ev.ctrlKey && !ev.altKey && !ev.metaKey) {
        const k = ev.key.toLowerCase();
        if (k === "c") {
          const sel = window.getSelection ? String(window.getSelection()) : "";
          if (!sel) { ev.preventDefault(); vtSend("\x03"); }
          return;
        }
        if (k === "l") { ev.preventDefault(); vtSend("\x0c"); return; }
        if (k === "d") { ev.preventDefault(); vtSend("\x04"); return; }
        return;
      }
      if (ev.metaKey || ev.altKey) return;
      const map = {
        Enter: "\r", Tab: "\t", F1: "?", Backspace: "\x7f", Delete: "\x1b[3~",
        ArrowUp: "\x1b[A", ArrowDown: "\x1b[B", ArrowRight: "\x1b[C", ArrowLeft: "\x1b[D",
        Home: "\x1b[H", End: "\x1b[F"
      };
      if (map[ev.key]) {
        ev.preventDefault();
        vtSend(map[ev.key]);
      } else if (ev.key.length === 1) {
        ev.preventDefault();
        vtSend(ev.key);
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
  } else if (action === "ipv6-address-add") {
    cmd = "/ipv6 address add address=" + q(d.address) + " interface=" + q(d.iface) +
      (d.slaac === "yes" ? " slaac=yes" : "") +
      (d.comment ? " comment=" + q(d.comment) : "");
  } else if (action === "ipv6-route-add") {
    cmd = "/ipv6 route add dst-address=" + q(d.dst || "::/0");
    if (d.gateway) cmd += " gateway=" + q(d.gateway);
    if (d.iface) cmd += " interface=" + q(d.iface);
    cmd += " distance=" + q(d.distance || "1");
    if (d.checkGateway && d.checkGateway !== "none") cmd += " check-gateway=" + q(d.checkGateway);
    if (d.comment) cmd += " comment=" + q(d.comment);
  } else if (action === "ipv6-nd-add") {
    cmd = "/ipv6 nd add interface=" + q(d.iface) +
      (d.prefix ? " prefix=" + q(d.prefix) : "") +
      " ra-interval=" + q(d.raInterval || "30") +
      " ra-lifetime=" + q(d.raLifetime || "1800") +
      " hop-limit=" + q(d.hopLimit || "64") +
      (d.mtu && d.mtu !== "0" ? " mtu=" + q(d.mtu) : "") +
      (d.managed === "yes" ? " managed-address-configuration=yes" : "") +
      (d.other === "yes" ? " other-configuration=yes" : "") +
      (d.reachableTime && d.reachableTime !== "0" ? " reachable-time=" + q(d.reachableTime) : "") +
      (d.retransTime && d.retransTime !== "0" ? " retransmit-time=" + q(d.retransTime) : "") +
      " prefix-valid-lifetime=" + q(d.validLifetime || "2592000") +
      " prefix-preferred-lifetime=" + q(d.preferredLifetime || "604800") +
      (d.autonomous === "no" ? " autonomous=no" : "") +
      (d.onLink === "no" ? " on-link=no" : "") +
      (d.preference ? " ra-preference=" + q(d.preference) : "") +
      (d.dnsServer ? " dns-server=" + q(d.dnsServer) : "") +
      (d.dnsDomain ? " dns-domain=" + q(d.dnsDomain) : "") +
      (d.comment ? " comment=" + q(d.comment) : "");
  } else if (action === "ipv6-dhcp-client-add") {
    cmd = "/ipv6 dhcp-client add interface=" + q(d.iface) +
      (d.request ? " request=" + q(d.request) : "") +
      (d.prefixIface ? " prefix-interface=" + q(d.prefixIface) : "") +
      (d.comment ? " comment=" + q(d.comment) : "");
  } else if (action === "ipv6-dhcp-server-add") {
    cmd = "/ipv6 dhcp-server add interface=" + q(d.iface) + " prefix=" + q(d.prefix) +
      (d.range ? " range=" + q(d.range) : "") +
      (d.dns ? " dns-server=" + q(d.dns) : "") +
      (d.lease ? " lease-time=" + q(d.lease) : "") +
      (d.preferred && d.preferred !== "0" ? " preferred-lifetime=" + q(d.preferred) : "") +
      (d.rapid === "yes" ? " rapid-commit=yes" : "") +
      (d.stateless === "yes" ? " stateless=yes" : "") +
      (d.comment ? " comment=" + q(d.comment) : "");
  } else if (action === "ipv6-nat-add") {
    cmd = "/ipv6 firewall nat add chain=" + q(d.chain) + " action=" + q(d.action) +
      (d.src ? " src-address=" + q(d.src) : "") +
      (d.dst ? " dst-address=" + q(d.dst) : "") +
      (d.proto ? " protocol=" + q(d.proto) : "") +
      (d.port ? " dst-port=" + q(d.port) : "") +
      (d.inIf ? " in-interface=" + q(d.inIf) : "") +
      (d.outIf ? " out-interface=" + q(d.outIf) : "") +
      (d.toAddr ? " to-addresses=" + q(d.toAddr) : "") +
      (d.comment ? " comment=" + q(d.comment) : "");
  } else if (action === "ipv6-filter-add") {
    cmd = "/ipv6 firewall filter add chain=" + q(d.chain) + " action=" + q(d.action) +
      (d.proto ? " protocol=" + q(d.proto) : "") +
      (d.src ? " src-address=" + q(d.src) : "") +
      (d.dst ? " dst-address=" + q(d.dst) : "") +
      (d.port ? " dst-port=" + q(d.port) : "") +
      (d.inIf ? " in-interface=" + q(d.inIf) : "") +
      (d.outIf ? " out-interface=" + q(d.outIf) : "") +
      (d.connState ? " connection-state=" + q(d.connState) : "") +
      (d.comment ? " comment=" + q(d.comment) : "");
  } else if (action === "dhcp-server-add") {
    cmd = "/ip dhcp-server add interface=" + q(d.iface) + " pool=" + q(d.pool) +
      " gateway=" + q(d.gateway || "") + " dns-server=" + q(d.dns || "") +
      (d.optSet ? " dhcp-option-set=" + q(d.optSet) : "") +
      " lease-time=" + q(d.lease || "10m");
  } else if (action === "dhcp-network-add") {
    cmd = "/ip dhcp-server network add address=" + q(d.address) +
      (d.gateway ? " gateway=" + q(d.gateway) : "") +
      (d.dns ? " dns-server=" + q(d.dns) : "") +
      (d.domain ? " domain=" + q(d.domain) : "") +
      (d.ntp ? " ntp-server=" + q(d.ntp) : "") +
      (d.optSet ? " dhcp-option-set=" + q(d.optSet) : "");
  } else if (action === "dhcp-option-add") {
    cmd = "/ip dhcp-server option add name=" + q(d.name) + " code=" + q(d.code) +
      " value=" + q(d.value) + (d.comment ? " comment=" + q(d.comment) : "");
  } else if (action === "dhcp-option-set-add") {
    cmd = "/ip dhcp-server option sets add name=" + q(d.name) + " options=" + q(d.options) +
      (d.comment ? " comment=" + q(d.comment) : "");
  } else if (action === "dhcp-relay-add") {
    cmd = "/ip dhcp-relay add name=" + q(d.name) + " interface=" + q(d.iface) +
      " dhcp-server=" + q(d.server) + (d.local ? " local-address=" + q(d.local) : "") +
      (d.comment ? " comment=" + q(d.comment) : "");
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
    cmd = "/ip dns static add name=" + q(d.name) +
      (d.type && d.type !== "A" ? " type=" + d.type : "") +
      " address=" + q(d.address) +
      (d.ttl ? " ttl=" + q(d.ttl) : "");
  } else if (action === "ntp-set") {
    cmd = "/system ntp client set enabled=" +
      (form.querySelector("[name=enabled]").checked ? "yes" : "no") +
      " servers=" + q(d.servers || "");
  } else if (action === "ntp-server-set") {
    cmd = "/system ntp server set enabled=" +
      (form.querySelector("[name=enabled]").checked ? "yes" : "no");
  } else if (action === "identity-set" || action === "quickset-set") {
    cmd = "/system identity set name=" + q(d.name);
  } else if (action === "license-import") {
    const key = String(licenseKey || "").replace(/\s+/g, "");
    if (!key) throw new Error("Load a license file first (or import the key from the Terminal).");
    cmd = "/system license import key=" + key;
  } else if (action === "update-check") {
    cmd = "/system package update check-for-updates";
  } else if (action === "bridge-add") {
    cmd = "/interface bridge add name=" + q(d.name);
  } else if (action === "bridge-port-add") {
    cmd = "/interface bridge port add bridge=" + q(d.bridge) + " interface=" + q(d.iface);
  } else if (action === "vlan-add") {
    cmd = "/interface vlan add name=" + q(d.name) + " interface=" + q(d.parent) + " vlan-id=" + q(d.vlan);
  } else if (action === "wireguard-add") {
    cmd = "/interface wireguard add name=" + q(d.name) +
      " listen-port=" + q(d.listenPort || "13231") +
      " mtu=" + q(d.mtu || "1420") +
      (d.privateKey ? " private-key=" + q(d.privateKey) : "") +
      (d.comment ? " comment=" + q(d.comment) : "");
  } else if (action === "wg-peer-add") {
    cmd = "/interface wireguard peers add interface=" + q(d.iface || "") +
      " public-key=" + q(String(d.publicKey || "").trim()) +
      (d.presharedKey ? " preshared-key=" + q(String(d.presharedKey).trim()) : "") +
      (d.allowedAddress ? " allowed-address=" + q(d.allowedAddress) : "") +
      (d.endpointAddress ? " endpoint-address=" + q(d.endpointAddress.trim()) : "") +
      (d.endpointPort ? " endpoint-port=" + q(d.endpointPort) : "") +
      (d.persistentKeepalive ? " persistent-keepalive=" + q(d.persistentKeepalive) : "") +
      (d.comment ? " comment=" + q(d.comment) : "");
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
  } else if (action === "log-rule-add") {
    cmd = "/system logging add topics=" + q(d.topics) + " action=" + q(d.action || "memory") +
      (d.prefix ? " prefix=" + q(d.prefix) : "") +
      (d.comment ? " comment=" + q(d.comment) : "");
  } else if (action === "log-action-add") {
    cmd = "/system logging action add name=" + q(d.name) + " target=" + q(d.target || "memory") +
      (d.remoteAddress ? " remote-address=" + q(d.remoteAddress) : "") +
      (d.facility ? " syslog-facility=" + q(d.facility) : "") +
      (form.querySelector("[name=disabled]") && form.querySelector("[name=disabled]").checked ? " disabled=yes" : "") +
      (d.comment ? " comment=" + q(d.comment) : "");
  } else if (action === "scheduler-add") {
    cmd = "/system scheduler add name=" + q(d.name) + " interval=" + q(d.interval || "1h") +
      " on-event=" + q(d.onEvent) + (d.comment ? " comment=" + q(d.comment) : "");
  } else if (action === "backup-save") {
    cmd = "/system backup save name=" + q(d.name);
    await exec(cmd);
    addMode = null;
    render();
    showToast("Backup saved.");
    return;
  } else if (action === "netwatch-add") {
    cmd = "/tool netwatch add host=" + q(d.host) + " interval=" + q(d.interval || "30s") +
      (d.upScript ? " up-script=" + q(d.upScript) : "") +
      (d.downScript ? " down-script=" + q(d.downScript) : "") +
      (d.comment ? " comment=" + q(d.comment) : "");
  } else if (action === "snmp-set") {
    cmd = "/snmp set enabled=" + (form.querySelector("[name=enabled]").checked ? "yes" : "no") +
      " port=" + q(d.port || "161") + " community=" + q(d.community || "public") +
      " contact=" + q(d.contact || "") + " location=" + q(d.location || "");
  } else if (action === "web-set") {
    cmd = "/system web set https-enabled=" + (form.querySelector("[name=httpsEnabled]").checked ? "yes" : "no") +
      " https-port=" + q(d.httpsPort || "443") +
      " redirect-http=" + (form.querySelector("[name=redirectHttp]").checked ? "yes" : "no") +
      " session-timeout=" + q(d.sessionTimeout || "1h");
  } else if (action === "ssh-set") {
    cmd = "/system ssh set enabled=" + (form.querySelector("[name=enabled]").checked ? "yes" : "no") +
      " port=" + q(d.port || "22") +
      " password-auth=" + (form.querySelector("[name=passwordAuth]").checked ? "yes" : "no") +
      " public-key-auth=" + (form.querySelector("[name=publicKeyAuth]").checked ? "yes" : "no");
  } else if (action === "ssh-key-add") {
    cmd = "/system ssh key add user=" + q(d.user) + " key=" + q(String(d.key || "").trim()) +
      (d.comment ? " comment=" + q(d.comment) : "") +
      (form.querySelector("[name=disabled]") && form.querySelector("[name=disabled]").checked ? " disabled=yes" : "");
  } else if (action === "password-set") {
    if (!d.password || d.password !== d.confirm) throw new Error("Passwords do not match.");
    const me = (S.users || []).find((u) => u.name === (S.user || "admin"));
    const target = me ? me.i : 0;
    cmd = "/user set " + target + " password=" + q(d.password);
  } else if (action === "traceroute-run" || action === "dns-lookup-run" || action === "wol-run") {
    let toolCmd = "";
    if (action === "traceroute-run") {
      toolForm.traceroute = { address: d.address || "", hops: d.hops || "30", count: d.count || "3" };
      toolCmd = "/tool traceroute address=" + q(d.address) +
        (d.hops ? " hop-limit=" + q(d.hops) : "") + (d.count ? " count=" + q(d.count) : "");
    } else if (action === "dns-lookup-run") {
      toolForm.dns = { name: d.name || "", type: d.type || "A", server: d.server || "" };
      toolCmd = "/tool dns-lookup name=" + q(d.name) + " type=" + q(d.type || "A") +
        (d.server ? " server=" + q(d.server) : "");
    } else {
      toolForm.wol = { mac: d.mac || "", iface: d.iface || "", address: d.address || "255.255.255.255" };
      toolCmd = "/tool wol mac=" + q(d.mac) +
        (d.iface ? " interface=" + q(d.iface) : "") +
        (d.address ? " address=" + q(d.address) : "");
    }
    try {
      const res = await api("/api/exec", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ cmd: toolCmd }).toString()
      });
      toolResults[action === "traceroute-run" ? "traceroute" : action === "dns-lookup-run" ? "dns" : "wol"] =
        { ok: res.ok, output: res.output || "" };
    } catch (e) {
      toolResults[action === "traceroute-run" ? "traceroute" : action === "dns-lookup-run" ? "dns" : "wol"] =
        { ok: false, output: e.message };
    }
    render();
    return;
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
  applyState(await api("/api/state"));
}

// Lightweight periodic refresh: asks only for interface counters and uptime
// (/api/state?light=1, a few hundred bytes instead of the whole state) and
// touches just the counters and rate cells, never a full re-render, so
// focused inputs, forms and the terminal keep their state.
async function pollTraffic() {
  if (!S || document.hidden) return;
  try {
    const st = await api("/api/state?light=1");
    const base = S.interfaces || [];
    (st.interfaces || []).forEach((li) => {
      const cur = base.find((x) => x.name === li.name);
      if (cur) {
        cur.rxBytes = li.rxBytes;
        cur.txBytes = li.txBytes;
        cur.up = li.up;
        cur.present = li.present;
      } else {
        base.push(li);
      }
    });
    S.interfaces = base;
    updateIfaceRates(S.interfaces);
    updateTraffic(S.interfaces);
    document.querySelectorAll("[data-rate-iface]").forEach((el) => {
      const name = el.getAttribute("data-rate-iface");
      const i = S.interfaces.find((x) => x.name === name);
      if (!i) return;
      el.textContent = fmtBps(el.getAttribute("data-rate-kind") === "tx" ? i.txRate : i.rxRate);
    });
    // Netwatch probes run in the background on the router: while that page is
    // open, refresh the table only when a row actually changed, keeping the
    // current selection.
    if (!addMode && routeInfo().page === "netwatch") {
      const full = await api("/api/state");
      if (!addMode && routeInfo().page === "netwatch" &&
          JSON.stringify(full.netwatch || []) !== JSON.stringify(S.netwatch || [])) {
        const sel = selectedIndices();
        S = full;
        render();
        sel.forEach((i) => {
          const cb = document.querySelector('#main-table [data-select="' + i + '"]');
          if (cb) { cb.checked = true; cb.dispatchEvent(new Event("change", { bubbles: true })); }
        });
      }
    }
    // System -> Web / SSH: refresh only the service status texts (httpsActive,
    // ssh active/host key) without re-rendering, so edits in the form survive.
    const info = routeInfo();
    if (!addMode && info.page === "system" && (info.tab === "ssh" || info.tab === "web")) {
      const full = await api("/api/state");
      const sb = $("#statusbar");
      if (info.tab === "ssh") {
        const sh = full.ssh || {};
        S.ssh = sh;
        const st = sh.enabled ? (sh.active ? "running" : "starting") : "stopped";
        const el = $("#ssh-status"); if (el) el.textContent = st;
        const hk = $("#ssh-hostkey"); if (hk) hk.textContent = sh.hostKeyReady ? "ready (ECDSA P-256)" : "not generated";
        if (sb) sb.innerHTML = "<span>" + esc("SSH " + st + " · TCP " + (sh.port || 22)) + "</span>";
      } else {
        const w = full.web || {};
        S.web = w;
        const st = w.httpsEnabled ? (w.httpsActive ? "running" : "starting") : "stopped";
        const el = $("#web-https-status"); if (el) el.textContent = st;
        if (sb) sb.innerHTML = "<span>" + esc("HTTP " + (w.httpPort || 80) + " · HTTPS " + st) + "</span>";
      }
    }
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
    if (!trafficTimer) trafficTimer = setInterval(pollTraffic, 1000);
  }).catch((e) => {
    $("#content").innerHTML = '<div class="wndw"><div class="wndw--titlebar bg-medium"><h1 id="title" class="wndw--titlebar--title"><span>RouterWR</span></h1></div><div class="content"><div class="panel"><div class="unsupported">Cannot load state: ' + esc(e.message) + "</div></div></div></div>";
    const startup = $("#startup");
    if (startup) startup.hidden = true;
  });
}

init();
