// Home Pulse: the Flagship v3 interface, wired to the live JSON API (/api/ui/*).
//
// Three rules keep this file safe under the strict Content-Security-Policy:
// 1. Every piece of HTML is built with html`...`, which escapes each value unless it was
//    made with raw() (only for our own fixed SVG markup). Device names, hostnames from the
//    LAN, notes and file names are all treated as untrusted text.
// 2. No inline handlers: elements carry data-action / data-form, and three listeners on the
//    document dispatch them (event delegation).
// 3. No inline styles: every look is a class in styles.css.
// When the state says read_only, every control that changes something is left out.
"use strict";

(() => {
  // ------------------------------------------------------------------ safe HTML

  class Safe {
    constructor(text) { this.text = text; }
  }
  const ESCAPES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;", "`": "&#96;" };
  const escapeText = (value) => String(value).replace(/[&<>"'`]/g, (ch) => ESCAPES[ch]);
  const raw = (text) => new Safe(String(text));
  function piece(value) {
    if (value instanceof Safe) return value.text;
    if (Array.isArray(value)) return value.map(piece).join("");
    if (value === null || value === undefined || value === false) return "";
    return escapeText(value);
  }
  function html(strings, ...values) {
    let out = strings[0];
    values.forEach((value, index) => { out += piece(value) + strings[index + 1]; });
    return new Safe(out);
  }
  const setHTML = (element, content) => { element.innerHTML = piece(content); };
  const $ = (selector, root = document) => root.querySelector(selector);
  const safeUrl = (url) => (typeof url === "string" && /^https?:\/\/[^\s]+$/i.test(url) ? url : null);
  const hw = (type, status, size) => raw(window.HW_ICONS(type, status, size));

  const ICONS = {
    plus: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>',
    sun: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>',
    moon: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>',
    shield: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
    close: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M18 6 6 18M6 6l12 12"/></svg>',
    file: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>',
    ext: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/></svg>',
    grid: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/></svg>',
    list: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><circle cx="4" cy="6" r="1"/><circle cx="4" cy="12" r="1"/><circle cx="4" cy="18" r="1"/></svg>',
    check: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>',
    alert: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" aria-hidden="true"><circle cx="12" cy="12" r="9"/><line x1="12" y1="7.5" x2="12" y2="13"/><line x1="12" y1="16.5" x2="12" y2="16.6"/></svg>',
    pulse: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12h4l2-5 4 10 2-5h6"/></svg>',
    join: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" aria-hidden="true"><circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.8-3.6 3.4-5.5 6.5-5.5s5.7 1.9 6.5 5.5"/><path d="M19 8v6M16 11h6"/></svg>',
    guest: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" aria-hidden="true"><rect x="7" y="2.5" width="10" height="19" rx="2.5"/><line x1="11" y1="18" x2="13" y2="18"/></svg>',
    down: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" aria-hidden="true"><path d="M2 8.5a15 15 0 0 1 20 0M5.5 12a10 10 0 0 1 13 0M9 15.5a5 5 0 0 1 6 0"/><line x1="3" y1="3" x2="21" y2="21"/></svg>',
    up: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" aria-hidden="true"><path d="M2 8.5a15 15 0 0 1 20 0M5.5 12a10 10 0 0 1 13 0M9 15.5a5 5 0 0 1 6 0"/><circle cx="12" cy="19" r="1"/></svg>',
    flag: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" aria-hidden="true"><path d="M5 21V4h11l-1.5 4L16 12H5"/></svg>',
    move: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 8h13l-3-3M20 16H7l3 3"/></svg>',
    calendar: '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3.5" y="5" width="17" height="15.5" rx="3"/><path d="M3.5 10h17M8 3v4M16 3v4"/><path d="m9 15 2.2 2.2L15.5 13"/></svg>',
    firmware: '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="6" y="6" width="12" height="12" rx="2.5"/><rect x="10" y="10" width="4" height="4" rx="1"/><path d="M9.5 3v3M14.5 3v3M9.5 18v3M14.5 18v3M3 9.5h3M3 14.5h3M18 9.5h3M18 14.5h3"/></svg>',
    chevron: '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>',
    ask: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 4H4a1.5 1.5 0 0 0-1.5 1.5v10A1.5 1.5 0 0 0 4 17h3v4l5-4h8a1.5 1.5 0 0 0 1.5-1.5v-10A1.5 1.5 0 0 0 20 4z"/><path d="M8 10.5h.01M12 10.5h.01M16 10.5h.01"/></svg>',
    refresh: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 11a8 8 0 0 0-14.3-4L3.5 9.5M3.5 4.5v5h5M4 13a8 8 0 0 0 14.3 4l2.2-2.5M20.5 19.5v-5h-5"/></svg>',
    clipboard: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="5" y="4" width="14" height="17" rx="2.5"/><path d="M9 4V3h6v1M8.5 12.5l2.2 2.2 4.6-4.6"/></svg>',
    globe: '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.6 2.6 3.9 5.6 3.9 9s-1.3 6.4-3.9 9c-2.6-2.6-3.9-5.6-3.9-9S9.4 5.6 12 3z"/></svg>',
    block: '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M5.7 5.7l12.6 12.6"/></svg>',
    look: '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="6.5"/><path d="M16 16l4.5 4.5"/></svg>',
    home: '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 11l8-7 8 7M6 9.5V20h12V9.5M10 20v-5.5h4V20"/></svg>',
    chevronRight: '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m9 6 6 6-6 6"/></svg>',
    key: '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="3"/><path d="m7.5 10 2.5 2-2.5 2M12.5 14.5h4"/></svg>',
    navOverview: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 11l8-7 8 7M6 9.5V20h12V9.5"/><path d="M9 15h1.6l1.4-3 1.4 4 .8-1H15"/></svg>',
    navDevices: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2.5" y="4.5" width="13" height="10" rx="2"/><path d="M6 19h6M9 14.5V19"/><rect x="16.5" y="9.5" width="5" height="10" rx="1.6"/></svg>',
    navMaintenance: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14.6 6.4a4.3 4.3 0 0 1 5.6-1.6l-2.9 2.9 1.9 1.9 2.9-2.9a4.3 4.3 0 0 1-5.8 5.5L8.5 20a2.1 2.1 0 0 1-3-3l7.8-7.8a4.3 4.3 0 0 1 1.3-2.8z"/></svg>',
    copy: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/></svg>',
  };
  const icon = (name) => raw(ICONS[name]);

  // ------------------------------------------------------------------ state

  // Three calm destinations in the rail: Home, Devices, and DNS & Updates (Updates for a viewer).
  // Every legacy route (/traffic, /security, /maintenance, /firmware, /renewals, /households)
  // still opens its exact page cleanly.
  const NAV = ["overview", "devices", "updates"];
  const UPDATES = ["traffic", "firmware", "renewals", "security", "households"];
  const MAINT = ["firmware", "renewals", "households"];
  const TABS = [...NAV, ...UPDATES, "maintenance"];
  // Who looked up what is for the owner only: a viewer has no such tab, and the server sends none of it.
  const tabs = () => TABS.filter((tab) => tab !== "traffic" || !readOnly());
  const updatesTabsList = () => UPDATES.filter((tab) => tab !== "traffic" || !readOnly());
  const TAB_LABELS = { overview: "Home", devices: "Devices", updates: "DNS & Updates", traffic: "AdGuard DNS", security: "Safety", maintenance: "Updates", firmware: "Firmware", renewals: "Renewals", households: "Homes" };
  const tabLabel = (tab) => (tab === "updates" && readOnly() ? "Updates" : TAB_LABELS[tab] || tab);
  const NAV_ICONS = { overview: "navOverview", devices: "navDevices", updates: "navMaintenance" };
  /** The page behind a name in the rail or an address: DNS & Updates remembers the sub-tab last used. */
  function pageOf(tab) {
    if (tab === "traffic" && readOnly()) return "overview";
    if (UPDATES.includes(tab)) {
      ui.updates = tab;
      if (MAINT.includes(tab)) ui.maint = tab;
      return tab;
    }
    if (tab === "maintenance") {
      ui.updates = ui.maint;
      return ui.maint;
    }
    if (tab === "updates") {
      if (!D()) return "updates";
      if (ui.updates && (ui.updates !== "traffic" || !readOnly())) return ui.updates;
      return readOnly() ? "firmware" : "traffic";
    }
    return TABS.includes(tab) ? tab : "overview";
  }
  const CATEGORY_GROUPS = [
    ["all", "All hardware", null],
    ["networking", "Networking", ["router", "modem_ont", "switch"]],
    ["cameras", "Cameras & NVR", ["nvr", "camera"]],
    ["iot", "TV & smart home", ["tv", "iot", "appliance"]],
    ["computers", "Computers", ["computer"]],
    ["other", "Other", ["service", "other"]],
  ];
  const STATUS_FILTERS = [["all", "All"], ["online", "Live Online"], ["offline", "Offline"], ["unknown", "Asleep / Unknown"]];
  const EVENT_ICONS = { joined: "join", guest_seen: "guest", offline: "down", online: "up", quarantined: "flag", approved: "check", ip_changed: "move" };

  const ui = {
    data: null,
    loadedAt: 0,
    tab: "overview",
    updates: null, // the sub-tab DNS & Updates opens on
    maint: "firmware", // the page legacy Maintenance opens on
    home: "all",
    view: readStore("hp-view") === "cards" ? "cards" : "table",
    cat: "all",
    status: "all",
    search: "",
    drawer: { id: null, edit: false, fwEdit: false, macAdd: false, check: null, snapshot: null },
    modal: null, // { kind: "device" } | { kind: "vault" } | { kind: "link", id } | { kind: "renewal", id, deviceId, preset } | { kind: "ai", config, form: null | { id } } | { kind: "ask", turns, asking, draft } | { kind: "case", case, analyzing, analysis, skipped, check, turn }
    confirm: null, // { key, armedAt, box, timer }: the one "Confirm ... Cancel" that is open
    open: new Set(["guardian"]), // folded parts that are open, by key, so a redraw keeps them open
    token: null, // { household_id, token, command } shown once, never stored
    editHousehold: null,
    eventsShown: 40,
    traffic: {
      show: "all", client: null,
      explorerTab: "all", oledMode: "24h", search: "", device: "", sort: "count",
      limit: 50, expandedDomain: null, liveAuto: true,
      domainsData: null, recentData: null, explorerKey: "", explorerError: null,
      rulesData: null, hageziQuery: "", hageziData: null, hageziLoading: false, hageziError: null,
      checkDomain: "", checkResult: null, checkBusy: false, controlBusy: false,
    }, // AdGuard DNS sub-tab: OLED console, scrollable domain explorer, HaGeZi browser & controls
    caseStatus: null, // which Action Cases the inbox lists instead of everything that needs someone
    // On-demand Guardian Brief on Home. home: which choice of homes ``brief`` is about;
    // writing: which choice of homes a model is writing right now.
    guardian: { home: null, brief: null, writing: null },
    offline: false,
    assets: null, // which files of its own this page runs on, as the server first named them
  };

  function readStore(key) { try { return window.localStorage.getItem(key); } catch { return null; } }
  function writeStore(key, value) { try { window.localStorage.setItem(key, value); } catch { /* blocked */ } }

  const D = () => ui.data;
  // A read-only viewer (the family view): the server refuses every change anyway, so the page
  // simply leaves out each control that would make one, and every download link.
  const readOnly = () => Boolean(D() && D().read_only === true);
  const vocab = (list) => D().vocab[list];
  const labelOf = (list, key) => (vocab(list).find(([value]) => value === key) || [key, key])[1];
  const house = (id) => D().households.find((h) => h.id === id);
  const deviceById = (id) => D().devices.find((d) => d.id === id);
  const inScope = (householdId) => ui.home === "all" || String(householdId) === ui.home;
  const scopedDevices = () => D().devices.filter((d) => inScope(d.household_id));
  const scope = () => (ui.home === "all" ? D().summary.all : D().summary.households[ui.home]) || D().summary.all;
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
  const isUp = (status) => status === "online" || status === "degraded";

  // ------------------------------------------------------------------ formatting

  const serverNow = () => Date.parse(D().now) + (Date.now() - ui.loadedAt);
  function ago(stamp) {
    if (!stamp) return "never";
    const seconds = Math.max(0, Math.round((serverNow() - Date.parse(stamp)) / 1000));
    if (seconds < 5) return "just now";
    if (seconds < 60) return `${seconds}s ago`;
    const minutes = Math.floor(seconds / 60);
    if (minutes < 60) return `${minutes} min ago`;
    const hours = Math.floor(minutes / 60);
    if (hours < 48) return `${hours} h ago`;
    return `${Math.floor(hours / 24)} days ago`;
  }
  const IST = new Intl.DateTimeFormat("en-IN", { timeZone: "Asia/Kolkata", day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });
  const IST_CLOCK_SEC = new Intl.DateTimeFormat("en-IN", { timeZone: "Asia/Kolkata", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" });
  const DAY = new Intl.DateTimeFormat("en-IN", { timeZone: "Asia/Kolkata", day: "2-digit", month: "short", year: "numeric" });
  const istTime = (stamp) => (stamp ? `${IST.format(new Date(stamp))} IST` : "never");
  const istClockSec = (stamp) => {
    if (!stamp) return "–";
    const ms = Date.parse(stamp);
    return Number.isFinite(ms) ? IST_CLOCK_SEC.format(new Date(ms)) : "–";
  };
  const dayText = (isoDay) => (isoDay ? DAY.format(new Date(`${isoDay}T00:00:00Z`)) : "");
  const ACTION_CLEAR_MS = 10 * 60 * 1000; // completed actions auto-clear after 10 minutes
  const actedAgoMs = (stamp) => (stamp ? Math.max(0, serverNow() - Date.parse(stamp)) : Infinity);
  const minsLeft = (stamp) => Math.max(1, Math.ceil((ACTION_CLEAR_MS - actedAgoMs(stamp)) / 60000));
  function money(amount, currency = "INR") {
    if (amount === null || amount === undefined) return "";
    return currency === "INR" ? `₹${Math.round(amount).toLocaleString("en-IN")}` : `${currency} ${Number(amount).toFixed(2)}`;
  }
  function spendText(totals) {
    const parts = Object.entries(totals || {}).map(([currency, amount]) => money(amount, currency));
    return parts.length ? parts.join(" + ") : money(0);
  }
  function fileSize(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }
  /** Latency for people: whole milliseconds, "<1 ms" when faster, "" when unknown. */
  const fmtLatency = (ms) => (ms === null || ms === undefined ? "" : ms < 1 ? "<1 ms" : `${Math.round(ms)} ms`);
  /** "5 years old" for a firmware build that carries its own date (2021-03-03, build 20190612)
   * and is two years old or more. Anything that is not a real past date says nothing. */
  function buildAge(version) {
    const found = /(?:^|\D)(20\d\d)([-./]?)(0[1-9]|1[0-2])\2(0[1-9]|[12]\d|3[01])(?!\d)/.exec(version || "");
    if (!found) return "";
    const [year, month, day] = [Number(found[1]), Number(found[3]), Number(found[4])];
    if (new Date(Date.UTC(year, month - 1, day)).getUTCDate() !== day) return ""; // 30 February
    const today = new Date(serverNow());
    const before = today.getUTCMonth() + 1 < month || (today.getUTCMonth() + 1 === month && today.getUTCDate() < day);
    const years = today.getUTCFullYear() - year - (before ? 1 : 0);
    return years >= 2 ? `${years} years old` : "";
  }
  const CLOCK = new Intl.DateTimeFormat("en-IN", { timeZone: "Asia/Kolkata", hour: "2-digit", minute: "2-digit", hourCycle: "h23" });

  /** A fold (``details``) that stays as the reader left it when the page redraws. */
  const keepOpen = (key) => html`data-keep="${key}"${ui.open.has(key) ? raw(" open") : ""}`;

  // ------------------------------------------------------------------ device wording

  /** Status for drawings and dots. A device's own check has the first word; without an answer from
   * one, its presence decides. A passive device that does not answer is grey, never red. */
  function lookStatus(d) {
    const st = d.effective_status;
    if (d.role_mode === "passive" && st === "offline") return "unknown";
    if (st !== "unknown" || d.role_mode === "manual") return st;
    return { ok: "online", err: "offline" }[presenceLook(d)[0]] || "unknown";
  }
  const dotClass = (status) => (status === "online" ? "ok" : status === "degraded" ? "warn" : status === "offline" ? "err" : "muted");

  const chip = (tone, text) => html`<span class="sig ${tone}">${text}</span>`;
  /** An outline icon in a slot of its own. Never a colour or a box: what is wrong is said in words
   * and with a small dot. */
  const iconSlot = (name, title = "") => html`<span class="ic-box"${title ? html` title="${title}"` : ""}>${icon(name)}</span>`;

  const PRESENCE_TONE = { online: "ok", asleep: "muted", unknown: "muted", offline: "err" };

  /** Colour and words for a device that no check of its own has settled: where it was last noticed.
   * A passive device that is away is grey, never red. */
  function presenceLook(d) {
    const home = house(d.household_id);
    const waiting = d.check_type !== "none" && !d.last_checked_at && home && home.probe_state === "ok";
    if (waiting && d.presence_state !== "online") return ["muted", "Waiting for first check"];
    const away = d.presence_state === "offline" && d.role_mode === "passive";
    return [(!away && PRESENCE_TONE[d.presence_state]) || "muted", d.presence_label || "Unknown"];
  }

  /** Can it be reached? The one status signal; the light in the drawing shows the same. The speed
   * of an answer is shown next to it, so the chip does not repeat it. */
  function statusChip(d) {
    const st = d.effective_status;
    if (d.role_mode === "manual") return chip("muted", "Manual");
    if (d.role_mode === "always_on" && st === "offline") return chip("err", `Offline · ${ago(d.last_seen_at)}`);
    if (st === "offline") return chip("muted", `Last seen ${ago(d.last_seen_at)}`);
    if (st !== "unknown") return st === "degraded" ? chip("warn", "Slow to answer") : chip("ok", "Online");
    const [tone, text] = presenceLook(d);
    const seen = d.last_seen_at ? `Seen on the network ${ago(d.last_seen_at)}` : "Not seen on the network yet";
    return html`<span class="sig ${tone}" title="${seen}${d.presence_source === "dns" ? ". It has looked up names since." : ""}">${text}</span>`;
  }

  // Telnet is an old way to log in to a device: everything, the password included, travels
  // readable by anyone on the network.
  const TELNET_RISK = "Anyone on the network could try to log in without encryption.";
  const telnetChip = (x) => (x.telnet_open ? html`<span class="sig warn" title="Telnet (port 23) is open. ${TELNET_RISK}">Telnet open</span>` : "");

  /** What else to know about it, kept apart from reachability: a security alert first, then an
   * open Telnet port, then an advisory, then the end of vendor support, else a waiting update. A device can be online and still
   * carry an advisory. */
  function adviceChip(d) {
    const note = d.security_note || "";
    if (d.security_level === "err") return html`<span class="sig err" title="${note}">Security alert</span>`;
    if (d.telnet_open) return telnetChip(d);
    if (d.security_level === "warn") return html`<span class="sig warn" title="${note}">Security advisory</span>`;
    if (d.firmware_state === "vendor_eol") return firmwareChip(d);
    if (d.firmware_state === "update_available") return chip("warn", `Update ${d.firmware.latest_version || "available"}`);
    return "";
  }

  const healthNote = (d) => (d.role_mode !== "manual" && isUp(d.effective_status) ? fmtLatency(d.latency_ms) : "");

  function uptimeStrip(d) {
    const bars = d.bars || [];
    if (d.role_mode === "manual" || bars.every((b) => b === null)) {
      return html`<span class="uptime-empty">${d.role_mode === "manual" ? "Manual asset" : "No checks yet"}</span>`;
    }
    const muted = d.effective_status === "unknown";
    // A passive device that does not answer is grey, never red: an hour of silence is normal.
    const silent = d.role_mode === "passive" ? "ub-none" : "ub-err";
    return html`<div class="uptime-strip ${muted ? "muted" : ""}" title="Last 24 hours, one bar per hour. Grey: answered. Amber: slow. Red: no answer. Low stub: not checked, or asleep.">${bars.map((b) => html`<span class="${b === 1 ? "ub-ok" : b === 2 ? "ub-warn" : b === 3 ? silent : "ub-none"}"></span>`)}</div>`;
  }

  /** The same day in the device panel: one wider bar per hour, each saying which hour it was,
   * what happened and how fast it answered. */
  function uptimeHours(d) {
    const bars = d.bars || [];
    if (d.role_mode === "manual" || bars.every((b) => b === null)) return uptimeStrip(d);
    const silent = d.role_mode === "passive" ? "ub-none" : "ub-err";
    const last = Date.parse(D().now), hour = 3600000;
    const speeds = (d.spark || []).filter((ms) => ms !== null);
    return html`<div class="uptime-strip wide ${d.effective_status === "unknown" ? "muted" : ""}">${bars.map((b, i) => {
      const end = last - (bars.length - 1 - i) * hour;
      const said = { 1: "Answered", 2: "Slow or missed some checks", 3: "No answer" }[b] || "No checks";
      const tip = [`${CLOCK.format(end - hour)} to ${CLOCK.format(end)} IST`, said, fmtLatency((d.spark || [])[i])].filter(Boolean).join(" · ");
      return html`<span class="ub-cell" title="${tip}"><span class="${b === 1 ? "ub-ok" : b === 2 ? "ub-warn" : b === 3 ? silent : "ub-none"}"></span></span>`;
    })}</div>
    <div class="hours-foot"><span>24 h ago</span>${speeds.length ? html`<span title="From the average of each hour">min ${fmtLatency(Math.min(...speeds))} · avg ${fmtLatency(speeds.reduce((sum, ms) => sum + ms, 0) / speeds.length)} · max ${fmtLatency(Math.max(...speeds))}</span>` : ""}<span>now</span></div>`;
  }

  let sparkSeq = 0;
  function sparkline(points, tone) {
    if (!points || points.every((p) => p === null)) return html`<div class="spark-empty">No latency readings in the last 24 hours</div>`;
    const values = points.filter((p) => p !== null);
    const max = Math.max(...values) * 1.25 || 10;
    const width = 380, height = 48, step = width / (points.length - 1);
    const segments = [];
    let current = [];
    points.forEach((p, i) => {
      if (p === null) { if (current.length) segments.push(current); current = []; return; }
      current.push([+(i * step).toFixed(1), +(height - 4 - (p / max) * (height - 10)).toFixed(1)]);
    });
    if (current.length) segments.push(current);
    const id = `spark-${++sparkSeq}`;
    const lines = segments.map((seg) => (seg.length === 1 ? `M${seg[0][0]},${seg[0][1]} L${seg[0][0]},${seg[0][1]}` : seg.map(([x, y], i) => `${i ? "L" : "M"}${x},${y}`).join(" ")));
    const areas = segments.filter((seg) => seg.length > 1).map((seg) => `M${seg[0][0]},${height} ${seg.map(([x, y]) => `L${x},${y}`).join(" ")} L${seg[seg.length - 1][0]},${height} Z`);
    return html`<svg class="spark ${tone}" viewBox="0 0 ${width} ${height}" preserveAspectRatio="none" aria-hidden="true">
      <defs><linearGradient id="${id}" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="currentColor" stop-opacity="0.16"/><stop offset="100%" stop-color="currentColor" stop-opacity="0"/></linearGradient></defs>
      ${areas.map((d) => html`<path d="${d}" fill="url(#${id})"/>`)}
      ${lines.map((d) => html`<path class="spark-line" d="${d}"/>`)}
    </svg>`;
  }

  function probeChip(home) {
    if (!home) return "";
    if (home.probe_state === "ok") return chip("ok", `Probe ${ago(home.last_seen_at)}`);
    if (home.probe_state === "unreachable") return chip("err", `Probe silent · ${ago(home.last_seen_at)}`);
    return chip("muted", "No probe yet");
  }

  function homeDot(home) {
    if (home.probe_state === "unreachable") return "err";
    if (home.probe_state === "never") return "muted";
    const down = D().devices.some((d) => d.household_id === home.id && d.role_mode === "always_on" && d.effective_status === "offline");
    return down ? "warn" : "ok";
  }

  /** A button that asks first: pressing it swaps in "Confirm ... · Cancel" right where it was
   * (no browser pop-up, and nothing typed nearby is lost). */
  function confirmButton({ label, confirm, note, action, id, extra = "" }) {
    return html`<span class="confirm"><button type="button" class="btn-subtle danger" data-action="ask">${label}</button><span class="confirm-ask" hidden>${note ? html`<span class="confirm-note">${note}</span>` : ""}<button type="button" class="btn-subtle danger solid" data-action="${action}" data-id="${id}" data-confirm="${action}:${id}" disabled${extra}>${confirm}</button><button type="button" class="btn-subtle" data-action="ask-cancel">Cancel</button></span></span>`;
  }
  // Confirm can appear right under the pointer, so it ignores the second half of a double click.
  const CONFIRM_WAIT = 500; // ms

  /** Stop the open question's clock and fold it back; returns its first button, if any. */
  function disarm() {
    if (!ui.confirm) return null;
    const { box, timer } = ui.confirm;
    clearTimeout(timer);
    ui.confirm = null;
    box.querySelector(".confirm-ask").hidden = true;
    const first = box.querySelector("[data-action=ask]");
    first.hidden = false;
    return first;
  }

  /** Whether a click on a Confirm button counts: its own question is open and has been for long
   * enough. It stays armed, so a request that failed can be sent again. */
  function confirmed(el) {
    const armed = ui.confirm;
    if (!armed || armed.key !== el.dataset.confirm || Date.now() - armed.armedAt < CONFIRM_WAIT) return false;
    clearTimeout(armed.timer);
    return true;
  }
  const deleteFile = (file) => confirmButton({ label: "Delete", confirm: "Confirm delete", action: "delete-file", id: file.id });

  // ------------------------------------------------------------------ API

  async function api(method, url, body) {
    const options = { method, headers: { Accept: "application/json", "X-Requested-With": "home-pulse" }, credentials: "same-origin" };
    if (body instanceof FormData) options.body = body;
    else if (body !== undefined) {
      options.headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(body);
    }
    let response;
    try {
      response = await fetch(url, options);
    } catch {
      throw new Error("Cannot reach Home Pulse. Is the server still running?");
    }
    let data = null;
    try { data = await response.json(); } catch { /* not JSON */ }
    if (!response.ok) {
      const message = (data && (data.messages ? data.messages.join(" ") : data.error || data.detail))
        || (response.status === 413 ? "That file is too large." : `Request failed (${response.status}).`);
      throw new Error(typeof message === "string" ? message : `Request failed (${response.status}).`);
    }
    return data;
  }

  /** Whether loading the page again would take something away: what is being typed or decided, a
   * search, or a new probe token, which is shown only once. */
  function midTask() {
    const active = document.activeElement;
    return busy() || ui.token !== null || ui.search !== "" || Boolean(active) && active.id === "searchInput";
  }

  /** The server was updated while this page was open, so its files are the old ones. The page's own
   * refresh loads the new ones by itself when nobody is in the middle of something; otherwise a
   * quiet bar offers it. True when the page is on its way out. */
  function outdated(next, quiet) {
    if (!next.asset_version) return false;
    ui.assets = ui.assets || next.asset_version;
    if (next.asset_version === ui.assets) return false;
    if (quiet && !midTask()) {
      window.location.reload();
      return true;
    }
    const bar = $("#updateBar");
    if (!bar.childElementCount) setHTML(bar, html`<span>A newer version of Home Pulse is ready.</span><button type="button" class="btn-subtle" data-action="reload">Reload</button>`);
    bar.hidden = false;
    return false;
  }

  /** Draw the page; if that fails, say so on it. The next refresh tries again. */
  function redraw() {
    try {
      render();
    } catch (error) {
      setHTML($("#main"), notDrawn(error));
    }
  }

  async function refresh(quiet = false) {
    try {
      const next = await api("GET", "/api/ui/state");
      if (outdated(next, quiet)) return;
      ui.data = next;
      ui.loadedAt = Date.now();
      if (ui.offline) toast("Connected again.");
      ui.offline = false;
    } catch (error) {
      if (!quiet || !ui.offline) toast(error.message, true);
      ui.offline = true;
      if (D()) redraw(); // the headline has to say that it is old
      else renderLive();
      return;
    }
    redraw();
  }

  /** After a change the brief on the page describes yesterday's homes: drop it until the owner
   * asks for a fresh one with Refresh. */
  const staleBrief = () => Object.assign(ui.guardian, { brief: null });

  /** Run one change, show what happened, reload the snapshot. */
  async function act(button, method, url, body, success) {
    if (button) button.disabled = true;
    try {
      const result = await api(method, url, body);
      staleBrief();
      const message = typeof success === "function" ? success(result) : success;
      if (message) toast(message, result && result.ok === false);
      await refresh();
      return result;
    } catch (error) {
      toast(error.message, true);
      if (button) button.disabled = false;
      return null;
    }
  }

  function toast(message, isError = false) {
    const box = $("#toast");
    $("#toastText").textContent = message;
    setHTML($("#toastIcon"), icon(isError ? "alert" : "check"));
    box.classList.toggle("err", isError);
    box.classList.add("show");
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => box.classList.remove("show"), isError ? 5200 : 2800);
  }

  // ------------------------------------------------------------------ routing

  function readLocation() {
    const parts = window.location.pathname.split("/").filter(Boolean);
    ui.tab = pageOf(parts[0]);
    const query = new URLSearchParams(window.location.search);
    const home = query.get("home") || query.get("household");
    ui.home = home && /^\d+$/.test(home) ? String(Number(home)) : "all";
    return parts[0] === "devices" && /^\d+$/.test(parts[1] || "") ? Number(parts[1]) : null;
  }

  function writeLocation(replace = false) {
    const path = ui.tab === "overview" ? "/" : `/${ui.tab}`;
    const url = path + (ui.home !== "all" ? `?home=${encodeURIComponent(ui.home)}` : "");
    if (url !== window.location.pathname + window.location.search) {
      window.history[replace ? "replaceState" : "pushState"](null, "", url);
    }
  }

  function setTab(tab) {
    ui.tab = pageOf(tab);
    writeLocation();
    render();
    if (ui.tab === "traffic") scheduleDnsTicker();
    window.scrollTo({ top: 0 });
  }

  // ------------------------------------------------------------------ rail and top bar

  /** The line under the name: how many homes, and whether what is on the page is still live. */
  function renderLive() {
    const homes = D() ? D().households : [];
    const silent = homes.filter((h) => h.probe_state === "unreachable").length;
    const live = homes.some((h) => h.probe_state === "ok");
    const [tone, word] = ui.offline ? ["err", "Not connected"] : silent ? ["err", `${silent} of ${plural(homes.length, "home", "homes")} silent`]
      : [live ? "ok" : "muted", `${plural(homes.length, "home", "homes")} · ${live ? "Live" : "no reports yet"}`];
    setHTML($("#railSub"), html`<span class="dot ${tone}"></span>${word}`);
  }

  function renderTopbar() {
    const homes = D().households;
    // A home with trouble has a small dot; one that is fine is only its name.
    const mark = (tone) => (tone === "err" || tone === "warn" ? html`<span class="dot ${tone}"></span>` : "");
    setHTML($("#homeSeg"), html`
      <button type="button" class="${ui.home === "all" ? "active" : ""}" data-action="home" data-home="all">All Homes</button>
      ${homes.map((h) => html`<button type="button" class="${ui.home === String(h.id) ? "active" : ""}" data-action="home" data-home="${h.id}" title="${h.name}">${mark(homeDot(h))}<span class="nm">${h.name}</span></button>`)}
    `);
    const s = scope();
    const alerts = scopedDevices().filter((d) => d.security_level === "err").length;
    const secUrgent = s.flagged + alerts > 0;
    const jobs = s.firmware_eol + s.firmware_updates + s.firmware_due;
    const dnsCount = readOnly() ? [0, "", ""] : trafficCount();
    const updatesTotal = (dnsCount[0] || 0) + jobs + s.renewals_due + s.sites_silent + (secUrgent ? s.flagged + alerts : 0);
    const updatesTone = (dnsCount[1] === "alert" || s.sites_silent || secUrgent) ? "alert" : "";
    const counts = {
      devices: [!readOnly() && s.pending ? s.pending : s.devices, !readOnly() && s.pending ? "warn" : "",
        !readOnly() && s.pending ? `${s.pending} waiting for review` : plural(s.devices, "tracked device", "tracked devices")],
      updates: [updatesTotal, updatesTone,
        [dnsCount[0] && dnsCount[2], secUrgent && s.flagged && plural(s.flagged, "flagged device", "flagged devices"), secUrgent && alerts && plural(alerts, "security alert", "security alerts"), jobs && plural(jobs, "firmware job", "firmware jobs"), s.renewals_due && plural(s.renewals_due, "renewal due", "renewals due"), s.sites_silent && plural(s.sites_silent, "home not reporting", "homes not reporting")].filter(Boolean).join(", ")],
    };
    const place = UPDATES.includes(ui.tab) ? "updates" : ui.tab;
    setHTML($("#navTabs"), html`${NAV.map((tab) => {
      const [count, tone, why] = counts[tab] || [0, "", ""];
      const href = tab === "overview" ? "/" : `/${tab === "updates" ? pageOf("updates") : tab}`;
      return html`<a class="nav-tab ${place === tab ? "active" : ""}" href="${href}" data-action="tab" data-tab="${tab}"${place === tab ? raw(' aria-current="page"') : ""}>
        ${icon(NAV_ICONS[tab])}<span class="nav-label">${tabLabel(tab)}</span>${count ? html`<span class="nav-count ${tone}" title="${why}">${count}</span>` : ""}
      </a>`;
    })}`);
    $("#pageTitle").textContent = tabLabel(place);
    renderLive();
    const dark = document.documentElement.classList.contains("dark");
    setHTML($("#themeBtn"), icon(dark ? "sun" : "moon"));
    // The browser's own bars follow the page's theme, which is a choice, not the system's.
    document.querySelectorAll('meta[name="theme-color"]').forEach((meta) => { meta.content = dark ? "#131314" : "#f6f8fc"; });
  }

  // ------------------------------------------------------------------ topology

  const INFRA_RANK = { ont: 0, router: 1, mesh: 2, switch: 3 };
  const isDown = (d) => d.role_mode === "always_on" && d.effective_status === "offline";

  function buildTopology(householdId) {
    const all = D().devices.filter((d) => d.household_id === householdId);
    const byId = new Map(all.map((d) => [d.id, d]));
    const children = new Map(all.map((d) => [d.id, []]));
    all.forEach((d) => {
      if (d.parent_device_id && byId.has(d.parent_device_id) && d.parent_device_id !== d.id) children.get(d.parent_device_id).push(d);
    });
    // On the map: anything on the network (an address, or linked to something). Appliances
    // tracked only for their warranty stay off it.
    const onMap = all.filter((d) => d.ip_address || d.mac_address || (d.parent_device_id && byId.has(d.parent_device_id)) || children.get(d.id).length);
    const linked = onMap.some((d) => d.parent_device_id && byId.has(d.parent_device_id));
    const sizes = new Map();
    const sizeOf = (d, seen = new Set()) => {
      if (sizes.has(d.id)) return sizes.get(d.id);
      if (seen.has(d.id)) return 0;
      seen.add(d.id);
      const size = 1 + children.get(d.id).reduce((sum, child) => sum + sizeOf(child, seen), 0);
      sizes.set(d.id, size);
      return size;
    };
    const rank = (d) => INFRA_RANK[d.hw_icon] ?? 9;
    let spine = [];
    if (linked) {
      const roots = onMap.filter((d) => !(d.parent_device_id && byId.has(d.parent_device_id)));
      let node = roots.sort((a, b) => sizeOf(b) - sizeOf(a) || rank(a) - rank(b))[0];
      const seen = new Set();
      while (node && spine.length < 3 && !seen.has(node.id)) {
        seen.add(node.id);
        spine.push(node);
        node = children.get(node.id).filter((c) => children.get(c.id).length).sort((a, b) => sizeOf(b) - sizeOf(a) || rank(a) - rank(b))[0];
      }
      if (spine.length === 1 && !children.get(spine[0].id).length) spine = [];
    } else {
      for (const kinds of [["ont"], ["router", "mesh"], ["switch"]]) {
        const found = onMap.find((d) => kinds.includes(d.hw_icon) && !spine.includes(d));
        if (found) spine.push(found);
      }
    }
    const spineIds = new Set(spine.map((d) => d.id));
    const order = (d) => (d.role_mode === "always_on" && d.effective_status === "offline" ? 0 : 1);
    const leaves = onMap.filter((d) => !spineIds.has(d.id)).sort((a, b) => order(a) - order(b) || a.name.localeCompare(b.name));
    return { spine, leaves, linked, byId, total: onMap.length };
  }

  function topoMs(d) {
    const st = d.effective_status;
    if (d.role_mode === "manual") return html`<span class="topo-node-ms muted">Manual</span>`;
    if (isUp(st)) return html`<span class="topo-node-ms">${fmtLatency(d.latency_ms) || "Online"}</span>`;
    if (st === "offline" && d.role_mode === "always_on") return html`<span class="topo-node-ms err">Offline</span>`;
    if (st === "offline") return html`<span class="topo-node-ms muted">No answer</span>`;
    const [tone, text] = d.presence_state === "unknown" ? ["muted", "Unknown"] : presenceLook(d);
    return html`<span class="topo-node-ms ${tone}">${text}</span>`;
  }

  /** The home's map: up to three boxes in a line (fibre, router, switch), then every other
   * device on a branch. A solid branch really hangs off the last box; a dashed one is linked
   * elsewhere (its line says "via ...") or not linked yet. */
  function renderTopology(home) {
    const chosen = home.id;
    const topo = buildTopology(chosen);
    const lastSpine = topo.spine[topo.spine.length - 1];
    const direct = (d) => Boolean(lastSpine) && d.parent_device_id === lastSpine.id;
    const LIMIT = 8;
    const leaves = topo.leaves.slice().sort((a, b) => isDown(b) - isDown(a) || direct(b) - direct(a));
    const hidden = leaves.length - LIMIT;
    const spineHtml = topo.spine.map((d, i) => {
      const next = topo.spine[i + 1];
      const connector = next || leaves.length
        ? html`<div class="topo-connector ${(next && isDown(next)) || home.probe_state === "unreachable" ? "down" : ""}"></div>`
        : "";
      return html`<button type="button" class="topo-node ${isDown(d) ? "alert" : ""}" data-action="open-device" data-id="${d.id}">
          ${hw(d.hw_icon, lookStatus(d), 42)}
          <div class="topo-node-name">${d.name}</div>
          <div class="topo-node-ip">${d.ip_address || labelOf("hw_icons", d.hw_icon)}</div>
          ${topoMs(d)}
          <span class="topo-node-conn">${labelOf("connection_types", d.connection_type)}</span>
        </button>${connector}`;
    });
    const leavesHtml = leaves.length ? html`<div class="topo-leaves${topo.spine.length ? " branches" : ""}">
        ${leaves.slice(0, LIMIT).map((d) => {
          const parent = d.parent_device_id ? deviceById(d.parent_device_id) : null;
          return html`<button type="button" class="topo-leaf ${isDown(d) ? "alert" : ""} ${direct(d) ? "" : "loose"}" data-action="open-device" data-id="${d.id}">
            ${hw(d.hw_icon, lookStatus(d), 32)}
            <span class="topo-leaf-info"><span class="topo-leaf-name">${d.name}</span>
              <span class="topo-leaf-sub"><span class="mono">${d.ip_address || "No IP"}</span> · ${labelOf("connection_types", d.connection_type)}${parent && !direct(d) ? ` · via ${parent.name}` : ""}</span></span>
            ${topoMs(d)}
          </button>`;
        })}
        ${hidden > 0 ? html`<button type="button" class="topo-leaf loose more" data-action="devices-of" data-home="${chosen}">${plural(hidden, "more device", "more devices")}</button>` : ""}
      </div>` : "";
    return html`
      <div class="topo-head">
        <div class="topo-title"><h3>Live hardware map · ${home.name}</h3>${probeChip(home)}</div>
        <span class="topo-meta">${[home.subnet_cidr, plural(topo.total, "device", "devices")].filter(Boolean).join(" · ")}</span>
      </div>
      ${topo.total
        ? html`<div class="topo-stage"><div class="topo-grid s${topo.spine.length}">${spineHtml}${leavesHtml}</div></div>`
        : html`<div class="topo-empty">No devices with a network address in ${home.name} yet.${readOnly() ? "" : " Use Add device, or approve one from Needs Review."}</div>`}
      ${topo.total && !topo.linked && !readOnly() ? html`<div class="topo-foot">Suggested layout. Set "Connected to" on each device to draw your real map.</div>` : ""}`;
  }

  /** One home on the Overview in a line or two: the chain from the fibre box inwards, then what
   * hangs off it. What is down comes first, then the gear that keeps the home running. */
  function topoHome(home) {
    const topo = buildTopology(home.id);
    const LIMIT = 8;
    const gear = { switch: 0, computer: 1, nvr: 2, camera: 3 };
    const order = (d) => (isDown(d) ? 0 : isUp(lookStatus(d)) ? 1 : 2);
    const leaves = topo.leaves.slice().sort((a, b) => order(a) - order(b) || (gear[a.category] ?? 9) - (gear[b.category] ?? 9));
    const shown = leaves.slice(0, LIMIT - topo.spine.length);
    const node = (d) => html`<button type="button" class="tnode${isDown(d) ? " alert" : ""}" data-action="open-device" data-id="${d.id}">
        ${hw(d.hw_icon, lookStatus(d), 28)}<span class="tnode-text"><span class="tnode-name" title="${d.name}">${d.name}</span><span class="tnode-state"><span class="dot ${dotClass(lookStatus(d))}"></span>${topoMs(d)}</span></span></button>`;
    // An arrow stays with the box it leads to, so it never ends a line pointing at nothing.
    const step = (d, i) => (i ? html`<span class="topo-step"><span class="topo-arrow" aria-hidden="true">${icon("chevronRight")}</span>${node(d)}</span>` : node(d));
    return html`<div class="topo-home">
      <div class="topo-head"><h4 class="topo-title">${home.name}</h4>${probeChip(home)}<span class="topo-meta">${plural(topo.total, "device", "devices")}</span></div>
      ${topo.total ? html`<div class="topo-chain">${topo.spine.map(step)}${shown.map(node)}
          ${leaves.length > shown.length ? html`<button type="button" class="tnode more" data-action="devices-of" data-home="${home.id}">${plural(leaves.length - shown.length, "more device", "more devices")}</button>` : ""}</div>`
        : html`<div class="topo-empty">No devices with a network address in ${home.name} yet.</div>`}
    </div>`;
  }

  /** True hierarchical topology map for one home: Internet -> root gateway(s) -> recursive
   * parent-child branches, plus any unlinked LAN devices in a neat dashed lane. Every node is
   * clickable and shows hardware art, status LED, IP, connection type, and live latency. */
  function renderTopologyTree(home) {
    const all = D().devices.filter((d) => d.household_id === home.id);
    const byId = new Map(all.map((d) => [d.id, d]));
    const children = new Map(all.map((d) => [d.id, []]));
    all.forEach((d) => {
      if (d.parent_device_id && byId.has(d.parent_device_id) && d.parent_device_id !== d.id) {
        children.get(d.parent_device_id).push(d);
      }
    });
    const onMap = all.filter((d) => d.ip_address || d.mac_address || (d.parent_device_id && byId.has(d.parent_device_id)) || children.get(d.id).length);
    const hasLinks = onMap.some((d) => d.parent_device_id && byId.has(d.parent_device_id));
    const rank = (d) => INFRA_RANK[d.hw_icon] ?? 9;
    const sortNodes = (list) => list.slice().sort((a, b) => isDown(b) - isDown(a) || rank(a) - rank(b) || a.name.localeCompare(b.name));

    const roots = hasLinks
      ? sortNodes(onMap.filter((d) => !(d.parent_device_id && byId.has(d.parent_device_id)) && (children.get(d.id).length > 0 || rank(d) < 9)))
      : sortNodes(onMap.filter((d) => rank(d) < 9));
    const visited = new Set();
    const treeNode = (d, depth = 0) => {
      if (visited.has(d.id)) return "";
      visited.add(d.id);
      const kids = sortNodes(children.get(d.id) || []).filter((c) => !visited.has(c.id));
      const st = lookStatus(d);
      const down = isDown(d);
      return html`<div class="topo-branch depth-${Math.min(depth, 3)}">
        <div class="topo-branch-row">
          <button type="button" class="topo-node-card ${down ? "alert" : ""} ${depth === 0 ? "root" : ""}" data-action="open-device" data-id="${d.id}">
            ${hw(d.hw_icon, st, depth === 0 ? 38 : 32)}
            <span class="topo-node-body">
              <span class="topo-node-top"><span class="dot ${dotClass(st)}"></span><span class="topo-node-name" title="${d.name}">${d.name}</span></span>
              <span class="topo-node-meta"><span class="mono">${d.ip_address || labelOf("hw_icons", d.hw_icon)}</span> · ${labelOf("connection_types", d.connection_type)}</span>
            </span>
            ${topoMs(d)}
          </button>
        </div>
        ${kids.length ? html`<div class="topo-children">${kids.map((kid) => treeNode(kid, depth + 1))}</div>` : ""}
      </div>`;
    };

    const treeHtml = roots.map((r) => treeNode(r, 0));
    const unlinked = sortNodes(onMap.filter((d) => !visited.has(d.id)));
    const wanDot = home.probe_state === "ok" ? "ok" : home.probe_state === "unreachable" ? "err" : "muted";
    const wanLbl = home.probe_state === "ok" ? "PROBE ONLINE" : home.probe_state === "unreachable" ? "PROBE SILENT" : "NO PROBE YET";
    return html`
      <div class="topo-head">
        <div class="topo-title"><h4>${home.name}</h4>${probeChip(home)}</div>
        <span class="topo-meta">${[home.subnet_cidr, plural(onMap.length, "device", "devices")].filter(Boolean).join(" · ")}</span>
      </div>
      ${onMap.length ? html`<div class="topo-canvas topo-grid">
        <div class="topo-wan-bar ${wanDot === "err" ? "down" : ""}">
          <span class="dot ${wanDot}"></span>
          <span class="mono">INTERNET / WAN · ${wanLbl}</span>
          <span class="topo-wan-line"></span>
          <span class="topo-wan-meta">${hasLinks ? "Verified physical & Wi-Fi links" : "Auto-detected LAN"}</span>
        </div>
        ${treeHtml.length ? html`<div class="topo-tree">${treeHtml}</div>` : ""}
        ${unlinked.length ? html`<div class="topo-unlinked">
          <div class="topo-unlinked-head">${treeHtml.length ? "Other devices on LAN (not linked to a parent yet)" : "Devices on LAN"}</div>
          <div class="topo-unlinked-grid">${unlinked.map((d) => {
            const st = lookStatus(d);
            return html`<button type="button" class="topo-node-card loose ${isDown(d) ? "alert" : ""}" data-action="open-device" data-id="${d.id}">
              ${hw(d.hw_icon, st, 30)}
              <span class="topo-node-body">
                <span class="topo-node-top"><span class="dot ${dotClass(st)}"></span><span class="topo-node-name" title="${d.name}">${d.name}</span></span>
                <span class="topo-node-meta"><span class="mono">${d.ip_address || "No IP"}</span> · ${labelOf("connection_types", d.connection_type)}</span>
              </span>
              ${topoMs(d)}
            </button>`;
          })}</div>
        </div>` : ""}
      </div>` : html`<div class="topo-empty">No devices with a network address in ${home.name} yet.${readOnly() ? "" : " Use Add device, or approve one from Needs Review."}</div>`}
      ${onMap.length && !hasLinks && !readOnly() ? html`<div class="topo-foot">Tip: open any device and set "Connected to" to draw its exact cable or Wi-Fi uplink.</div>` : ""}`;
  }

  /** Prominent Live Network Map on Home: defaults to the full visual link tree so every
   * connection (WAN -> ONT -> Router/Mesh -> Switch -> Cameras/Servers) is clear at a glance. */
  function topologyStrip() {
    const homes = D().households.filter((h) => inScope(h.id));
    const compact = ui.open.has("compact-map");
    return html`<section class="card topo-card" aria-label="Live Network Map">
      <div class="group-head">
        <div><h3>Live Network Map &amp; Topology</h3><span class="head-meta">Solid links = verified uplinks · dashed = unlinked LAN · click any device to inspect</span></div>
        ${homes.length ? html`<button type="button" class="btn-subtle" data-action="toggle-open" data-key="compact-map" aria-expanded="${compact ? "false" : "true"}">${compact ? "Visual link map" : "Compact list"}</button>` : ""}
      </div>
      ${!homes.length ? html`<div class="topo-empty">Add a home to see its hardware map.</div>`
        : compact ? html`<div class="topo-homes">${homes.map(topoHome)}</div>`
          : html`<div class="topo-tree-homes">${homes.map((h) => html`<div class="topo-full">${renderTopologyTree(h)}</div>`)}</div>`}
    </section>`;
  }

  // ------------------------------------------------------------------ fleet

  /** Which status pill a device belongs to. Without an answer from a check of its own, its presence
   * decides, so one that is gone is under Offline. One set to Manual is not watched: unknown. */
  function filterStatus(d) {
    const st = d.effective_status;
    if (isUp(st)) return "online";
    if (st !== "unknown" || d.role_mode === "manual") return st;
    const look = lookStatus(d);
    return look === "offline" || d.presence_state === "offline" ? "offline" : look;
  }

  /** The devices in the chosen home that fit a category, a status and the search box. */
  function filteredDevices({ cat = ui.cat, status = ui.status } = {}) {
    const [, , categories] = CATEGORY_GROUPS.find(([key]) => key === cat) || [];
    const query = ui.search.trim().toLowerCase();
    return scopedDevices().filter((d) => {
      if (categories && !categories.includes(d.category)) return false;
      if (status !== "all" && filterStatus(d) !== status) return false;
      if (!query) return true;
      const macs = (d.identities || []).map((i) => i.mac_address);
      const hay = [d.name, d.vendor, d.model, d.ip_address, d.mac_address, ...macs, d.household_name, d.notes].filter(Boolean).join(" ").toLowerCase();
      return hay.includes(query);
    });
  }

  const makeAndModel = (d) => [d.vendor, d.model].filter(Boolean).join(" ") || labelOf("categories", d.category);

  /** On the Devices tab only: a better name is waiting in this device's panel. */
  const suggestionChip = (d) => (d.enrichment_proposal ? html`<span class="sig accent" title="Better match found: ${d.enrichment_proposal.name}. Open the device to apply it or turn it down.">Suggestion</span>` : "");

  function deviceCard(d, showHome, suggest) {
    const facts = [d.ip_address && html`<span class="mono">${d.ip_address}</span>`, makeAndModel(d), showHome && d.household_name].filter(Boolean);
    return html`<button type="button" class="device-card ${d.role_mode === "always_on" && d.effective_status === "offline" ? "offline-card" : ""}" data-action="open-device" data-id="${d.id}">
      <span class="hw-stage">${hw(d.hw_icon, lookStatus(d), 40)}</span>
      <span class="dc-main">
        <span class="dc-line"><span class="dc-name" title="${d.name}">${d.name}</span>${statusChip(d)}</span>
        <span class="dc-sub">${facts.map((fact, i) => html`${i ? " · " : ""}${fact}`)}</span>
        <span class="dc-line"><span class="dc-health">${d.role_mode === "manual" ? html`<span class="uptime-empty">Not checked</span>` : uptimeStrip(d)}<span class="dc-latency">${healthNote(d)}</span></span>${suggest ? suggestionChip(d) : ""}${adviceChip(d)}</span>
      </span>
    </button>`;
  }

  // How it is known to be there, in the words of the panel and the table.
  const SEEN_BY = { ping: "Ping", tcp: "TCP check", http: "Web page check", arp: "Seen on the network", dns: "DNS lookups" };
  const detectedBy = (d) => (d.role_mode === "manual" ? "Tracked by hand" : SEEN_BY[d.presence_source] || "");
  const wasChecked = (d) => d.role_mode !== "manual" && (d.bars || []).some((b) => b !== null);

  /** The line under the status: how fast it answered and when it was last there. A chip that names
   * the time already is followed by why it matters: whether the device should always answer. */
  function presenceDetail(d) {
    if (d.role_mode === "manual") return "Not watched";
    if (d.effective_status === "offline") return labelOf("roles", d.role_mode);
    return [readOnly() ? "" : healthNote(d), d.last_seen_at ? `seen ${ago(d.last_seen_at)}` : "never seen"].filter(Boolean).join(" · ");
  }

  /** Four columns: what it is, where it is, whether it is there, and its last day. How often it
   * looked up names is for the owner; a viewer reads how fast it answers instead. */
  function deviceTable(devices, suggest) {
    const asked = new Map();
    if (!readOnly()) D().traffic.clients.filter((c) => c.device_id).forEach((c) => asked.set(c.device_id, (asked.get(c.device_id) || 0) + c.queries_24h));
    const lastDay = (d) => {
      const up = d.role_mode === "manual" ? "Not checked" : d.uptime_24h !== null ? `${d.uptime_24h}% up` : d.check_type === "none" ? (d.role_mode === "passive" ? "Passive" : "No check set") : "No checks yet";
      const names = asked.has(d.id) ? `${number(asked.get(d.id))} lookups` : "";
      const beside = names ? (d.uptime_24h !== null ? up : "") : readOnly() ? healthNote(d) : "";
      return html`<div class="cell-num tnum">${names || up}</div>${wasChecked(d) || beside ? html`<div class="cell-end">${wasChecked(d) ? uptimeStrip(d) : ""}${beside ? html`<span class="tnum">${beside}</span>` : ""}</div>` : ""}`;
    };
    return html`<div class="tbl-wrap"><table class="hp-tbl fleet-tbl">
      <thead><tr><th>Device</th><th>Home · IP</th><th>Live Presence</th><th class="tbl-right">${readOnly() ? "24h Uptime" : "24h DNS · Uptime"}</th></tr></thead>
      <tbody>${devices.map((d) => html`<tr data-action="open-device" data-id="${d.id}">
        <td><div class="cell-hw">${hw(d.hw_icon, lookStatus(d), 34)}<div class="cell-text"><button type="button" class="cell-name cell-link" data-action="open-device" data-id="${d.id}">${d.name}</button><div class="cell-sub">${[makeAndModel(d), detectedBy(d)].filter(Boolean).join(" · ")}</div></div></div></td>
        <td><div class="cell-home">${d.household_name}</div><div class="cell-sub mono">${d.ip_address || "No IP"}</div></td>
        <td><div class="chip-row">${statusChip(d)}${suggest ? suggestionChip(d) : ""}${adviceChip(d)}</div><div class="cell-sub">${presenceDetail(d)}</div></td>
        <td class="tbl-right">${lastDay(d)}</td>
      </tr>`)}</tbody></table></div>`;
  }

  /** Cards or a table. ``byHome`` puts the cards of several homes under one heading each;
   * ``suggest`` marks the devices with a suggested name. */
  function renderCollection(devices, { byHome = false, suggest = false } = {}) {
    if (!devices.length) {
      return html`<div class="card empty-state">${D().devices.length ? "No devices match these filters." : readOnly() ? "No devices yet." : "No devices yet. Press Add device to track your first one."}</div>`;
    }
    if (ui.view === "table") {
      return deviceTable(devices, suggest);
    }
    const several = ui.home === "all" && D().households.length > 1;
    if (!byHome || !several) return html`<div class="device-grid">${devices.map((d) => deviceCard(d, several, suggest))}</div>`;
    return D().households.map((home) => {
      const own = devices.filter((d) => d.household_id === home.id);
      return own.length ? html`<section class="home-section">
        <div class="home-head"><h3>${home.name}</h3><span class="head-meta">${plural(own.length, "device", "devices")}</span>${probeChip(home)}</div>
        <div class="device-grid">${own.map((d) => deviceCard(d, false, suggest))}</div></section>` : "";
    });
  }

  function viewToggle() {
    const choice = (view, glyph, label) => html`<button type="button" class="${ui.view === view ? "active" : ""}" aria-pressed="${ui.view === view ? "true" : "false"}" data-action="view" data-view="${view}">${icon(glyph)}<span>${label}</span></button>`;
    return html`<div class="view-seg" role="group" aria-label="Table or cards">${choice("table", "list", "Table")}${choice("cards", "grid", "Cards")}</div>`;
  }

  // ------------------------------------------------------------------ overview

  /** The line under a checklist item: when it was last confirmed, and whether that is too old. */
  function checkNote(c) {
    if (!c.verified_at) return "";
    const what = c.verified_by === "backup" ? "Backup uploaded" : "Verified";
    if (!c.expired) return ` ${what} ${ago(c.verified_at)}.`;
    return ` Last ${what.toLowerCase()} ${ago(c.verified_at)}; that is over the 30-day limit, so save a fresh backup to the vault.`;
  }

  // Plain-English names for a list: "A", "A and B", "A, B and 2 more".
  function nameList(names, limit = 2) {
    const shown = names.slice(0, limit);
    const more = names.length - shown.length;
    if (more > 0) return `${shown.join(", ")} and ${more} more`;
    return shown.length > 1 ? `${shown.slice(0, -1).join(", ")} and ${shown[shown.length - 1]}` : shown[0] || "";
  }

  /** What AdGuard Home last said about the chosen homes (the owner's page only). A home is ``on``
   * only while it keeps reporting that it filters; ``quiet`` ones reported once and then stopped. */
  function adguard() {
    const homes = D().traffic.households.filter((h) => inScope(h.id));
    const off = homes.filter((h) => h.hourly && !h.protection_enabled);
    return {
      homes, off, on: homes.filter((h) => h.connected && h.protection_enabled),
      quiet: homes.filter((h) => h.reported_at && !h.connected && !off.includes(h)),
    };
  }

  /** How the always-on devices are doing. One that nobody has checked yet is said to be unchecked:
   * "all" and "both" are only for when every one of them has answered. */
  function coreText({ core_total: total, core_known: known, core_online: online }) {
    if (!known) return "No always-on device has been checked yet";
    if (known < total) {
      const answering = online < known ? `${online} answering` : known === 1 ? "and it is answering" : known === 2 ? "both answering" : "all answering";
      return `${known} of ${total} always-on devices checked, ${answering}`;
    }
    if (online < known) return `${online} of ${known} always-on devices are answering`;
    return known === 1 ? "The always-on device is answering" : known === 2 ? "Both always-on devices are answering" : `All ${known} always-on devices are answering`;
  }

  /** The headline of the Overview, naming what matters most, one plain sentence of context, and
   * the one thing most worth doing next. ``rows`` is the inbox under it: while anything there is
   * red, the headline is about that. */
  function pulseBrief(s, homes, rows = inboxRows()) {
    const goTo = (label, tab) => ({ label, attrs: { action: "tab", tab } });
    const inspect = (d) => ({ label: `Inspect ${d.name}`, attrs: { action: "open-device", id: d.id } });
    if (!homes.length) {
      return readOnly()
        ? { headline: "No homes yet", text: "Homes appear here once the owner adds them.", action: null }
        : { headline: "Add your first home", text: "Add it under DNS & Updates, then run its site probe to watch its devices.", action: goTo("Add a home", "households") };
    }
    const devices = scopedDevices();
    const silent = homes.filter((h) => h.probe_state === "unreachable");
    const never = homes.filter((h) => h.probe_state === "never");
    // One outage is named once: a dead switch, not also every camera behind it.
    const outages = D().attention.filter((a) => a.kind === "device_offline" && inScope(a.household_id));
    const down = outages.map((a) => deviceById(a.device_id)).filter(Boolean);
    const behind = outages.reduce((n, a) => n + a.suppressed_count, 0);
    const alerts = devices.filter((d) => d.security_level === "err");
    const pending = D().discovered.filter((x) => isWaiting(x) && inScope(x.household_id));
    const answering = coreText(s);
    const names = (list) => nameList(list.map((d) => d.name));

    if (silent.length) {
      const also = down.length ? `; ${names(down)} ${down.length === 1 ? "is" : "are"} also offline` : "";
      return silent.length === 1
        ? { headline: `${silent[0].name} is not reporting`, text: `Its site probe went quiet ${ago(silent[0].last_seen_at)}, so device states there are unknown${also}.`, action: goTo("Check the probe", "households") }
        : { headline: `${silent.length} homes are not reporting`, text: `Their site probes went quiet, so device states there are unknown${also}.`, action: goTo("Check the probes", "households") };
    }
    if (down.length) {
      const [first] = down;
      const seen = first.last_seen_at ? `It last answered ${ago(first.last_seen_at)}` : "It has not answered yet";
      return down.length === 1
        ? { headline: `${first.name} is offline`, text: `${seen}${behind ? `, and ${plural(behind, "device behind it is", "devices behind it are")} unreachable too` : s.core_online ? `, while ${plural(s.core_online, "other always-on device answers", "other always-on devices answer")}` : ""}.`, action: inspect(first) }
        : { headline: `${down.length + behind} always-on devices are offline`, text: `${names(down)} stopped answering${behind ? `, with ${behind} more behind them` : ""}.`, action: inspect(first) };
    }
    if (alerts.length) return { headline: `${alerts[0].name} has a security alert`, text: `${answering}, but this one carries a note to read.`, action: inspect(alerts[0]) };
    const urgent = rows.filter((row) => row.tone === "err");
    if (urgent.length) {
      const [first] = urgent, more = urgent.length - 1;
      const action = first.topic === "flagged" ? goTo("See the flagged device", "security")
        : first.case ? { label: "Open case", attrs: { action: "case-show", id: first.case.id } } : first.device ? inspect(first.device) : null;
      return { headline: first.title, text: `${answering}, but this needs a look first${more ? `, and the inbox has ${plural(more, "more urgent thing", "more urgent things")}` : ""}.`, action };
    }
    const open = devices.filter((d) => d.telnet_open);
    const advised = devices.filter((d) => d.security_level === "warn");
    if (never.length === homes.length) return { headline: "Waiting for the first report", text: "No site probe has reported yet, so device health is unknown.", action: readOnly() ? null : goTo("Set up the probe", "households") };
    // Calm, and only as sure as what was really checked. "Protected" is for the owner alone, whose page
    // knows about AdGuard Home: it has to be filtering in every home shown, next to a good Shield Score.
    const dns = readOnly() ? null : adguard();
    const hardened = !s.hardening_total || s.hardening_verified >= s.hardening_total;
    const guarded = dns !== null && s.shield.tone === "ok" && hardened && dns.on.length === homes.length;
    const calm = !s.core_known ? "Nothing urgent right now" : never.length || s.core_known < s.core_total ? "Everything checked so far is online"
      : `Everything essential is online${guarded ? " and protected" : ""}`;
    const unwatched = never.length ? `${names(never)} ${never.length === 1 ? "has" : "have"} no site probe yet` : "";
    if (dns && (dns.off.length || dns.quiet.length)) {
      const off = dns.off.length > 0;
      const gap = off ? `AdGuard Home is not blocking known bad sites in ${names(dns.off)}` : `AdGuard Home in ${names(dns.quiet)} stopped reporting, so whether it still filters is unknown`;
      return {
        headline: `${calm}, but ${off ? "AdGuard protection is off" : "AdGuard has gone quiet"}`,
        text: `${answering}, but ${gap}${unwatched ? `, and ${unwatched}` : ""}.`, action: goTo("Open AdGuard DNS", "traffic"), tone: off ? "warn" : "muted",
      };
    }
    const routineNotes = [
      open.length ? (open.length === 1 ? `Telnet is open on ${open[0].name}` : `Telnet is open on ${open.length} devices`) : "",
      advised.length ? plural(advised.length, "security advisory", "security advisories") : "",
      pending.length ? plural(pending.length, "new device to review", "new devices to review") : "",
      s.firmware_eol ? plural(s.firmware_eol, "device past vendor support", "devices past vendor support") : "",
      s.firmware_updates ? plural(s.firmware_updates, "firmware update", "firmware updates") : "",
      s.renewals_due ? plural(s.renewals_due, "renewal due", "renewals due") : "",
    ].filter(Boolean);
    return {
      headline: calm,
      text: `${answering}${unwatched ? `, but ${unwatched}`
        : routineNotes.length ? ` · ${routineNotes.join(" · ")} in Routine advisories`
          : rows.length ? `, with ${plural(rows.length, "small job", "small jobs")} in the inbox for when you have time`
            : s.shield.tone === "ok" && hardened ? ", and nothing needs you right now" : ", and the Shield Score shows what would make your homes safer"}.`,
      action: null,
    };
  }

  function briefAction(action) {
    if (!action) return "";
    const data = Object.entries(action.attrs).map(([key, value]) => html` data-${key}="${value}"`);
    return html`<button type="button" class="btn-primary brief-action"${data}>${action.label}</button>`;
  }

  const EXPLAIN = {
    shield: "Shield Score: starts at 100 and loses points for things you can fix: offline always-on gear, security notes, open Telnet, firmware updates, unknown devices waiting for review, unverified safety checks and old config backups.",
    randomised: "Randomised MAC: phones, tablets and some laptops make up a private Wi-Fi address for each network, so the maker cannot be looked up. Usually a family member's or a guest's device.",
  };

  const byPoints = (shield) => shield.deductions.slice().sort((a, b) => b.points - a.points);

  /** One number: what it is about, and a line of context. */
  const kpiFace = ({ label, value, of = "", sub, tone = "" }) => html`<span class="kpi-label">${label}</span><span class="kpi-num"><strong class="tnum kpi-val ${tone}">${value}</strong>${of ? html`<span class="kpi-of">${of}</span>` : ""}</span><span class="kpi-sub">${sub}</span>`;

  /** Is AdGuard Home filtering? Only what it reported itself, and "quiet" once that is old. */
  function adguardPill() {
    if (readOnly()) return "";
    const { homes, on, off, quiet } = adguard();
    const [tone, text] = off.length ? ["warn", "AdGuard protection off"] : quiet.length ? ["muted", "AdGuard gone quiet"]
      : !on.length ? ["muted", "AdGuard not connected"] : ["ok", homes.length > 1 ? `AdGuard on in ${on.length} of ${homes.length} homes` : "AdGuard protection on"];
    return html`<button type="button" class="hero-pill ${tone}" data-action="tab" data-tab="traffic" title="AdGuard Home refuses to look up known bad sites. Open AdGuard DNS for details."><span class="dot ${tone}"></span>${text}</button>`;
  }

  /** The Shield Score as a pill. Opened, it says why: largest deduction first, what is wrong now
   * apart from what is still to set up. */
  function shieldPill(shield) {
    const pill = html`${icon("shield")}<span>Shield ${shield.score === null ? "–" : `${shield.score}/100`} · ${shield.grade}</span>`;
    if (shield.score === null || !shield.deductions.length) return html`<span class="hero-pill ${shield.tone}" title="${EXPLAIN.shield}">${pill}</span>`;
    const part = (title, group) => {
      const rows = byPoints(shield).filter((x) => x.group === group);
      return rows.length ? html`<div class="bd-head">${title}</div>${rows.map((x) => html`<div class="bd-row"><span>${x.label}</span><span class="bd-points">−${x.points}</span></div>`)}` : "";
    };
    return html`<details class="breakdown" ${keepOpen("breakdown")}><summary class="hero-pill ${shield.tone}" title="${EXPLAIN.shield}">${pill}${icon("chevron")}</summary>
      <div class="bd-card"><div class="bd-title">Score breakdown</div>${part("Active risks", "risk")}${part("Setup & hygiene", "setup")}</div></details>`;
  }

  // ------------------------------------------------------------------ the Guardian (owner only)

  const SEVERITY = { high: ["err", "High"], medium: ["warn", "Medium"], low: ["accent", "Low"], info: ["muted", "Info"] };

  /** Who wrote it: "Mac Studio · 4.2 s", "Qwen3.5 9B fallback · 910 ms" or "Built-in rules". */
  function writtenBy(x) {
    if (x.latency_ms === null) return x.model_label;
    const took = x.latency_ms < 1000 ? `${x.latency_ms} ms` : `${(x.latency_ms / 1000).toFixed(1)} s`;
    return `${x.fell_back ? `${x.model_label} fallback` : x.server_name} · ${took}`;
  }
  const writtenTitle = (x) => (x.latency_ms === null ? "Worked out on this Mac, without an AI model"
    : `${x.model_label} on ${x.server_name}${x.fell_back ? ", because the Guardian's own server did not answer" : ""}`);

  // What a line of the brief is about, by its words, and the inbox rows that say the same.
  const BRIEF_TOPICS = [
    [/not reporting/i, "site"], [/telnet/i, "telnet"], [/security (alert|advisory)/i, "security"], [/\boffline\b/i, "offline"],
    [/firmware checks?\b.*\bdue/i, "fwdue"], [/vendor support|firmware update/i, "fw"], [/known bad site/i, "dns"], [/flagged device/i, "flagged"],
    [/runs? out|renewals? (is|are) due/i, "renewal"], [/new devices? to review/i, "gate"],
  ];
  /** The rows a line of the brief repeats: the one it names, or all of a kind when it counts them.
   * None when nothing in the inbox says the same, so no line is ever lost. */
  function sameAs(item, rows) {
    const [, topic] = BRIEF_TOPICS.find(([says]) => says.test(item.title)) || [];
    const found = rows.filter((row) => row.topic === topic && (!item.household || item.household === row.place));
    const named = found.filter((row) => row.name && item.title.includes(row.name));
    if (named.length) return named;
    // The gate and the firmware checks are one row each, whatever they hold.
    return /^\d+ |\bon \d+ devices\b/.test(item.title) || topic === "gate" || topic === "fwdue" ? found : [];
  }

  /** The Guardian Brief as one line of the inbox: who wrote it and when. It opens up only for what
   * the rows below do not say already. */
  function guardianNote(rows) {
    const { home, brief, writing } = ui.guardian;
    const b = home === ui.home ? brief : null;
    const several = ui.home === "all" && D().households.length > 1;
    const extra = b ? b.items.map((item, index) => ({ item, index })).filter(({ item }) => !sameAs(item, rows).length) : [];
    // The built-in rules open with the most urgent finding and a count; the first row says that.
    const lead = b ? b.headline.replace(/, and \d+ more things? to look at$/, "") : "";
    const told = b && b.items.some((item) => item.title === lead && sameAs(item, rows).length);
    return html`<div id="guardianCard" class="guardian" role="group" aria-label="Guardian Brief">
      <div class="guardian-bar"><h4>Guardian Brief</h4>
        ${b ? html`<span class="sig muted" title="${writtenTitle(b)}">${writtenBy(b)}</span><span class="head-meta" title="${istTime(b.generated_at)}">${ago(b.generated_at)}</span>` : html`<span class="head-meta">${ui.guardian.writing === ui.home ? "Reading your homes…" : "On demand"}</span>`}
        <div class="gr-actions"><button type="button" class="btn-subtle bare" data-action="brief-refresh" title="Write a new brief"${writing === null ? "" : raw(' aria-disabled="true"')}>${writing === ui.home ? "Writing…" : "Refresh"}</button><button type="button" class="btn-subtle bare" data-action="ask-open" title="Ask Home Pulse about your homes">Ask</button></div></div>
      ${extra.length ? html`${told ? "" : html`<p class="guardian-headline">${b.headline}</p>`}<details class="fold guardian-fold" ${keepOpen("guardian")}><summary>${plural(extra.length, "note", "notes")} ${icon("chevron")}</summary>
        <ul class="guardian-list">${extra.map(({ item, index }) => {
          const [tone, word] = SEVERITY[item.severity] || SEVERITY.info;
          return html`<li><span class="sig ${tone}">${word}</span><span class="guardian-words"><span class="guardian-title">${item.title}</span><span class="guardian-detail">${item.detail}${several && item.household ? html` <span class="soft">${item.household}</span>` : ""}</span></span>${D().households.length ? html`<button type="button" class="btn-subtle" data-action="case-brief" data-index="${index}">${caseFor(briefFinding(item)) ? "Open case" : "Fix / Reply"}</button>` : ""}</li>`;
        })}</ul></details>` : ""}
    </div>`;
  }

  /** Only the inbox is redrawn, so nothing else on the page moves when a brief arrives. */
  function showBrief(changes) {
    Object.assign(ui.guardian, changes);
    const box = $("#inbox");
    if (!box || ui.tab !== "overview") return;
    const focused = controlLike(document.activeElement);
    setHTML(box, inboxBody(inboxRows()));
    const again = focused();
    if (again) again.focus({ preventScroll: true });
  }

  const ASK_STARTERS = ["What's risky right now?", "Which devices need firmware checks?", "How do I close Telnet 23?", "Summarize unknown devices"];

  /** A model's answer: paragraphs, and "- " lines as a list. Every word goes through html`...`,
   * so markup in it is shown, never run. */
  function answerText(text) {
    const parts = [];
    let bullets = null;
    String(text).split("\n").map((line) => line.trim()).forEach((line) => {
      const bullet = /^[-*•]\s+(.*)$/.exec(line);
      if (bullet) {
        if (!bullets) parts.push(bullets = []);
        bullets.push(bullet[1]);
      } else {
        bullets = null;
        if (line) parts.push(line);
      }
    });
    return parts.map((part) => (Array.isArray(part) ? html`<ul>${part.map((line) => html`<li>${line}</li>`)}</ul>` : html`<p>${part}</p>`));
  }

  function askTurn(turn) {
    if (turn.role === "user") return html`<div class="ask-turn mine" data-role="ask-mine"><p>${turn.content}</p></div>`;
    if (turn.role === "error") return html`<div class="form-error">${turn.content}</div>`;
    return html`<div class="ask-turn">${answerText(turn.content)}
      <div class="ask-by">${turn.by.disclaimer ? html`<span>${turn.by.disclaimer}</span>` : ""}<span class="sig muted" title="${writtenTitle(turn.by)}">${writtenBy(turn.by)}</span></div></div>`;
  }

  function askView(chat) {
    const about = ui.home === "all" ? "all your homes" : house(Number(ui.home)).name;
    return html`${modalHead("Ask Home Pulse", `About ${about}. It only reads and advises; it changes nothing.`)}
      <div class="ask-log" role="log" data-role="ask-log">
        ${chat.turns.length ? chat.turns.map(askTurn) : html`<div class="pill-group">${ASK_STARTERS.map((text) => html`<button type="button" class="fpill" data-action="ask-starter">${text}</button>`)}</div>`}
        ${chat.asking ? html`<div class="ask-turn ask-wait">${icon("pulse")}Looking at your homes…</div>` : ""}
      </div>
      <form class="ask-form" data-form="ask" autocomplete="off">
        <div class="field"><input name="question" required maxlength="500" value="${chat.draft || ""}" aria-label="Your question" placeholder="Ask about your homes"></div>
        <button type="submit" class="btn-primary"${chat.asking ? raw(" disabled") : ""}>Send</button>
        <button type="button" class="btn-subtle lg" data-action="ask-clear">Clear</button>
      </form>
      <div class="hint">An AI model can be wrong, so check before you act. Closing this forgets the talk.</div>`;
  }

  /** Draw the talk again, keeping what is being typed, with the last question in view. */
  function showAsk(chat, draft) {
    if (ui.modal !== chat) return; // closed or cleared meanwhile
    chat.draft = draft === undefined ? $("#modalBody [name=question]").value : draft;
    renderModal();
    const mine = document.querySelectorAll("[data-role=ask-mine]");
    if (mine.length) $("[data-role=ask-log]").scrollTop = mine[mine.length - 1].offsetTop;
    focusModal();
  }

  /** The last answered questions, for a follow-up. The server takes six turns of 1200 characters. */
  function askHistory(turns) {
    const short = (text) => [...text].slice(0, 1200).join("");
    return turns.flatMap((turn, i) => (turn.role === "assistant" ? [turns[i - 1], turn] : []))
      .slice(-6).map(({ role, content }) => ({ role, content: short(content) }));
  }

  async function sendQuestion(question) {
    const chat = ui.modal;
    if (!chat || chat.kind !== "ask" || chat.asking || !question.trim()) return;
    const body = { question: question.trim(), household_id: ui.home === "all" ? null : Number(ui.home), history: askHistory(chat.turns) };
    chat.turns.push({ role: "user", content: body.question });
    chat.asking = true;
    showAsk(chat, "");
    try {
      const by = await api("POST", "/api/ui/guardian/ask", body);
      chat.turns.push({ role: "assistant", content: by.answer, by });
    } catch (error) {
      chat.turns.push({ role: "error", content: error.message });
    }
    chat.asking = false;
    showAsk(chat);
  }

  // ------------------------------------------------------------------ action cases (owner only)

  const isClosed = (c) => c.status === "resolved" || c.status === "accepted";
  const caseChips = (c) => html`${chip(...SEVERITY[c.severity])}${chip("muted", labelOf("case_statuses", c.status))}`;
  const cut = (text, max) => [...(text || "")].slice(0, max).join("");

  /** A finding on one device, as the case it opens. ``issue_key`` names the finding, so asking
   * twice opens the same case; ``kind`` picks the built-in steps. */
  function deviceFinding(d, what) {
    const alert = d.security_level === "err", fw = d.firmware || {};
    const eol = what === "fw" && d.firmware_state === "vendor_eol";
    const [kind, severity, title, summary] = {
      telnet: ["telnet_open", "medium", "Telnet is open on", TELNET_RISK],
      security: ["security_advisory", alert ? "high" : "medium", alert ? "Security alert on" : "Security advisory on", d.security_note],
      fw: eol ? ["firmware_eol", "medium", "No more security updates for", "The vendor no longer supports this release."]
        : ["firmware_update", "medium", "Firmware update for", [fw.current_version, fw.latest_version].filter(Boolean).join(" → ")],
      device: [null, "low", "Finding on", ""],
    }[what];
    const key = eol ? `eol:${d.id}` : what === "fw" && fw.latest_version ? cut(`fw:${d.id}:${fw.latest_version}`, 160) : `${what}:${d.id}`;
    return {
      household_id: d.household_id, device_id: d.id, issue_key: key, kind, severity,
      source: what === "telnet" ? "probe" : "owner", title: cut(`${title} ${d.name}`, 140), summary: cut(summary, 600),
    };
  }

  /** What is wrong with a device, the most serious first. */
  const findingsOf = (d) => [
    d.security_level === "err" && "security", d.telnet_open && "telnet", d.security_level === "warn" && "security",
    ["vendor_eol", "update_available"].includes(d.firmware_state) && "fw",
  ].filter(Boolean);

  /** A line of the Guardian Brief as a case. The brief is words only, so the device is the one
   * its title names; when that device really has the finding, it is the same case as from the
   * device itself. */
  function briefFinding(item) {
    const plain = (text) => ` ${text.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, " ").trim()} `;
    const says = (pattern) => pattern.test(item.title);
    const dns = says(/known bad site|malware|phishing/i) ? "malware_blocked" : says(/cloud relay/i) ? "p2p_cloud" : says(/clues? to what/i) ? "mystery_iot_clue" : null;
    const home = D().households.find((h) => h.name === item.household) || (ui.home === "all" ? null : house(Number(ui.home)));
    const [first, second] = D().devices
      .filter((d) => (!home || d.household_id === home.id) && plain(item.title).includes(plain(d.name)))
      .sort((a, b) => b.name.length - a.name.length);
    const d = first && (!second || first.name.length > second.name.length) ? first : null; // "Router 2" is not "Router"
    const asked = D().traffic.clients.filter((c) => c.anomaly_kind === dns && (d ? c.device_id === d.id : !home || c.household_id === home.id));
    if (dns && asked.length === 1) return dnsFinding(asked[0]);
    if (d) {
      const what = says(/telnet/i) ? "telnet" : says(/firmware|vendor support/i) ? "fw" : says(/security/i) ? "security" : null;
      if (findingsOf(d).includes(what)) return deviceFinding(d, what);
    }
    const kind = dns ? "dns_anomaly" : says(/telnet/i) ? "telnet_open" : says(/vendor support|end of (life|support)/i) ? "firmware_eol"
      : says(/firmware/i) ? "firmware_update" : says(/security (alert|advisory)/i) ? "security_advisory"
        : says(/new devices?\b|to review|unknown device/i) ? "discovered_pending" : null;
    const homeId = d ? d.household_id : (home || D().households[0]).id;
    // "3 new devices" today and "4 new devices" tomorrow are one thing to work on
    const slug = plain(d ? item.title : item.title.replace(/\b\d+\b/g, " ")).trim().replaceAll(" ", "-");
    return {
      household_id: homeId, device_id: d ? d.id : null, issue_key: cut(`brief:${homeId}-${slug}`, 160), kind,
      severity: item.severity, source: "guardian", title: cut(item.title, 140), summary: cut(item.detail, 600),
    };
  }

  const caseFor = ({ issue_key: key }) => D().action_cases.find((c) => c.issue_key === key);

  /** The trouble an ``issue_key`` names, without which device has it: "telnet", "fw" (whatever the
   * version), "dns:malware_blocked". A key made of the Guardian's words names no trouble. */
  function troubleOf(key) {
    const parts = (key || "").split(":");
    return parts[0] === "brief" ? "" : parts[0] === "dns" ? `dns:${parts[parts.length - 1]}` : parts[0];
  }
  /** A case about the same trouble on the same device, opened under an older key. */
  const sameTrouble = (c, finding) => troubleOf(finding.issue_key) !== "" && troubleOf(c.issue_key) === troubleOf(finding.issue_key)
    && (finding.device_id ? c.device_id === finding.device_id : Boolean(finding.discovered_id) && c.discovered_id === finding.discovered_id);

  /** A flagged device that is not tracked has no name of its own to go by ("Unidentified network
   * device" can be two of them), so its case is about its row at the gate. */
  const flaggedFinding = (x, summary) => ({
    household_id: x.household_id, device_id: null, discovered_id: x.id, issue_key: `flagged:${x.id}`, kind: null, severity: "high",
    source: "owner", title: cut(`Flagged device: ${gateName(x, "Unnamed device")}`, 140), summary: cut(summary, 600),
  });

  /** "Fix / Reply" next to a finding on a device; "Open case" once it has one. */
  function fixButton(d, what) {
    if (readOnly() || !d || !what) return "";
    return html`<button type="button" class="btn-subtle" data-action="case-open" data-id="${d.id}" data-finding="${what}">${caseFor(deviceFinding(d, what)) ? "Open case" : "Fix / Reply"}</button>`;
  }

  function caseFacts(c, { device }) {
    const done = c.playbook.filter((step) => step.done).length;
    return [
      device && D().households.length > 1 ? c.household_name : "", device ? c.device_name : "",
      c.playbook.length ? `${done} of ${plural(c.playbook.length, "step", "steps")} done` : "",
      c.attachment_count ? plural(c.attachment_count, "file", "files") : "", `updated ${ago(c.updated_at)}`,
    ].filter(Boolean).join(" · ");
  }

  function caseRow(c, { device = true } = {}) {
    return html`<button type="button" class="group-row case-row" data-action="case-show" data-id="${c.id}">
      <span class="gr-main"><span class="gr-title">${c.title}</span><span class="gr-sub">${caseFacts(c, { device })}</span></span><span class="chip-row">${caseChips(c)}</span></button>`;
  }

  // ---- the Action Inbox: everything that needs someone, each thing once

  const TONE_RANK = { err: 0, warn: 1 };
  const TONE_SEVERITY = { err: "high", warn: "medium" };

  /** What needs someone in the chosen homes, worst first. The alerts, the gate and the open cases
   * come from different places; a case is shown on the row it is about, never next to it.
   * ``topic`` and ``name`` say what a row is about, ``words`` is how the Guardian's own rules put
   * it, so a case opened from the brief and one opened from the row are the same case. */
  function inboxRows() {
    const rows = [], checks = [];
    const add = (a, row) => {
      const d = row.device || null;
      rows.push({ tone: a.tone || "warn", place: a.household_name, home_id: a.household_id, name: d ? d.name : "", words: row.title, ...row, key: `${row.topic}:${row.id}` });
    };
    const inspect = (d) => (d ? html`<button type="button" class="btn-subtle" data-action="open-device" data-id="${d.id}">Inspect</button>` : "");
    const goTo = (label, tab) => html`<button type="button" class="btn-subtle" data-action="tab" data-tab="${tab}">${label}</button>`;

    D().attention.filter((a) => inScope(a.household_id)).forEach((a) => {
      const d = a.device_id ? deviceById(a.device_id) : null;
      if (a.kind === "site_outage") {
        add(a, { topic: "site", id: a.household_id, glyph: "down", name: a.household_name, title: `${a.household_name} is not reporting`, sub: a.detail, actions: goTo("Probes", "households") });
      } else if (a.kind === "device_offline") {
        add(a, { topic: "offline", id: a.device_id, device: d, glyph: "down", title: a.title, sub: a.detail, actions: inspect(d) });
      } else if (a.kind === "telnet_open") {
        add(a, { topic: "telnet", id: a.device_id, device: d, what: "telnet", glyph: "key", title: a.title, sub: a.detail, actions: inspect(d) });
      } else if (a.kind.startsWith("lifecycle_")) {
        const overdue = a.kind === "lifecycle_overdue";
        add(a, {
          topic: "renewal", id: a.lifecycle_id, name: a.title, glyph: "calendar", title: a.title, words: `${a.title} ${overdue ? "has run out" : "runs out soon"}`, sub: a.detail,
          actions: readOnly() ? goTo("Open", "renewals") : html`${overdue ? html`<button type="button" class="btn-subtle" data-action="expire" data-id="${a.lifecycle_id}">Mark expired</button>` : ""}<button type="button" class="btn-subtle" data-action="renew" data-id="${a.lifecycle_id}">Renew</button>`,
        });
      } else if (a.kind === "firmware_check_due") {
        checks.push(a);
      } else if (a.kind.startsWith("firmware_") && d) {
        // Pressing Verify would not bring a vendor's support back, so only an update offers it.
        const ended = a.kind === "firmware_eol";
        const versions = [d.firmware.current_version, d.firmware.latest_version].filter(Boolean).join(" → ");
        add(a, {
          topic: "fw", id: d.id, device: d, what: "fw", glyph: "firmware",
          title: ended ? `${d.name} is past vendor support` : `Firmware update for ${d.name}`, sub: ended ? eolText(d.firmware) : versions || a.detail,
          actions: readOnly() || ended ? inspect(d) : html`<button type="button" class="btn-subtle" data-action="fw-verify" data-id="${d.id}">Verify</button>${inspect(d)}`,
        });
      }
    });
    scopedDevices().filter((d) => ["err", "warn"].includes(d.security_level)).forEach((d) => {
      add({ ...d, tone: d.security_level }, { topic: "security", id: d.id, device: d, what: "security", glyph: "shield", title: `${d.name} has a security ${d.security_level === "err" ? "alert" : "advisory"}`, sub: d.security_note || "Open it to see the note.", actions: inspect(d) });
    });
    if (!readOnly()) dnsClients().filter((c) => c.anomaly_kind === "malware_blocked").forEach((c) => {
      // Amber, not red: the lookup was refused, so what is left is to find out what asked.
      add({ ...c, tone: "warn" }, { topic: "dns", id: dnsKey(c), dns: c, name: c.display_name, glyph: "block", title: `Blocked known bad site on ${c.display_name}`, sub: c.anomaly_summary, actions: html`<button type="button" class="btn-subtle" data-action="dns-show" data-key="${dnsKey(c)}">See names</button>` });
    });
    D().discovered.filter((x) => x.state === "quarantined" && inScope(x.household_id) && serverNow() - Date.parse(x.last_seen_at) <= 24 * HOUR).forEach((x) => {
      const name = gateName(x, "Unnamed device");
      add({ ...x, tone: "err" }, { topic: "flagged", id: x.id, flagged: x, name, glyph: "flag", title: `A flagged device was here today: ${name}`, sub: [x.ip_address, "Home Pulse cannot block it. Block it in your router if you do not know it."].filter(Boolean).join(" · "), actions: goTo("See it", "security") });
    });
    // Every waiting device of a home is one row: the gate on the Security tab lists them.
    D().households.filter((h) => inScope(h.id)).forEach((h) => {
      const waiting = D().discovered.filter((x) => isWaiting(x) && x.household_id === h.id);
      if (!waiting.length) return;
      const { stacks, singles } = gateGroups(waiting);
      const names = [...singles.map((x) => gateName(x, "Unnamed device")), ...stacks.map(stackTitle)];
      const [only] = waiting.length === 1 ? names : [];
      add({ household_id: h.id, household_name: h.name, tone: "info" }, {
        topic: "gate", id: h.id, name: only || "", glyph: "look", title: only ? `New device to review: ${only}` : `${waiting.length} new devices to review`,
        sub: only ? [waiting[0].ip_address, readOnly() ? "waiting on the network" : "waiting in Needs Review"].filter(Boolean).join(" · ") : nameList(names, 3), actions: readOnly() ? goTo("View Safety", "security") : html`<button type="button" class="btn-subtle" data-action="review-devices">Review devices</button>`,
      });
    });
    if (checks.length) {
      const [first] = checks, d = deviceById(first.device_id);
      const places = new Set(checks.map((a) => a.household_name));
      add({ ...first, household_name: places.size === 1 ? first.household_name : "" }, checks.length === 1 && d
        ? { topic: "fwdue", id: "all", device: d, glyph: "firmware", title: `Firmware check due for ${d.name}`, sub: first.detail, actions: readOnly() ? inspect(d) : html`<button type="button" class="btn-subtle" data-action="fw-verify" data-id="${d.id}">Verify</button>${inspect(d)}` }
        : { topic: "fwdue", id: "all", glyph: "firmware", title: `${checks.length} firmware checks are due`, sub: nameList(checks.map((a) => a.title), 3), actions: goTo("See firmware", "firmware") });
    }

    if (!readOnly()) {
      const open = D().action_cases.filter((c) => inScope(c.household_id) && !isClosed(c));
      rows.forEach((row) => {
        row.finding = row.dns ? dnsFinding(row.dns) : row.flagged ? flaggedFinding(row.flagged, row.sub) : row.what ? deviceFinding(row.device, row.what)
          : { ...briefFinding({ title: row.words, detail: row.sub, household: row.place, severity: TONE_SEVERITY[row.tone] || "low" }), source: "owner" };
        // The case being worked on: this very finding's, or one for the same trouble under an older
        // key. Without one, a closed case about it is still worth reading.
        const own = caseFor(row.finding);
        row.case = own && !isClosed(own) ? own : open.find((c) => sameTrouble(c, row.finding)) || own;
      });
      const shown = new Set(rows.filter((row) => row.case).map((row) => row.case.id));
      open.filter((c) => !shown.has(c.id)).forEach((c) => {
        // Its row is gone after a day; the case about it does not turn red then.
        const [tone] = troubleOf(c.issue_key) === "dns:malware_blocked" ? ["warn"] : SEVERITY[c.severity] || SEVERITY.info;
        add({ ...c, tone }, { topic: "case", id: c.id, device: c.device_id ? deviceById(c.device_id) : null, case: c, glyph: "clipboard", title: c.title, sub: caseFacts(c, { device: true }), actions: "" });
      });
    }
    const rank = (row) => TONE_RANK[row.tone] ?? 2;
    // Completed non-outage actions auto-clear from the active inbox after 10 minutes:
    // - "accepted" (owner accepted risk) always auto-clears after 10 minutes.
    // - "resolved" auto-clears after 10 minutes only when the condition was not re-detected after
    //   the case closed; if a live condition persists or recurs, it stays visible.
    // Active outages (tone === "err") always stay visible.
    const shouldClear = (row) => {
      if (row.tone === "err" || !row.case || !isClosed(row.case)) return false;
      if (actedAgoMs(row.case.updated_at) < ACTION_CLEAR_MS) return false;
      if (row.case.status === "accepted") return true;
      const closedAt = Date.parse(row.case.updated_at);
      if (row.device && row.device.last_seen_at && Date.parse(row.device.last_seen_at) > closedAt) return false;
      if (row.dns && row.dns.updated_at && Date.parse(row.dns.updated_at) > closedAt) return false;
      return true;
    };
    const active = rows.filter((row) => !shouldClear(row));
    return active.sort((a, b) => rank(a) - rank(b)); // stable: the server's own order stays within a colour
  }

  /** How far a row's case is; "Open case" beside it says enough about an open one. A closed
   * non-outage case shows a 10-minute auto-clear countdown before leaving the inbox. */
  function rowCaseChip(c, tone = "warn") {
    if (isClosed(c)) {
      if (tone !== "err" && actedAgoMs(c.updated_at) < ACTION_CLEAR_MS) {
        const lbl = c.status === "accepted" ? "Accepted" : "Resolved";
        return html`<span class="sig ok" title="Auto-clears from the inbox after 10 minutes.">${lbl} · clears in ${minsLeft(c.updated_at)}m</span>`;
      }
      return html`<span class="sig muted" title="A case about this was closed before. Open it to read what was done, or to re-open it.">Earlier case</span>`;
    }
    return c.status === "open" ? "" : chip("muted", labelOf("case_statuses", c.status));
  }

  // A row that is urgent, or needs a look, has a small dot before its title; the rest have none.
  const ROW_DOT = { err: "Urgent", warn: "Needs a look" };

  function inboxRow(row) {
    const several = ui.home === "all" && D().households.length > 1;
    const button = readOnly() ? "" : row.case
      ? html`<button type="button" class="btn-subtle" data-action="case-show" data-id="${row.case.id}">Open case</button>`
      : html`<button type="button" class="btn-subtle" data-action="case-inbox" data-key="${row.key}">Fix / Reply</button>`;
    const about = [several && row.topic !== "site" && row.topic !== "case" ? row.place : "", row.sub].filter(Boolean).join(" · ");
    return html`<div class="inbox-row">
      ${iconSlot(row.glyph)}
      <div class="gr-main"><div class="gr-title wrap">${ROW_DOT[row.tone] ? html`<span class="dot ${row.tone}" role="img" aria-label="${ROW_DOT[row.tone]}" title="${ROW_DOT[row.tone]}"></span>` : ""}${row.title}${row.case ? html` ${rowCaseChip(row.case, row.tone)}` : ""}</div>
        <div class="gr-sub" title="${about}">${about}</div></div>
      <div class="gr-actions" data-row-key="${row.key}">${button}${row.actions}</div></div>`;
  }

  /** The inbox as one card: the brief, everything that needs someone, and the cases by status. */
  function inboxBody(rows) {
    const cases = readOnly() ? [] : D().action_cases.filter((c) => inScope(c.household_id));
    const status = cases.length ? ui.caseStatus : null;
    const LIMIT = 6;
    const pill = (key, label, count) => html`<button type="button" class="fpill ${key === (status || "") ? "active" : ""}" aria-pressed="${key === (status || "") ? "true" : "false"}" data-action="case-filter" data-status="${key}">${label}<span class="fpill-n">${count}</span></button>`;
    let bodyContent = "";
    if (status) {
      const list = cases.filter((c) => c.status === status).map((c) => caseRow(c));
      bodyContent = list.length
        ? html`${list.slice(0, LIMIT)}${list.length > LIMIT ? html`<details class="fold" ${keepOpen("inbox")}><summary>${list.length - LIMIT} more ${icon("chevron")}</summary>${list.slice(LIMIT)}</details>` : ""}`
        : html`<div class="inbox-empty">No cases here.</div>`;
    } else if (!rows.length) {
      bodyContent = html`<div class="inbox-empty">Nothing needs you right now.</div>`;
    } else {
      const urgent = rows.filter((r) => r.tone === "err");
      const advisories = rows.filter((r) => r.tone !== "err");
      if (!urgent.length && advisories.length) {
        bodyContent = html`<div class="inbox-nominal"><span class="dot ok"></span><span>All systems nominal — no urgent outages</span></div>
          <details class="fold" ${keepOpen("inbox-advisories")}><summary>Routine advisories &amp; maintenance (${advisories.length}) ${icon("chevron")}</summary>${advisories.map(inboxRow)}</details>`;
      } else if (urgent.length && advisories.length) {
        bodyContent = html`${urgent.slice(0, LIMIT).map(inboxRow)}
          ${urgent.length > LIMIT ? html`<details class="fold" ${keepOpen("inbox")}><summary>${urgent.length - LIMIT} more urgent ${icon("chevron")}</summary>${urgent.slice(LIMIT).map(inboxRow)}</details>` : ""}
          <details class="fold" ${keepOpen("inbox-advisories")}><summary>Routine advisories &amp; maintenance (${advisories.length}) ${icon("chevron")}</summary>${advisories.map(inboxRow)}</details>`;
      } else {
        const list = rows.map(inboxRow);
        bodyContent = html`${list.slice(0, LIMIT)}${list.length > LIMIT ? html`<details class="fold" ${keepOpen("inbox")}><summary>${list.length - LIMIT} more ${icon("chevron")}</summary>${list.slice(LIMIT)}</details>` : ""}`;
      }
    }
    return html`<div class="group-head"><h3>Action Inbox</h3><span class="head-meta">${rows.length ? `${rows.length} to look at` : "All clear"}</span></div>
      ${readOnly() ? "" : guardianNote(rows)}
      ${cases.length ? html`<div class="pill-group inbox-filter" role="group" aria-label="Action cases by status">${pill("", "Everything", rows.length)}${vocab("case_statuses").map(([key, label]) => pill(key, label, cases.filter((c) => c.status === key).length))}</div>` : ""}
      ${bodyContent}`;
  }

  /** The cases about one device, in its panel. */
  function deviceCases(d) {
    if (readOnly()) return "";
    const cases = D().action_cases.filter((c) => c.device_id === d.id);
    return html`<div class="dpanel flush">
      <div class="dpanel-head"><span>Action cases</span><button type="button" class="btn-subtle" data-action="case-open" data-id="${d.id}" data-finding="device">Open case / add finding</button></div>
      ${cases.length ? cases.map((c) => caseRow(c, { device: false })) : html`<div class="dpanel-note">Nothing is being worked on for this device.</div>`}
    </div>`;
  }

  /** What Check now found, in the device panel and in a case. */
  function checkResult(check) {
    if (!check) return "";
    if (check.demo) return html`<div class="check-result"><b>Demo: Check now is off.</b> These devices are made up, so nothing on your network is contacted. In live mode this runs the device's own check once from this hub.</div>`;
    const said = { online: "Answered", degraded: "Answered on the second try", offline: "No answer" }[check.status] || "Could not check";
    return html`<div class="check-result"><b>${said}</b>${check.latency_ms !== null ? ` · ${fmtLatency(check.latency_ms)}` : ""} · ${labelOf("check_types", check.check_type)} ${check.target || ""} · just now, from this hub.${check.detail ? ` ${check.detail}.` : ""} Not saved: the home's probe stays the record.</div>`;
  }

  /** What the finding means, and the changes it leads to: ticked, but nothing happens before the
   * owner presses Approve & Apply. */
  function analysisView({ analysis: x, skipped }) {
    if (!x) return "";
    return html`<div class="case-answer" data-role="case-answer">
      ${answerText(x.explanation)}
      ${x.steps.length ? html`<ol>${x.steps.map((step) => html`<li>${step}</li>`)}</ol>` : ""}
      <div class="ask-by">${x.disclaimer ? html`<span>${x.disclaimer}</span>` : ""}<span class="sig muted" title="${writtenTitle(x)}">${writtenBy(x)}</span></div>
      ${x.applied ? html`<div class="check-result"><b>${plural(x.applied, "change", "changes")} applied.</b> Only Home Pulse's own records changed.</div>` : ""}
      ${x.proposed_actions.length ? html`<form class="hp-form" data-form="case-apply">
        <div class="section-label">Proposed changes</div>
        <div class="form-error" hidden data-error></div>
        ${x.proposed_actions.map((change, i) => html`<label class="check-row step"><input type="checkbox" data-action="case-pick" data-index="${i}"${skipped.has(i) ? "" : raw(" checked")}><span><b>${change.label}</b>${change.description ? html`<span class="gr-sub">${change.description}</span>` : ""}</span></label>`)}
        <div class="modal-actions split"><span class="hint">Changes Home Pulse's records only, never a device.</span><button type="submit" class="btn-primary">Approve &amp; Apply</button></div>
      </form>` : ""}
    </div>`;
  }

  function caseEvent(e) {
    return html`<div class="case-event"><span class="dot ${{ applied: "ok", reopened: "warn", status_changed: "warn" }[e.kind] || "muted"}"></span>
      <div class="gr-main"><b>${labelOf("case_event_kinds", e.kind)}</b> <span class="soft" title="${istTime(e.created_at)}">${ago(e.created_at)}</span><div class="gr-sub">${e.summary}</div></div></div>`;
  }

  function caseView(m) {
    const c = m.case, d = c.device_id ? deviceById(c.device_id) : null;
    const done = c.playbook.filter((step) => step.done).length;
    const canCheck = d && d.role_mode !== "manual" && d.check_type !== "none";
    const limit = Math.round(D().max_upload_bytes / (1024 * 1024)) || 1;
    const move = (status, label, look = "btn-subtle") => html`<button type="button" class="${look}" data-action="case-status" data-status="${status}">${label}</button>`;
    return html`${modalHead(c.title, html`${c.household_name} · ${labelOf("case_sources", c.source)} · ${ago(c.created_at)}`)}
      <div class="case-top"><div class="chip-row">${caseChips(c)}${d ? html`<button type="button" class="sig accent" data-action="case-device" data-id="${d.id}">${d.name}</button>` : c.device_name ? chip("muted", `${c.device_name} (archived)`) : ""}</div>
        <div class="gr-actions">${isClosed(c) ? move("open", "Re-open") : html`${c.status === "open" ? move("in_progress", "In Progress") : ""}${move("accepted", "Accept Risk")}${move("resolved", "Mark Resolved", "btn-rec")}`}</div></div>
      ${c.summary ? html`<p class="dpanel-note">${c.summary}</p>` : ""}

      <section class="dpanel">
        <div class="dpanel-head"><span>Step-by-step Fix Playbook</span>${c.playbook.length ? html`<span class="mono soft">${done}/${c.playbook.length} done</span>` : ""}</div>
        ${c.playbook.length ? html`${c.playbook.map((step, i) => html`<label class="check-row step${step.done ? " done" : ""}"><input type="checkbox" data-action="case-step" data-index="${i}"${step.done ? raw(" checked") : ""}><span><b>${step.title}</b>${step.detail ? html`<span class="gr-sub">${step.detail}</span>` : ""}</span></label>`)}
          <div class="gr-note">Menu names can vary by model and firmware version. You do these steps by hand; Home Pulse never changes a device.</div>`
          : html`<div class="dpanel-note">No built-in steps for this one. Say below what you found, or ask how to fix it.</div>`}
        ${canCheck ? html`<div class="drawer-actions"><button type="button" class="btn-subtle" data-action="case-check" data-id="${d.id}">${icon("pulse")} Check device now</button><span class="run-note">${(c.issue_key || "").startsWith("telnet:") ? "Checks that the device still answers. The site probe looks at port 23." : "Checks that the device still answers."}</span></div>` : ""}
        ${checkResult(m.check)}
      </section>

      <section class="dpanel">
        <form class="hp-form" data-form="case-analyze">
          <div class="field"><label for="caseFinding">Tell Home Pulse what you found (or ask how to fix it)</label><textarea id="caseFinding" name="finding" required maxlength="1000" placeholder="e.g. I turned Telnet off in the printer's Network menu and restarted it."></textarea>
            <div class="hint">Never sent: MAC addresses, serial numbers, your notes and files. A cloud server gets no IP addresses either.</div></div>
          <div class="modal-actions split"><span class="ask-wait" role="status">${m.analyzing ? html`${icon("pulse")}${D().advisor_label ? `Analyzing with ${D().advisor_label}…` : "Asking the built-in rules…"}` : ""}</span><button type="submit" class="btn-primary"${m.analyzing ? raw(" disabled") : ""}>Analyze finding</button></div>
        </form>
        ${analysisView(m)}
      </section>

      <section class="dpanel">
        <form class="hp-form" data-form="case-note">
          <div class="field"><label for="caseNote">Case note: what was decided, and why</label><textarea id="caseNote" name="resolution_note" maxlength="4000">${c.resolution_note}</textarea></div>
          <div class="modal-actions split"><label class="check-row" title="Marks this case for your Obsidian notes. Nothing is exported yet."><input type="checkbox" data-action="case-obsidian"${c.save_to_obsidian ? raw(" checked") : ""}> Save learning for Obsidian</label><button type="submit" class="btn-subtle lg">Save note</button></div>
        </form>
      </section>

      <section class="dpanel">
        <div class="dpanel-head"><span>Artifacts &amp; Proof</span>${c.attachments.length ? html`<span class="mono soft">${plural(c.attachments.length, "file", "files")}</span>` : ""}</div>
        ${c.attachments.map((f) => html`<div class="kv-box vault-row"><div class="file-meta">${icon("file")}<div><div class="file-name">${f.original_filename}</div><div class="file-sub">${labelOf("attachment_kinds", f.kind)} · ${fileSize(f.size_bytes)} · ${ago(f.uploaded_at)}</div></div></div>
          <div class="gr-actions"><a class="btn-subtle" href="${f.url}" download>Download</a>${deleteFile(f)}</div></div>`)}
        <form class="upload-row" data-form="case-upload">
          <div class="field"><label>File (up to ${limit} MB)</label><input type="file" name="file" required></div>
          <div class="field"><label>Kind</label><select name="kind">${options(vocab("attachment_kinds"), "other")}</select></div>
          <button type="submit" class="btn-subtle lg">Upload</button>
        </form>
        <div class="gr-note">Attach a screenshot, config backup, or receipt. Stored privately on this Home Pulse hub — never sent to AI.</div>
      </section>

      <section class="dpanel">
        <div class="dpanel-head"><span>Activity History</span></div>
        ${c.events.slice(0, 5).map(caseEvent)}
        ${c.events.length > 5 ? html`<details class="fold" ${keepOpen("case-events")}><summary>${plural(c.events.length - 5, "older entry", "older entries")} ${icon("chevron")}</summary>${c.events.slice(5).map(caseEvent)}</details>` : ""}
      </section>`;
  }

  /** Draw the open case again. What is being typed, a chosen file and the keyboard focus stay;
   * ``done`` names the text boxes whose words have been used. */
  function showCase(m, changes = {}, done = []) {
    Object.assign(m, changes);
    if (ui.modal !== m) return; // closed meanwhile
    disarm();
    const active = document.activeElement;
    const typing = active && active.tagName === "TEXTAREA" && active.closest("#modalBody") ? [active.name, active.selectionStart, active.selectionEnd] : null;
    const focused = controlLike(active, "#modalBody");
    const typed = [...document.querySelectorAll("#modalBody textarea")]
      .filter((box) => box.value !== box.defaultValue && !done.includes(box.name)).map((box) => [box.name, box.value]);
    const upload = $("#modalBody [data-form=case-upload]");
    renderModal();
    typed.forEach(([name, value]) => { $(`#modalBody [name=${name}]`).value = value; });
    if (upload && upload.elements && upload.elements.file.files.length && !done.includes("file")) $("#modalBody [data-form=case-upload]").replaceWith(upload);
    const again = typing ? $(`#modalBody [name=${typing[0]}]`) : focused();
    if (again) again.focus({ preventScroll: true });
    if (typing) again.setSelectionRange(typing[1], typing[2]);
  }

  /** Open a case the server just sent. */
  function openCaseModal(found, opener) {
    if (!found) return;
    openModal({ kind: "case", case: found, analyzing: false, analysis: null, skipped: new Set(), check: null, turn: 0 }, opener);
  }

  /** The case of a finding: a new one, or the one it already has. */
  async function openCase(button, finding) {
    disarm(); // an open question behind it would hold back every refresh
    button.disabled = true;
    try {
      openCaseModal((await api("POST", "/api/ui/cases", finding)).case, button);
      staleBrief();
      await refresh(true);
    } catch (error) {
      toast(error.message, true);
    }
    button.disabled = false;
  }

  /** Save one change to the open case. When ticks come faster than answers, the last answer
   * counts; when one is refused, the case goes back to how it was. */
  async function saveCase(m, body, success, done) {
    const turn = ++m.turn, before = m.case;
    if (body.playbook) m.case = { ...m.case, playbook: body.playbook };
    try {
      const { case: saved } = await api("PATCH", `/api/ui/cases/${m.case.id}`, body);
      if (turn === m.turn) showCase(m, { case: saved }, done);
      if (success) toast(success);
      staleBrief();
      await refresh(true);
    } catch (error) {
      toast(error.message, true);
      if (turn === m.turn) showCase(m, { case: before });
    }
  }

  async function reloadCase(m, done) {
    try {
      showCase(m, { case: (await api("GET", `/api/ui/cases/${m.case.id}`)).case }, done);
    } catch (error) {
      toast(error.message, true);
    }
  }

  async function analyzeFinding(m, finding) {
    if (m.analyzing || !finding.trim()) return;
    showCase(m, { analyzing: true, analysis: null, skipped: new Set() });
    try {
      const { analysis, case: updated } = await api("POST", `/api/ui/cases/${m.case.id}/analyze`, { finding: finding.trim() });
      showCase(m, { analyzing: false, analysis, case: updated });
      const answer = ui.modal === m && $("[data-role=case-answer]");
      if (answer) answer.scrollIntoView({ block: "nearest" });
    } catch (error) {
      toast(error.message, true);
      showCase(m, { analyzing: false });
    }
  }

  // ------------------------------------------------------------------ the Overview's three blocks

  function homeCards(homes) {
    if (!homes.length) return "";
    const trafficByHome = new Map(((!readOnly() && D().traffic && D().traffic.households) || []).map((t) => [t.id, t]));
    return html`<section class="home-cards" aria-label="Homes">${homes.map((h) => {
      const s = (D().summary.households && D().summary.households[String(h.id)]) || {};
      const t = trafficByHome.get(h.id);
      const selected = ui.home === String(h.id);
      const probeSub = h.probe_state === "ok" && h.last_seen_at ? `Probe checked ${ago(h.last_seen_at)}`
        : h.probe_state === "unreachable" ? "Probe silent" : "No probe reports yet";
      const sub = [probeSub, h.subnet_cidr].filter(Boolean).join(" · ");
      const dot = homeDot(h);
      const homeDown = D().devices.filter((d) => d.household_id === h.id && isDown(d)).length;
      const homeAlerts = D().devices.filter((d) => d.household_id === h.id && d.security_level === "err").length;
      const homeWarnings = D().devices.filter((d) => d.household_id === h.id && (d.security_level === "warn" || d.telnet_open)).length;
      const homeFlaggedRecent = D().discovered.filter(
        (x) => x.household_id === h.id && x.state === "quarantined" && x.last_seen_at
          && (Date.parse(D().now) - Date.parse(x.last_seen_at)) <= 24 * HOUR,
      ).length;
      const dnsOn = Boolean(t && t.connected && t.protection_enabled);
      const dnsPaused = !readOnly() && Boolean(t && t.hourly && !t.protection_enabled);
      const hardened = !s.hardening_total || s.hardening_verified >= s.hardening_total;
      let badgeTone, badgeText;
      if (dot === "err" || homeDown > 0 || homeAlerts > 0 || homeFlaggedRecent > 0) {
        [badgeTone, badgeText] = ["err", "Attention"];
      } else if (
        dot === "warn" || dnsPaused || homeWarnings > 0
        || (s.firmware_eol || 0) > 0 || (s.firmware_updates || 0) > 0 || (s.firmware_due || 0) > 0
        || (s.renewals_due || 0) > 0
        || (s.pending || 0) > 0
      ) {
        [badgeTone, badgeText] = ["warn", "Review"];
      } else if (h.probe_state !== "ok" || ((s.core_total || 0) > 0 && (!s.core_known || s.core_known < s.core_total))) {
        [badgeTone, badgeText] = ["muted", s.core_known ? "Partial" : "Not checked"];
      } else if (!readOnly() && dnsOn && hardened && s.shield && s.shield.tone === "ok") {
        [badgeTone, badgeText] = ["ok", "Protected"];
      } else {
        [badgeTone, badgeText] = ["ok", "Healthy"];
      }
      const coreOnlineVal = (s.core_total || 0) === 0
        ? (h.probe_state === "ok" ? "0" : "–")
        : (s.core_known ? number(s.core_online || 0) : "–");
      const homeWatched = D().devices.filter((d) => d.household_id === h.id && d.role_mode !== "manual");
      const homeAnyKnown = homeWatched.some((d) => d.effective_status !== "unknown" || d.presence_state !== "unknown");
      const viewerOnlineVal = h.probe_state !== "ok" || (homeWatched.length > 0 && !homeAnyKnown)
        ? "–"
        : number(s.online || 0);
      const [stat2Val, stat2Label] = !readOnly()
        ? (dnsOn ? [number(t.blocked_24h || 0), "Blocked (24h)"]
          : dnsPaused ? ["Paused", "AdGuard DNS"]
            : t && t.reported_at && !t.connected ? ["Stale", "AdGuard DNS"]
              : ["Not set up", "AdGuard DNS"])
        : [viewerOnlineVal, "Online now"];
      const homeReviewDevices = D().devices.filter(
        (d) => d.household_id === h.id && (isDown(d) || d.security_level !== "ok" || d.telnet_open || Boolean(FIRMWARE_WEIGHT[d.firmware_state])),
      ).length;
      const reviewJobs = homeReviewDevices + homeFlaggedRecent + (s.renewals_due || 0) + (s.pending || 0);
      const [stat3Val, stat3Label] = !readOnly() && dnsOn
        ? [number(t.malware_24h || 0), "Malware (24h)"]
        : [number(reviewJobs), "To review"];
      return html`<button type="button" class="card home-card${selected ? " active" : ""}" data-action="toggle-home" data-home="${h.id}" aria-pressed="${selected ? "true" : "false"}">
        <span class="home-card-head">
          <span class="home-card-title"><strong>${h.name}</strong><span>${sub}</span></span>
          <span class="sig ${badgeTone}">${badgeText}</span>
        </span>
        <span class="home-card-stats">
          <span class="home-stat"><strong>${coreOnlineVal} / ${s.core_total || 0}</strong><span>Core online</span></span>
          <span class="home-stat"><strong>${stat2Val}</strong><span>${stat2Label}</span></span>
          <span class="home-stat"><strong>${stat3Val}</strong><span>${stat3Label}</span></span>
        </span>
      </button>`;
    })}</section>`;
  }

  function homeOledBlueprint(s, homes) {
    const homesUp = homes.filter((h) => h.probe_state === "ok").length;
    const dns = readOnly() ? null : adguard();
    const dnsBoxCls = readOnly() ? "oled-bp-box-ok"
      : dns.off.length ? "oled-bp-box-err"
        : dns.on.length ? "oled-bp-box-ok" : "oled-bp-box";
    const dnsTitle = readOnly() ? "NETWORK GATEWAY" : "DNS SHIELD";
    const dnsBlocked = dns ? dns.homes.reduce((t, h) => t + (h.blocked_24h || 0), 0) : 0;
    const dnsSub = readOnly()
      ? `${plural(homesUp, "HOME", "HOMES")} ROUTED`
      : dns.off.length ? "PROTECTION PAUSED"
        : dns.on.length ? `${number(dnsBlocked)} BLOCKED (24H)` : "NOT CONNECTED";
    const fleetOk = homesUp === homes.length && (!s.core_known || s.core_online >= s.core_known);
    const fleetBoxCls = !homes.length ? "oled-bp-box" : fleetOk ? "oled-bp-box-ok" : "oled-bp-box-err";
    const devs = scopedDevices();
    const catCount = (cats) => devs.filter((d) => cats.includes(d.category)).length;
    const netN = catCount(["router", "modem_ont", "switch"]);
    const camN = catCount(["nvr", "camera"]);
    const pcN = catCount(["computer"]);
    const iotN = catCount(["tv", "iot", "appliance"]);
    const wanCls = ui.offline ? "oled-bp-box-err" : homesUp > 0 ? "oled-bp-box-ok" : "oled-bp-box";
    const wanText = ui.offline ? "HUB OFFLINE" : homesUp > 0 ? `${homesUp}/${homes.length} PROBE OK` : "WAITING PROBE";
    const svg = `<svg class="oled-blueprint-svg" viewBox="0 0 676 92" role="img" aria-label="Home network hardware schematic">
      <rect x="8" y="16" width="136" height="60" rx="5" class="${wanCls}"/>
      <text x="20" y="38" class="oled-bp-title">INTERNET</text>
      <text x="20" y="54" class="oled-bp-sub">WAN UPLINK</text>
      <text x="20" y="68" class="${ui.offline ? "oled-bp-blk" : homesUp > 0 ? "oled-bp-ok" : "oled-bp-sub"}">${wanText}</text>
      <line x1="144" y1="46" x2="206" y2="46" class="oled-bp-line"/>
      <rect x="206" y="16" width="180" height="60" rx="5" class="${dnsBoxCls}"/>
      <text x="218" y="38" class="oled-bp-title">${dnsTitle}</text>
      <text x="218" y="54" class="oled-bp-sub">${readOnly() ? "EDGE ROUTING" : (dns && dns.on.length ? "ADGUARD FILTERING" : "DNS STATUS")}</text>
      <text x="218" y="68" class="${dnsBoxCls === "oled-bp-box-err" ? "oled-bp-blk" : "oled-bp-ok"}">${escapeText(dnsSub)}</text>
      <line x1="386" y1="46" x2="438" y2="46" class="oled-bp-line"/>
      <rect x="438" y="16" width="230" height="60" rx="5" class="${fleetBoxCls}"/>
      <text x="450" y="38" class="oled-bp-title">HOMES &amp; FLEET</text>
      <text x="450" y="54" class="oled-bp-sub">${homesUp}/${homes.length} HOMES · ${s.core_known ? s.core_online : 0}/${s.core_total || 0} CORE</text>
      <text x="450" y="68" class="oled-bp-ok">NET ${netN} · CAM ${camN} · PC ${pcN} · IOT ${iotN}</text>
    </svg>`;
    return html`<div class="oled-blueprint-wrap">${raw(svg)}</div>`;
  }

  function renderOverview() {
    const s = scope();
    const homes = D().households.filter((h) => inScope(h.id));
    const rows = inboxRows();
    const brief = pulseBrief(s, homes, rows);
    const has = (tone) => brief.tone === tone || rows.some((row) => row.tone === tone);
    const worst = ui.offline ? "muted" : has("err") ? "err" : has("warn") ? "warn" : brief.tone === "muted" || !s.core_known ? "muted" : "ok";
    const topo = topologyStrip();
    const homesUp = homes.filter((h) => h.probe_state === "ok").length;
    const dns = readOnly() ? null : adguard();
    const dnsAsked = dns ? dns.homes.reduce((t, h) => t + (h.queries_24h || 0), 0) : 0;
    const dnsBlocked = dns ? dns.homes.reduce((t, h) => t + (h.blocked_24h || 0), 0) : 0;
    const gauge3Label = readOnly() ? "ONLINE NOW" : "DNS SHIELD (24H)";
    const gauge3Val = readOnly() ? number(s.online || 0)
      : dns.off.length ? "PAUSED"
        : dns.on.length ? number(dnsBlocked) : "–";
    const gauge3Cls = readOnly() ? "oled-val-ok"
      : dns.off.length ? "oled-val-warn"
        : dns.on.length && dnsBlocked > 0 ? "oled-val-blk" : "oled-val-ok";
    const gauge3Sub = readOnly() ? `of ${plural(s.devices || 0, "tracked device", "tracked devices")}`
      : dns.off.length ? "AdGuard paused"
        : dns.on.length ? `${blockedShare(dnsAsked, dnsBlocked)} of ${number(dnsAsked)} stopped` : "AdGuard not connected";
    const shieldVal = s.shield && s.shield.score !== null ? `${s.shield.score}/100` : "–";
    const shieldCls = !s.shield || s.shield.tone === "ok" ? "oled-val-ok" : s.shield.tone === "err" ? "oled-val-blk" : "oled-val-warn";
    return html`
      <section class="card hero" data-oled="cockpit" aria-label="Health">
        <div class="hero-top">
          <span class="dot hero-dot ${worst}"></span>
          <div class="hero-text"><h2>${ui.offline ? "Last known: " : ""}${brief.headline}</h2>
            ${ui.offline ? html`<p class="hero-stale">Out of date: Home Pulse cannot be reached. This is how things were ${ago(D().now)}.</p>` : ""}
            <p class="brief">${brief.text}</p>
            ${briefAction(brief.action)}</div>
          <div class="hero-pills">${adguardPill()}${shieldPill(s.shield)}</div>
        </div>
        ${homeOledBlueprint(s, homes)}
        <div class="oled-stats" aria-label="Cockpit telemetry">
          <div class="oled-stat">
            <div class="oled-label">Homes Online</div>
            <div class="oled-val ${homesUp === homes.length && homes.length ? "oled-val-ok" : "oled-val-warn"}">${homesUp} / ${homes.length}</div>
            <div class="oled-sub">${homes.length ? (homesUp === homes.length ? "all probes reporting" : "probe check needed") : "no homes added"}</div>
          </div>
          <div class="oled-stat">
            <div class="oled-label">Core Gear</div>
            <div class="oled-val ${s.core_known && s.core_online >= s.core_known ? "oled-val-ok" : "oled-val-warn"}">${s.core_known ? number(s.core_online) : "–"} / ${number(s.core_total || 0)}</div>
            <div class="oled-sub">always-on infrastructure</div>
          </div>
          <div class="oled-stat">
            <div class="oled-label">${gauge3Label}</div>
            <div class="oled-val ${gauge3Cls}">${gauge3Val}</div>
            <div class="oled-sub">${gauge3Sub}</div>
          </div>
          <div class="oled-stat">
            <div class="oled-label">Shield Score</div>
            <div class="oled-val ${shieldCls}">${shieldVal}</div>
            <div class="oled-sub">${s.shield ? s.shield.grade : "–"}</div>
          </div>
        </div>
      </section>
      ${homeCards(homes)}
      <section id="inbox" class="card inbox" aria-label="Action Inbox" tabindex="-1">${inboxBody(rows)}</section>
      ${topo}`;
  }

  // ------------------------------------------------------------------ devices tab

  function devicesOledStrip(waitingCount) {
    const all = scopedDevices();
    const onlineN = all.filter((d) => filterStatus(d) === "online").length;
    const offlineN = all.filter((d) => filterStatus(d) === "offline").length;
    const unknownN = all.filter((d) => filterStatus(d) === "unknown").length;
    const total = Math.max(1, all.length);
    const segs = 40;
    const okSegs = Math.round((onlineN / total) * segs);
    const errSegs = Math.round((offlineN / total) * segs);
    const bars = Array.from({ length: segs }, (_, i) => {
      const cls = i < okSegs ? "oled-px-ok" : i < okSegs + errSegs ? "oled-px-blk" : "oled-px-empty";
      return `<rect x="${i * 10}" y="2" width="8" height="10" rx="1" class="${cls}"/>`;
    }).join("");
    const catN = (key) => {
      const [, , cats] = CATEGORY_GROUPS.find(([k]) => k === key) || [];
      return cats ? all.filter((d) => cats.includes(d.category)).length : all.length;
    };
    const gBtn = (key, label, val, cls) => html`<button type="button" class="oled-gauge-btn ${ui.status === key ? "active" : ""}" data-action="status-filter" data-status="${key}">
      <div class="oled-label">${label}</div>
      <div class="oled-val ${cls}">${number(val)}</div>
    </button>`;
    return html`<section class="oled-console oled-fleet-strip" aria-label="Fleet telemetry">
      <div class="oled-head">
        <span class="oled-label">Fleet Telemetry // ${plural(all.length, "Tracked Device", "Tracked Devices")}</span>
        <span class="oled-fleet-cats"><span>NET ${catN("networking")}</span><span>CAM ${catN("cameras")}</span><span>PC ${catN("computers")}</span><span>TV &amp; IOT ${catN("iot")}</span></span>
      </div>
      <div class="oled-fleet-gauges">
        ${gBtn("online", "Online", onlineN, "oled-val-ok")}
        ${gBtn("offline", "Offline", offlineN, offlineN ? "oled-val-blk" : "")}
        ${gBtn("unknown", "Asleep / Unknown", unknownN, "")}
        ${readOnly() ? gBtn("all", "Total Fleet", all.length, "") : gBtn("review", "Needs Review", waitingCount, waitingCount ? "oled-val-warn" : "oled-val-ok")}
      </div>
      ${raw(`<svg class="oled-fleet-bar" viewBox="0 0 400 14" role="img" aria-label="Device fleet online status bar">${bars}</svg>`)}
    </section>`;
  }

  function renderDevicesView() {
    const waitingCount = readOnly() ? 0 : D().discovered.filter((x) => inScope(x.household_id) && isWaiting(x)).length;
    if (ui.status === "review" && readOnly()) ui.status = "all";
    const statusChips = readOnly() ? STATUS_FILTERS : [["all", "All"], ["review", "Needs Review"], ...STATUS_FILTERS.slice(1)];
    const devices = ui.status === "review" ? [] : filteredDevices();
    const archived = D().archived_devices.filter((d) => inScope(d.household_id));
    // Each pill counts what pressing it would show, with the other row and the search as they are.
    const count = (key) => {
      const n = key === "review" ? waitingCount : filteredDevices({ status: key }).length;
      return html`<span class="fpill-n">${n}</span>`;
    };
    const catCount = (key) => html`<span class="fpill-n">${filteredDevices({ cat: key }).length}</span>`;
    return html`
      ${devicesOledStrip(waitingCount)}
      <div class="filter-stack">
        <div class="filter-row">
          <div class="pill-group" role="group" aria-label="Status">${statusChips.map(([key, label]) => html`<button type="button" class="fpill ${ui.status === key ? "active" : ""}" data-action="status-filter" data-status="${key}">${label}${count(key)}</button>`)}</div>
          ${ui.status === "review" ? "" : viewToggle()}
        </div>
        ${ui.status === "review" ? "" : html`<div class="filter-row">
          <div class="pill-group" role="group" aria-label="Kind of hardware">${CATEGORY_GROUPS.map(([key, label]) => html`<button type="button" class="fpill quiet ${ui.cat === key ? "active" : ""}" data-action="cat" data-cat="${key}">${label}${catCount(key)}</button>`)}</div>
          ${ui.search ? html`<span class="head-meta">Search: "${ui.search}" · ${plural(devices.length, "device", "devices")}</span>` : ""}
        </div>`}
      </div>
      ${ui.status === "review" ? renderGatePanel() : html`
        ${renderCollection(devices, { byHome: true, suggest: true })}
        ${archived.length && !readOnly() ? html`<details class="archived-list group-panel" ${keepOpen("archived")}><summary class="group-head">Archived devices (${archived.length})</summary>
          ${archived.map((d) => html`<div class="group-row"><div class="gr-media">${hw(d.hw_icon, "unknown", 30)}<div class="gr-main"><div class="gr-title">${d.name}</div><div class="gr-sub">${d.household_name}${d.ip_address ? ` · ${d.ip_address}` : ""} · archived ${ago(d.updated_at)}</div></div></div>
            <button type="button" class="btn-subtle" data-action="archive" data-id="${d.id}" data-archived="0">Restore</button></div>`)}
        </details>` : ""}`}`;
  }

  // ------------------------------------------------------------------ security tab

  // The line under each discovered device: its address, its MAC, then what the probe could
  // tell about it (maker, web-page title, or "Randomised address ..."). Plain text: the
  // html`` template escapes it, since hostnames and page titles come from the LAN.
  function discoveredLine(x) {
    const maker = x.vendor_maker || "", hint = x.vendor_hint || "";  // the maker has its own line
    const page = maker && hint.startsWith(maker) ? hint.slice(maker.length).replace(/^ · /, "") : hint;
    return [x.ip_address || "no IP", x.mac_address || "no MAC", page].filter(Boolean).join(" · ");
  }

  const MODULE_NOTE = "Wi-Fi module maker — product brand may differ";
  const originText = (x) => [x.vendor_origin, x.vendor_role === "module_maker" ? MODULE_NOTE : null].filter(Boolean).join(" · ");
  const makerText = (x) => [x.vendor_maker, originText(x)].filter(Boolean).join(" · ");
  /** "Google Cast · BRAVIA VU2; AirPlay" reads better as "BRAVIA VU2 (Google Cast), AirPlay". */
  const announcedText = (hints) => (hints || "").split("; ").map((entry) => {
    const [label, ...name] = entry.split(" · ");
    return name.length ? `${name.join(" · ")} (${label})` : label;
  }).join(", ");
  /** "Maker · Sony; Model · BRAVIA VU2" reads better as "Maker: Sony, Model: BRAVIA VU2". */
  const describedText = (hints) => (hints || "").split("; ").map((entry) => entry.replace(" · ", ": ")).join(", ");

  // ---- what each waiting device probably is (the built-in guess, or the local model's)

  const CONFIDENCE = { high: "High confidence", medium: "Medium confidence", low: "Low confidence" };
  const SOURCE_TEXT = { gemma4: "Gemma", llm: "AI model", heuristic: "Auto" };
  const SOURCE_TITLE = { gemma4: "Identified by a Gemma AI model", llm: "Identified by an AI model", heuristic: "Auto: Home Pulse's built-in rules (maker, name, open service ports and what it announces)" };
  const ACTION_TEXT = { promote: "Approve & track", guest: "Mark guest", quarantine: "Flag", ignore: "Ignore" };

  /** The drawing for a device nobody has named yet, from the guess about it (its category and
   * label) and the clues behind it (its own name, its maker and the services it answers on). */
  function discoveredIcon(x) {
    const words = [x.deduced_label, x.hostname, x.vendor_hint].filter(Boolean).join(" ").toLowerCase().replace(/[^a-z0-9]+/g, " ");
    const has = (pattern) => pattern.test(words);
    const offers = (service) => (x.service_hints || "").split(",").some((hint) => hint.trim() === service);
    if (has(/vacuum|roborock|deebot|roomba/)) return "vacuum";
    if (has(/purifier/) && !has(/water|\bro\b/)) return "air_purifier";
    switch (x.deduced_category) {
      case "router": return has(/\bmesh\b|\bdeco\b|\bvelop\b|\borbi\b|\beero\b/) ? "mesh" : "router";
      case "modem_ont": return "ont";
      case "switch": return "switch";
      case "nvr": return "nvr";
      case "camera": return has(/\bbullet\b/) ? "camera_bullet" : "camera_dome";
      case "computer": return has(/laptop|macbook|notebook|thinkpad/) ? "laptop" : has(/\bmac studio\b/) ? "mac_studio" : "mac_mini";
      default:
    }
    const announces = (kind) => (x.mdns_hints || "").includes(kind);
    if (offers("Printer") || announces("Printer") || has(/printer|laserjet|officejet|deskjet|\bpixma\b|\becotank\b/)) return "printer";
    if (offers("Google Cast") || offers("AirPlay") || has(/chromecast|\bcast\b|speaker|homepod|\balexa\b|\becho\b|\bsonos\b/)) return "cast";
    if (x.deduced_category === "tv") return "tv";
    if (has(/phone|\bipad\b|\btablet\b|\bandroid\b|\bgalaxy\b|\bpixel\b|\bredmi\b|\boneplus\b/)) return "phone";
    return (D().vocab.category_hw_icons || {})[x.deduced_category] || "generic";
  }
  const isRandomised = (mac) => /^[0-9a-f]{2}:/i.test(mac || "") && (parseInt(mac.slice(0, 2), 16) & 2) === 2;
  // A private address nobody has used for a day waits too, but out of the way (quietGate).
  const isWaiting = (x) => x.state === "pending" && !x.is_quiet;
  const gateName = (x, fallback) => x.deduced_label || x.hostname || fallback;
  const llmName = () => D().llm_label || "local AI";
  const canAsk = () => !readOnly() && D().llm_enabled === true;
  function privateChip(x) {
    return isRandomised(x.mac_address) ? html`<span class="sig muted explain" title="${EXPLAIN.randomised}">Private Wi-Fi address</span>` : "";
  }

  /** Phones and tablets hide behind private Wi-Fi addresses, so a family evening fills the gate
   * with look-alikes. Two or more in one home fold into a stack; one the guess says to flag
   * never does. Everything else keeps its own card. */
  function gateGroups(pending) {
    const foldable = (x) => isRandomised(x.mac_address) && x.deduced_action === "guest" && discoveredIcon(x) === "phone";
    const stacks = D().households
      .map((home) => ({ home, rows: pending.filter((x) => x.household_id === home.id && foldable(x)) }))
      .filter((stack) => stack.rows.length > 1);
    const folded = new Set(stacks.flatMap((stack) => stack.rows));
    return { stacks, singles: pending.filter((x) => !folded.has(x)) };
  }
  const stackTitle = (stack) => `${stack.rows.length} phones or tablets (private Wi-Fi)`;

  // The chip already says "private address", so the same words are not repeated in the clues.
  const clues = (x) => [x.hostname && x.hostname !== gateName(x) ? x.hostname : null,
    discoveredLine(isRandomised(x.mac_address) ? { ...x, vendor_hint: null } : x),
    x.service_hints ? `Services: ${x.service_hints}` : null,
    x.mdns_hints ? `Announces: ${announcedText(x.mdns_hints)}` : null,
    x.ssdp_hints ? `Describes itself as: ${describedText(x.ssdp_hints)}` : null,
    x.tls_hints ? `Certificate: ${x.tls_hints}` : null, `first seen ${ago(x.first_seen_at)}`].filter(Boolean).join(" · ");

  const flagButton = (x) => html`<button type="button" class="btn-subtle" data-action="discovered" data-act="quarantine" data-id="${x.id}">Flag</button>`;
  // "This is my Mac's Wi-Fi": one more address of a device already tracked in the same home.
  const linkChoices = (x) => D().devices.filter((d) => d.household_id === x.household_id);
  const linkButton = (x, look = "btn-subtle") => (linkChoices(x).length ? html`<button type="button" class="${look}" data-action="link-device" data-id="${x.id}" title="The same device on another connection, like Wi-Fi next to Ethernet">Link to existing…</button>` : "");
  function moreMenu(x, actions, { link = false } = {}) {
    return html`<details class="menu"><summary class="btn-subtle">More ${icon("chevron")}</summary><div class="menu-pop">
      ${link ? linkButton(x, "menu-item") : ""}
      ${actions.map((key) => html`<button type="button" class="menu-item" data-action="discovered" data-act="${key}" data-id="${x.id}">${ACTION_TEXT[key]}</button>`)}
      ${canAsk() ? html`<button type="button" class="menu-item" data-action="deduce" data-id="${x.id}" title="Ask ${llmName()} again about this device">Re-analyze</button>` : ""}
    </div></details>`;
  }

  /** A silent device with another company's Wi-Fi part inside: what it could be, one tap each.
   * Only a list to check the device against, and the line above the buttons says so. */
  function matchRow(x) {
    const matches = x.candidate_matches || [];
    if (readOnly() || !matches.length) return "";
    return html`<div class="match-row"><div>Possible matches (module maker — confirm physically)</div>
      <div class="chip-row">${matches.map((label) => html`<button type="button" class="btn-subtle" data-action="confirm-match" data-id="${x.id}" data-label="${label}" title="I checked: track it as ${label}">${label}</button>`)}</div></div>`;
  }

  /** One quiet line under a name: its address, its home and since when. It opens to why the guess
   * says what it says, and to every clue there is. */
  function gateFold(x, age = html`<span title="First seen">${ago(x.first_seen_at)}</span>`) {
    const source = x.deduced_source || "heuristic";
    const matches = readOnly() ? 0 : (x.candidate_matches || []).length;
    return html`<details class="gate-fold" ${keepOpen(`why-${x.id}`)}><summary><span><span class="mono">${x.ip_address || "No IP"}</span> · ${x.household_name} · ${age}</span><span class="gate-more">${matches ? `${plural(matches, "possible match", "possible matches")} · ` : ""}Details ${icon("chevron")}</span></summary>
      <div class="gate-why">
        <div class="chip-row"><span class="sig muted">${CONFIDENCE[x.deduced_confidence] || CONFIDENCE.low}</span><span class="src-badge" title="${SOURCE_TITLE[source] || ""}">${SOURCE_TEXT[source] || "Auto"}</span>${privateChip(x)}</div>
        ${x.deduced_reason ? html`<div>Why: ${x.deduced_reason}</div>` : ""}
        ${x.telnet_open ? html`<div>Telnet (port 23) is open. ${TELNET_RISK} If it is yours, turn Telnet off in its settings page.</div>` : ""}
        ${x.vendor_maker ? html`<div>Maker: ${makerText(x)}</div>` : ""}
        <div class="deduce-tech mono">${clues(x)}</div>
        ${matchRow(x)}
      </div></details>`;
  }

  /** One waiting device: what it probably is, and what can be done about it, best first. */
  function deduceCard(x) {
    const best = ACTION_TEXT[x.deduced_action] ? x.deduced_action : "quarantine";
    const others = Object.keys(ACTION_TEXT).filter((key) => key !== best && key !== "quarantine");
    return html`<div class="deduce-card">
      <div class="deduce-icon">${hw(discoveredIcon(x), "unknown", 32)}</div>
      <div class="deduce-main">
        <div class="deduce-head"><span class="deduce-label">${gateName(x, "Unnamed device")}</span>${telnetChip(x)}</div>
        ${gateFold(x)}
      </div>
      ${readOnly() ? "" : html`<div class="gr-actions">
        <button type="button" class="btn-rec" data-action="discovered" data-act="${best}" data-id="${x.id}">${ACTION_TEXT[best]}</button>
        ${best === "quarantine" ? "" : flagButton(x)}
        ${linkButton(x)}
        ${moreMenu(x, others)}
      </div>`}
    </div>`;
  }

  /** A phone that changes its private address comes back as a "new" device, usually at the same
   * IP address. Which addresses have two or more such rows, the busiest first. */
  function rotatedAddresses(rows) {
    const byIp = new Map();
    rows.filter((x) => x.ip_address).forEach((x) => byIp.set(x.ip_address, (byIp.get(x.ip_address) || 0) + 1));
    return [...byIp].filter(([, count]) => count > 1).sort((a, b) => b[1] - a[1]);
  }

  function rotationNote(stack) {
    const rotated = rotatedAddresses(stack.rows);
    if (!rotated.length) return "";
    return html`<div class="chip-row">${rotated.map(([ip, count]) => html`<span class="sig accent" title="Most likely one phone that changed its private address">${count} rotated private addresses on ${ip}</span>`)}</div>
        <div>Turn off Private Wi-Fi Address on your own phones for permanent names.</div>`;
  }

  /** Many look-alike phones as one calm card: settle them together, or open it to go one by one. */
  function stackCard(stack) {
    const key = `stack-${stack.home.id}`, open = ui.open.has(key);
    const ips = [...new Set(stack.rows.map((x) => x.ip_address).filter(Boolean))];
    return html`<div class="stack-card">
      <div class="deduce-icon">${hw("phone", "unknown", 32)}</div>
      <div class="deduce-main">
        <div class="deduce-head"><span class="deduce-label">${stackTitle(stack)}</span></div>
        <details class="gate-fold" ${keepOpen(`why-${key}`)}><summary><span>${ips.length ? html`<span class="mono">${nameList(ips, 2)}</span> · ` : ""}${stack.home.name}</span><span class="gate-more">Details ${icon("chevron")}</span></summary>
          <div class="gate-why"><div title="${EXPLAIN.randomised}">Usually family or visitors: phones hide their real address by default.</div>${rotationNote(stack)}</div></details>
      </div>
      <div class="gr-actions">
        ${readOnly() ? "" : html`<button type="button" class="btn-rec" data-action="batch-guest" data-ids="${stack.rows.map((x) => x.id).join(",")}">Mark all ${stack.rows.length} as guests</button>`}
        <button type="button" class="btn-subtle" data-action="toggle-open" data-key="${key}" aria-expanded="${open ? "true" : "false"}">${open ? "Collapse" : "Expand"}</button>
      </div>
    </div>
    ${open ? html`<div class="stack-rows">${stack.rows.map((x) => phoneRow(x))}</div>` : ""}`;
  }

  /** One phone or tablet behind a private address, with everything that can be done about it. */
  function phoneRow(x, age) {
    return html`<div class="group-row">
      <div class="gr-main"><div class="deduce-head"><span class="gr-title">${x.hostname || x.deduced_label || "Unnamed device"}</span>${telnetChip(x)}</div>${gateFold(x, age)}</div>
      ${readOnly() ? "" : html`<div class="gr-actions"><button type="button" class="btn-subtle" data-action="discovered" data-act="guest" data-id="${x.id}">${ACTION_TEXT.guest}</button>${flagButton(x)}${moreMenu(x, ["promote", "ignore"], { link: true })}</div>`}
    </div>`;
  }

  /** Private addresses not seen for a day, most likely ones a phone has stopped using. Folded
   * away and not counted as waiting, but nothing is deleted and nothing is decided. */
  function quietGate(rows) {
    if (!rows.length) return "";
    return html`<details class="quiet-gate" ${keepOpen("quiet-gate")}><summary>Auto-quieted rotated phones (${rows.length}) ${icon("chevron")}</summary>
      <div class="quiet-note"><span title="One that comes back joins the waiting list again.">Not seen for over 24 hours</span>
        ${rows.length > 1 && !readOnly() ? html`<button type="button" class="btn-subtle" data-action="batch-guest" data-ids="${rows.map((x) => x.id).join(",")}">Mark all ${rows.length} as guests</button>` : ""}</div>
      ${rows.map((x) => phoneRow(x, lastSeen(x)))}</details>`;
  }

  const lastSeen = (x) => `last seen ${ago(x.last_seen_at)}`;

  function guestRow(x) {
    return html`<div class="group-row">
      <div class="gr-media">${hw(discoveredIcon(x), "unknown", 32)}
      <div class="gr-main"><div class="deduce-head"><span class="gr-title">Guest: ${gateName(x, "unnamed device")}</span>${telnetChip(x)}</div>${gateFold(x, lastSeen(x))}</div></div>
      ${readOnly() ? "" : html`<div class="gr-actions">
        <button type="button" class="btn-subtle" data-action="discovered" data-act="promote" data-id="${x.id}">Track</button>
        <button type="button" class="btn-subtle" data-action="discovered" data-act="ignore" data-id="${x.id}">Forget</button>
      </div>`}</div>`;
  }

  /** A flagged device stays in view. Flagging blocks nothing, and the row says so. */
  function flaggedRow(x) {
    return html`<div class="group-row flagged">
      <div class="gr-media">${hw(discoveredIcon(x), "offline", 32)}
      <div class="gr-main"><div class="deduce-head"><span class="gr-title err">Flagged: ${gateName(x, "unnamed device")}</span>${telnetChip(x)}</div>${gateFold(x, lastSeen(x))}
        <div class="gr-sub">Not blocked. Home Pulse only records it: block its MAC in your router's admin page.</div></div></div>
      ${readOnly() ? "" : html`<div class="gr-actions">
        <button type="button" class="btn-subtle" data-action="discovered" data-act="promote" data-id="${x.id}">It's mine, track</button>
        <button type="button" class="btn-subtle" data-action="discovered" data-act="ignore" data-id="${x.id}">Ignore</button>
      </div>`}</div>`;
  }

  /** One line of history. The summary already says what happened, so the line under it only
   * adds where and when. */
  function eventRow(e, { open = true } = {}) {
    const address = e.ip_address && !e.summary.includes(e.ip_address) ? e.ip_address : "";
    return html`<div class="group-row">
      <div class="gr-media">${iconSlot(EVENT_ICONS[e.event_type] || "pulse", e.label)}
        <div class="gr-main"><div class="gr-title wrap">${e.summary}</div><div class="gr-sub">${[e.household_name, address].filter(Boolean).join(" · ")} · <span title="${istTime(e.created_at)}">${ago(e.created_at)}</span></div></div></div>
      ${open && e.device_id && deviceById(e.device_id) ? html`<button type="button" class="btn-subtle" data-action="open-device" data-id="${e.device_id}">Open</button>` : ""}
    </div>`;
  }

  function renderGatePanel() {
    const discovered = D().discovered.filter((x) => inScope(x.household_id));
    const pending = discovered.filter(isWaiting);
    const quiet = discovered.filter((x) => x.state === "pending" && x.is_quiet);
    const guests = discovered.filter((x) => x.state === "guest");
    const flagged = discovered.filter((x) => x.state === "quarantined");
    const { stacks, singles } = gateGroups(pending);
    const opened = stacks.filter((stack) => ui.open.has(`stack-${stack.home.id}`)).reduce((n, stack) => n + stack.rows.length, 0);
    // A long gate scrolls inside its panel; a short one does not, so its menus are never cut off.
    const long = stacks.length + singles.length + flagged.length + (guests.length > 2 ? 1 : guests.length) + opened + (ui.open.has("quiet-gate") ? quiet.length : 0) > 8;
    const analyzed = pending.length > 0 && pending.every((x) => x.deduced_source === "gemma4" || x.deduced_source === "llm");
    return html`
      <div class="group-panel gate-panel">
        <div class="group-head"><h4>Unknown device gate</h4>
          <div class="head-actions"><span class="head-meta">${pending.length} waiting${analyzed && canAsk() ? " · all analyzed" : ""}</span>
            ${readOnly() ? "" : html`<button type="button" class="btn-subtle bare" data-action="ai-settings" title="Choose which AI model identifies new devices">AI settings</button>`}
            ${pending.length && canAsk() ? html`<button type="button" class="btn-subtle" data-action="deduce-pending" title="Ask ${llmName()} about up to 10 waiting devices now. Only the maker part of each MAC, its name, its open services and what it announces are sent.">Identify with ${llmName()}</button>` : ""}</div></div>
        <div class="gate-list${long ? " bounded" : ""}" data-scroll="gate">
          ${pending.length ? [...stacks.map(stackCard), ...singles.map(deduceCard)]
            : html`<div class="group-row"><div class="gr-sub">No unknown devices waiting.</div></div>`}
          ${flagged.map(flaggedRow)}
          ${guests.length > 2 ? html`<details class="fold" ${keepOpen("guests")}><summary>${guests.length} guests ${icon("chevron")}</summary>${guests.map(guestRow)}</details>` : guests.map(guestRow)}
          ${quietGate(quiet)}
        </div>
      </div>`;
  }

  function renderSecurityView() {
    const discovered = D().discovered.filter((x) => inScope(x.household_id));
    const exposures = scopedDevices()
      .filter((d) => d.security_level !== "ok" || d.telnet_open || FIRMWARE_WEIGHT[d.firmware_state])
      .sort((a, b) => weight(b) - weight(a));
    const events = D().events.filter((e) => inScope(e.household_id));
    const homes = D().households.filter((h) => inScope(h.id));

    const checklist = (h) => {
      const checks = D().hardening.filter((c) => c.household_id === h.id);
      return html`<div class="group-panel">
        <div class="group-head"><h4>Safety checklist · ${h.name}</h4><span class="head-meta">${checks.filter((c) => c.verified).length}/${checks.length} verified</span></div>
        ${checks.map((c) => {
          const word = c.verified ? "Verified" : c.expired ? "Expired" : "Not yet", tone = c.verified ? "ok" : "warn";
          return html`<div class="hardening-item"><div class="gr-main"><div class="gr-title" title="${c.detail}${checkNote(c)}">${c.label}</div>${c.expired ? html`<div class="gr-sub">${checkNote(c).trim() || "Backup is over 30 days old."}</div>` : ""}</div>
            ${c.verified && c.verified_by === "backup" ? html`<span class="sig ok" title="Verified by the config backup in the vault. It lasts 30 days.">Verified</span>`
              : readOnly() ? html`<span class="sig ${tone}">${word}</span>`
                : html`<button type="button" class="sig ${tone}" data-action="hardening" data-id="${c.id}" title="Click to change">${word}</button>`}</div>`;
        })}
      </div>`;
    };

    return html`
      ${renderGatePanel()}

      <div class="sec-grid">
        <div class="group-panel">
          <div class="group-head"><h4>Network history</h4><span class="head-meta" title="Kept for 90 days. Times are India time (IST).">${plural(scope().events_24h, "event", "events")} in 24 h</span></div>
          <div class="ev-list${events.length > 6 ? " bounded" : ""}" data-scroll="history">
            ${events.length ? events.slice(0, ui.eventsShown).map((e) => eventRow(e))
              : html`<div class="group-row"><div class="gr-sub">Nothing yet.</div></div>`}
            ${events.length > ui.eventsShown ? html`<div class="group-row more-row"><button type="button" class="btn-subtle" data-action="more-events">Show older events</button></div>` : ""}
          </div>
        </div>
        <div class="panel-stack"><div class="group-panel">
          <div class="group-head"><h4>Attack surface &amp; firmware exposure</h4><span class="head-meta">${plural(exposures.length, "item", "items")}</span></div>
          ${exposures.length ? exposures.slice(0, 10).map((d) => html`<div class="group-row">
              <div class="gr-media">${hw(d.hw_icon, lookStatus(d), 32)}
                <div class="gr-main"><div class="gr-title">${d.name} <span class="mono soft">${d.ip_address || ""}</span></div><div class="gr-sub">${exposureText(d)}</div></div></div>
              <div class="gr-actions">${fixButton(d, findingsOf(d)[0])}<button type="button" class="btn-subtle" data-action="open-device" data-id="${d.id}">Inspect</button></div></div>`)
            : html`<div class="group-row"><div class="gr-sub">Nothing flagged.</div></div>`}
          ${exposures.length > 10 ? html`<div class="group-row more-row"><button type="button" class="btn-subtle" data-action="tab" data-tab="firmware">See all on Firmware</button></div>` : ""}
        </div>
        ${vendorsPanel([...scopedDevices(), ...discovered])}</div>
      </div>

      <div class="check-grid">${homes.length ? homes.map(checklist) : html`<div class="group-row"><div class="gr-sub">Add a home to get its safety checklist.</div></div>`}</div>`;
  }

  /** Who made the network parts in the home and where those makers are from: one calm line per
   * maker, the most common first. A device whose maker is unknown is counted, never guessed. */
  function vendorsPanel(rows) {
    const makers = new Map();
    rows.filter((x) => x.vendor_maker).forEach((x) => {
      const maker = makers.get(x.vendor_maker) || { ...x, count: 0 };
      makers.set(x.vendor_maker, { ...maker, count: maker.count + 1 });
    });
    const list = [...makers.values()].sort((a, b) => b.count - a.count || a.vendor_maker.localeCompare(b.vendor_maker));
    const unknown = rows.length - list.reduce((n, maker) => n + maker.count, 0);
    const row = (maker) => html`<div class="group-row"><div class="gr-main"><div class="gr-title">${maker.vendor_maker}</div><div class="gr-sub">${originText(maker) || "Country not certain"}</div></div><span class="head-meta">${plural(maker.count, "device", "devices")}</span></div>`;
    return html`<div class="group-panel">
      <div class="group-head"><h4 title="Where each brand is from, not where the device was made.">Vendors &amp; origin</h4><span class="head-meta">${plural(list.length, "maker", "makers")}</span></div>
      ${list.length ? list.slice(0, 5).map(row) : html`<div class="group-row"><div class="gr-sub">No maker is known yet.</div></div>`}
      ${list.length > 5 ? html`<details class="fold" ${keepOpen("vendors")}><summary>${plural(list.length - 5, "more maker", "more makers")} ${icon("chevron")}</summary>${list.slice(5).map(row)}</details>` : ""}
      ${unknown ? html`<div class="panel-foot">${plural(unknown, "device has", "devices have")} no known maker</div>` : ""}
    </div>`;
  }

  const FIRMWARE_WEIGHT = { vendor_eol: 4, update_available: 3, check_due: 1 };
  function weight(d) {
    return (d.security_level === "err" ? 8 : d.security_level === "warn" ? 4 : 0) + (d.telnet_open ? 5 : 0) + (FIRMWARE_WEIGHT[d.firmware_state] || 0);
  }

  function exposureText(d) {
    const parts = [];
    if (d.telnet_open) parts.push("Telnet (port 23) is open: logins travel without encryption");
    if (d.security_level !== "ok") parts.push(d.security_note || labelOf("security_levels", d.security_level));
    if (d.firmware_state === "vendor_eol") parts.push(eolText(d.firmware));
    if (d.firmware_state === "update_available") parts.push(`Firmware update available${d.firmware.latest_version ? `: ${d.firmware.latest_version}` : ""}`);
    if (d.firmware_state === "check_due") parts.push(d.firmware.last_verified_at ? `Firmware last verified ${ago(d.firmware.last_verified_at)}` : "Firmware never verified");
    return parts.join(" · ");
  }

  // ------------------------------------------------------------------ DNS & Updates sub-tabs

  const UPDATES_LABELS = { traffic: "AdGuard DNS", firmware: "Firmware", renewals: "Renewals & Vault", security: "Safety", households: "Homes & Probes" };

  /** The sub-pages inside DNS & Updates (Updates for a viewer). Each keeps its own URL. */
  function updatesTabs() {
    const s = scope();
    const alerts = scopedDevices().filter((d) => d.security_level === "err").length;
    const secUrgent = s.flagged + alerts > 0;
    const counts = {
      traffic: readOnly() ? [0, ""] : trafficCount(),
      firmware: [s.firmware_eol + s.firmware_updates + s.firmware_due, ""],
      renewals: [s.renewals_due, ""],
      security: [s.pending + s.flagged + alerts, secUrgent ? "alert" : "warn"],
      households: [s.sites_silent, "alert"],
    };
    return html`<nav class="subtabs" aria-label="${tabLabel("updates")}">${updatesTabsList().map((tab) => html`<a class="subtab${ui.tab === tab ? " active" : ""}" href="/${tab}" data-action="tab" data-tab="${tab}"${ui.tab === tab ? raw(' aria-current="page"') : ""}>${UPDATES_LABELS[tab]}${counts[tab][0] ? html`<span class="nav-count ${counts[tab][1]}">${counts[tab][0]}</span>` : ""}</a>`)}</nav>`;
  }

  // ------------------------------------------------------------------ firmware tab

  const TIER_TEXT = { auto: "Automatic", tracked: "Version tracked", checkin: "Check by hand" };
  const TIER_TITLE = { auto: "Compared with endoflife.date when you press Check", tracked: "Compared with the latest version from the vendor's page", checkin: "A reminder to look for an update yourself" };

  const eolText = (fw) => (fw.eol_date ? `Security support ended ${fw.eol_date}` : "Security support has ended");

  function firmwareChip(d) {
    if (!d.firmware) return chip("muted", "Not set up");
    if (d.firmware_state === "vendor_eol") return html`<span class="sig warn" title="${eolText(d.firmware)}">${labelOf("firmware_states", "vendor_eol")}</span>`;
    const tone = { update_available: "warn", check_due: "warn", up_to_date: "ok" }[d.firmware_state] || "muted";
    return chip(tone, labelOf("firmware_states", d.firmware_state));
  }

  /** On a phone each row of a table is a card, which leaves out the cells with nothing to say. */
  const blank = (value) => (value ? "" : " blank");

  function versionCell(version) {
    if (!version) return "–";
    const age = buildAge(version);
    return html`${version}${age ? html` <span class="age" title="How old this build is, from the date in its version">${age}</span>` : ""}`;
  }

  /** Firmware as a to-do list: what needs doing first, and no column that has nothing to say. */
  function renderFirmwareView() {
    const order = { vendor_eol: 0, update_available: 1, check_due: 2, unknown: 3, up_to_date: 4 };
    const list = scopedDevices().slice().sort((a, b) => (order[a.firmware_state] ?? 5) - (order[b.firmware_state] ?? 5) || a.name.localeCompare(b.name));
    if (!list.length) return html`<div class="card empty-state">No devices yet.</div>`;
    const count = (state) => list.filter((d) => (d.firmware ? d.firmware_state : "none") === state).length;
    const summary = [
      count("vendor_eol") && `${count("vendor_eol")} past vendor support`,
      count("update_available") && plural(count("update_available"), "update available", "updates available"),
      count("check_due") && `${count("check_due")} to check`, count("unknown") && `${count("unknown")} unknown`,
      count("none") && `${count("none")} not set up`,
    ].filter(Boolean).join(" · ");
    const any = (test) => list.some((d) => d.firmware && test(d.firmware));
    const latest = any((fw) => fw.latest_version), verified = any((fw) => fw.last_verified_at || fw.last_checked_at);
    const actions = !readOnly() || any((fw) => safeUrl(fw.release_url));
    return html`
      <p class="fw-summary">${summary || `All ${list.length} verified`}</p>
      <div class="tbl-wrap"><table class="hp-tbl fw-tbl">
        <thead><tr><th>Device</th><th>Tracking</th><th>Installed</th>${latest ? html`<th>Latest known</th>` : ""}${verified ? html`<th>Owner verified</th>` : ""}<th>State</th>${actions ? html`<th class="tbl-right">Action</th>` : ""}</tr></thead>
        <tbody>${list.map((d) => {
          const fw = d.firmware;
          const vendor = fw && safeUrl(fw.release_url);
          return html`<tr class="static-row">
            <td><div class="cell-hw">${hw(d.hw_icon, lookStatus(d), 30)}<div><button type="button" class="cell-name cell-link" data-action="open-device" data-id="${d.id}">${d.name}</button><div class="cell-sub">${d.household_name}${d.ip_address ? html` · <span class="mono">${d.ip_address}</span>` : ""}</div></div></div></td>
            <td class="cell-muted${blank(fw)}" data-label="Tracking" title="${fw ? TIER_TITLE[fw.tier] : ""}">${fw ? TIER_TEXT[fw.tier] : "–"}</td>
            <td class="mono${blank(fw && fw.current_version)}" data-label="Installed">${versionCell(fw && fw.current_version)}</td>
            ${latest ? html`<td class="mono${blank(fw && fw.latest_version)}" data-label="Latest known">${versionCell(fw && fw.latest_version)}</td>` : ""}
            ${verified ? html`<td class="cell-muted${blank(fw)}" data-label="Owner verified">${fw && fw.last_verified_at ? ago(fw.last_verified_at) : "Never"}${fw && fw.last_checked_at ? html`<div class="cell-sub">Source checked ${ago(fw.last_checked_at)}</div>` : ""}</td>` : ""}
            <td data-label="State">${firmwareChip(d)}${d.firmware_state === "vendor_eol" ? html`<div class="cell-sub">${eolText(fw)}</div>` : ""}</td>
            ${actions ? html`<td class="tbl-right"><div class="tbl-actions">
              ${vendor ? html`<a class="btn-subtle" href="${vendor}" target="_blank" rel="noopener noreferrer">Vendor page ${icon("ext")}</a>` : ""}
              ${readOnly() ? "" : html`${fw && fw.eol_product ? html`<button type="button" class="btn-subtle" data-action="fw-eol" data-id="${d.id}">Check endoflife.date</button>` : ""}
              ${fw ? html`<button type="button" class="btn-subtle" data-action="fw-verify" data-id="${d.id}">Mark verified</button>` : html`<button type="button" class="btn-subtle" data-action="fw-setup" data-id="${d.id}">Set up</button>`}`}
            </div></td>` : ""}
          </tr>`;
        })}</tbody></table></div>`;
  }

  // ------------------------------------------------------------------ traffic tab (owner only)

  const HOUR = 3600000;
  const DNS_TONE = { malware_blocked: "warn", p2p_cloud: "warn", night_burst: "warn", mystery_iot_clue: "accent" };
  const DNS_SEVERITY = { malware_blocked: "high", p2p_cloud: "medium", night_burst: "low", mystery_iot_clue: "low" };
  const DOMAIN_TONE = { vendor_cloud: "accent", tracker: "warn", malware: "warn", p2p: "warn", normal: "muted" };
  const DNS_FILTERS = [
    ["all", "All Devices", () => true], ["review", "Needs Review", (c) => c.anomaly_kind],
    ["threats", "Blocked Threats", (c) => c.malware_24h > 0], ["mystery", "Mystery IoT Clue", (c) => c.anomaly_kind === "mystery_iot_clue"],
  ];
  const number = (n) => n.toLocaleString("en-IN");
  function blockedShare(asked, blocked) {
    const share = asked ? (blocked / asked) * 100 : 0;
    return `${share && share < 0.1 ? "under 0.1" : share.toFixed(1)}%`;
  }
  const dnsKey = (c) => `${c.household_id}|${c.client_ip}`;
  const dnsClient = (key) => D().traffic.clients.find((c) => dnsKey(c) === key);
  const dnsClients = () => D().traffic.clients.filter((c) => inScope(c.household_id));

  /** Amber at most: what AdGuard blocked is dealt with, and the rest are hints. */
  function trafficCount() {
    const flagged = dnsClients().filter((c) => c.anomaly_kind);
    return [flagged.length, "warn", `${plural(flagged.length, "device", "devices")} with something worth a look`];
  }

  /** What a device looked up, as the case it opens: the same case from the tab, the device's panel
   * and the Guardian Brief. */
  function dnsFinding(c) {
    const kind = c.anomaly_kind;
    const who = c.device_id ?? (c.discovered_id != null ? `d${c.discovered_id}` : c.client_ip);
    return {
      household_id: c.household_id, device_id: c.device_id, discovered_id: c.discovered_id, kind: "dns_anomaly",
      issue_key: `dns:${c.household_id}:${who}:${kind || "review"}`, severity: DNS_SEVERITY[kind] || "low", source: "probe",
      title: cut(`${kind ? labelOf("dns_anomaly_kinds", kind) : "DNS lookups"}: ${c.display_name}`, 140), summary: cut(c.anomaly_summary, 600),
    };
  }
  const dnsCaseButton = (c) => html`<button type="button" class="btn-subtle" data-action="case-dns" data-key="${dnsKey(c)}">${caseFor(dnsFinding(c)) ? "Open case" : "Fix / Reply (Action Case)"}</button>`;

  /** One column per hour, drawn upwards from the bottom. ``stacks`` holds for each hour its parts,
   * lowest first, as [class, count]; ``tips`` what the hour says when pointed at. The heights are
   * plain SVG attributes, and even one lookup shows. */
  function hourBars(stacks, tips, { height, label }) {
    const step = 30, gap = 2;
    const top = Math.max(1, ...stacks.map((parts) => parts.reduce((sum, [, n]) => sum + n, 0)));
    return html`<svg class="dns-bars" viewBox="0 0 ${step * stacks.length} ${height}" preserveAspectRatio="none" role="img" aria-label="${label}">
      <line class="dns-grid" x1="0" y1="0.5" x2="${step * stacks.length}" y2="0.5"/><line class="dns-grid" x1="0" y1="${height / 2}" x2="${step * stacks.length}" y2="${height / 2}"/>
      ${stacks.map((parts, i) => {
        let y = height;
        return html`<g><title>${tips[i]}</title><rect class="dns-hour" x="${i * step}" y="0" width="${step}" height="${height}"/>${parts.filter(([, n]) => n > 0).map(([tone, n]) => {
          const tall = Math.min(y, Math.max(3, (n / top) * (height - 6)));
          y -= tall;
          const drawn = html`<rect class="${tone}" x="${i * step + 4}" y="${y.toFixed(1)}" width="${step - 8}" height="${tall.toFixed(1)}"/>`;
          y = Math.max(0, y - gap);
          return drawn;
        })}</g>`;
      })}</svg>`;
  }

  /** The hours of a day of counters that ends with the hour ``stamp`` is in (AdGuard counts whole
   * UTC hours, which start at half past in India). */
  const hoursUntil = (stamp) => Array.from({ length: 24 }, (_, i) => (Math.floor(Date.parse(stamp) / HOUR) - 23 + i) * HOUR);
  const hourText = (start) => `${CLOCK.format(start)} to ${CLOCK.format(start + HOUR)} IST`;
  const isNight = (start) => { const hour = Number(CLOCK.format(start).slice(0, 2)); return hour >= 1 && hour < 5; };
  const hourMarks = (starts) => html`<div class="hours-foot">${[0, 6, 12, 18].map((i) => html`<span>${CLOCK.format(starts[i])}</span>`)}<span>now</span></div>`;
  const dnsLegend = (entries) => html`<div class="chart-key" role="note" aria-label="What the colors mean">${entries.map(([tone, text]) => html`<span><span class="dot ${tone}"></span>${text}</span>`)}</div>`;

  function dnsDay(homes) {
    const starts = hoursUntil(D().now);
    const at = (key, i) => homes.reduce((sum, h) => sum + h.hourly[key][i], 0);
    const hours = starts.map((_, i) => ({ all: at("queries", i), blocked: at("blocked", i), malware: at("malware", i) }));
    const busiest = Math.max(...hours.map((h) => h.all));
    const stacks = hours.map((h) => [["dns-allowed", h.all - h.blocked], ["dns-blocked", h.blocked - h.malware], ["dns-malware", h.malware]]);
    const tips = hours.map((h, i) => `${hourText(starts[i])}: ${number(h.all)} lookups, ${number(h.blocked)} blocked${h.malware ? `, ${number(h.malware)} of them malware or phishing` : ""}`);
    return html`<section class="card dns-day" aria-label="24-hour DNS activity">
      <div class="dpanel-head"><span>24-Hour DNS Activity</span><span class="mono">busiest hour ${number(busiest)} lookups</span></div>
      ${hourBars(stacks, tips, { height: 160, label: `DNS lookups per hour for the last 24 hours. Busiest hour: ${number(busiest)}.` })}
      ${hourMarks(starts)}
      ${dnsLegend([["dns-allowed", "Blue: Allowed"], ["dns-blocked", "Amber: Blocked ads/trackers"], ["dns-malware", "Red: Blocked malware/anomaly"]])}
    </section>`;
  }

  const statTile = (x) => html`<div class="kpi" title="${x.title}">${kpiFace(x)}</div>`;

  /** Homes that went quiet or have the filter switched off: said, not hidden. One that never had
   * AdGuard Home is counted, and named, in the coverage tile. */
  function trafficNotes(homes) {
    const notes = homes.flatMap((h) => [
      !h.hourly && h.reported_at && `${h.name}: last DNS summary ${ago(h.reported_at)}, not counted`,
      h.is_stale && `${h.name}: last summary ${ago(h.reported_at)}, unknown since`,
      h.hourly && !h.protection_enabled && `${h.name}: blocking is switched off in AdGuard Home`,
    ]).filter(Boolean);
    return notes.length ? html`<div class="dpanel-note dns-notes">${notes.map((note) => html`<div>${note}</div>`)}</div>` : "";
  }

  function trafficSetup() {
    return html`<section class="card dns-setup"><h4>AdGuard Home has not reported yet</h4>
        <p>It is a DNS filter that runs in your own home and refuses to look up known bad sites. Once it runs, this tab shows which device looked up what.</p>
        <ol class="dns-steps">
          <li><b>Run it on the home's Mac mini</b>, next to the site probe, with malware and phishing blocking only.</li>
          <li><b>Point the router at it</b>, in its LAN or DHCP settings. Primary DNS: the Mac mini's address. Secondary DNS: <span class="mono">1.1.1.2</span>, so the internet keeps working when the Mac mini is off.</li>
          <li><b>Let the site probe read it.</b> Start the probe with <span class="mono">--adguard-url http://127.0.0.1:3000</span>.</li>
        </ol></section>`;
  }

  /** Protection mode, filter-list freshness, and upstream DNS per home (when probe >= 0.7.1). */
  function trafficHealth(homes) {
    const withHealth = homes.filter((h) => h.health);
    if (!withHealth.length) return "";
    return html`<section class="dns-health-stack" aria-label="AdGuard protection and list health">${withHealth.map((h) => {
      const m = h.health;
      const filtOn = m.filtering_enabled;
      const lists = m.filter_lists_count;
      const rules = m.filter_rules_count;
      const sb = m.safebrowsing_enabled;
      const activeLists = filtOn === true && typeof lists === "number" ? lists : 0;
      const rawTone = !h.protection_enabled ? "warn" : sb === true ? "ok" : "muted";
      const shieldTone = h.is_stale ? "muted" : rawTone;
      const shieldText = !h.protection_enabled
        ? "Protection off"
        : sb === null && filtOn === null ? "Protection details not reported"
        : sb === true && filtOn === null ? "Browsing Security on"
        : sb === true && activeLists === 0 ? "Level 1 · Browsing Security on"
        : sb === true ? `Browsing Security + ${plural(activeLists, "list", "lists")}`
        : sb === false && filtOn === false ? "Filter lists off"
        : activeLists > 0 ? `${plural(activeLists, "filter list", "filter lists")} active`
        : sb === false && filtOn === true && lists === 0 ? "Monitoring only"
        : "Protection details not reported";
      const refreshText = m.filter_refresh_hours === 0
        ? " · auto-refresh off"
        : typeof m.filter_refresh_hours === "number" ? ` · ${m.filter_refresh_hours}h auto-refresh` : "";
      const updatedOk = typeof m.lists_last_updated === "string" && Number.isFinite(Date.parse(m.lists_last_updated));
      const updatedText = updatedOk ? ` · updated ${ago(m.lists_last_updated)}` : "";
      const listDetail = filtOn === false
        ? `Filter lists off${refreshText}`
        : typeof lists !== "number" ? "Filter lists not reported"
        : lists > 0
          ? `${plural(lists, "list", "lists")}${typeof rules === "number" ? ` (${number(rules)} rules)` : ""}${refreshText}${updatedText}`
          : `0 ad/tracker lists${refreshText}`;
      const upstream = (m.upstream_dns || []).length ? `Upstream ${m.upstream_dns.join(", ")}` : "";
      const speed = h.avg_processing_ms !== null && h.avg_processing_ms !== undefined ? `${Math.round(h.avg_processing_ms)} ms avg` : "";
      const meta = [listDetail, upstream, speed, h.reported_at ? `synced ${ago(h.reported_at)}` : ""].filter(Boolean);
      return html`<div class="card dns-health-row">
        <div class="dns-health-main">
          <span class="dns-health-home">${h.name}</span>
          ${m.version ? html`<span class="mono dns-health-ver">AdGuard Home ${m.version}</span>` : ""}
          ${chip(shieldTone, shieldText)}
        </div>
        <div class="dns-health-meta">${meta.join(" · ")}</div>
      </div>`;
    })}</section>`;
  }

  function oledSparkline(heard, eff) {
    const mode = ui.traffic.oledMode || "24h";
    if (mode === "15d") {
      const days = (eff && eff.daily_15d) || [];
      const maxQ = Math.max(1, ...days.map((d) => d.queries || 0));
      const cells = days.map((d, i) => {
        const x = 6 + i * 32;
        const rows = d.has_data && d.queries > 0 ? Math.max(1, Math.min(7, Math.round((d.queries / maxQ) * 7))) : 0;
        const blkRows = d.blocked > 0 && rows > 0 ? Math.min(rows, Math.max(1, Math.round((d.blocked / Math.max(1, d.queries)) * rows))) : 0;
        const rects = Array.from({ length: 7 }, (_, r) => {
          const y = 50 - r * 7;
          let cls = "oled-px-empty";
          if (r < rows) cls = r >= rows - blkRows ? "oled-px-blk" : (r < rows - 2 ? "oled-px-dim" : "oled-px-ok");
          return `<rect class="${cls}" x="${x}" y="${y}" width="24" height="5"/>`;
        }).join("");
        const tip = `${d.day}: ${number(d.queries)} lookups, ${number(d.blocked)} blocked`;
        const lbl = i === 0 || i === 7 || i === 14 ? `<text class="oled-px-lbl" x="${x + 12}" y="70" text-anchor="middle">${escapeText(d.day.slice(5))}</text>` : "";
        return `<g><title>${escapeText(tip)}</title>${rects}${lbl}</g>`;
      }).join("");
      return `<div class="oled-spark-wrap">
        <div class="oled-spark-head"><span>15-DAY EFFECTIVENESS TREND</span><span class="oled-spark-legend">ORANGE = BLOCKED (MIN 1 PX)</span></div>
        <svg class="oled-spark-svg" viewBox="0 0 492 76" role="img" aria-label="15-day DNS lookup and blocking trend">${cells}</svg>
      </div>`;
    }
    const qSeries = Array.from({ length: 24 }, (_, i) => heard.reduce((t, h) => t + ((h.hourly && h.hourly.queries && h.hourly.queries[i]) || 0), 0));
    const bSeries = Array.from({ length: 24 }, (_, i) => heard.reduce((t, h) => t + ((h.hourly && h.hourly.blocked && h.hourly.blocked[i]) || 0), 0));
    const maxQ = Math.max(1, ...qSeries);
    const starts = hoursUntil(D().now);
    const cells = qSeries.map((q, i) => {
      const x = 4 + i * 20;
      const rows = q > 0 ? Math.max(1, Math.min(7, Math.round((q / maxQ) * 7))) : 0;
      const blk = bSeries[i] || 0;
      const blkRows = blk > 0 && rows > 0 ? Math.min(rows, Math.max(1, Math.round((blk / Math.max(1, q)) * rows))) : 0;
      const rects = Array.from({ length: 7 }, (_, r) => {
        const y = 50 - r * 7;
        let cls = "oled-px-empty";
        if (r < rows) cls = r >= rows - blkRows ? "oled-px-blk" : (r < rows - 2 ? "oled-px-dim" : "oled-px-ok");
        return `<rect class="${cls}" x="${x}" y="${y}" width="15" height="5"/>`;
      }).join("");
      const lbl = i % 6 === 0 || i === 23 ? `<text class="oled-px-lbl" x="${x + 7}" y="70" text-anchor="middle">${escapeText(hourText(starts[i]).slice(0, 5))}</text>` : "";
      return `<g><title>${escapeText(`${hourText(starts[i])}: ${number(q)} lookups, ${number(blk)} blocked`)}</title>${rects}${lbl}</g>`;
    }).join("");
    return `<div class="oled-spark-wrap">
      <div class="oled-spark-head"><span>24H QUERY PULSE (HOURLY · IST)</span><span class="oled-spark-legend">ORANGE = BLOCKED (MIN 1 PX)</span></div>
      <svg class="oled-spark-svg" viewBox="0 0 488 76" role="img" aria-label="24-hour hourly DNS query and block pulse">${cells}</svg>
    </div>`;
  }

  function oledConsole(heard, eff) {
    const sum = (k) => heard.reduce((t, h) => t + (h[k] || 0), 0);
    const asked = sum("queries_24h"), blocked = sum("blocked_24h");
    const withHealth = heard.filter((h) => h.health && typeof h.health === "object");
    const rulesKnown = withHealth.some((h) => typeof h.health.filter_rules_count === "number");
    const rules = withHealth.reduce((t, h) => t + (typeof h.health.filter_rules_count === "number" ? h.health.filter_rules_count : 0), 0);
    const listCount = withHealth.reduce((t, h) => t + (typeof h.health.filter_lists_count === "number" ? h.health.filter_lists_count : 0), 0);
    const pausedHomes = heard.filter((h) => h.protection_enabled === false).length;
    const anyLists = withHealth.some((h) => h.health.filtering_enabled !== false && (h.health.filter_rules_count || 0) > 0);
    let modeLabel = "UNKNOWN", modeCls = "oled-val-warn";
    if (pausedHomes === heard.length) {
      modeLabel = "PAUSED";
    } else if (pausedHomes > 0) {
      modeLabel = `${pausedHomes}/${heard.length} PAUSED`;
    } else if (!withHealth.length) {
      modeLabel = "UNKNOWN";
    } else if (anyLists) {
      modeLabel = "L2 ACTIVE";
      modeCls = "oled-val-ok";
    } else {
      modeLabel = "L1 BASIC";
      modeCls = "oled-val-ok";
    }
    const rulesSub = !withHealth.length ? "health not reported" : listCount ? `${plural(listCount, "filter list", "filter lists")}` : "0 filter lists";
    const verdict = (eff && eff.verdict) || "no_traffic";
    const vCls = verdict === "working" ? "ok" : (verdict === "idle_zero_blocks" || verdict === "partial_paused") ? "warn" : "idle";
    const recent = ui.traffic.recentData && ui.traffic.recentData.items && ui.traffic.recentData.items[0];
    const latestSync = heard.map((h) => h.reported_at).filter(Boolean).sort().pop();
    const tickerText = recent
      ? `${istClockSec(recent.asked_at)} IST · ${recent.device_name} -> ${recent.domain} · ${recent.blocked ? "BLOCKED" : "ALLOWED"}`
      : (latestSync ? `Synced ${ago(latestSync)} · waiting for query feed lines` : "Waiting for latest query snapshot…");
    return html`<section class="oled-console" aria-label="Hardware OLED DNS Monitor">
      <div class="oled-head">
        <div class="oled-stats">
          <div class="oled-stat">
            <div class="oled-label">Mode // Status</div>
            <div class="oled-val ${modeCls}">${modeLabel}</div>
            <div class="oled-sub">${heard.filter((h) => h.connected).length} / ${heard.length} homes online</div>
          </div>
          <div class="oled-stat">
            <div class="oled-label">Filter Rules</div>
            <div class="oled-val">${rulesKnown ? number(rules) : "–"}</div>
            <div class="oled-sub">${rulesSub}</div>
          </div>
          <div class="oled-stat">
            <div class="oled-label">24h Lookups</div>
            <div class="oled-val">${number(asked)}</div>
            <div class="oled-sub">${eff && eff.days_tracked ? `${eff.days_tracked}d tracked` : "rolling 24h"}</div>
          </div>
          <div class="oled-stat">
            <div class="oled-label">Blocked (24h)</div>
            <div class="oled-val ${blocked ? "oled-val-blk" : "oled-val-warn"}">${number(blocked)}</div>
            <div class="oled-sub">${blockedShare(asked, blocked)} stopped</div>
          </div>
        </div>
        <div class="oled-mode-group" role="group" aria-label="OLED chart window">
          <button type="button" class="oled-mode-btn ${ui.traffic.oledMode === "24h" ? "active" : ""}" data-action="oled-mode" data-mode="24h">24h Pulse</button>
          <button type="button" class="oled-mode-btn ${ui.traffic.oledMode === "15d" ? "active" : ""}" data-action="oled-mode" data-mode="15d">15-Day Trend</button>
        </div>
      </div>
      <div class="oled-verdict-bar ${vCls}">
        <span>${(eff && eff.verdict_label) || "Checking…"}</span>
        <span class="oled-verdict-detail">${(eff && eff.verdict_detail) || ""}</span>
      </div>
      ${raw(oledSparkline(heard, eff))}
      <div class="oled-ticker">
        <div class="oled-ticker-line" title="${tickerText}"><span class="oled-pulse-dot ${ui.traffic.liveAuto ? "" : "paused"}"></span><span>${tickerText}</span></div>
        <div class="oled-ticker-actions">
          <button type="button" class="oled-mini-btn ${ui.traffic.liveAuto ? "active" : ""}" data-action="dns-live-toggle">${ui.traffic.liveAuto ? "Auto-sync 60s: On" : "Auto-sync: Paused"}</button>
          <button type="button" class="oled-mini-btn" data-action="dns-refresh">Refresh</button>
        </div>
      </div>
      ${!readOnly() && heard.length ? oledControlRow(heard, pausedHomes, anyLists) : ""}
    </section>`;
  }

  function oledControlRow(heard, pausedHomes, anyLists) {
    const cmds = (ui.traffic.rulesData && ui.traffic.rulesData.commands) || [];
    const visibleCmds = cmds.filter((c) => c.status !== "superseded");
    const pending = visibleCmds.filter((c) => c.status === "pending");
    const recentDone = visibleCmds.find((c) => c.status !== "pending" && actedAgoMs(c.applied_at || c.created_at) < ACTION_CLEAR_MS);
    const targetHome = ui.home !== "all" ? heard.find((h) => String(h.id) === ui.home) : heard[0];
    if (!targetHome) return "";
    const isPaused = targetHome.protection_enabled === false;
    const isL2 = Boolean(targetHome.health && targetHome.health.filtering_enabled !== false && (targetHome.health.filter_rules_count || 0) > 0);
    const dis = ui.traffic.controlBusy ? raw(" disabled") : "";
    return html`<div class="oled-ctrl-row" role="group" aria-label="AdGuard DNS controls">
      <span class="oled-label">Control · ${targetHome.name} //</span>
      <button type="button" class="oled-mini-btn ${!isPaused && !isL2 ? "active" : ""}" data-action="dns-control" data-cmd="level" data-level="1" data-home="${targetHome.id}"${dis}>L1 · Basic</button>
      <button type="button" class="oled-mini-btn ${!isPaused && isL2 ? "active" : ""}" data-action="dns-control" data-cmd="level" data-level="2" data-home="${targetHome.id}"${dis}>L2 · Ads &amp; Trackers</button>
      ${isPaused
        ? html`<button type="button" class="oled-mini-btn active" data-action="dns-control" data-cmd="resume" data-home="${targetHome.id}"${dis}>Resume Protection</button>`
        : html`<button type="button" class="oled-mini-btn" data-action="dns-control" data-cmd="pause" data-home="${targetHome.id}"${dis}>Pause 15m</button>`}
      ${pending.length ? html`<span class="oled-cmd-note">${plural(pending.length, "command", "commands")} queued for probe</span>`
        : recentDone ? html`<span class="oled-cmd-note">Last action ${recentDone.status} · clears in ${minsLeft(recentDone.applied_at || recentDone.created_at)}m</span>` : ""}
    </div>`;
  }

  function dnsExplorerQuery({ forCsv = false, offset = 0, limit = 50 } = {}) {
    const p = new URLSearchParams();
    if (ui.home !== "all") p.set("household_id", ui.home);
    const tab = ui.traffic.explorerTab || "all";
    const status = tab === "live" ? "all" : tab;
    p.set("status", status);
    const q = (ui.traffic.search || "").trim();
    if (q) p.set("q", q);
    if (ui.traffic.device) p.set("device", ui.traffic.device);
    p.set("sort", ui.traffic.sort || "count");
    if (!forCsv) {
      p.set("limit", String(Math.max(1, Math.min(200, limit))));
      p.set("offset", String(Math.max(0, offset)));
    }
    return p.toString();
  }

  function dnsExplorerScopeKey() {
    return `${ui.home}|${ui.traffic.explorerTab || "all"}|${(ui.traffic.search || "").trim()}|${ui.traffic.device || ""}|${ui.traffic.sort || "count"}`;
  }

  let explorerSeq = 0;
  let dnsTickerTimer = null;
  function scheduleDnsTicker() {
    clearTimeout(dnsTickerTimer);
    dnsTickerTimer = null;
    if (readOnly() || ui.tab !== "traffic" || !ui.traffic.liveAuto || typeof fetch !== "function") {
      return;
    }
    dnsTickerTimer = setTimeout(() => {
      if (!document.hidden && !readOnly() && ui.tab === "traffic" && ui.traffic.liveAuto && !busy()) {
        loadDnsExplorer({ force: true, silent: true });
      }
      scheduleDnsTicker();
    }, 60000);
    if (dnsTickerTimer && typeof dnsTickerTimer.unref === "function") dnsTickerTimer.unref();
  }
  async function loadDnsExplorer({ force = false, silent = false, append = false } = {}) {
    if (readOnly() || ui.tab !== "traffic") return false;
    const key = dnsExplorerScopeKey();
    const sameKey = ui.traffic.explorerKey === key && ui.traffic.domainsData;
    if (!force && !append && sameKey) return true;
    const mySeq = ++explorerSeq;
    const existingItems = sameKey ? (ui.traffic.domainsData.items || []) : [];
    const offset = append ? existingItems.length : 0;
    const targetCount = append ? 50 : Math.max(50, existingItems.length || 50);
    const rp = new URLSearchParams();
    if (ui.home !== "all") rp.set("household_id", ui.home);
    const q = (ui.traffic.search || "").trim();
    if (q) rp.set("q", q);
    if (ui.traffic.device) rp.set("device", ui.traffic.device);
    rp.set("limit", "100");
    const rUrl = `/api/ui/traffic/recent?${rp.toString()}`;
    try {
      const fetchDomains = async () => {
        if (append || targetCount <= 200) {
          return api("GET", `/api/ui/traffic/domains?${dnsExplorerQuery({ offset, limit: targetCount })}`);
        }
        let collected = [], first = null;
        while (collected.length < targetCount) {
          const batch = Math.min(200, targetCount - collected.length);
          const page = await api("GET", `/api/ui/traffic/domains?${dnsExplorerQuery({ offset: collected.length, limit: batch })}`);
          if (!first) first = page;
          const rows = page.items || [];
          collected = [...collected, ...rows];
          if (rows.length < batch || collected.length >= page.total) break;
        }
        return { ...first, items: collected };
      };
      const [domainsRes, recentRes] = await Promise.all([
        fetchDomains(),
        api("GET", rUrl),
      ]);
      if (mySeq !== explorerSeq) return "superseded";
      if (append && existingItems.length) {
        const seen = new Set(existingItems.map((x) => `${x.household_id}:${x.domain}`));
        const extra = (domainsRes.items || []).filter((x) => !seen.has(`${x.household_id}:${x.domain}`));
        ui.traffic.domainsData = { ...domainsRes, items: [...existingItems, ...extra], home: ui.home };
      } else {
        ui.traffic.domainsData = { ...domainsRes, home: ui.home };
      }
      ui.traffic.recentData = recentRes;
      ui.traffic.explorerKey = key;
      ui.traffic.explorerError = null;
      if (!ui.traffic.rulesData || force) loadCustomRules({ silent: true });
      if (!ui.traffic.hageziData) loadHageziList({ silent: true });
      if (ui.tab === "traffic") render();
      return true;
    } catch (error) {
      if (mySeq !== explorerSeq) return "superseded";
      ui.traffic.explorerError = error.message || "Could not load DNS list.";
      if (!silent && ui.tab === "traffic") render();
      return false;
    }
  }

  async function exportDnsCsv() {
    try {
      const res = await fetch(`/api/ui/traffic/domains.csv?${dnsExplorerQuery({ forCsv: true })}`, {
        headers: { "X-Requested-With": "home-pulse" },
        cache: "no-store",
      });
      if (!res.ok) throw new Error(`Export failed (HTTP ${res.status}).`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "home-pulse-dns-domains.csv";
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      toast("Exported DNS domain CSV.");
    } catch (error) {
      toast(error.message, true);
    }
  }

  function dnsExplorerCard(clients) {
    const data = ui.traffic.domainsData;
    const recent = ui.traffic.recentData;
    const counts = (data && data.counts) || { all: 0, blocked: 0, allowed: 0, malware: 0 };
    const tab = ui.traffic.explorerTab || "all";
    const tabs = [
      ["all", "All", counts.all],
      ["blocked", "Blocked", counts.blocked],
      ["allowed", "Allowed", counts.allowed],
      ["malware", "Malware", counts.malware],
      ["live", "Live Feed", recent ? recent.items.length : 0],
    ];
    const items = (data && data.items) || [];
    const total = (data && data.total) || 0;
    const devOpts = [...new Map(clients.map((c) => [c.client_ip, c.display_name])).entries()];
    const hasMore = tab !== "live" && items.length < total;
    return html`<section class="card dns-explorer" aria-label="Complete DNS Explorer">
      <div class="dns-exp-head">
        <div>
          <h2 class="dns-exp-title">Complete DNS Lookup &amp; Blocked List</h2>
          <p class="dns-exp-sub">Scroll every resolved, allowed, and blocked domain — click any row to inspect which devices asked for it.</p>
        </div>
        <button type="button" class="btn-subtle" data-action="dns-export-csv">Export CSV</button>
      </div>
      <div class="dns-controls">
        <div class="pill-group" role="tablist" aria-label="DNS list filter">${tabs.map(([k, lbl, n]) => html`<button type="button" class="fpill ${tab === k ? "active" : ""}" role="tab" aria-selected="${tab === k ? "true" : "false"}" data-action="dns-exp-tab" data-tab="${k}">${lbl}<span class="fpill-n">${number(n)}</span></button>`)}</div>
        <div class="dns-inputs">
          <input id="dnsSearchInput" class="dns-input" type="search" placeholder="Search domain…" aria-label="Search DNS domains" value="${ui.traffic.search || ""}">
          <select id="dnsDeviceSelect" class="dns-select" aria-label="Filter by device">
            <option value="">All devices</option>
            ${devOpts.map(([ip, name]) => html`<option value="${ip}"${ui.traffic.device === ip ? raw(" selected") : ""}>${name}</option>`)}
          </select>
          <select id="dnsSortSelect" class="dns-select" aria-label="Sort domains">
            <option value="count"${ui.traffic.sort === "count" ? raw(" selected") : ""}>Most lookups</option>
            <option value="blocked"${ui.traffic.sort === "blocked" ? raw(" selected") : ""}>Most blocked</option>
            <option value="recent"${ui.traffic.sort === "recent" ? raw(" selected") : ""}>Most recent</option>
            <option value="alpha"${ui.traffic.sort === "alpha" ? raw(" selected") : ""}>A to Z</option>
          </select>
        </div>
      </div>
      ${ui.traffic.explorerError ? html`<div class="form-error">${ui.traffic.explorerError}</div>` : ""}
      ${tab === "live" ? dnsLiveFeedTable(recent) : dnsDomainsTable(items, data)}
      <div class="dns-exp-foot">
        <span>${tab === "live"
          ? `${recent ? number(recent.items.length) : 0} recent lookups${recent && recent.reported_at ? ` · synced ${ago(recent.reported_at)}` : ""}`
          : data ? `Showing ${number(items.length)} of ${number(total)} matching domains` : "Loading domain ledger…"}</span>
        ${hasMore ? html`<button type="button" class="btn-subtle" data-action="dns-load-more">Load more (${number(total - items.length)} left)</button>` : ""}
      </div>
    </section>`;
  }

  async function loadCustomRules({ silent = false } = {}) {
    if (readOnly()) return;
    const p = new URLSearchParams();
    if (ui.home !== "all") p.set("household_id", ui.home);
    try {
      ui.traffic.rulesData = await api("GET", `/api/ui/traffic/rules?${p.toString()}`);
      if (ui.tab === "traffic") render();
    } catch (error) {
      if (!silent) toast(error.message, true);
    }
  }

  let hageziSeq = 0;
  async function loadHageziList({ append = false, silent = false } = {}) {
    if (readOnly()) return;
    const mySeq = ++hageziSeq;
    const existing = append && ui.traffic.hageziData ? (ui.traffic.hageziData.items || []) : [];
    const p = new URLSearchParams();
    if ((ui.traffic.hageziQuery || "").trim()) p.set("q", ui.traffic.hageziQuery.trim());
    p.set("limit", "60");
    p.set("offset", String(existing.length));
    ui.traffic.hageziLoading = true;
    try {
      const res = await api("GET", `/api/ui/traffic/blocklist?${p.toString()}`);
      if (mySeq !== hageziSeq) return;
      ui.traffic.hageziLoading = false;
      ui.traffic.hageziError = null;
      if (append && existing.length) {
        const seen = new Set(existing.map((x) => x.domain || x));
        const merged = [...existing, ...(res.items || []).filter((x) => !seen.has(x.domain || x))];
        ui.traffic.hageziData = { ...res, items: merged };
      } else {
        ui.traffic.hageziData = res;
      }
      if (ui.tab === "traffic") render();
    } catch (error) {
      if (mySeq !== hageziSeq) return;
      ui.traffic.hageziLoading = false;
      ui.traffic.hageziError = error.message;
      if (!silent && ui.tab === "traffic") render();
    }
  }

  async function refreshHageziCache(btn) {
    if (btn) btn.disabled = true;
    try {
      const res = await api("POST", "/api/ui/traffic/blocklist/refresh");
      toast(`HaGeZi list synced (${number(res.total_rules)} rules).`);
      await loadHageziList({ silent: true });
    } catch (error) {
      toast(error.message, true);
      if (btn) btn.disabled = false;
    }
  }

  async function exportCustomBlocklist() {
    try {
      const p = ui.home !== "all" ? `?household_id=${encodeURIComponent(ui.home)}` : "";
      const res = await fetch(`/api/ui/traffic/custom-blocklist.txt${p}`, {
        headers: { "X-Requested-With": "home-pulse" },
        cache: "no-store",
      });
      if (!res.ok) throw new Error(`Export failed (HTTP ${res.status}).`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "home-pulse-custom-blocklist.txt";
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      toast("Downloaded custom-blocklist.txt.");
    } catch (error) {
      toast(error.message, true);
    }
  }

  async function copyCustomBlocklist() {
    try {
      const p = ui.home !== "all" ? `?household_id=${encodeURIComponent(ui.home)}` : "";
      const res = await fetch(`/api/ui/traffic/custom-blocklist.txt${p}`, {
        headers: { "X-Requested-With": "home-pulse" },
        cache: "no-store",
      });
      if (!res.ok) throw new Error(`Could not load list (HTTP ${res.status}).`);
      const text = await res.text();
      await navigator.clipboard.writeText(text);
      toast("Copied custom blocklist to clipboard.");
    } catch (error) {
      toast(error.message, true);
    }
  }

  async function saveQuickRule(domain, mode, householdId = null) {
    try {
      await api("POST", "/api/ui/traffic/rules", {
        domain,
        mode,
        household_id: householdId || (ui.home !== "all" ? Number(ui.home) : null),
      });
      toast(`${mode === "block" ? "Blocking" : "Allowing"} ${domain} — queued for AdGuard.`);
      await loadCustomRules({ silent: true });
      if (ui.traffic.checkDomain && ui.traffic.checkDomain.toLowerCase() === domain.toLowerCase()) {
        runDomainCheck(domain);
      }
    } catch (error) {
      toast(error.message, true);
    }
  }

  async function runDomainCheck(domain) {
    const clean = (domain || "").trim();
    if (!clean) return;
    ui.traffic.checkDomain = clean;
    ui.traffic.checkBusy = true;
    render();
    try {
      const p = new URLSearchParams({ domain: clean });
      if (ui.home !== "all") p.set("household_id", ui.home);
      ui.traffic.checkResult = await api("GET", `/api/ui/traffic/check?${p.toString()}`);
    } catch (error) {
      toast(error.message, true);
    } finally {
      ui.traffic.checkBusy = false;
      if (ui.tab === "traffic") render();
    }
  }

  async function sendDnsControl(action, householdId, level = null) {
    ui.traffic.controlBusy = true;
    render();
    try {
      const payload = { household_id: Number(householdId), action };
      if (action === "pause") payload.minutes = 15;
      if (action === "level" && level) payload.level = Number(level);
      await api("POST", "/api/ui/traffic/control", payload);
      toast("Command queued — probe will apply on next cycle.");
      await loadCustomRules({ silent: true });
    } catch (error) {
      toast(error.message, true);
    } finally {
      ui.traffic.controlBusy = false;
      if (ui.tab === "traffic") render();
    }
  }

  function hageziAndRulesCard() {
    const rdata = ui.traffic.rulesData || { rules: [], commands: [] };
    const rules = rdata.rules || [];
    const hdata = ui.traffic.hageziData;
    const hitems = (hdata && hdata.items) || [];
    const htotal = (hdata && hdata.matched) || 0;
    const hAll = (hdata && hdata.total_rules) || 0;
    const hHasMore = hitems.length < htotal;
    const chk = ui.traffic.checkResult;
    const chkTone = !chk ? "" : chk.verdict === "allowed" ? "ok" : chk.source === "custom_block" ? "warn" : "err";
    const chkText = !chk ? ""
      : chk.verdict === "blocked"
        ? `Blocked: ${chk.domain} (${chk.source === "custom_block" ? "your custom block rule" : `HaGeZi Multi LIGHT via ${chk.matched_rule}`})`
        : chk.source === "custom_allow"
          ? `Allowed by exception: ${chk.domain} (overrides HaGeZi)`
          : (hdata && hdata.cached === false)
            ? `Not in the ${number(hAll)} starter sample rules: ${chk.domain} — click Refresh HaGeZi to check the full 100,900-rule list`
            : `Not on HaGeZi or custom blocklists: ${chk.domain}`;
    return html`<section class="card dns-explorer" aria-label="Custom Rules and HaGeZi Blocklist">
      <div class="dns-exp-head">
        <div>
          <h2 class="dns-exp-title">Custom Rules &amp; HaGeZi Multi LIGHT Browser</h2>
          <p class="dns-exp-sub">Add personal block/allow rules synced to AdGuard Home, check any domain instantly, or browse the full HaGeZi list (${hAll ? number(hAll) : "100,900"} rules).</p>
        </div>
        <div class="gr-actions">
          <button type="button" class="btn-subtle" data-action="dns-export-rules">Download custom-blocklist.txt</button>
          <button type="button" class="btn-subtle" data-action="dns-copy-rules">Copy list</button>
        </div>
      </div>

      <form class="rule-form-row" data-form="dns-rule-add">
        <input class="dns-input" name="domain" type="text" required placeholder="Add domain (e.g. ads.example.com)" aria-label="Domain to block or allow">
        <select class="dns-select" name="mode" aria-label="Rule action">
          <option value="block">Block</option>
          <option value="allow">Allow (exception)</option>
        </select>
        <input class="dns-input" name="note" type="text" maxlength="200" placeholder="Optional note" aria-label="Rule note">
        <button type="submit" class="btn-primary">Add &amp; Sync</button>
      </form>

      ${rules.length ? html`<div class="dns-scroll-wrap"><table class="hp-tbl">
        <thead><tr><th>Custom Domain</th><th>Rule</th><th>Scope</th><th>Note</th><th class="tbl-right">Action</th></tr></thead>
        <tbody>${rules.map((r) => html`<tr>
          <td class="dns-exp-dom">${r.domain}</td>
          <td>${chip(r.mode === "block" ? "warn" : "ok", r.mode === "block" ? "Block" : "Allow")}</td>
          <td>${r.household_name || "All homes"}</td>
          <td class="cell-muted">${r.note || "–"}</td>
          <td class="dns-action-cell"><button type="button" class="btn-subtle" data-action="dns-rule-delete" data-id="${r.id}">Remove</button></td>
        </tr>`)}</tbody></table></div>` : html`<div class="dpanel-note">No custom rules yet. Use the form above or click Block / Allow on any domain in the explorer.</div>`}

      <form class="check-bar" data-form="dns-check-domain">
        <input class="dns-input" name="domain" type="text" required value="${ui.traffic.checkDomain || ""}" placeholder="Check if a domain is blocked (e.g. doubleclick.net)" aria-label="Domain to check">
        <button type="submit" class="btn-subtle"${ui.traffic.checkBusy ? raw(" disabled") : ""}>${ui.traffic.checkBusy ? "Checking…" : "Check domain"}</button>
      </form>
      ${chk ? html`<div class="check-verdict ${chkTone}">${chkText}</div>` : ""}

      <div class="dns-controls">
        <span class="dns-exp-sub">${hdata ? (hdata.cached ? `${number(hAll)} rules in HaGeZi Multi LIGHT cache${hdata.updated_at ? ` · synced ${ago(hdata.updated_at)}` : ""}` : `${number(hAll)} starter sample rules — click Refresh HaGeZi to download the full 100,900-rule list`) : "Loading HaGeZi Multi LIGHT…"}</span>
        <div class="dns-inputs">
          <input id="hageziSearchInput" class="dns-input" type="search" placeholder="Search 100,900 HaGeZi rules…" aria-label="Search HaGeZi blocklist" value="${ui.traffic.hageziQuery || ""}">
          <button type="button" class="btn-subtle" data-action="hagezi-refresh">Refresh HaGeZi</button>
        </div>
      </div>
      ${ui.traffic.hageziError ? html`<div class="form-error">${ui.traffic.hageziError}</div>` : ""}
      ${hitems.length ? html`<div class="dns-scroll-wrap" data-scroll="hagezi-list"><table class="hp-tbl">
        <thead><tr><th>HaGeZi Blocked Domain</th><th>List</th><th class="tbl-right">Override</th></tr></thead>
        <tbody>${hitems.map((entry) => {
          const dom = typeof entry === "string" ? entry : entry.domain;
          return html`<tr>
            <td class="dns-exp-dom">${dom}</td>
            <td>${chip("muted", "HaGeZi Light")}</td>
            <td class="dns-action-cell"><button type="button" class="btn-subtle" data-action="dns-quick-rule" data-domain="${dom}" data-rule-action="allow">Allow exception</button></td>
          </tr>`;
        })}</tbody></table></div>` : html`<div class="dpanel-note">${ui.traffic.hageziLoading ? "Searching HaGeZi list…" : "No HaGeZi rules match this search."}</div>`}
      <div class="dns-exp-foot">
        <span>${hdata ? `Showing ${number(hitems.length)} of ${number(htotal)} matching rules` : ""}</span>
        ${hHasMore ? html`<button type="button" class="btn-subtle" data-action="hagezi-load-more">Load more (${number(htotal - hitems.length)} left)</button>` : ""}
      </div>
    </section>`;
  }

  function dnsDomainsTable(items, data) {
    if (!data) return html`<div class="dpanel-note">Loading full domain list…</div>`;
    if (!items.length) return html`<div class="dpanel-note">No domains match this filter yet.</div>`;
    return html`<div class="dns-scroll-wrap" data-scroll="dns-domains"><table class="hp-tbl">
      <thead><tr><th>Domain</th><th>Status</th><th class="tbl-right">Lookups</th><th class="tbl-right">Blocked</th><th>Devices</th><th>Last seen</th><th class="tbl-right">Rule</th></tr></thead>
      <tbody>${items.map((item) => {
        const exp = ui.traffic.expandedDomain === `${item.household_id}:${item.domain}`;
        const firstDev = item.devices && item.devices[0] ? item.devices[0].name : "–";
        const extraDevs = item.devices && item.devices.length > 1 ? ` +${item.devices.length - 1}` : "";
        const tone = item.malware_24h > 0 ? "err" : item.blocked_24h > 0 ? "warn" : "ok";
        const statusText = item.malware_24h > 0 ? "Malware" : item.blocked_24h > 0 ? "Blocked" : "Allowed";
        const nextAction = item.blocked_24h > 0 || item.malware_24h > 0 ? "allow" : "block";
        return html`<tr class="dns-exp-row" data-action="dns-exp-row" data-key="${item.household_id}:${item.domain}">
          <td class="dns-exp-dom"><button type="button" class="cell-link dns-exp-dom" data-action="dns-exp-row" data-key="${item.household_id}:${item.domain}" aria-expanded="${exp ? "true" : "false"}">${item.domain}</button></td>
          <td>${chip(tone, statusText)}</td>
          <td class="tbl-right tnum">${number(item.lookups_24h)}</td>
          <td class="tbl-right tnum">${number(item.blocked_24h)}</td>
          <td>${firstDev}${extraDevs}</td>
          <td>${item.last_seen_at ? ago(item.last_seen_at) : "–"}</td>
          <td class="dns-action-cell"><button type="button" class="btn-subtle" data-action="dns-quick-rule" data-domain="${item.domain}" data-rule-action="${nextAction}" data-home="${item.household_id}">${nextAction === "block" ? "Block" : "Allow"}</button></td>
        </tr>${exp ? html`<tr class="dns-exp-detail"><td colspan="7"><div><strong>${item.domain}</strong> · ${labelOf("dns_domain_categories", item.category)}${D().households.length > 1 ? ` · ${item.household_name}` : ""}</div><div class="dns-dev-chips">${(item.devices || []).map((dev) => chip("muted", dev.name))}</div></td></tr>` : ""}`;
      })}</tbody></table></div>`;
  }

  function dnsLiveFeedTable(recent) {
    const items = (recent && recent.items) || [];
    if (!recent) return html`<div class="dpanel-note">Loading live feed…</div>`;
    if (!items.length) return html`<div class="dpanel-note">No recent queries reported yet. Older probes send counts only; update to Probe v0.7.5 for live feed lines.</div>`;
    return html`<div class="dns-scroll-wrap" data-scroll="dns-live"><table class="hp-tbl">
      <thead><tr><th>Time (IST)</th><th>Device</th><th>Domain</th><th>Result</th><th>Reason</th><th class="tbl-right">Latency</th></tr></thead>
      <tbody>${items.map((q) => html`<tr>
        <td class="mono" title="${istTime(q.asked_at)}">${istClockSec(q.asked_at)}</td>
        <td>${q.device_name}</td>
        <td class="dns-exp-dom">${q.domain}</td>
        <td>${chip(q.category === "malware" ? "err" : q.blocked ? "warn" : "ok", q.category === "malware" ? "Malware" : q.blocked ? "Blocked" : "Allowed")}</td>
        <td class="cell-muted">${q.reason || "–"}</td>
        <td class="tbl-right mono">${q.elapsed_ms !== null && q.elapsed_ms !== undefined ? `${q.elapsed_ms} ms` : "–"}</td>
      </tr>`)}</tbody></table></div>`;
  }

  function renderTrafficView() {
    const homes = D().traffic.households.filter((h) => inScope(h.id));
    const heard = homes.filter((h) => h.hourly);
    if (!heard.length) return trafficSetup();
    if (!readOnly() && typeof fetch === "function" && typeof window !== "undefined" && window.location && window.location.protocol && window.location.protocol.startsWith("http")) {
      setTimeout(() => { loadDnsExplorer({ silent: true }); }, 0);
    }
    const eff = ui.home === "all"
      ? (D().traffic.effectiveness || null)
      : ((ui.traffic.domainsData && ui.traffic.domainsData.home === ui.home && ui.traffic.domainsData.effectiveness) || null);
    const clients = dnsClients();
    const sum = (key) => heard.reduce((total, h) => total + h[key], 0);
    const asked = sum("queries_24h"), blocked = sum("blocked_24h"), malware = sum("malware_24h");
    const review = clients.filter((c) => c.anomaly_kind).length;
    const filter = DNS_FILTERS.find(([key]) => key === ui.traffic.show);
    const rows = clients.filter(filter[2]);
    const chosen = rows.find((c) => dnsKey(c) === ui.traffic.client) || rows[0];
    const without = homes.filter((h) => !h.reported_at).map((h) => h.name);
    return html`
      ${oledConsole(heard, eff)}
      ${dnsExplorerCard(clients)}
      ${hageziAndRulesCard()}
      <section class="kpi4" aria-label="DNS in the last 24 hours">
        ${statTile({ label: "DNS Lookups (24h)", value: number(asked), sub: `from ${plural(clients.length, "device", "devices")}`, title: "How often devices asked for the address of a name, such as a website or an app's server." })}
        ${statTile({ label: "Blocked (24h)", value: number(blocked), sub: `${blockedShare(asked, blocked)} of lookups · ${number(malware)} malware or phishing`, title: "Lookups AdGuard Home refused." })}
        ${statTile({ tone: review ? "warn" : "", label: "Needs Review", value: number(review), sub: review ? `${review === 1 ? "device" : "devices"} worth a look` : "Nothing stands out", title: "Devices with a blocked bad site, a camera on a cloud relay, a busy night, or a clue to what they are." })}
        ${statTile({ label: "AdGuard Coverage", value: `${heard.filter((h) => h.connected).length} / ${homes.length}`, sub: `${homes.length === 1 ? "home" : "homes"} · 1.1.1.2 fallback${without.length ? ` · Without one: ${without.join(", ")}` : ""}`, title: `Homes whose AdGuard Home reported in the last 20 minutes.${without.length ? ` Without one: ${without.join(", ")}.` : ""} Devices sometimes ask the second DNS server, 1.1.1.2, instead; those lookups are not counted here.` })}
      </section>
      ${trafficHealth(heard)}
      ${trafficNotes(homes)}
      ${dnsDay(heard)}
      <div class="pill-group" role="group" aria-label="Which devices to list">${DNS_FILTERS.map(([key, label, test]) => html`<button type="button" class="fpill ${key === filter[0] ? "active" : ""}" aria-pressed="${key === filter[0] ? "true" : "false"}" data-action="dns-filter" data-show="${key}">${label}<span class="fpill-n">${clients.filter(test).length}</span></button>`)}</div>
      ${rows.length ? html`<div class="dns-split">${dnsTable(rows, chosen)}${dnsInspector(chosen)}</div>` : html`<div class="card empty-state">${clients.length ? "No device here." : "No device has asked AdGuard Home for anything yet."}</div>`}`;
  }

  const dnsPicture = (c) => { const d = c.device_id && deviceById(c.device_id); return hw(d ? d.hw_icon : "generic", d ? lookStatus(d) : "unknown", 30); };

  function dnsTable(rows, chosen) {
    return html`<div class="tbl-wrap"><table class="hp-tbl dns-tbl">
      <thead><tr><th>Device</th><th class="tbl-right">Lookups</th><th class="tbl-right">Blocked</th><th>Worth a look</th></tr></thead>
      <tbody>${rows.map((c) => html`<tr class="${c === chosen ? "chosen" : ""}" data-action="dns-client" data-key="${dnsKey(c)}">
        <td><div class="cell-hw">${dnsPicture(c)}<div><button type="button" class="cell-name cell-link" data-action="dns-client" data-key="${dnsKey(c)}" aria-controls="dnsInspector">${c.display_name}</button><div class="cell-sub">${D().households.length > 1 ? `${c.household_name} · ` : ""}<span class="mono">${c.client_ip}</span>${c.device_id ? "" : " · not tracked"}</div></div></div></td>
        <td class="tbl-right tnum" data-label="lookups">${number(c.queries_24h)}</td><td class="tbl-right tnum">${number(c.blocked_24h)}</td>
        <td class="dns-look${blank(c.anomaly_kind)}">${c.anomaly_kind ? chip(DNS_TONE[c.anomaly_kind], labelOf("dns_anomaly_kinds", c.anomaly_kind)) : html`<span class="cell-muted">–</span>`}</td></tr>`)}</tbody></table></div>`;
  }

  const domainRows = (c, max) => c.top_domains.slice(0, max).map((one) => html`<li><span class="mono dns-name">${one.domain}</span><span class="tnum dns-times" title="${number(one.count)} lookups, ${number(one.blocked)} blocked">${number(one.count)}</span>${chip(DOMAIN_TONE[one.category], labelOf("dns_domain_categories", one.category))}</li>`);

  /** The plain-English takeaway: what stands out, then whose cloud it talks to. */
  function dnsTakeaway(c) {
    const why = c.anomaly_summary || "Nothing stands out.";
    return html`<div class="dns-why">${c.anomaly_kind ? html`<b>${labelOf("dns_anomaly_kinds", c.anomaly_kind)}.</b> ` : ""}${why}${c.vendor_clue && c.anomaly_kind !== "mystery_iot_clue" ? html` It talks to the cloud of ${c.vendor_clue}.` : ""}</div>`;
  }

  function dnsInspector(c) {
    const starts = hoursUntil(c.updated_at);
    const burst = c.anomaly_kind === "night_burst";
    const stacks = c.hourly.map((n, i) => [[burst && isNight(starts[i]) ? "dns-malware" : "dns-allowed", n]]);
    const listed = c.hourly.reduce((sum, n) => sum + n, 0);
    return html`<section class="card dns-inspector" id="dnsInspector" aria-label="Device DNS Inspector">
      <div class="run-note">Device DNS Inspector</div>
      <div class="dpanel-head"><span>${c.display_name}</span><span class="mono">${number(c.queries_24h)} lookups</span></div>
      ${dnsTakeaway(c)}
      <div class="section-label">Lookups per hour</div>
      ${hourBars(stacks, c.hourly.map((n, i) => `${hourText(starts[i])}: ${number(n)} lookups`), { height: 64, label: `Lookups per hour by ${c.display_name} for the last 24 hours` })}
      ${hourMarks(starts)}
      ${burst ? dnsLegend([["dns-allowed", "Blue: Lookups"], ["dns-malware", "Red: Between 1 and 5 at night"]]) : ""}
      <div class="section-label">Top names${listed < c.queries_24h ? html` <span class="soft" title="The bars and names cover the lookups the site probe has read since it started.">· from ${number(listed)} of ${number(c.queries_24h)} lookups</span>` : ""}</div>
      ${c.top_domains.length ? html`<ul class="dns-names">${domainRows(c, 12)}</ul>` : html`<div class="dpanel-note">No names read yet.</div>`}
      <div class="drawer-actions">${dnsCaseButton(c)}${c.device_id ? html`<button type="button" class="btn-subtle" data-action="open-device" data-id="${c.device_id}">Open device</button>` : ""}</div>
      ${c.is_stale ? html`<div class="run-note">As of ${ago(c.updated_at)}.</div>` : ""}
    </section>`;
  }

  /** The same in short, in the device's panel. */
  function dnsCard(d) {
    if (readOnly()) return "";
    const c = D().traffic.clients.find((one) => one.device_id === d.id);
    if (!c) return html`<div class="dpanel"><div class="dpanel-head"><span>DNS traffic (24h)</span></div><div class="dpanel-note">${D().traffic.households.some((h) => h.id === d.household_id && h.hourly) ? "No lookups from this device." : "No AdGuard Home in this home yet, so its lookups are unknown."}</div></div>`;
    return html`<div class="dpanel">
      <div class="dpanel-head"><span>DNS traffic (24h)</span><span class="mono">${number(c.queries_24h)} lookups · ${number(c.blocked_24h)} blocked</span></div>
      ${dnsTakeaway(c)}
      ${c.top_domains.length ? html`<ul class="dns-names">${domainRows(c, 5)}</ul>` : ""}
      <div class="drawer-actions">${dnsCaseButton(c)}<button type="button" class="btn-subtle" data-action="dns-show" data-key="${dnsKey(c)}">View in AdGuard DNS</button></div>
    </div>`;
  }

  // ------------------------------------------------------------------ renewals tab

  function renewalDue(item) {
    if (item.state === "closed") return [labelOf("item_types", item.item_type) + " · " + item.status, ""];
    if (item.days_left === null) return ["No end date", ""];
    if (item.days_left < 0) return [`Ran out ${-item.days_left} d ago`, "err"];
    if (item.days_left === 0) return ["Runs out today", "warn"];
    return [`${item.days_left} d left`, item.days_left <= 30 ? "warn" : ""];
  }

  function renewalRow(item, { compact = false } = {}) {
    const [due, tone] = renewalDue(item);
    const files = item.attachments || [];
    return html`<div class="group-row renewal-row">
      <div class="gr-main"><div class="gr-title">${item.title}</div>
        <div class="gr-sub">${[compact ? "" : item.household_name, labelOf("item_types", item.item_type), item.provider, item.device_name, item.expiry_date ? `ends ${dayText(item.expiry_date)}` : "", item.auto_renews ? "renews automatically" : "", files.length ? plural(files.length, "file", "files") : ""].filter(Boolean).join(" · ")}</div></div>
      <div class="gr-actions">
        <div class="ledger-amount"><div class="amt">${item.renewal_cost ? money(item.renewal_cost, item.currency) : "–"}</div><div class="due ${tone}">${due}</div></div>
        ${item.status !== "active" ? chip(item.status === "renewed" ? "ok" : "muted", item.status === "renewed" ? "Renewed" : "Closed") : readOnly() ? "" : html`
          ${item.state === "overdue" ? html`<button type="button" class="btn-subtle" data-action="expire" data-id="${item.id}">Mark expired</button>` : ""}
          <button type="button" class="btn-subtle" data-action="renew" data-id="${item.id}">Renew</button>`}
        ${readOnly() ? "" : html`<button type="button" class="btn-subtle" data-action="edit-renewal" data-id="${item.id}">Edit</button>`}
      </div></div>`;
  }

  function vaultRow(file) {
    const d = file.device_id ? deviceById(file.device_id) : null;
    const item = file.lifecycle_item_id ? D().renewals.find((r) => r.id === file.lifecycle_item_id) : null;
    return html`<div class="group-row">
      <div class="gr-media">${d ? hw(d.hw_icon, lookStatus(d), 30) : iconSlot("file")}
        <div class="gr-main"><div class="gr-title">${file.original_filename}</div>
          <div class="gr-sub">${[d ? d.name : item ? item.title : "", labelOf("attachment_kinds", file.kind), fileSize(file.size_bytes), file.action_case_id ? "from an action case" : "", ago(file.uploaded_at)].filter(Boolean).join(" · ")}</div></div></div>
      ${readOnly() ? "" : html`<div class="gr-actions"><a class="btn-subtle" href="${file.url}" download>Download</a>${deleteFile(file)}</div>`}
    </div>`;
  }

  const STARTERS = [["Broadband plan", "renewal"], ["Camera AMC", "amc"], ["Router warranty", "warranty"]];

  function renderRenewalsView() {
    const items = D().renewals.filter((r) => inScope(r.household_id));
    const open = items.filter((r) => r.state !== "closed");
    const closed = items.filter((r) => r.state === "closed");
    const files = D().attachments.filter((f) => inScope(f.household_id));
    const limit = Math.round(D().max_upload_bytes / (1024 * 1024)) || 1;
    const nothingYet = html`<div class="welcome">
        <h3>Nothing to renew yet</h3>
        <p>${readOnly() ? "Warranties, plans and contracts appear here once the owner adds them." : "Add a plan, contract or warranty and Home Pulse reminds you 30 days before it runs out."}</p>
        ${readOnly() ? "" : html`<button type="button" class="btn-primary" data-action="add-renewal">${icon("plus")} Add renewal</button>
        <div class="starters"><span class="starters-label">Start with</span>${STARTERS.map(([title, type]) => html`<button type="button" class="fpill" data-action="add-renewal" data-title="${title}" data-type="${type}">${title}</button>`)}</div>`}
      </div>`;
    return html`
      <div class="sec-grid">
        <div class="group-panel">
          <div class="group-head"><h4>Warranties, AMCs &amp; renewals</h4>
            ${items.length ? html`<div class="head-actions"><span class="head-meta" title="Active items due in the next 12 months">${spendText(scope().spend_12m)} in 12 months</span>
              ${readOnly() ? "" : html`<button type="button" class="btn-subtle" data-action="add-renewal">${icon("plus")} Add</button>`}</div>` : ""}</div>
          ${!items.length ? nothingYet : open.length ? open.map((item) => renewalRow(item)) : html`<div class="group-row"><div class="gr-sub">Nothing active right now.</div></div>`}
          ${closed.length ? html`<details class="fold" ${keepOpen("past-terms")}><summary>Past terms (${closed.length}) ${icon("chevron")}</summary>${closed.map((item) => renewalRow(item))}</details>` : ""}
        </div>
        <div class="group-panel">
          <div class="group-head"><h4>Config backups, receipts &amp; firmware vault</h4>
            <div class="head-actions">${files.length ? html`<span class="head-meta">${plural(files.length, "file", "files")}</span>` : ""}${readOnly() ? "" : html`<button type="button" class="btn-subtle" data-action="vault-upload">${icon("plus")} Upload</button>`}</div></div>
          ${files.map(vaultRow)}
          <div class="panel-foot">${readOnly() ? files.length ? "Only the owner can open these files." : "Nothing stored yet."
            : `${files.length ? "" : "Nothing stored yet. "}Private, on this machine. Up to ${limit} MB each.`}</div>
        </div>
      </div>`;
  }

  // ------------------------------------------------------------------ homes tab

  function householdForm(h) {
    return html`<form class="hp-form" data-form="${h ? "household-edit" : "household-add"}" ${h ? raw(`data-id="${Number(h.id)}"`) : ""}>
      <div class="form-error" hidden data-error></div>
      <div class="form-grid2">
        <div class="field"><label>Home name</label><input name="name" required maxlength="80" value="${h ? h.name : ""}" placeholder="e.g. Main Home"></div>
        <div class="field"><label>Network (subnet)</label><input name="subnet_cidr" class="mono" value="${h ? h.subnet_cidr || "" : ""}" placeholder="192.168.1.0/24"><div class="hint">Discovery only queues devices inside it.</div></div>
      </div>
      <div class="form-grid2">
        <div class="field"><label>Call it unreachable after (seconds)</label><input name="heartbeat_timeout_sec" type="number" min="30" max="86400" value="${h ? h.heartbeat_timeout_sec : 180}"></div>
        <div class="field"><label>Notes</label><input name="notes" maxlength="4000" value="${h ? h.notes || "" : ""}" placeholder="Where the probe runs, ISP…"></div>
      </div>
      <div class="modal-actions">${h ? html`<button type="button" class="btn-subtle lg" data-action="cancel-household">Cancel</button>` : ""}<button type="submit" class="btn-primary">${h ? "Save home" : "Add home"}</button></div>
    </form>`;
  }

  function renderHouseholdsView() {
    const homes = D().households;
    const tokenFor = (h) => ui.token && ui.token.household_id === h.id ? html`
      <div class="group-row stack">
        <div class="gr-sub"><b>New probe token. Shown once:</b> only a scrambled copy is kept, and any older token for this home has stopped working.</div>
        <pre class="token-box" id="token-value">${ui.token.token}</pre>
        <div class="gr-actions"><button type="button" class="btn-subtle" data-action="copy" data-target="token-value">${icon("copy")} Copy token</button></div>
        <div class="gr-sub">On an always-on computer inside ${h.name} (use the hub's Tailscale address if it runs in another home):</div>
        <pre class="token-box" id="token-command">export HOME_PULSE_TOKEN='paste-the-token-here'
${ui.token.command}</pre>
        <div class="gr-actions"><button type="button" class="btn-subtle" data-action="copy" data-target="token-command">${icon("copy")} Copy command</button><button type="button" class="btn-subtle" data-action="hide-token">Done, hide it</button></div>
      </div>` : "";
    return html`
      <div class="home-card-grid">
        <div class="panel-stack">
          ${homes.length ? homes.map((h) => html`<div class="group-panel">
            <div class="group-head"><h4>${h.name}</h4>${probeChip(h)}</div>
            ${ui.editHousehold === h.id && !readOnly() ? html`<div class="group-row stack">${householdForm(h)}</div>` : html`
              <div class="group-row"><div class="gr-main"><div class="gr-title">Site probe</div><div class="gr-sub">${h.probe_state === "never" ? (readOnly() ? "No site probe has reported yet." : h.has_token ? "Token created; waiting for the first report." : "Not connected yet. Create a token, then run the probe inside this home.") : `Last report ${istTime(h.last_seen_at)} (${ago(h.last_seen_at)})${h.last_probe_version ? ` · probe v${h.last_probe_version}` : ""}`}</div></div>
                ${readOnly() ? "" : h.has_token
                  ? confirmButton({ label: "Rotate token", confirm: "Confirm rotate", note: "This home's probe stops until it gets the new token.", action: "token", id: h.id })
                  : html`<button type="button" class="btn-subtle" data-action="token" data-id="${h.id}">Create token</button>`}</div>
              <div class="group-row"><div class="gr-main"><div class="gr-title">Network</div><div class="gr-sub mono">${h.subnet_cidr || "No subnet set (discovery queues every neighbour)"}</div></div><span class="head-meta">unreachable after ${h.heartbeat_timeout_sec}s</span></div>
              <div class="group-row"><div class="gr-main"><div class="gr-title">${plural(h.device_count, "device", "devices")} tracked</div><div class="gr-sub">${h.pending_count ? plural(h.pending_count, "unknown device waiting for review", "unknown devices waiting for review") : "No unknown devices waiting"}${h.notes ? ` · ${h.notes}` : ""}</div></div>
                <div class="gr-actions"><button type="button" class="btn-subtle" data-action="devices-of" data-home="${h.id}">Devices</button>${readOnly() ? "" : html`<button type="button" class="btn-subtle" data-action="edit-household" data-id="${h.id}">Edit</button>`}</div></div>`}
            ${tokenFor(h)}
          </div>`) : html`<div class="card empty-state">${readOnly() ? "No homes yet." : "No homes yet. Add your first one here."}</div>`}
        </div>
        ${readOnly() ? "" : html`<div class="panel-stack">
          <div class="group-panel"><div class="group-head"><h4>Add a home</h4></div><div class="group-row stack">${householdForm(null)}</div></div>
          <details class="fold" ${keepOpen("connect")}><summary>How a home gets connected ${icon("chevron")}</summary>
            <ol class="how-steps"><li>Add the home and press Create token.</li><li>Run the command shown on an always-on computer in that home. The probe only makes outbound calls, so nothing there is opened to the internet.</li><li>It reports every minute. If the reports stop, the home shows as not reporting and its devices as unknown, not offline.</li></ol></details>
        </div>`}
      </div>`;
  }

  // ------------------------------------------------------------------ drawer

  // Three tabs. The names of the old five still lead to the right one.
  const DRAWER_TABS = { overview: "overview", activity: "activity", maint: "maint", firmware: "maint", renewals: "maint", backups: "maint" };
  const drawerTab = () => DRAWER_TABS[ui.drawer.tab] || "overview";

  function openDrawer(id, tab = null) {
    if (!deviceById(id)) { toast("That device is not in the active list (it may be archived).", true); return; }
    if (ui.drawer.id !== id) ui.drawer = { id, tab: tab || "overview", edit: false, fwEdit: false, macAdd: false, check: null, snapshot: null };
    else if (tab) ui.drawer.tab = tab;
    renderDrawer();
    $("#drawerBackdrop").hidden = false;
    $("#drawer").setAttribute("aria-hidden", "false");
    requestAnimationFrame(() => $("#drawer").classList.add("open"));
  }

  // Unsaved edits, in the device form, the firmware form or the "Add MAC" row.
  const drawerEditing = () => ui.drawer.edit || ui.drawer.fwEdit || ui.drawer.macAdd;

  function closeDrawer() {
    $("#drawer").classList.remove("open");
    $("#drawer").setAttribute("aria-hidden", "true");
    $("#drawerBackdrop").hidden = true;
    disarm();
    setHTML($("#drawerBody"), ""); // an open question left in here would hold back every refresh
    ui.drawer = { id: null, tab: "overview", edit: false, fwEdit: false, macAdd: false, check: null, snapshot: null };
  }

  function options(list, selected, { blank } = {}) {
    return html`${blank !== undefined ? html`<option value="">${blank}</option>` : ""}${list.map(([value, text]) => html`<option value="${value}"${String(value) === String(selected ?? "") ? raw(" selected") : ""}>${text}</option>`)}`;
  }

  /** Devices a device may hang off: same home, active, not itself and not anything below it. */
  function parentChoices(householdId, deviceId) {
    const below = new Set();
    if (deviceId) {
      let grew = true;
      below.add(deviceId);
      while (grew) {
        grew = false;
        D().devices.forEach((d) => { if (d.parent_device_id && below.has(d.parent_device_id) && !below.has(d.id)) { below.add(d.id); grew = true; } });
      }
    }
    return D().devices.filter((d) => d.household_id === householdId && !below.has(d.id)).map((d) => [d.id, `${d.name}${d.ip_address ? ` (${d.ip_address})` : ""}`]);
  }

  function deviceFields(d, householdId) {
    const v = d || { role_mode: "always_on", check_type: "ping", connection_type: "wired", security_level: "ok", hw_icon_chosen: "", category: "router" };
    const chosenIcon = d ? d.hw_icon_chosen : "router";
    const homes = D().households.map((h) => [h.id, h.name]);
    return html`
      <div class="form-error" hidden data-error></div>
      <fieldset class="form-group"><legend>Identity</legend>
        <div class="field"><label>Device name</label><input name="name" required maxlength="120" value="${v.name || ""}" placeholder="e.g. Living Room Router"></div>
        <div class="form-grid2">
          <div class="field"><label>Home</label><select name="household_id" data-role="household">${options(homes, householdId)}</select></div>
          <div class="field"><label>Category</label><select name="category" data-role="category">${options(vocab("categories"), v.category)}</select></div>
        </div>
        <div class="form-grid2">
          <div class="field"><label>Vendor</label><input name="vendor" maxlength="120" value="${v.vendor || ""}"></div>
          <div class="field"><label>Model</label><input name="model" maxlength="120" value="${v.model || ""}"></div>
        </div>
        <div class="field"><label>Drawing</label><div class="hw-pick"><span class="hw-stage" data-role="hw-preview">${hw(chosenIcon || v.hw_icon || "generic", "online", 34)}</span><select name="hw_icon" data-role="hw">${options(vocab("hw_icons"), chosenIcon, { blank: "Match the category" })}</select></div></div>
        ${d ? html`<div class="field"><label>Serial number</label><input name="serial_number" maxlength="120" value="${v.serial_number || ""}"></div>` : ""}
      </fieldset>
      <fieldset class="form-group"><legend>Network &amp; Check</legend>
        <div class="field"><label>Monitoring</label><select name="role_mode" data-role="mode">${options([["always_on", "Always on (alerts when offline)"], ["passive", "Passive (last seen only)"], ["manual", "Manual (never checked)"]], v.role_mode)}</select></div>
        <div class="form-grid2" data-when="checked"${v.role_mode === "manual" ? raw(" hidden") : ""}>
          <div class="field"><label>Health check</label><select name="check_type" data-role="check">${options([["ping", "Ping"], ["tcp", "TCP port"], ["http", "HTTP page"], ["none", "No check"]], v.check_type)}</select></div>
          <div class="field"><label>Check target</label><input name="check_target" class="mono" value="${v.check_target || ""}" data-role="target" placeholder="${targetHint(v.check_type)}"><div class="hint">Blank with Ping uses the IP address.</div></div>
        </div>
        <div class="form-grid2">
          <div class="field"><label>Local IP address</label><input name="ip_address" class="mono" value="${v.ip_address || ""}" placeholder="192.168.1.1">${d && d.check_target && d.ip_address && d.check_target.includes(d.ip_address) ? html`<div class="hint">The check target follows a new address.</div>` : ""}</div>
          <div class="field"><label>MAC address</label><input name="mac_address" class="mono" value="${v.mac_address || ""}" placeholder="aa:bb:cc:dd:ee:ff"></div>
        </div>
        <div class="form-grid2">
          <div class="field"><label>Connected to</label><select name="parent_device_id" data-role="parent">${options(parentChoices(householdId, d && d.id), v.parent_device_id, { blank: "Nothing (top of the map)" })}</select></div>
          <div class="field"><label>Connection</label><select name="connection_type">${options(vocab("connection_types"), v.connection_type)}</select></div>
        </div>
        <div class="field"><label>Admin page link</label><input name="admin_url" class="mono" value="${v.admin_url || ""}" placeholder="http://192.168.1.1/"></div>
      </fieldset>
      <fieldset class="form-group"><legend>Security &amp; Notes</legend>
        <div class="field"><label>Security note</label><select name="security_level">${options(vocab("security_levels"), v.security_level)}</select></div>
        <div class="field"><label>What to know</label><input name="security_note" maxlength="300" value="${v.security_note || ""}" placeholder="e.g. 2019 firmware, keep off the internet"></div>
        ${d ? html`<div class="field"><label>Notes</label><input name="notes" maxlength="4000" value="${v.notes || ""}"></div>` : ""}
      </fieldset>`;
  }

  /** Says a DHCP move was followed, and offers the way back. */
  function moveNote(d) {
    if (readOnly() || !d.ip_auto_moved_at || !d.previous_ip) return "";
    return html`<div class="move-note">${iconSlot("move")}
      <div class="gr-main"><div class="gr-title wrap">Moved automatically from <span class="mono">${d.previous_ip}</span> → <span class="mono">${d.ip_address}</span></div>
        <div class="gr-sub" title="${istTime(d.ip_auto_moved_at)}">${ago(d.ip_auto_moved_at)} · two reports saw it there</div></div>
      <button type="button" class="btn-subtle" data-action="undo-move" data-id="${d.id}">Undo move</button></div>`;
  }

  /** A better name worked out from what the device says about itself: take it or turn it down.
   * Once taken, the way back stays here until the details are next edited by hand. */
  function suggestionNote(d) {
    const next = d.enrichment_proposal;
    const rawOld = d.enrichment_previous;
    const old = rawOld && actedAgoMs(rawOld.applied_at) < ACTION_CLEAR_MS ? rawOld : null;
    if (readOnly() || !(next || old)) return "";
    const category = (value) => labelOf("categories", value);
    const changes = next ? [
      next.vendor !== d.vendor ? `vendor ${d.vendor || "blank"} → ${next.vendor}` : null,
      next.model !== d.model ? `model ${d.model || "blank"} → ${next.model}` : null,
      next.category !== d.category ? `category ${category(d.category)} → ${category(next.category)}` : null,
    ].filter(Boolean) : [];
    return html`${next ? html`<div class="move-note">${iconSlot("check")}
      <div class="gr-main"><div class="gr-title wrap">Better match found from device clues: ${next.name} · ${category(next.category)}</div>
        <div class="gr-sub">${next.reason}${changes.length ? ` Also changes ${changes.join(", ")}.` : ""}</div></div>
      <div class="gr-actions"><button type="button" class="btn-rec" data-action="apply-enrichment" data-id="${d.id}" data-hash="${next.hash}">Apply</button>
        <button type="button" class="btn-subtle" data-action="dismiss-enrichment" data-id="${d.id}">Dismiss</button></div></div>` : ""}
      ${old ? html`<div class="move-note">${iconSlot("check")}
      <div class="gr-main"><div class="gr-title wrap">Suggestion applied. It was ${old.name} · ${category(old.category)}</div>
        <div class="gr-sub" title="${istTime(old.applied_at)}">${ago(old.applied_at)} · you can put the old details back until you edit them</div></div>
      <button type="button" class="btn-subtle" data-action="undo-enrichment" data-id="${d.id}">Undo change</button></div>` : ""}`;
  }

  /** Telnet is open: what that means, what to do, and that the note leaves by itself. */
  function telnetNote(d) {
    if (!d.telnet_open) return "";
    const admin = safeUrl(d.admin_url);
    return html`<div class="move-note">${iconSlot("alert")}
      <div class="gr-main"><div class="gr-title wrap">Telnet (port 23) is open</div>
        <div class="gr-sub">${TELNET_RISK} Turn Telnet off in the device's settings page; this note goes away once the probe finds it closed.</div></div>
      ${readOnly() ? "" : html`<div class="gr-actions">${fixButton(d, "telnet")}${admin ? html`<a class="btn-subtle" href="${admin}" target="_blank" rel="noopener noreferrer">Open settings ${icon("ext")}</a>` : ""}</div>`}</div>`;
  }

  /** What the device told the probe about itself, and who made its network part. */
  function evidencePanel(d) {
    const facts = [
      ["Maker of its network part", d.vendor_maker, originText(d)],
      ["Announces itself as", announcedText(d.mdns_hints), ""],
      ["Describes itself as (SSDP / UPnP)", describedText(d.ssdp_hints), ""],
      ["Its web page says", d.banner_hints, ""],
      ["Names on its TLS cert", d.tls_hints, ""],
      ["Open services", d.service_hints, ""],
    ].filter(([, value]) => value);
    return facts.length ? html`<div class="mac-list">
      <div class="mac-head"><span class="section-label">What it says about itself</span></div>
      <div class="kv-grid evidence">${facts.map(([label, value, more]) => html`<div class="kv-box"><div class="k">${label}</div><div class="v">${value}</div>${more ? html`<div class="k">${more}</div>` : ""}</div>`)}</div>
    </div>` : "";
  }

  /** A few missed checks are a blip, not an outage: say so instead of leaving a mystery. */
  function patienceNote(d, home) {
    const missed = d.consecutive_failures;
    if (!missed || d.role_mode !== "always_on" || d.effective_status === "offline" || !home || home.probe_state !== "ok") return "";
    return html`<div class="check-result">${plural(missed, "missed check", "missed checks")} so far. It counts as offline after 3 in a row.</div>`;
  }

  const LABEL_IDEAS = ["Ethernet", "Wi-Fi", "Thunderbolt dock", "Bluetooth"];
  const labelField = (value = "") => html`<div class="field"><label>Connection (optional)</label><input name="interface_label" maxlength="40" list="labelIdeas" value="${value}" placeholder="e.g. Wi-Fi"><datalist id="labelIdeas">${LABEL_IDEAS.map((text) => html`<option value="${text}"></option>`)}</datalist></div>`;

  /** The other MAC addresses of a device: its Wi-Fi next to its Ethernet. */
  function macPanel(d) {
    const others = d.identities.filter((i) => !i.is_main);
    const adding = ui.drawer.macAdd && !readOnly();
    if (!others.length && readOnly()) return "";
    // A redraw while the row is open (after Remove, say) keeps what was typed.
    const typed = (name) => { const box = adding && $(`#drawerBody [data-form=identity-add] [name=${name}]`); return (box && box.value) || ""; };
    return html`<div class="mac-list">
      <div class="mac-head"><span class="section-label">Other MAC addresses</span>${readOnly() || adding ? "" : html`<button type="button" class="btn-subtle" data-action="mac-add">${icon("plus")} Add MAC</button>`}</div>
      ${others.map((i) => html`<div class="mac-row"><div class="gr-main"><div class="mac-line"><span class="mono">${i.mac_address}</span>${i.interface_label ? html`<span class="sig muted">${i.interface_label}</span>` : ""}</div>
          <div class="gr-sub">${i.last_seen_at > i.first_seen_at ? `seen ${ago(i.last_seen_at)}` : `added ${ago(i.first_seen_at)}`}</div></div>
        ${readOnly() ? "" : confirmButton({ label: "Remove", confirm: "Confirm remove", action: "identity-remove", id: i.id, extra: raw(` data-device="${Number(d.id)}"`) })}</div>`)}
      ${!others.length && !adding ? html`<div class="dpanel-note">None yet. Add the second one of a device that uses both Wi-Fi and Ethernet, so it is not taken for a stranger.</div>` : ""}
      ${adding ? html`<form class="hp-form mac-form" data-form="identity-add" data-id="${d.id}">
        <div class="form-error" hidden data-error></div>
        <div class="form-grid2">
          <div class="field"><label>MAC address</label><input name="mac_address" class="mono" required maxlength="40" value="${typed("mac_address")}" placeholder="aa:bb:cc:dd:ee:ff"></div>
          ${labelField(typed("interface_label"))}
        </div>
        <div class="modal-actions"><button type="button" class="btn-subtle lg" data-action="mac-add">Cancel</button><button type="submit" class="btn-primary">Add MAC</button></div>
      </form>` : ""}
    </div>`;
  }

  /** What a device is plugged into, then what that is plugged into, up to the top of the map. */
  function parentChain(d) {
    const chain = [], seen = new Set([d.id]);
    for (let up = deviceById(d.parent_device_id); up && !seen.has(up.id); up = deviceById(up.parent_device_id)) {
      seen.add(up.id);
      chain.push(up);
    }
    return chain;
  }

  const targetHint = (type) => ({ ping: "192.168.1.1 (blank = the IP)", tcp: "192.168.1.1:554", http: "http://192.168.1.1/" })[type] || "Not needed";

  function renderDrawer() {
    const d = deviceById(ui.drawer.id);
    if (!d) { closeDrawer(); return; }
    const home = house(d.household_id);
    const st = lookStatus(d);
    const chain = parentChain(d);
    const kids = D().devices.filter((x) => x.parent_device_id === d.id);
    const admin = safeUrl(d.admin_url);
    const canCheck = d.role_mode !== "manual" && d.check_type !== "none";
    const renewals = D().renewals.filter((r) => d.renewals.includes(r.id));
    const fw = d.firmware;
    const events = D().events.filter((e) => e.device_id === d.id);
    const upTone = d.role_mode === "always_on" && d.effective_status === "offline" ? "err" : "ok";
    const mainLabel = (d.identities.find((i) => i.is_main) || {}).interface_label;

    const tab = drawerTab();
    const tabs = [
      ["overview", "Health & Identity", 0],
      ["activity", readOnly() ? "Activity" : "Live DNS & Activity", 0],
      ["maint", "Firmware & Warranty", 0],
    ];

    const tabContent = ui.drawer.edit && !readOnly() ? html`<form class="hp-form dpanel" data-form="device-edit" data-id="${d.id}">
        <input type="hidden" name="expected_updated_at" value="${d.updated_at}">
        ${deviceFields(d, d.household_id)}
        <div class="modal-actions split">
          ${confirmButton({ label: "Archive", confirm: "Confirm archive", note: "Stops alerts and checks. Restore it from Devices.", action: "archive", id: d.id, extra: raw(' data-archived="1"') })}
          <div class="gr-actions">
            <button type="button" class="btn-subtle lg" data-action="edit-device">Cancel</button>
            <button type="submit" class="btn-primary">Save changes</button>
          </div>
        </div>
      </form>` : tab === "overview" ? html`
      ${readOnly() ? "" : html`<div class="drawer-actions">
        ${canCheck && !drawerEditing() ? html`<button type="button" class="btn-subtle" data-action="check-now" data-id="${d.id}">${icon("pulse")} Check now</button>` : ""}
        ${admin ? html`<a class="btn-subtle" href="${admin}" target="_blank" rel="noopener noreferrer">Admin page ${icon("ext")}</a>` : ""}
        <button type="button" class="btn-subtle" data-action="edit-device">Edit</button>
        ${confirmButton({ label: "Archive", confirm: "Confirm archive", note: "Stops alerts and checks. Restore it from Devices.", action: "archive", id: d.id, extra: raw(' data-archived="1"') })}
        ${canCheck && !drawerEditing() && D().households.length > 1 ? html`<span class="run-note">Checks from hub: remote LAN devices may time out</span>` : ""}
      </div>`}
      ${suggestionNote(d)}${moveNote(d)}${telnetNote(d)}
      <div class="dpanel">
        <div class="dpanel-head"><span>Health &amp; last 24 hours</span><span class="mono">${d.role_mode === "manual" ? "Manual" : [d.uptime_24h !== null ? `${d.uptime_24h}% answered` : "No checks", isUp(d.effective_status) && d.latency_ms !== null ? `${fmtLatency(d.latency_ms)} now` : ""].filter(Boolean).join(" · ")}</span></div>
        ${sparkline(d.spark, upTone)}
        ${uptimeHours(d)}
        ${patienceNote(d, home)}
        ${checkResult(ui.drawer.check)}
      </div>

      <div class="dpanel">
        <div class="dpanel-head"><span>Identity &amp; network</span><span class="mono soft">${[labelOf("roles", d.role_mode), home && home.subnet_cidr ? home.subnet_cidr : ""].filter(Boolean).join(" · ")}</span></div>
        <div class="kv-grid">
          <div class="kv-box"><div class="k">IP address</div><div class="v mono">${d.ip_address || html`<span class="muted">Not set</span>`}</div></div>
          <div class="kv-box"><div class="k">MAC address${mainLabel ? ` · ${mainLabel}` : ""}</div><div class="v mono">${d.mac_address || "Not set"}</div></div>
          <div class="kv-box${chain.length > 1 ? " whole" : ""}"><div class="k">Connected to${chain.length > 1 ? " · the whole way up" : ""}</div><div class="v chain">${chain.length ? chain.map((up, i) => html`${i ? html`<span class="soft" aria-hidden="true">→</span>` : ""}<button type="button" class="sig accent" data-action="open-device" data-id="${up.id}">${up.name}</button>`) : "Top of the map"}</div></div>
          <div class="kv-box"><div class="k">Link</div><div class="v">${labelOf("connection_types", d.connection_type)}${kids.length ? html` <span class="soft">· ${plural(kids.length, "child", "children")}</span>` : ""}</div></div>
          <div class="kv-box"><div class="k">Make &amp; model</div><div class="v">${makeAndModel(d)}</div></div>
          <div class="kv-box"><div class="k">Detected by</div><div class="v">${detectedBy(d) || html`<span class="muted">Nothing yet</span>`}</div></div>
          <div class="kv-box"><div class="k">Health check</div><div class="v mono">${canCheck ? `${labelOf("check_types", d.check_type)} ${d.check_target || ""}` : "None"}</div></div>
          <div class="kv-box"><div class="k">Last seen</div><div class="v" title="${istTime(d.last_seen_at)}">${d.last_seen_at ? ago(d.last_seen_at) : "Never"}</div></div>
        </div>
        ${evidencePanel(d)}
        ${macPanel(d)}
      </div>

      <div class="dpanel">
        <div class="dpanel-head"><span>Security &amp; notes</span>${chip(d.security_level === "ok" ? "muted" : d.security_level, labelOf("security_levels", d.security_level))}</div>
        <div class="dpanel-note">${d.security_note || (d.security_level === "ok" ? `Nothing flagged for this device.${readOnly() ? "" : " Use Edit to add a security note."}` : "No note added.")}</div>
        ${d.security_level === "ok" || readOnly() ? "" : html`<div class="drawer-actions">${fixButton(d, "security")}</div>`}
        ${d.notes ? html`<div class="dpanel-note wrap">${d.notes}</div>` : ""}
        ${d.serial_number ? html`<div class="gr-sub">Serial <span class="mono">${d.serial_number}</span></div>` : ""}
      </div>

      ${deviceCases(d)}` : tab === "activity" ? html`
      ${dnsCard(d)}
      <div class="dpanel flush">
        <div class="dpanel-head"><span>Activity</span>${events.length ? html`<span class="mono soft">${plural(events.length, "event", "events")}</span>` : ""}</div>
        ${events.length ? events.map((e) => eventRow(e, { open: false })) : html`<div class="dpanel-note">No recorded events yet.</div>`}
        ${D().events.length >= 300 ? html`<div class="gr-note">From the 300 newest events only.</div>` : ""}
      </div>
      ${readOnly() ? "" : html`<div class="dpanel">
        <div class="dpanel-head"><span>Troubleshooting</span></div>
        <div class="dpanel-note">For a support chat. MAC addresses keep only the vendor prefix; serial numbers, tokens, notes (except dated firmware-sync lines), admin links and files are left out.</div>
        <div class="drawer-actions"><button type="button" class="btn-subtle" data-action="copy-snapshot" data-id="${d.id}">${icon("copy")} Copy debug snapshot</button></div>
        ${ui.drawer.snapshot ? html`<textarea id="snapshotBox" class="snapshot-box mono" readonly aria-label="Redacted debug snapshot">${ui.drawer.snapshot}</textarea>` : ""}
      </div>`}` : html`
      <div class="dpanel">
        <div class="dpanel-head"><span>Firmware status</span>${chip("muted", fw ? TIER_TEXT[fw.tier] : "Not set up")}</div>
        ${ui.drawer.fwEdit && !readOnly() ? firmwareForm(d) : fw ? html`${fw.vendor_eol ? html`<div class="move-note eol-note"><div class="gr-main"><div class="gr-title">${eolText(fw)}</div><div class="gr-sub">The vendor no longer fixes security problems in this release.${fw.latest_version && fw.latest_version !== fw.current_version ? ` Move to ${fw.latest_version} if the device allows it.` : ""}</div></div>${fixButton(d, "fw")}</div>` : ""}<div class="fw-grid">
            <div><div class="k">Installed</div><div class="v mono">${fw.current_version ? versionCell(fw.current_version) : "Not recorded"}</div></div>
            <div><div class="k">Latest known</div><div class="v mono">${fw.latest_version ? versionCell(fw.latest_version) : "Not known"}</div></div>
            <div><div class="k">Source checked</div><div class="v" title="When endoflife.date or the vendor page last named the latest version">${fw.last_checked_at ? ago(fw.last_checked_at) : "Never"}</div></div>
            <div><div class="k">Owner verified</div><div class="v" title="When someone last pressed Mark verified">${fw.last_verified_at ? ago(fw.last_verified_at) : "Never"}</div></div>
          </div>
          <div class="gr-note">Due for a check every ${fw.check_interval_days} days.</div>
          ${fw.notes ? html`<div class="dpanel-note lines">${fw.notes}</div>` : ""}
          <div class="drawer-actions">
            ${readOnly() ? "" : html`<button type="button" class="btn-subtle" data-action="fw-verify" data-id="${d.id}">${icon("check")} Mark verified</button>
            ${fw.eol_product ? html`<button type="button" class="btn-subtle" data-action="fw-eol" data-id="${d.id}">Check endoflife.date</button>` : ""}`}
            ${safeUrl(fw.release_url) ? html`<a class="btn-subtle" href="${safeUrl(fw.release_url)}" target="_blank" rel="noopener noreferrer">Vendor page ${icon("ext")}</a>` : ""}
            ${readOnly() ? "" : html`<button type="button" class="btn-subtle" data-action="fw-edit">Edit</button>`}
          </div>` : readOnly() ? html`<div class="dpanel-note">Firmware is not tracked for this device.</div>` : html`<div class="dpanel-note">Not tracked yet. Record the installed version and a vendor page, or set a check-in reminder.</div>
          <div class="drawer-actions"><button type="button" class="btn-subtle" data-action="fw-edit">Set up firmware tracking</button></div>`}
      </div>
      <div class="dpanel">
        <div class="dpanel-head"><span>Warranties &amp; renewals</span>${readOnly() ? "" : html`<button type="button" class="btn-subtle" data-action="add-renewal" data-device="${d.id}">${icon("plus")} Add</button>`}</div>
        ${renewals.length ? renewals.map((r) => {
          const [due, tone] = renewalDue(r);
          const row = html`<span class="file-meta"><span><span class="file-name">${r.title}</span><span class="file-sub">${[labelOf("item_types", r.item_type), r.provider, r.expiry_date ? `ends ${dayText(r.expiry_date)}` : ""].filter(Boolean).join(" · ")}</span></span></span>
            <span class="ledger-amount"><span class="amt">${r.renewal_cost ? money(r.renewal_cost, r.currency) : ""}</span><span class="due ${tone}">${due}</span></span>`;
          return readOnly() ? html`<div class="vault-row kv-box">${row}</div>`
            : html`<button type="button" class="vault-row kv-box" data-action="edit-renewal" data-id="${r.id}" title="Edit this renewal">${row}</button>`;
        }) : html`<div class="dpanel-note">No warranty, AMC or renewal linked to this device.</div>`}
      </div>
      <div class="dpanel">
        <div class="dpanel-head"><span>Config backups, receipts &amp; firmware</span><span class="mono soft">${plural(d.attachments.length, "file", "files")}</span></div>
        ${d.attachments.length ? d.attachments.map((f) => html`<div class="kv-box vault-row">
            <div class="file-meta">${icon("file")}<div><div class="file-name">${f.original_filename}</div><div class="file-sub">${labelOf("attachment_kinds", f.kind)} · ${fileSize(f.size_bytes)} · ${ago(f.uploaded_at)}</div></div></div>
            ${readOnly() ? "" : html`<div class="gr-actions"><a class="btn-subtle" href="${f.url}" download>Download</a>${deleteFile(f)}</div>`}
          </div>`) : html`<div class="dpanel-note">No config backups, receipts or firmware copies stored for this device yet.</div>`}
      </div>
      ${readOnly() ? "" : html`<div class="dpanel">
        <div class="dpanel-head"><span>Store a file in the vault</span></div>
        <form class="upload-row" data-form="upload" data-device="${d.id}">
          <div class="field"><label>File</label><input type="file" name="file" required></div>
          <div class="field"><label>Kind</label><select name="kind">${options(vocab("attachment_kinds"), d.category === "router" || d.category === "nvr" || d.category === "modem_ont" ? "config_backup" : "receipt")}</select></div>
          <button type="submit" class="btn-subtle lg">Upload</button>
        </form>
      </div>`}`;

    const body = html`
      <div class="drawer-head">
        <div class="drawer-id">
          <div class="hw-stage lg">${hw(d.hw_icon, st, 48)}</div>
          <div><div class="drawer-title">${d.name}</div>
            <div class="drawer-sub">${d.household_name} · <span class="mono">${d.ip_address || "No IP"}</span></div>
            <div class="drawer-sig">${statusChip(d)}${d.security_level !== "ok" || d.telnet_open ? adviceChip(d) : ""}${fw ? firmwareChip(d) : ""}</div></div>
        </div>
        <button type="button" class="icon-btn" data-action="close-drawer" aria-label="Close">${icon("close")}</button>
      </div>

      ${!ui.drawer.edit || readOnly() ? html`<div class="drawer-tabs" role="tablist" aria-label="Device sections">
        ${tabs.map(([key, label, count]) => html`<button type="button" role="tab" aria-selected="${tab === key ? "true" : "false"}" class="drawer-tab${tab === key ? " active" : ""}" data-action="drawer-tab" data-tab="${key}"><span>${label}</span>${count ? html`<span class="drawer-tab-count">${count}</span>` : ""}</button>`)}
      </div>` : ""}

      ${tabContent}`;
    setHTML($("#drawerBody"), body);
  }

  function firmwareForm(d) {
    const fw = d.firmware || { tier: "checkin", check_interval_days: 90 };
    return html`<form class="hp-form" data-form="firmware" data-id="${d.id}">
      <div class="form-error" hidden data-error></div>
      <div class="field"><label>Tracking</label><select name="tier">${options([["auto", "Automatic: ask endoflife.date"], ["tracked", "Version tracked: compare with the vendor page"], ["checkin", "Check by hand: remind me to look"]], fw.tier)}</select></div>
      <div class="form-grid2">
        <div class="field"><label>Installed version</label><input name="current_version" class="mono" maxlength="120" value="${fw.current_version || ""}"></div>
        <div class="field"><label>Latest known version</label><input name="latest_version" class="mono" maxlength="120" value="${fw.latest_version || ""}"></div>
      </div>
      <div class="field"><label>Vendor download page</label><input name="release_url" class="mono" value="${fw.release_url || ""}" placeholder="https://"></div>
      <div class="form-grid2">
        <div class="field"><label>endoflife.date product</label><input name="eol_product" class="mono" value="${fw.eol_product || ""}" placeholder="e.g. macos"><div class="hint">Only for Automatic.</div></div>
        <div class="field"><label>Remind me every (days)</label><input name="check_interval_days" type="number" min="1" max="3650" value="${fw.check_interval_days}"></div>
      </div>
      <div class="field"><label>Notes</label><textarea name="notes" maxlength="4000">${fw.notes || ""}</textarea></div>
      <div class="modal-actions"><button type="button" class="btn-subtle lg" data-action="fw-edit">Cancel</button><button type="submit" class="btn-primary">Save firmware</button></div>
    </form>`;
  }

  // ------------------------------------------------------------------ modals

  const MODAL_MS = 160; // matches the fade in styles.css

  function openModal(modal, opener = document.activeElement) {
    ui.modal = modal;
    // Closing goes back to the button that opened it, also when the page was redrawn meanwhile.
    // "Fix / Reply" is "Open case" by then, so a row of the inbox is found by its key; when the row
    // itself is gone, the inbox takes the focus.
    const again = controlLike(opener, opener && opener.closest("#drawer") ? "#drawer" : "#main");
    const actions = opener && opener.closest("[data-row-key]"), inInbox = opener && opener.closest("#inbox");
    const ownRow = () => actions && $(`#main [data-row-key="${CSS.escape(actions.dataset.rowKey)}"] button`);
    ui.modalOpener = () => (opener && opener.isConnected ? opener : again() || ownRow() || (inInbox ? $("#inbox") : null));
    renderModal();
    const box = $("#modal");
    box.hidden = false;
    requestAnimationFrame(() => box.classList.add("open"));
    focusModal();
  }

  function focusModal() {
    const first = $("#modalBody input:not([type=hidden]), #modalBody select") || $("#modalBody button");
    if (first) first.focus();
  }

  function closeModal() {
    disarm(); // a question left open in here would hold back every refresh
    ui.modal = null;
    const box = $("#modal");
    box.classList.remove("open");
    setTimeout(() => { if (!ui.modal) { box.hidden = true; setHTML($("#modalBody"), ""); } }, MODAL_MS);
    const opener = ui.modalOpener && ui.modalOpener();
    if (opener) opener.focus();
    ui.modalOpener = null;
  }

  function modalHead(title, sub) {
    return html`<div class="modal-head"><div><div class="modal-title">${title}</div><div class="modal-sub">${sub}</div></div>
      <button type="button" class="icon-btn" data-action="close-modal" aria-label="Close">${icon("close")}</button></div>`;
  }

  function renderModal() {
    const body = $("#modalBody");
    body.classList.add("wide");
    body.classList.toggle("case", ui.modal.kind === "case");
    if (ui.modal.kind === "case") {
      setHTML(body, caseView(ui.modal));
      return;
    }
    if (ui.modal.kind === "device") {
      const homeId = ui.home !== "all" ? Number(ui.home) : (D().households[0] || {}).id;
      setHTML(body, html`${modalHead("Add a device", "Track its health, address, firmware, warranty and where it plugs in.")}
        <form class="hp-form" data-form="device-add">${deviceFields(null, homeId)}
          <div class="modal-actions"><button type="button" class="btn-subtle lg" data-action="close-modal">Cancel</button><button type="submit" class="btn-primary">Add device</button></div></form>`);
      return;
    }
    if (ui.modal.kind === "ai") {
      disarm();
      setHTML(body, ui.modal.form ? aiForm(ui.modal.config, ui.modal.form) : aiList(ui.modal.config));
      return;
    }
    if (ui.modal.kind === "ask") {
      setHTML(body, askView(ui.modal));
      return;
    }
    if (ui.modal.kind === "vault") {
      const several = D().households.length > 1;
      const choices = scopedDevices().map((d) => [d.id, several ? `${d.name} · ${d.household_name}` : d.name]);
      setHTML(body, html`${modalHead("Store a file in the vault", "It stays private, on this machine, and is only ever downloaded, never opened in the browser.")}
        <form class="hp-form" data-form="vault-upload">
          <div class="form-error" hidden data-error></div>
          <div class="field"><label>Device</label><select name="device_id" required>${options(choices, "", { blank: "Choose a device" })}</select></div>
          <div class="form-grid2">
            <div class="field"><label>Kind</label><select name="kind">${options(vocab("attachment_kinds"), "config_backup")}</select></div>
            <div class="field"><label>File</label><input type="file" name="file" required></div>
          </div>
          <div class="modal-actions"><button type="button" class="btn-subtle lg" data-action="close-modal">Cancel</button><button type="submit" class="btn-primary">Upload</button></div>
        </form>`);
      return;
    }
    if (ui.modal.kind === "link") {
      const x = D().discovered.find((row) => row.id === ui.modal.id);
      if (!x) { closeModal(); return; }
      const choices = linkChoices(x).map((d) => [d.id, `${d.name}${d.ip_address ? ` (${d.ip_address})` : ""}`]);
      setHTML(body, html`${modalHead("Link to an existing device", "Use this when it is a device you already track, on another connection.")}
        <form class="hp-form" data-form="link-device" data-id="${x.id}">
          <div class="form-error" hidden data-error></div>
          <div class="kv-box"><div class="k">Waiting at the gate · ${x.household_name}</div><div class="v">${gateName(x, "Unnamed device")}</div><div class="gr-sub mono">${[x.ip_address, x.mac_address].filter(Boolean).join(" · ")}</div></div>
          <div class="field"><label>It is really</label><select name="device_id" required>${options(choices, "", { blank: "Choose a device" })}</select></div>
          ${labelField()}
          ${isRandomised(x.mac_address) ? html`<div class="dpanel-note">This is a private Wi-Fi address. The device can change it, and would then show up here again.</div>` : ""}
          <div class="modal-actions"><button type="button" class="btn-subtle lg" data-action="close-modal">Cancel</button><button type="submit" class="btn-primary">Link device</button></div>
        </form>`);
      return;
    }
    const item = ui.modal.id ? D().renewals.find((r) => r.id === ui.modal.id) : null;
    const device = ui.modal.deviceId ? deviceById(ui.modal.deviceId) : null;
    const homeId = item ? item.household_id : device ? device.household_id : ui.home !== "all" ? Number(ui.home) : (D().households[0] || {}).id;
    const v = item || { item_type: device ? "warranty" : "renewal", currency: "INR", device_id: device ? device.id : null, title: device ? `${device.name} warranty` : "", ...ui.modal.preset };
    const deviceChoices = D().devices.filter((d) => d.household_id === homeId).map((d) => [d.id, d.name]);
    setHTML(body, html`${modalHead(item ? "Edit warranty or renewal" : "Add a warranty or renewal", "You get a reminder 30 days before the end date, and Renew opens the next term.")}
      <form class="hp-form" data-form="renewal" ${item ? raw(`data-id="${Number(item.id)}"`) : ""}>
        <div class="form-error" hidden data-error></div>
        <div class="field"><label>Title</label><input name="title" required maxlength="160" value="${v.title || ""}" placeholder="e.g. Broadband plan (yearly)"></div>
        <div class="form-grid2">
          <div class="field"><label>Home</label><select name="household_id" data-role="renewal-household">${options(D().households.map((h) => [h.id, h.name]), homeId)}</select></div>
          <div class="field"><label>Device (optional)</label><select name="device_id" data-role="renewal-device">${options(deviceChoices, v.device_id, { blank: "Not tied to a device" })}</select></div>
        </div>
        <div class="form-grid2">
          <div class="field"><label>Type</label><select name="item_type">${options(vocab("item_types"), v.item_type)}</select></div>
          <div class="field"><label>Provider</label><input name="provider" maxlength="120" value="${v.provider || ""}"></div>
        </div>
        <div class="form-grid2">
          <div class="field"><label>Start or purchase date</label><input name="purchase_date" type="date" value="${v.purchase_date || ""}"></div>
          <div class="field"><label>End date</label><input name="expiry_date" type="date" value="${v.expiry_date || ""}"></div>
        </div>
        <div class="form-grid2">
          <div class="field"><label>Cost per term</label><input name="renewal_cost" type="number" min="0" step="0.01" value="${v.renewal_cost ?? ""}"></div>
          <div class="field"><label>Currency</label><input name="currency" maxlength="3" class="mono" value="${v.currency || "INR"}"></div>
        </div>
        <label class="check-row"><input type="checkbox" name="auto_renews"${v.auto_renews ? raw(" checked") : ""}> Renews automatically (still reminded)</label>
        ${item ? html`<input type="hidden" name="status" value="${item.status}">` : ""}
        <div class="field"><label>Notes</label><textarea name="notes" maxlength="4000">${v.notes || ""}</textarea></div>
        <div class="modal-actions"><button type="button" class="btn-subtle lg" data-action="close-modal">Cancel</button><button type="submit" class="btn-primary">${item ? "Save" : "Add"}</button></div>
      </form>
      ${item ? html`<div class="section-label">Receipts and documents</div>
        ${(item.attachments || []).map((f) => html`<div class="kv-box vault-row"><div class="file-meta">${icon("file")}<div><div class="file-name">${f.original_filename}</div><div class="file-sub">${labelOf("attachment_kinds", f.kind)} · ${fileSize(f.size_bytes)}</div></div></div>
          <div class="gr-actions"><a class="btn-subtle" href="${f.url}" download>Download</a>${deleteFile(f)}</div></div>`)}
        <form class="upload-row" data-form="upload" data-item="${item.id}">
          <div class="field"><label>Add a file</label><input type="file" name="file" required></div>
          <div class="field"><label>Kind</label><select name="kind">${options(vocab("attachment_kinds"), "receipt")}</select></div>
          <button type="submit" class="btn-subtle lg">Upload</button>
        </form>` : ""}`);
  }

  // ------------------------------------------------------------------ AI settings

  // The two jobs a model can have: what the badge says, its tone, and the word on the button.
  const AI_ROLES = { triage: ["Triage (24/7)", "ok", "Triage"], guardian: ["Guardian (Brief & Q&A)", "accent", "Guardian"] };

  /** The servers to choose from: the saved ones, the one Home Pulse was started with, and none,
   * each with the role it has and a button for the one it could take. The server says only
   * whether a key is saved, never which. */
  function aiList(config) {
    // ``has``: for each role it can take, whether it has it now
    const row = ({ id, title, sub, url, has, more }) => html`<div class="group-row ai-row">
      <div class="gr-main"><div class="gr-title">${title}${Object.keys(has).filter((role) => has[role]).map((role) => html` <span class="sig ${AI_ROLES[role][1]}">${AI_ROLES[role][0]}</span>`)}</div>
        <div class="gr-sub">${sub}</div>${url ? html`<div class="gr-sub mono">${url}</div>` : ""}</div>
      <div class="gr-actions">${Object.keys(has).filter((role) => !has[role]).map((role) => html`<button type="button" class="btn-subtle" data-action="ai-use" data-role="${role}" data-id="${id}" aria-label="Use ${title} for ${AI_ROLES[role][2]}">Use for ${AI_ROLES[role][2]}</button>`)}${more || ""}</div></div>`;
    const about = (server) => `${server.model} · ${server.has_api_key ? "key saved" : "no key"}`;
    const start = config.startup_default;
    return html`${modalHead("AI settings", "Triage names new devices. The Guardian writes the brief and answers questions.")}
      ${config.unreadable ? html`<div class="form-error">The saved AI settings could not be read, so only the startup default works. Saving something new keeps the old file next to it.</div>` : ""}
      <div class="group-panel">
        ${config.profiles.map((p) => row({ id: p.id, title: p.name, sub: about(p), url: p.base_url,
          has: { triage: config.active_id === p.id, guardian: config.guardian_id === p.id },
          more: html`<button type="button" class="btn-subtle" data-action="ai-edit" data-id="${p.id}" aria-label="Edit ${p.name}">Edit</button>${confirmButton({ label: "Delete", confirm: "Confirm delete", action: "ai-delete", id: p.id })}` }))}
        ${start ? row({ id: "", title: "Startup default", sub: `${start.model} · ${start.has_api_key ? "has a key" : "no key"} · set when Home Pulse was started`, url: start.base_url, has: { triage: config.active_source === "startup" } }) : ""}
        ${row({ id: "", title: "Same as Triage", sub: `The Guardian asks whatever Triage uses: right now ${config.active_label || "no AI"}.`, has: { guardian: config.guardian_id === null } })}
        ${row({ id: "off", title: "No AI", sub: "Only the built-in rules guess and write the brief. Questions are not answered.", has: { triage: config.active_source === "off", guardian: config.guardian_id === "off" } })}
      </div>
      <div class="dpanel-note">If the Guardian's Mac is asleep, Triage answers instead, by itself.</div>
      <div class="dpanel-note"><b>What is sent.</b> Triage gets each new device, a few at a time: the maker part of its MAC address, its name, its open services and what it announces. The Guardian gets a summary when you refresh the brief or ask: names, states, open services, firmware, renewals and the last day's events. Neither gets a full MAC address, a serial number or your notes. Only a Guardian at home or on Tailscale gets IP addresses.</div>
      <div class="modal-actions"><button type="button" class="btn-primary" data-action="ai-add">Add a server</button></div>`;
  }

  function aiForm(config, { id }) {
    const saved = config.profiles.find((p) => p.id === id);
    const v = saved || { name: "", base_url: "", model: "", has_api_key: false };
    return html`${modalHead(saved ? "Edit AI server" : "Add an AI server", "Any server that speaks the OpenAI API.")}
      <form class="hp-form" data-form="ai-profile" data-id="${saved ? saved.id : ""}" autocomplete="off">
        <div class="form-error" hidden data-error></div>
        ${saved ? "" : html`<div><div class="section-label">Start from</div><div class="pill-group ai-presets">${config.presets.map(({ name }, index) => html`<button type="button" class="fpill" data-action="ai-preset" data-index="${index}">${name}</button>`)}</div></div>`}
        <div class="field"><label for="aiName">Name</label><input id="aiName" name="name" required maxlength="60" value="${v.name}" placeholder="e.g. Mac mini"></div>
        <div class="field"><label for="aiUrl">Server address</label><input id="aiUrl" name="base_url" class="mono" required maxlength="2000" inputmode="url" autocapitalize="off" spellcheck="false" value="${v.base_url}" placeholder="http://mac-mini:8000/v1"><div class="hint">Plain http only at home or over Tailscale; anywhere else needs https.${v.has_api_key ? " If you move to another server, type its API key again or clear the saved one." : ""}</div></div>
        <div class="field"><label for="aiKey">API key</label><input id="aiKey" name="api_key" type="password" maxlength="500" autocomplete="new-password" placeholder="${v.has_api_key ? "A key is saved" : "Only if the server asks for one"}"><div class="hint">Stored privately on this Mac (mode 0600), never in backups. Leave blank to keep the saved key.</div></div>
        ${v.has_api_key ? html`<label class="check-row"><input type="checkbox" name="clear_api_key"> Clear saved key</label>` : ""}
        <div><button type="button" class="btn-subtle lg" data-action="ai-test">Test &amp; load models</button><div class="check-result" data-role="ai-result" role="status" hidden></div></div>
        <div class="field" data-role="ai-pick" hidden><label for="aiPick">Models on this server</label><select id="aiPick" data-role="ai-models"></select></div>
        <div class="field"><label for="aiModel">Model</label><input id="aiModel" name="model" class="mono" required maxlength="200" autocapitalize="off" spellcheck="false" value="${v.model}" placeholder="Pick one after the test, or type its id"></div>
        ${saved ? "" : html`<label class="check-row"><input type="checkbox" name="set_active"${config.profiles.length ? "" : raw(" checked")}> Use this server for Triage from now on</label>`}
        <div class="modal-actions"><button type="button" class="btn-subtle lg" data-action="ai-back">Cancel</button><button type="submit" class="btn-primary">Save server</button></div>
      </form>`;
  }

  function showAi(changes) {
    if (!ui.modal || ui.modal.kind !== "ai") return; // closed meanwhile
    Object.assign(ui.modal, changes);
    renderModal();
    focusModal();
  }

  /** What the test found: how fast it answered and a list to pick from, or why it did not. */
  function showAiTest(form, result) {
    const box = form.querySelector("[data-role=ai-result]");
    const pick = form.querySelector("[data-role=ai-pick]");
    const model = form.elements.model;
    box.hidden = false;
    box.classList.toggle("err", !result.ok);
    box.textContent = !result.ok ? result.error
      : result.models.length ? `Answered in ${result.latency_ms} ms with ${plural(result.models.length, "model", "models")}.`
        : `Answered in ${result.latency_ms} ms, but lists no models. Type the model's id below.`;
    pick.hidden = !result.models.length;
    if (!result.models.length) return;
    if (!model.value.trim() && result.models.length === 1) [model.value] = result.models;
    setHTML(pick.querySelector("select"), options(result.models.map((id) => [id, id]), model.value.trim(), { blank: "Choose a model" }));
  }

  // ------------------------------------------------------------------ render

  /** A redraw replaces every element. This finds the same control again (the nth with the same
   * data attributes), so the keyboard focus can go back to where it was. */
  function controlLike(el, root = "#main") {
    if (!el || !el.closest || !el.closest(root) || !el.dataset.action) return () => null;
    const same = `${root} ${Object.entries(el.dataset).map(([key, value]) => `[data-${key}="${CSS.escape(value)}"]`).join("")}`;
    const at = [...document.querySelectorAll(same)].indexOf(el);
    return () => document.querySelectorAll(same)[at] || $(same);
  }

  /** What stands on the page when it could not be drawn. The reason is for the browser's console:
   * it can quote the data, and it helps nobody here. */
  function notDrawn(error) {
    console.error("Home Pulse could not draw this page.", error);
    return html`<section class="card not-drawn"><h3>Could not draw this page</h3>
      <p>Something in the latest data could not be shown. Your homes are still being watched, and this page tries again by itself.</p>
      <button type="button" class="btn-primary" data-action="reload">Reload</button></section>`;
  }

  let shownTab = null, shownPlace = null;

  function render() {
    if (!D()) return;
    const resolved = pageOf(ui.tab);
    ui.tab = tabs().includes(resolved) ? resolved : "overview";
    // A home that was deleted, or never was (an old bookmark, the Back button): show them all, and
    // say so in the address. The path stays, because it may name a device.
    if (ui.home !== "all" && !house(Number(ui.home))) {
      ui.home = "all";
      window.history.replaceState(null, "", window.location.pathname);
    }
    if (window.location.pathname === "/updates") writeLocation(true);
    // The score breakdown belongs to the page it was opened on.
    const place = `${ui.tab}|${ui.home}`;
    const moved = place !== shownPlace;
    if (moved) ui.open.delete("breakdown");
    shownPlace = place;
    const focused = controlLike(document.activeElement, ".shell");
    const views = { overview: renderOverview, devices: renderDevicesView, security: renderSecurityView, traffic: renderTrafficView, firmware: renderFirmwareView, renewals: renderRenewalsView, households: renderHouseholdsView };
    let page;
    try {
      renderTopbar();
      page = html`${UPDATES.includes(ui.tab) ? updatesTabs() : ""}${views[ui.tab]()}`;
    } catch (error) {
      page = notDrawn(error);
    }
    if (moved) { // the homes scroll sideways when there is no room for all: bring the chosen one in
      const homes = $("#homeSeg"), chosen = $("#homeSeg .active");
      if (chosen) homes.scrollLeft = chosen.offsetLeft - homes.offsetLeft - 24;
    }
    if (ui.tab !== "traffic") { clearTimeout(dnsTickerTimer); dnsTickerTimer = null; }
    if (ui.tab !== shownTab) { // on a phone the tabs scroll sideways: bring the current one in
      shownTab = ui.tab;
      const current = $("#navTabs .active");
      if (current) current.scrollIntoView({ block: "nearest", inline: "center" });
    }
    const activeEl = document.activeElement;
    const searchSel = activeEl && (activeEl.id === "dnsSearchInput" || activeEl.id === "hageziSearchInput")
      ? [activeEl.id, activeEl.selectionStart, activeEl.selectionEnd]
      : null;
    const places = new Map([...document.querySelectorAll("[data-scroll]")].map((el) => [el.dataset.scroll, el.scrollTop]));
    setHTML($("#main"), page);
    document.querySelectorAll("[data-scroll]").forEach((el) => { el.scrollTop = places.get(el.dataset.scroll) || 0; });
    if (searchSel) {
      const box = $(`#${searchSel[0]}`);
      if (box) {
        box.focus({ preventScroll: true });
        try { box.setSelectionRange(searchSel[1], searchSel[2]); } catch { /* unsupported */ }
      }
    }
    const again = focused();
    if (again) again.focus({ preventScroll: true });
    // An open Edit form keeps what was typed and the version it was filled from: a newer version
    // next to old fields would let a stale save through.
    if (ui.drawer.id !== null && !ui.drawer.edit) renderDrawer();
    if (ui.modal && ui.modal.kind === "renewal" && ui.modal.id) renderModal();
  }

  // ------------------------------------------------------------------ actions

  function formValues(form) {
    const values = {};
    for (const element of form.elements) {
      if (!element.name || element.disabled || element.type === "file") continue;
      values[element.name] = element.type === "checkbox" ? element.checked : element.value;
    }
    return values;
  }

  async function submit(form, method, url, body, success, after) {
    const button = form.querySelector("[type=submit]");
    const errorBox = form.querySelector("[data-error]");
    if (button) button.disabled = true;
    try {
      const result = await api(method, url, body);
      staleBrief();
      if (after) after(result);
      toast(typeof success === "function" ? success(result) : success);
      await refresh();
      return result; // resolves after the fresh data is drawn
    } catch (error) {
      if (errorBox) { // it sits above a form that can be taller than the screen
        errorBox.textContent = error.message;
        errorBox.hidden = false;
        errorBox.scrollIntoView({ block: "nearest" });
      }
      toast(error.message, true);
      if (button) button.disabled = false;
      return null;
    }
  }

  /** Apply, dismiss or undo a suggested name. The pressed button goes away with its note, so the
   * keyboard moves on to the Undo that took its place, else to the panel's open section. */
  async function settleSuggestion(button, what, body, success) {
    disarm(); // an open question elsewhere would hold back the redraw
    const done = await act(button, "POST", `/api/ui/devices/${Number(button.dataset.id)}/${what}-enrichment`, body, success);
    const next = done && ($("#drawerBody [data-action=undo-enrichment]") || $(".drawer-tab.active"));
    if (next) next.focus();
  }

  const clearSearch = () => { if (ui.search) { ui.search = ""; $("#searchInput").value = ""; } };

  const ACTIONS = {
    tab: (el) => setTab(el.dataset.tab),
    home: (el) => { ui.home = el.dataset.home; ui.traffic.device = ""; ui.traffic.explorerKey = ""; ui.traffic.rulesData = null; writeLocation(); render(); },
    "devices-of": (el) => { ui.home = el.dataset.home; ui.traffic.device = ""; ui.traffic.rulesData = null; ui.cat = "all"; ui.status = "all"; setTab("devices"); },
    reload: () => window.location.reload(),
    theme: () => {
      const dark = document.documentElement.classList.toggle("dark");
      writeStore("hp-theme", dark ? "dark" : "light");
      renderTopbar();
    },
    view: (el) => { ui.view = el.dataset.view; writeStore("hp-view", ui.view); render(); },
    cat: (el) => { ui.cat = el.dataset.cat; render(); },
    "status-filter": (el) => {
      ui.status = el.dataset.status;
      if (ui.status === "review") clearSearch();
      render();
    },
    "toggle-open": (el) => { if (!ui.open.delete(el.dataset.key)) ui.open.add(el.dataset.key); render(); },
    ask: (el) => {
      disarm(); // one question at a time
      const box = el.closest(".confirm");
      const question = box.querySelector(".confirm-ask");
      const yes = box.querySelector("[data-confirm]");
      const armed = { key: yes.dataset.confirm, armedAt: Date.now(), box };
      ui.confirm = armed;
      yes.disabled = true;
      armed.timer = setTimeout(() => { if (ui.confirm === armed) yes.disabled = false; }, CONFIRM_WAIT);
      el.hidden = true;
      question.hidden = false;
      question.querySelector("[data-action=ask-cancel]").focus(); // a second Enter never confirms
    },
    "ask-cancel": () => {
      const first = disarm();
      if (first) first.focus();
    },
    "review-devices": () => {
      clearSearch();
      ui.status = "review";
      setTab("devices");
    },
    "toggle-home": (el) => {
      ui.home = ui.home === el.dataset.home ? "all" : el.dataset.home;
      ui.traffic.device = "";
      ui.traffic.explorerKey = "";
      ui.traffic.rulesData = null;
      writeLocation();
      render();
    },
    "more-events": () => { ui.eventsShown += 60; render(); },
    "open-device": (el) => openDrawer(Number(el.dataset.id)),
    "close-drawer": closeDrawer,
    "close-modal": closeModal,
    "ai-settings": async () => {
      disarm();
      try {
        const config = await api("GET", "/api/ui/ai/config");
        if (!ui.modal) openModal({ kind: "ai", config, form: null });
      } catch (error) {
        toast(error.message, true);
      }
    },
    "ai-add": () => showAi({ form: {} }),
    "ai-edit": (el) => showAi({ form: { id: el.dataset.id } }),
    "ai-back": () => showAi({ form: null }),
    "ai-preset": (el) => {
      const form = el.closest("form");
      const { name, base_url: url } = ui.modal.config.presets[Number(el.dataset.index)];
      form.elements.name.value = url ? name : "";
      form.elements.base_url.value = url;
      form.querySelectorAll("[data-action=ai-preset]").forEach((pill) => pill.classList.toggle("active", pill === el));
      form.querySelectorAll("[data-role=ai-result], [data-role=ai-pick]").forEach((part) => { part.hidden = true; });
      (url ? form.querySelector("[data-action=ai-test]") : form.elements.name).focus();
    },
    "ai-test": async (el) => {
      const form = el.closest("form");
      const { base_url, api_key, clear_api_key } = formValues(form);
      let result;
      el.disabled = true;
      setHTML(el, "Asking the server…");
      try {
        result = await api("POST", "/api/ui/ai/test", { base_url, api_key, profile_id: clear_api_key ? null : form.dataset.id || null });
      } catch (error) {
        result = { ok: false, models: [], error: error.message };
      }
      el.disabled = false;
      setHTML(el, "Test & load models");
      if (form.isConnected) showAiTest(form, result);
    },
    "ai-use": async (el) => {
      const says = {
        triage: ({ active_label: label }) => (label ? `Triage now uses ${label}.` : "Triage uses no AI. The built-in rules still guess."),
        guardian: ({ guardian_id: id, guardian_name: name }) => (id === null ? "The Guardian now uses the same as Triage."
          : id === "off" ? "The Guardian uses no AI. The built-in rules write the brief." : `The Guardian now uses ${name}.`),
      };
      const { role, id } = el.dataset;
      const r = await act(el, "POST", role === "guardian" ? "/api/ui/ai/guardian" : "/api/ui/ai/active", { profile_id: id || null }, (res) => says[role](res.config));
      if (r) showAi({ config: r.config });
    },
    "ai-delete": async (el) => {
      const r = await act(el, "DELETE", `/api/ui/ai/profiles/${encodeURIComponent(el.dataset.id)}`, undefined, "Server and its key deleted.");
      if (r) showAi({ config: r.config });
    },
    "brief-refresh": async () => {
      const home = ui.home;
      if (ui.guardian.writing !== null) return;
      showBrief({ writing: home });
      let brief = null;
      try {
        brief = await api("POST", "/api/ui/guardian/brief", { household_id: home === "all" ? null : Number(home) });
      } catch (error) {
        toast(error.message, true);
      }
      // Without an answer, stay idle until the owner clicks Refresh again. Always store a finished
      // brief under the home it was written for, even if the user switched homes while waiting.
      showBrief({ writing: null, ...(brief ? { home, brief } : {}) });
    },
    "case-open": (el) => openCase(el, deviceFinding(deviceById(Number(el.dataset.id)), el.dataset.finding)),
    "case-dns": (el) => { const c = dnsClient(el.dataset.key); if (c) openCase(el, dnsFinding(c)); },
    "dns-filter": (el) => { ui.traffic.show = el.dataset.show; ui.traffic.client = null; render(); },
    "oled-mode": (el) => { ui.traffic.oledMode = el.dataset.mode === "15d" ? "15d" : "24h"; render(); },
    "dns-live-toggle": () => { ui.traffic.liveAuto = !ui.traffic.liveAuto; scheduleDnsTicker(); render(); },
    "dns-refresh": async () => {
      const res = await loadDnsExplorer({ force: true });
      if (res === true) toast("DNS feed refreshed.");
      else if (res === false) toast(ui.traffic.explorerError || "Could not refresh DNS feed.", true);
    },
    "dns-exp-tab": (el) => {
      ui.traffic.explorerTab = el.dataset.tab || "all";
      ui.traffic.expandedDomain = null;
      loadDnsExplorer({ force: true });
      render();
    },
    "dns-exp-row": (el) => {
      const k = el.dataset.key;
      ui.traffic.expandedDomain = ui.traffic.expandedDomain === k ? null : k;
      render();
    },
    "dns-load-more": () => {
      loadDnsExplorer({ append: true });
    },
    "dns-export-csv": () => { exportDnsCsv(); },
    "dns-export-rules": () => { exportCustomBlocklist(); },
    "dns-copy-rules": () => { copyCustomBlocklist(); },
    "dns-control": (el) => { sendDnsControl(el.dataset.cmd, el.dataset.home, el.dataset.level || null); },
    "dns-quick-rule": (el) => { saveQuickRule(el.dataset.domain, el.dataset.ruleAction, el.dataset.home ? Number(el.dataset.home) : null); },
    "dns-rule-delete": async (el) => {
      el.disabled = true;
      try {
        await api("DELETE", `/api/ui/traffic/rules/${Number(el.dataset.id)}`);
        toast("Custom rule removed.");
        await loadCustomRules({ silent: true });
      } catch (error) {
        toast(error.message, true);
        el.disabled = false;
      }
    },
    "hagezi-refresh": (el) => { refreshHageziCache(el); },
    "hagezi-load-more": () => { loadHageziList({ append: true }); },
    "dns-client": (el) => {
      ui.traffic.client = el.dataset.key;
      render();
      // On a narrow screen the names are below the whole list.
      if (window.matchMedia("(max-width: 1120px)").matches) $("#dnsInspector").scrollIntoView({ block: "start" });
    },
    "dns-show": (el) => {
      ui.traffic.show = "all";
      ui.traffic.client = el.dataset.key;
      closeDrawer();
      setTab("traffic");
    },
    "case-brief": (el) => {
      const item = ui.guardian.brief && ui.guardian.brief.items[Number(el.dataset.index)];
      if (item) openCase(el, briefFinding(item));
    },
    "case-show": async (el) => {
      disarm();
      try {
        openCaseModal((await api("GET", `/api/ui/cases/${Number(el.dataset.id)}`)).case, el);
      } catch (error) {
        toast(error.message, true);
      }
    },
    "case-inbox": (el) => {
      const row = inboxRows().find((one) => one.key === el.dataset.key);
      if (row) openCase(el, row.finding);
    },
    "case-filter": (el) => { ui.caseStatus = el.dataset.status || null; render(); },
    "case-device": (el) => { closeModal(); openDrawer(Number(el.dataset.id), "overview"); },
    "case-status": (el) => {
      const says = { open: "Re-opened.", in_progress: "In progress.", resolved: "Marked resolved.", accepted: "Risk accepted. Write down why in the note." };
      el.disabled = true;
      saveCase(ui.modal, { status: el.dataset.status }, says[el.dataset.status]);
    },
    "case-step": (el) => {
      const m = ui.modal;
      saveCase(m, { playbook: m.case.playbook.map((step, i) => (i === Number(el.dataset.index) ? { ...step, done: el.checked } : step)) });
    },
    "case-obsidian": (el) => saveCase(ui.modal, { save_to_obsidian: el.checked }),
    "case-pick": (el) => { ui.modal.skipped[el.checked ? "delete" : "add"](Number(el.dataset.index)); },
    "case-check": async (el) => {
      const m = ui.modal;
      if (D().demo) { showCase(m, { check: { demo: true } }); return; }
      el.disabled = true;
      setHTML(el, html`${icon("pulse")} Checking…`);
      try {
        m.check = await api("POST", `/api/ui/devices/${Number(el.dataset.id)}/check-now`);
      } catch (error) {
        toast(error.message, true);
      }
      showCase(m);
    },
    "ask-open": () => {
      if (!D()) return;
      disarm(); // an open question behind it would hold back every refresh
      openModal({ kind: "ask", turns: [], asking: false, draft: "" });
    },
    "ask-starter": (el) => sendQuestion(el.textContent),
    "ask-clear": () => {
      ui.modal = { kind: "ask", turns: [], asking: false, draft: "" }; // a new talk: a late answer is dropped
      showAsk(ui.modal, "");
    },
    "add-device": () => {
      if (!D() || !D().households.length) { toast("Add a home first, under DNS & Updates.", true); setTab("households"); return; }
      openModal({ kind: "device" });
    },
    "add-renewal": (el) => {
      if (!D().households.length) { toast("Add a home first, under DNS & Updates.", true); return; }
      openModal({
        kind: "renewal", id: null, deviceId: el.dataset.device ? Number(el.dataset.device) : null,
        preset: el.dataset.title ? { title: el.dataset.title, item_type: el.dataset.type } : null,
      });
    },
    "vault-upload": () => {
      if (!scopedDevices().length) { toast("Add a device first; every file belongs to one.", true); return; }
      openModal({ kind: "vault" });
    },
    "edit-renewal": (el) => openModal({ kind: "renewal", id: Number(el.dataset.id) }),
    "drawer-tab": (el) => { ui.drawer.tab = el.dataset.tab; ui.drawer.edit = false; ui.drawer.macAdd = false; if (el.dataset.tab !== "maint") ui.drawer.fwEdit = false; renderDrawer(); },
    "edit-device": () => { ui.drawer.edit = !ui.drawer.edit; ui.drawer.macAdd = false; renderDrawer(); },
    "mac-add": () => {
      ui.drawer.macAdd = !ui.drawer.macAdd;
      renderDrawer();
      const next = $(ui.drawer.macAdd ? "#drawerBody [name=mac_address]" : "#drawerBody [data-action=mac-add]");
      if (next) next.focus();
    },
    "identity-remove": (el) => act(el, "DELETE", `/api/ui/devices/${Number(el.dataset.device)}/identities/${Number(el.dataset.id)}`, undefined, "MAC address removed."),
    "undo-move": (el) => {
      const { previous_ip: back, ip_address: left } = deviceById(Number(el.dataset.id));
      act(el, "POST", `/api/ui/devices/${Number(el.dataset.id)}/undo-ip-move`, undefined, `Back to ${back}. It will not move to ${left} by itself again until you edit the device.`);
    },
    "apply-enrichment": (el) => settleSuggestion(el, "apply", { hash: el.dataset.hash }, "Suggestion applied. Undo change puts the old details back."),
    "dismiss-enrichment": (el) => settleSuggestion(el, "dismiss", undefined, "Dismissed. It comes back only if the device says something new."),
    "undo-enrichment": (el) => settleSuggestion(el, "undo", undefined, "The old details are back."),
    "link-device": (el) => {
      disarm(); // an open question or menu behind the picker would hold back every refresh
      const menu = el.closest("details.menu");
      if (menu) { menu.open = false; menu.querySelector("summary").focus(); }
      openModal({ kind: "link", id: Number(el.dataset.id) });
    },
    "fw-edit": () => { ui.drawer.tab = "maint"; ui.drawer.fwEdit = !ui.drawer.fwEdit; renderDrawer(); },
    "fw-setup": (el) => { openDrawer(Number(el.dataset.id), "maint"); ui.drawer.fwEdit = true; renderDrawer(); },
    "check-now": async (el) => {
      if (drawerEditing()) return; // unsaved edits come first
      ui.drawer.tab = "overview";
      if (D().demo) { // the server refuses too; say why without a failed request
        ui.drawer.check = { demo: true };
        renderDrawer();
        return;
      }
      el.disabled = true;
      setHTML(el, html`${icon("pulse")} Checking…`);
      try {
        ui.drawer.check = await api("POST", `/api/ui/devices/${Number(el.dataset.id)}/check-now`);
      } catch (error) {
        toast(error.message, true);
      }
      if (!drawerEditing()) renderDrawer(); // a form may have been opened while it ran
    },
    "copy-snapshot": async (el) => {
      el.disabled = true;
      try {
        const res = await api("GET", `/api/ui/devices/${Number(el.dataset.id)}/debug-snapshot`);
        try {
          await navigator.clipboard.writeText(res.markdown);
          if (ui.drawer.snapshot) { ui.drawer.snapshot = null; renderDrawer(); }
          toast("Redacted debug snapshot copied.");
        } catch {
          // No clipboard (plain http on a Tailscale name is not a secure context): show it.
          ui.drawer.snapshot = res.markdown;
          renderDrawer();
          const box = $("#snapshotBox");
          if (box) { box.focus(); box.select(); }
          toast("Redacted snapshot shown and selected. Press Cmd+C to copy.");
        }
      } catch (error) {
        toast(error.message, true);
      } finally {
        el.disabled = false;
      }
    },
    archive: async (el) => {
      const archiving = el.dataset.archived === "1";
      const done = await act(el, "POST", `/api/ui/devices/${Number(el.dataset.id)}/archive`, { archived: archiving }, archiving ? "Device archived." : "Device restored.");
      if (done && archiving) closeDrawer();
    },
    "fw-verify": (el) => act(el, "POST", `/api/ui/devices/${Number(el.dataset.id)}/firmware/verify`, undefined, (r) => r.message),
    "fw-eol": (el) => act(el, "POST", `/api/ui/devices/${Number(el.dataset.id)}/firmware/eol`, undefined, (r) => r.message),
    "delete-file": async (el) => {
      const m = ui.modal;
      const deleted = await act(el, "DELETE", `/api/ui/attachments/${Number(el.dataset.id)}`, undefined, "File deleted.");
      if (deleted && m && m.kind === "case") reloadCase(m);
    },
    renew: (el) => act(el, "POST", `/api/ui/renewals/${Number(el.dataset.id)}/renew`, undefined, (r) => r.message),
    expire: (el) => act(el, "POST", `/api/ui/renewals/${Number(el.dataset.id)}/expire`, undefined, (r) => r.message),
    discovered: async (el) => {
      const words = { promote: "Approved and now tracked.", guest: "Marked as a guest. Its visits will be logged.", quarantine: "Flagged. Block it in your router; Home Pulse only records it.", ignore: "Ignored. It will not be suggested again." };
      const r = await act(el, "POST", `/api/ui/discovered/${Number(el.dataset.id)}/action`, { action: el.dataset.act }, words[el.dataset.act]);
      if (r && r.device_id) openDrawer(r.device_id); // only once the refreshed list has it
    },
    "confirm-match": async (el) => {
      disarm();
      const { id, label } = el.dataset;
      const r = await act(el, "POST", `/api/ui/discovered/${Number(id)}/confirm-match`, { label }, `Now tracked as ${label}.`);
      if (r && r.device_id) openDrawer(r.device_id);
    },
    "batch-guest": async (el) => {
      const ids = el.dataset.ids.split(",").map(Number);
      let updated = 0, skipped = 0;
      el.disabled = true;
      try {
        for (let i = 0; i < ids.length; i += 100) { // the server takes 100 at a time
          const r = await api("POST", "/api/ui/discovered/batch-action", { ids: ids.slice(i, i + 100), action: "guest" });
          updated += r.updated;
          skipped += r.skipped;
        }
        staleBrief();
        toast(`${plural(updated, "device", "devices")} marked as guests.${skipped ? ` ${skipped} had changed meanwhile and were left alone.` : ""}`);
      } catch (error) {
        toast(error.message, true);
        el.disabled = false;
      }
      await refresh();
    },
    deduce: async (el) => {
      el.disabled = true;
      setHTML(el, "Asking…");
      const r = await act(el, "POST", `/api/ui/discovered/${Number(el.dataset.id)}/deduce`, undefined, (res) => res.notice);
      if (!r) render(); // puts the button back as it was
    },
    "deduce-pending": async (el) => {
      el.disabled = true;
      setHTML(el, html`${icon("pulse")} Identifying… (can take a minute)`);
      const r = await act(el, "POST", "/api/ui/discovered/deduce-pending", undefined, (res) => {
        const parts = [];
        if (res.deduced) parts.push(`${llmName()} identified ${plural(res.deduced, "device", "devices")}`);
        if (res.fallback) parts.push(`${plural(res.fallback, "device keeps", "devices keep")} the built-in guess`);
        if (res.kept) parts.push(`${plural(res.kept, "device keeps", "devices keep")} the earlier ${llmName()} guess`);
        if (res.errors) parts.push(`${plural(res.errors, "device", "devices")} changed meanwhile; try again`);
        if (res.remaining) parts.push(`${res.remaining} more waiting: click again`);
        return parts.length ? `${parts.join(". ")}.` : "Nothing new to identify.";
      });
      if (!r) render();
    },
    hardening: (el) => act(el, "POST", `/api/ui/hardening/${Number(el.dataset.id)}/toggle`, undefined, (r) => (r.verified ? "Marked verified." : "Marked not yet verified.")),
    "edit-household": (el) => { ui.editHousehold = Number(el.dataset.id); render(); },
    "cancel-household": () => { ui.editHousehold = null; render(); },
    token: async (el) => {
      const homeId = Number(el.dataset.id);
      el.disabled = true;
      try {
        ui.token = await api("POST", `/api/ui/households/${homeId}/token`);
        toast("Token created. Copy it now; it is shown only once.");
        await refresh();
      } catch (error) {
        toast(error.message, true);
        el.disabled = false;
      }
    },
    "hide-token": () => { ui.token = null; render(); },
    copy: async (el) => {
      const source = document.getElementById(el.dataset.target);
      if (!source) return;
      try {
        await navigator.clipboard.writeText(source.textContent.trim());
        toast("Copied.");
      } catch {
        const range = document.createRange();
        range.selectNodeContents(source);
        const selection = window.getSelection();
        selection.removeAllRanges();
        selection.addRange(range);
        toast("Selected. Press Cmd+C to copy.");
      }
    },
  };

  function storeFile(form, url, after) {
    const data = new FormData(form);
    const file = data.get("file");
    if (file && file.size > D().max_upload_bytes) { toast(`That file is larger than ${Math.round(D().max_upload_bytes / (1024 * 1024)) || 1} MB.`, true); return; }
    submit(form, "POST", url, data, "File stored in the vault.", after);
  }

  const FORMS = {
    "device-add": async (form) => {
      const created = await submit(form, "POST", "/api/ui/devices", formValues(form), "Device added.", () => closeModal());
      if (created) openDrawer(created.id); // only once the refreshed list has it
    },
    "device-edit": async (form) => {
      const saved = await submit(form, "PATCH", `/api/ui/devices/${Number(form.dataset.id)}`, formValues(form), "Saved.", () => { ui.drawer.edit = false; });
      if (!saved) refresh(true); // refused: the form stays open, and reopening Edit shows the latest
    },
    "identity-add": (form) => submit(form, "POST", `/api/ui/devices/${Number(form.dataset.id)}/identities`, formValues(form), "MAC address added.", () => { ui.drawer.macAdd = false; }),
    "link-device": (form) => {
      const { device_id: device, interface_label } = formValues(form);
      const { name } = deviceById(Number(device)) || {};
      submit(form, "POST", `/api/ui/discovered/${Number(form.dataset.id)}/link`, { device_id: Number(device), interface_label }, `Linked to ${name}.`, closeModal);
    },
    firmware: (form) => submit(form, "POST", `/api/ui/devices/${Number(form.dataset.id)}/firmware`, formValues(form), "Firmware saved.", () => { ui.drawer.fwEdit = false; }),
    upload: (form) => storeFile(form, form.dataset.device ? `/api/ui/devices/${Number(form.dataset.device)}/attachments` : `/api/ui/renewals/${Number(form.dataset.item)}/attachments`),
    ask: (form) => sendQuestion(form.elements.question.value),
    "case-analyze": (form) => analyzeFinding(ui.modal, form.elements.finding.value),
    "case-apply": (form) => {
      const m = ui.modal;
      const actions = m.analysis.proposed_actions.filter((_, i) => !m.skipped.has(i)).map((change) => change.action);
      if (!actions.length) { toast("Tick at least one change first.", true); return; }
      submit(form, "POST", `/api/ui/cases/${m.case.id}/apply`, { actions }, (r) => `${plural(r.applied_count, "change", "changes")} applied.`, (r) => {
        showCase(m, { case: r.case, analysis: { ...m.analysis, proposed_actions: [], applied: r.applied_count } }, ["finding"]);
      });
    },
    "case-note": (form) => saveCase(ui.modal, { resolution_note: form.elements.resolution_note.value }, "Note saved.", ["resolution_note"]),
    "case-upload": (form) => {
      const m = ui.modal;
      storeFile(form, `/api/ui/cases/${m.case.id}/attachments`, () => reloadCase(m, ["file"]));
    },
    "ai-profile": (form) => {
      const { id } = form.dataset;
      submit(form, id ? "PATCH" : "POST", `/api/ui/ai/profiles${id ? `/${encodeURIComponent(id)}` : ""}`, formValues(form), "Server saved.", (r) => showAi({ config: r.config, form: null }));
    },
    "vault-upload": (form) => storeFile(form, `/api/ui/devices/${Number(form.elements.device_id.value)}/attachments`, closeModal),
    renewal: (form) => {
      const values = formValues(form);
      const id = form.dataset.id ? Number(form.dataset.id) : null;
      submit(form, id ? "PATCH" : "POST", id ? `/api/ui/renewals/${id}` : "/api/ui/renewals", values, "Saved.", () => { if (!id) closeModal(); });
    },
    "household-add": (form) => submit(form, "POST", "/api/ui/households", formValues(form), "Home added. Next: create its probe token.", () => form.reset()),
    "household-edit": (form) => submit(form, "PATCH", `/api/ui/households/${Number(form.dataset.id)}`, formValues(form), "Saved.", () => { ui.editHousehold = null; }),
    "dns-rule-add": async (form) => {
      const vals = formValues(form);
      const btn = form.querySelector("[type=submit]");
      if (btn) btn.disabled = true;
      try {
        await api("POST", "/api/ui/traffic/rules", {
          domain: vals.domain,
          mode: vals.mode || "block",
          note: vals.note || "",
          household_id: ui.home !== "all" ? Number(ui.home) : null,
        });
        form.reset();
        toast(`Saved ${vals.mode || "block"} rule for ${vals.domain}.`);
        await loadCustomRules({ silent: true });
      } catch (error) {
        toast(error.message, true);
      } finally {
        if (btn) btn.disabled = false;
      }
    },
    "dns-check-domain": (form) => { runDomainCheck(form.elements.domain.value); },
  };

  /** Live form helpers: parent choices follow the home, the drawing preview follows the pick. */
  function onChange(event) {
    const el = event.target;
    const form = el.closest("form");
    if (!form || !el.dataset.role) return;
    if (el.dataset.role === "household") {
      const editing = form.dataset.form === "device-edit" ? Number(form.dataset.id) : null;
      setHTML(form.querySelector("[data-role=parent]"), options(parentChoices(Number(el.value), editing), "", { blank: "Nothing (top of the map)" }));
    } else if (el.dataset.role === "hw") {
      const category = form.querySelector("[data-role=category]");
      const fromIcon = { ont: "modem_ont", mesh: "router", router: "router", switch: "switch", nvr: "nvr", camera_dome: "camera", camera_bullet: "camera", mac_studio: "computer", mac_mini: "computer", tv: "tv", vacuum: "iot" }[el.value];
      if (fromIcon && category && !category.dataset.touched) category.value = fromIcon;
      const shown = el.value || D().vocab.category_hw_icons[category ? category.value : ""] || "generic";
      setHTML(form.querySelector("[data-role=hw-preview]"), hw(shown, "online", 34));
    } else if (el.dataset.role === "category") {
      el.dataset.touched = "1";
      const pick = form.querySelector("[data-role=hw]");
      if (pick && !pick.value) setHTML(form.querySelector("[data-role=hw-preview]"), hw(D().vocab.category_hw_icons[el.value] || "generic", "online", 34));
    } else if (el.dataset.role === "mode") {
      form.querySelector("[data-when=checked]").hidden = el.value === "manual";
      const check = form.querySelector("[data-role=check]");
      if (el.value === "always_on" && check.value === "none") { // always on needs a check to mean anything
        check.value = "ping";
        form.querySelector("[data-role=target]").placeholder = targetHint("ping");
      }
    } else if (el.dataset.role === "check") {
      form.querySelector("[data-role=target]").placeholder = targetHint(el.value);
    } else if (el.dataset.role === "ai-models") {
      if (el.value) form.elements.model.value = el.value;
    } else if (el.dataset.role === "renewal-household") {
      const choices = D().devices.filter((d) => d.household_id === Number(el.value)).map((d) => [d.id, d.name]);
      setHTML(form.querySelector("[data-role=renewal-device]"), options(choices, "", { blank: "Not tied to a device" }));
    }
  }

  // ------------------------------------------------------------------ wiring

  // The score breakdown hangs over the page like a menu, so it closes like one.
  const openMenus = () => [...document.querySelectorAll("details.menu[open], details.breakdown[open]")];
  /** "toggle" comes too late when the same click redraws the page, so the key goes right away. */
  function closeMenu(menu) {
    menu.open = false;
    if (menu.dataset.keep) ui.open.delete(menu.dataset.keep);
  }

  document.addEventListener("click", (event) => {
    openMenus().forEach((menu) => { if (!menu.contains(event.target)) closeMenu(menu); });
    const el = event.target.closest("[data-action]");
    if (!el || el.disabled) return;
    const handler = ACTIONS[el.dataset.action];
    if (!handler || (el.dataset.confirm && !confirmed(el))) return;
    if (el.tagName === "A") event.preventDefault();
    handler(el, event);
  });
  // "toggle" does not bubble, so it is caught on the way down.
  document.addEventListener("toggle", (event) => {
    const fold = event.target;
    if (fold.dataset.keep) ui.open[fold.open ? "add" : "delete"](fold.dataset.keep);
    if (fold.open && fold.matches("details.menu")) { // no room below: open upwards; none beside: to the left
      const list = fold.closest(".gate-list.bounded");
      const floor = Math.min(window.innerHeight, list ? list.getBoundingClientRect().bottom : Infinity);
      const pop = fold.querySelector(".menu-pop").getBoundingClientRect();
      fold.classList.toggle("up", pop.bottom > floor);
      fold.classList.toggle("end", pop.right > document.documentElement.clientWidth - 8);
    } else fold.classList.remove("up", "end");
  }, true);
  document.addEventListener("submit", (event) => {
    const form = event.target.closest("form[data-form]");
    if (!form || !FORMS[form.dataset.form]) return;
    event.preventDefault();
    FORMS[form.dataset.form](form);
  });
  let dnsSearchTimer = null, hageziSearchTimer = null;
  document.addEventListener("input", (event) => {
    if (event.target && event.target.id === "dnsSearchInput") {
      ui.traffic.search = event.target.value;
      ui.traffic.limit = 50;
      clearTimeout(dnsSearchTimer);
      dnsSearchTimer = setTimeout(() => loadDnsExplorer({ force: true }), 180);
    } else if (event.target && event.target.id === "hageziSearchInput") {
      ui.traffic.hageziQuery = event.target.value;
      clearTimeout(hageziSearchTimer);
      hageziSearchTimer = setTimeout(() => loadHageziList({ silent: true }), 180);
    }
  });
  document.addEventListener("change", (event) => {
    if (event.target && event.target.id === "dnsDeviceSelect") {
      ui.traffic.device = event.target.value;
      ui.traffic.limit = 50;
      loadDnsExplorer({ force: true });
    } else if (event.target && event.target.id === "dnsSortSelect") {
      ui.traffic.sort = event.target.value;
      ui.traffic.limit = 50;
      loadDnsExplorer({ force: true });
    } else {
      onChange(event);
    }
  });
  $("#searchInput").addEventListener("input", (event) => {
    ui.search = event.target.value;
    if (ui.search.trim()) {
      if (ui.status === "review") ui.status = "all";
      if (ui.tab !== "devices") { ui.tab = "devices"; writeLocation(true); }
    }
    render();
    event.target.focus();
  });
  document.addEventListener("keydown", (event) => {
    const typing = ["INPUT", "SELECT", "TEXTAREA"].includes(document.activeElement.tagName);
    if (event.key === "Escape") {
      const asking = document.activeElement.closest(".confirm-ask");
      const [menu] = openMenus();
      if (asking) ACTIONS["ask-cancel"]();
      else if (menu) { closeMenu(menu); menu.querySelector("summary").focus(); }
      else if (ui.modal) closeModal();
      else if (ui.drawer.id !== null) closeDrawer();
      return;
    }
    if (typing || event.metaKey || event.ctrlKey || event.altKey) return;
    if (event.key === "/" && !ui.modal && ui.drawer.id === null) { event.preventDefault(); $("#searchInput").focus(); }
    if (event.key === "t" || event.key === "T") ACTIONS.theme();
  });
  window.addEventListener("popstate", () => {
    const prevHome = ui.home;
    const device = readLocation();
    if (ui.home !== prevHome) {
      ui.traffic.device = "";
      ui.traffic.explorerKey = "";
      ui.traffic.rulesData = null;
    }
    render();
    if (ui.tab === "traffic") scheduleDnsTicker();
    if (device) openDrawer(device);
  });

  /** Keep the snapshot fresh, but never pull the page out from under someone typing. */
  function busy() {
    const active = document.activeElement;
    const typing = active && ["INPUT", "SELECT", "TEXTAREA"].includes(active.tagName) && active.id !== "searchInput";
    const fileChosen = [...document.querySelectorAll("input[type=file]")].some((input) => input.files && input.files.length);
    const deciding = document.querySelector("details.menu[open], .confirm-ask:not([hidden])") !== null;
    return typing || fileChosen || deciding || ui.modal !== null || drawerEditing() || ui.editHousehold !== null;
  }
  setInterval(() => { if (!document.hidden && !busy()) refresh(true); }, 30000);
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && !busy()) {
      refresh(true);
      if (!readOnly() && ui.tab === "traffic" && ui.traffic.liveAuto) {
        loadDnsExplorer({ force: true, silent: true });
      }
    }
  });

  const startDevice = readLocation();
  refresh().then(() => {
    if (startDevice) openDrawer(startDevice);
    if (ui.tab === "traffic") scheduleDnsTicker();
    const notice = document.body.dataset.notice;
    if (notice) toast(notice);
  });
})();
