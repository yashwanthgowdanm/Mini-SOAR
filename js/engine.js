/* Mini-SOAR engine: three identity rules plus automatic responses, applied event by event. No page access. */
(function (root) {
  "use strict";
  const DEFAULTS = { respond: true, delay: 5, sprayUsers: 10, sprayMinutes: 10, mfaDenies: 5, mfaMinutes: 10, travelMph: 500, travelMiles: 100, trusted: [] };
  const RULES = { spray: "Password spraying", mfa: "MFA fatigue", travel: "Impossible travel" };
  function miles(a, b) { const R = 3958.8, d = Math.PI / 180, x = Math.sin((b.lat - a.lat) * d / 2) ** 2 + Math.cos(a.lat * d) * Math.cos(b.lat * d) * Math.sin((b.lon - a.lon) * d / 2) ** 2; return 2 * R * Math.asin(Math.min(1, Math.sqrt(x))); }

  /* Events: {t: seconds, user, ip, type: login_ok | login_fail | mfa_deny | mfa_ok, lat, lon, city}. */
  function run(events, options) {
    const o = Object.assign({}, DEFAULTS, options), trusted = new Set(o.trusted), alerts = [], audit = [], out = [];
    const fails = new Map(), denies = new Map(), last = new Map(), open = new Map(), blocks = [];
    const get = (m, k) => { if (!m.has(k)) m.set(k, []); return m.get(k); };
    const respond = (alert, action, target, test) => { alert.action = o.respond ? action : "None (responses are off)"; if (!o.respond) return; const at = alert.t + o.delay; blocks.push({ at, test, alert }); audit.push({ t: at, rule: alert.rule, target, action }); };
    const raise = (rule, key, e, why, severity) => { const id = rule + ":" + key; if (open.has(id)) return null; const a = { id: alerts.length + 1, rule, key, t: e.t, user: e.user, ip: e.ip, why, severity, stopped: 0 }; open.set(id, a); alerts.push(a); return a; };

    events.map((e, i) => ({ e, i })).sort((a, b) => a.e.t - b.e.t || a.i - b.i).forEach(({ e, i }) => {
      const hit = blocks.find(b => e.t >= b.at && b.test(e));
      if (hit) { hit.alert.stopped++; out[i] = { stopped: true, by: hit.alert.id }; return; }
      out[i] = { stopped: false }; const safe = trusted.has(e.ip);

      if (e.type === "login_fail" && !safe) {
        const w = get(fails, e.ip); w.push(e); while (w[0].t < e.t - o.sprayMinutes * 60) w.shift();
        const n = new Set(w.map(x => x.user)).size;
        if (n > o.sprayUsers) { const a = raise("spray", e.ip, e, `${n} different accounts failed from ${e.ip} within ${o.sprayMinutes} minutes`, "High"); if (a) respond(a, "Block address", e.ip, x => x.ip === e.ip); }
      }
      if (e.type === "login_ok" && open.has("spray:" + e.ip)) { const a = open.get("spray:" + e.ip); a.severity = "Critical"; a.why += `. Then ${e.user} signed in from it`; }

      if (e.type === "mfa_deny") {
        const w = get(denies, e.user); w.push(e); while (w[0].t < e.t - o.mfaMinutes * 60) w.shift();
        if (w.length >= o.mfaDenies) { const a = raise("mfa", e.user, e, `${e.user} refused ${w.length} sign-in prompts within ${o.mfaMinutes} minutes`, "High"); if (a) respond(a, "Pause account and prompts", e.user, x => x.user === e.user); }
      }
      if (e.type === "mfa_ok" && open.has("mfa:" + e.user)) { const a = open.get("mfa:" + e.user); a.severity = "Critical"; a.why += ", then one was approved"; }

      if (e.type === "login_ok" && !safe && isFinite(e.lat) && isFinite(e.lon)) {
        const p = last.get(e.user);
        if (p && p.ip !== e.ip) {
          const d = miles(p, e), h = Math.max((e.t - p.t) / 3600, 1 / 3600), v = d / h;
          if (d > o.travelMiles && v > o.travelMph) { const a = raise("travel", e.user, e, `${e.user} moved ${Math.round(d).toLocaleString("en")} miles in ${h < 1 ? Math.round(h * 60) + " minutes" : h.toFixed(1) + " hours"}${p.city && e.city ? ` (${p.city} to ${e.city})` : ""}`, "High"); if (a) respond(a, "End session and block address for user", e.user + " from " + e.ip, x => x.user === e.user && x.ip === e.ip); }
        }
        last.set(e.user, e);
      }
    });
    return { alerts, audit, results: out, stopped: out.filter(r => r.stopped).length };
  }

  /* ---------- made-up company log ---------- */
  function rng(seed) { let s = seed >>> 0; return () => { s = (s + 0x6D2B79F5) >>> 0; let t = Math.imul(s ^ (s >>> 15), 1 | s); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }
  const CITY = { "New York": [40.7128, -74.006], London: [51.5074, -0.1278], Tokyo: [35.6762, 139.6503], "San Francisco": [37.7749, -122.4194], Phoenix: [33.4484, -112.074] };
  const FIRST = "ana ben cara dev ella finn gita hugo iris jay kira leo mia nia omar pia quinn raj sara tom uma vik wren yara zane".split(" "), LAST = "adams brown cruz diaz evans fox".split(" ");
  const VPN = "192.0.2.250", OFFICE = "192.0.2.10";
  function sample(seed, start, pick) {
    const r = rng(seed), ev = [], on = Object.assign({ spray: true, mfa: true, travel: true, office: true, vpn: true, slip: true }, pick), names = Object.keys(CITY);
    const add = (t, user, ip, type, city, truth) => ev.push({ t: start + t, user, ip, type, city, lat: CITY[city][0], lon: CITY[city][1], truth });
    const people = Array.from({ length: 80 }, (_, i) => ({ user: FIRST[i % 25] + "." + LAST[Math.floor(i / 25) % 6], ip: "192.0.2." + (20 + i), city: names[Math.floor(r() * names.length)] })), H = 3600;
    people.forEach(p => { const n = 2 + Math.floor(r() * 4); for (let k = 0; k < n; k++) { const t = r() * 8 * H; if (r() < 0.12) add(t - 20, p.user, p.ip, "login_fail", p.city, "normal"); add(t, p.user, p.ip, "login_ok", p.city, "normal"); } });
    if (on.spray) { for (let i = 0; i < 40; i++) add(2 * H + i * 12, people[i].user, "203.0.113.66", "login_fail", "London", "spray"); add(2 * H + 500, people[31].user, "203.0.113.66", "login_ok", "London", "spray"); for (let i = 0; i < 9; i++) add(2 * H + 560 + i * 90, people[31].user, "203.0.113.66", "login_ok", "London", "spray"); }
    if (on.mfa) { for (let i = 0; i < 9; i++) add(4 * H + i * 25, "john.executive", "198.51.100.5", "mfa_deny", "San Francisco", "mfa"); add(4 * H + 240, "john.executive", "198.51.100.5", "mfa_ok", "San Francisco", "mfa"); for (let i = 0; i < 10; i++) add(4 * H + 250 + i * 60, "john.executive", "198.51.100.5", "login_ok", "San Francisco", "mfa"); }
    if (on.travel) { add(5 * H, "tom.traveler", "192.0.2.201", "login_ok", "New York", "normal"); for (let i = 0; i < 12; i++) add(6 * H + i * 45, "tom.traveler", "198.51.100.77", "login_ok", "London", "travel"); }
    /* Innocent look-alikes */
    if (on.office) for (let i = 0; i < 14; i++) add(H + i * 30, people[60 + i].user, OFFICE, "login_fail", "Phoenix", "normal");
    if (on.vpn) { add(3 * H, "vera.remote", "192.0.2.202", "login_ok", "Phoenix", "normal"); add(3 * H + 600, "vera.remote", VPN, "login_ok", "London", "normal"); add(3 * H + 1200, "vera.remote", "192.0.2.202", "login_ok", "Phoenix", "normal"); }
    if (on.slip) { add(7 * H, "sam.slip", "192.0.2.203", "mfa_deny", "Phoenix", "normal"); add(7 * H + 15, "sam.slip", "192.0.2.203", "mfa_deny", "Phoenix", "normal"); add(7 * H + 30, "sam.slip", "192.0.2.203", "mfa_ok", "Phoenix", "normal"); }
    return ev.sort((a, b) => a.t - b.t);
  }
  /* ---------- reading other logs ---------- */
  function kind(event, mfa) {
    const s = (event + " " + (mfa || "")).toLowerCase(), no = /den(y|ied)|reject|refus/.test(s), bad = /fail|invalid|error/.test(s);
    if (/mfa|2fa|push|prompt/.test(event.toLowerCase())) return no || bad ? "mfa_deny" : /approv|success|accept|allow|_ok|\bok\b/.test(s) ? "mfa_ok" : null;
    if (/log.?in|sign.?in|auth/.test(s)) return bad || /den(y|ied)/.test(event.toLowerCase()) ? "login_fail" : /success|_ok|\bok\b|accept|allow/.test(s) ? "login_ok" : null;
    return null;
  }
  function fromRows(rows, csv) {
    const g = csv.pick, n = v => (v === "" ? NaN : Number(v)); let skipped = 0;
    const events = rows.map(r => { const e = { t: csv.seconds(g(r, ["time", "timestamp", "date", "datetime", "ts"])), user: g(r, ["user", "username", "account", "email"]), ip: g(r, ["ip", "source_ip", "src_ip", "ip_address", "ipaddress"]), type: kind(g(r, ["event", "type", "action", "event_type"]), g(r, ["mfa_status", "status", "result", "outcome"])), lat: n(g(r, ["lat", "latitude"])), lon: n(g(r, ["lon", "lng", "longitude"])), city: g(r, ["city", "location"]) }; if (!isFinite(e.t) || !e.user || !e.ip || !e.type) { skipped++; return null; } return e; }).filter(Boolean);
    return { events, skipped };
  }
  const api = { DEFAULTS, RULES, VPN, OFFICE, CITY, miles, run, sample, kind, fromRows };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.SOAR = api;
})(typeof window !== "undefined" ? window : this);
