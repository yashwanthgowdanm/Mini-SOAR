(function () {
  "use strict";
  const S = window.SOAR, $ = U.$, esc = U.esc, num = v => v.toLocaleString("en");
  const time = t => new Date(t * 1000).toLocaleTimeString("en", { hour: "numeric", minute: "2-digit", second: "2-digit" }), stamp = t => new Date(t * 1000).toLocaleString("en", { month: "short", day: "numeric", hour: "numeric", minute: "2-digit", second: "2-digit" });
  const KIND = { login_ok: "Signed in", login_fail: "Wrong password", mfa_deny: "Refused prompt", mfa_ok: "Approved prompt" };
  let seed = 1, events = [], own = null, trusted = [S.OFFICE, S.VPN], tor = new Set(), last = null, skipped = 0;
  const start = () => { const d = new Date(); d.setHours(9, 0, 0, 0); return d.getTime() / 1000; };

  function loadLog() {
    const v = $("#src").value; if (v === "own") events = own; else events = S.sample(seed, start(), v === "quiet" ? { spray: false, mfa: false, travel: false } : {});
    $("#next").hidden = v === "own"; draw();
  }
  function options() { const g = (id, d) => { const n = Number($("#" + id).value); return isFinite(n) && $("#" + id).value !== "" ? Math.max(+$("#" + id).min, n) : d; }; return { respond: $("#respond").checked, delay: g("delay", 5), sprayUsers: g("sprayUsers", 10), mfaDenies: g("mfaDenies", 5), travelMph: g("travelMph", 500), trusted }; }
  function draw() {
    const o = options(), r = last = S.run(events, o), known = $("#src").value !== "own", bad = known ? events.map((e, i) => i).filter(i => events[i].truth !== "normal") : [], through = bad.filter(i => !r.results[i].stopped).length, hurt = known ? events.filter((e, i) => e.truth === "normal" && r.results[i].stopped).length : 0;
    const crit = r.alerts.filter(a => a.severity === "Critical").length;
    $("#facts").innerHTML = `<div><span>Events read</span><b>${num(events.length)}</b></div><div><span>Incidents</span><b>${r.alerts.length}</b><span>${crit ? crit + " critical" : "none critical"}</span></div>` + (known ? `<div><span>Attack events that got through</span><b>${through} of ${bad.length}</b><span>${bad.length ? (o.respond ? bad.length + " without a response" : "responses are off") : "no attacks in this log"}</span></div><div><span>Normal events stopped by mistake</span><b>${hurt}</b></div>` : `<div><span>Events the response would stop</span><b>${num(r.stopped)}</b></div>`);
    $("#state").textContent = known ? "Made-up company with 80 people. It includes innocent look-alikes: a shared office address, a VPN user and someone who refused two prompts by mistake." : `${skipped ? num(skipped) + " rows were skipped because the time, user, address or event was missing. " : ""}${events.some(e => isFinite(e.lat)) ? "" : "The file has no lat and lon columns, so impossible travel can't be checked."}`;
    $("#inc").innerHTML = r.alerts.length ? r.alerts.slice(0, 50).map(a => card(a, r, o)).join("") : `<p>No attacks found in this log.</p>`;
    $("#audit").innerHTML = r.audit.map(a => `<tr><td>${stamp(a.t)}</td><td>${S.RULES[a.rule]}</td><td class="mono">${esc(a.target)}</td><td>${esc(a.action)}</td></tr>`).join("") || `<tr><td colspan="4">No actions taken.</td></tr>`;
    $("#trust").innerHTML = trusted.map((t, i) => `<p><span class="mono">${esc(t)}</span> <button data-rm="${i}" style="min-height:0;padding:3px 9px" aria-label="Remove ${esc(t)}">Remove</button> <span class="mute">${t === S.OFFICE ? "example office" : t === S.VPN ? "example VPN" : ""}</span></p>`).join("") || `<p class="mute">None yet.</p>`;
  }
  /* Events shown in an incident: the attacker's address for spraying and travel, the account for MFA. */
  function related(a) { return events.map((e, i) => ({ e, i })).filter(({ e }) => a.rule === "spray" ? e.ip === a.ip : a.rule === "mfa" ? e.user === a.user && e.t > a.t - 3600 : e.user === a.user && (e.ip === a.ip || e.t <= a.t) && e.t > a.t - 86400); }
  function card(a, r, o) {
    const ev = related(a), t0 = ev[0].e.t, t1 = Math.max(ev[ev.length - 1].e.t, t0 + 1), W = 640, x = t => 8 + (t - t0) / (t1 - t0) * (W - 16), at = a.t + o.delay;
    const dots = ev.map(({ e, i }) => { const s = r.results[i].stopped; return `<circle cx="${x(e.t).toFixed(1)}" cy="24" r="6" fill="${s ? "var(--bg)" : "var(--two)"}" stroke="${s ? "var(--one)" : "var(--bg)"}" data-tip="${esc(`${time(e.t)}: ${KIND[e.type]}, ${e.user}${e.city ? ", " + e.city : ""}. ${s ? "Stopped" : "Got through"}`)}"/>`; }).join("");
    const isTor = tor.has(a.ip);
    return `<article class="inc"><div class="bar" style="align-items:center"><h3>${S.RULES[a.rule]}</h3><span class="tag ${a.severity === "Critical" ? "bad" : "mid"}">${a.severity}</span>${isTor ? '<span class="tag bad">Tor exit address</span>' : ""}<span class="mute">${stamp(a.t)}</span></div><p>${esc(a.why)}.</p>
      <svg class="chart strip" viewBox="0 0 ${W} 52" role="img" aria-label="${ev.length} related events, ${ev.filter(({ i }) => r.results[i].stopped).length} stopped"><line x1="8" x2="${W - 8}" y1="24" y2="24" stroke="var(--line)"/>${o.respond && at <= t1 ? `<line x1="${x(at)}" x2="${x(at)}" y1="6" y2="42" stroke="var(--ink)" stroke-width="2"/>` : ""}${dots}<text x="0" y="50">${time(t0)}</text><text x="${W}" y="50" text-anchor="end">${time(t1)}</text></svg>
      <p>${o.respond ? `Response: <b>${esc(a.action)}</b>, ${o.delay} seconds later. It stopped ${num(a.stopped)} ${a.stopped === 1 ? "event" : "events"}.` : "No response, because responses are off."}</p>${a.rule === "mfa" ? "" : `<div><button data-trust="${esc(a.ip)}">Not an attack: trust ${esc(a.ip)}</button></div>`}</article>`;
  }
  $("#src").onchange = loadLog; $("#next").onclick = () => { seed++; loadLog(); };
  ["respond", "delay", "sprayUsers", "mfaDenies", "travelMph"].forEach(i => { $("#" + i).oninput = draw; });
  $("#trust").onclick = e => { const i = e.target.dataset.rm; if (i != null) { trusted.splice(+i, 1); draw(); } };
  $("#inc").onclick = e => { const t = e.target.dataset.trust; if (t && !trusted.includes(t)) { trusted.push(t); draw(); } };
  $("#addT").onsubmit = e => { e.preventDefault(); const v = $("#tIn").value.trim(); if (v && !trusted.includes(v)) trusted.push(v); $("#tIn").value = ""; draw(); };
  $("#file").onchange = async e => {
    const f = e.target.files[0]; if (!f) return; const r = S.fromRows(window.CSV.parse(await f.text()), window.CSV);
    if (!r.events.length) { $("#state").textContent = "No usable rows. The file needs a time, a user, an ip and an event such as login_ok, login_fail, mfa_deny or mfa_ok."; return; }
    own = r.events; skipped = r.skipped; const op = $('#src [value="own"]'); op.hidden = false; op.textContent = f.name.slice(0, 40); $("#src").value = "own"; loadLog();
  };
  $("#example").onclick = () => U.download("signins.csv", window.CSV.write(["time", "user", "ip", "event", "lat", "lon", "city"], S.sample(seed, start()).map(e => [new Date(e.t * 1000).toISOString(), e.user, e.ip, e.type, e.lat, e.lon, e.city])), "text/csv");
  $("#save").onclick = () => U.download("mini-soar-report.csv", window.CSV.write(["time", "attack", "severity", "account", "address", "what_happened", "response", "events_stopped"], last.alerts.map(a => [new Date(a.t * 1000).toISOString(), S.RULES[a.rule], a.severity, a.rule === "spray" ? "" : a.user, a.ip, a.why, a.action, a.stopped])), "text/csv");
  loadLog();
  fetch("data/tor-exits.json").then(r => r.json()).then(j => { if (!j.ips.length) return; tor = new Set(j.ips); $("#tor").textContent = `Addresses are checked against ${num(j.ips.length)} Tor exit addresses, saved ${new Date(j.updated).toLocaleDateString("en", { month: "short", day: "numeric", year: "numeric" })}.`; draw(); }).catch(() => {});
})();
