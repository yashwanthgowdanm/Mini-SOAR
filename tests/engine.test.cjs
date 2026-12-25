const test = require("node:test"), assert = require("node:assert"), fs = require("node:fs"), { execFileSync } = require("node:child_process");
const S = require("../js/engine.js"), C = require("../js/csv.js"), T = 1e9, trusted = [S.VPN, S.OFFICE], all = S.sample(1, T);
const got = (ev, o) => { const r = S.run(ev, o); return { r, through: ev.filter((e, i) => e.truth !== "normal" && !r.results[i].stopped).length, hurt: ev.filter((e, i) => e.truth === "normal" && r.results[i].stopped).length }; };
test("finds the three attacks and nothing else once the office and VPN are trusted", () => assert.deepEqual(S.run(all, { trusted }).alerts.map(a => a.rule), ["spray", "mfa", "travel"]));
test("a quiet day raises no alerts", () => { for (let s = 1; s <= 30; s++) assert.equal(S.run(S.sample(s, T, { spray: false, mfa: false, travel: false }), { trusted }).alerts.length, 0, "seed " + s); });
test("without a trusted list, the shared office address is a false alarm", () => assert.ok(S.run(all).alerts.some(a => a.key === S.OFFICE)));
test("responding stops most attack events and no normal ones from other people", () => { const on = got(all, { trusted }), off = got(all, { trusted, respond: false }); assert.ok(on.through < off.through / 2, on.through + " vs " + off.through); assert.equal(off.r.stopped, 0); assert.equal(on.hurt, 0); });
test("MFA response arrives before the accidental approval", () => { const i = all.findIndex(e => e.type === "mfa_ok" && e.truth === "mfa"); assert.equal(S.run(all, { trusted }).results[i].stopped, true); assert.equal(S.run(all, { trusted, respond: false }).alerts.find(a => a.rule === "mfa").severity, "Critical"); });
test("two refused prompts then an approval is not an attack", () => assert.ok(!S.run(all, { trusted }).alerts.some(a => a.key === "sam.slip")));
test("slow failures outside the window do not count", () => assert.equal(S.run(Array.from({ length: 30 }, (_, i) => ({ t: i * 600, user: "u" + i, ip: "x", type: "login_fail" }))).alerts.length, 0));
test("distance is right", () => assert.ok(Math.abs(S.miles({ lat: 40.7128, lon: -74.006 }, { lat: 51.5074, lon: -0.1278 }) - 3461) < 10));
test("reads other column names and event wording", () => { const r = S.fromRows(C.parse("timestamp,username,source_ip,event,mfa_status\n2026-12-01 09:00:00,a,1.1.1.1,Login Failed,N/A\n2026-12-01 09:00:01,a,1.1.1.1,MFA Request,Denied\n2026-12-01 09:00:02,a,1.1.1.1,MFA Request,Approved\nbad,,,,\n"), C); assert.deepEqual(r.events.map(e => e.type), ["login_fail", "mfa_deny", "mfa_ok"]); assert.equal(r.skipped, 1); });
test("the Python tool gives the same answer as the website", () => {
  const f = __dirname + "/../examples/signins.csv", ev = S.fromRows(C.parse(fs.readFileSync(f, "utf8")), C).events;
  for (const t of [[], trusted]) { const js = S.run(ev, { trusted: t }), py = JSON.parse(execFileSync("python3", [__dirname + "/../mini_soar.py", f, "--json", ...t.flatMap(x => ["--trust", x])])); assert.deepEqual(py.alerts.map(a => [a.rule, a.key, a.stopped, a.severity]), js.alerts.map(a => [a.rule, a.key, a.stopped, a.severity])); assert.equal(py.stopped, js.stopped); }
});
