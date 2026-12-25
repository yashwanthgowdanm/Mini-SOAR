// Saves today's Tor exit addresses so the site can mark sign-ins that came through Tor.
import { writeFile } from "node:fs/promises";
const r = await fetch("https://check.torproject.org/torbulkexitlist", { signal: AbortSignal.timeout(30000) });
if (!r.ok) throw new Error("Tor Project answered " + r.status);
const ips = [...new Set((await r.text()).split(/\s+/).filter(x => /^(\d{1,3}\.){3}\d{1,3}$/.test(x)))].sort();
if (ips.length < 200) throw new Error("Only " + ips.length + " addresses, keeping the old list");
await writeFile(new URL("../data/tor-exits.json", import.meta.url), JSON.stringify({ updated: new Date().toISOString(), source: "https://check.torproject.org/torbulkexitlist", ips }));
console.log("Saved", ips.length, "addresses");
