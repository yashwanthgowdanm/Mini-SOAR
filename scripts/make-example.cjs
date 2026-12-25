// Writes examples/signins.csv from the same generator the website uses.
const fs = require("node:fs"), S = require("../js/engine.js"), C = require("../js/csv.js");
fs.writeFileSync(__dirname + "/../examples/signins.csv", C.write(["time", "user", "ip", "event", "lat", "lon", "city"], S.sample(1, Date.UTC(2026, 11, 1, 9) / 1000).map(e => [new Date(e.t * 1000).toISOString(), e.user, e.ip, e.type, e.lat, e.lon, e.city])));
