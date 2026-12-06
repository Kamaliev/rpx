// Zashboard (served separately, e.g. `python3 -m http.server 8088` in its dist) against a running rpx.
// rpx needs `admin-origin http://127.0.0.1:8088`. Usage: TOKEN_FILE=token node zash.mjs
import { chromium } from "playwright";
import fs from "fs";

const token = fs.readFileSync(process.env.TOKEN_FILE || "token", "utf8").trim();
const zashboard = process.env.ZASHBOARD || "http://127.0.0.1:8088";
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
const problems = [];
const seen = new Set();
page.on("pageerror", (e) => problems.push("pageerror: " + e.message));
page.on("response", (r) => { if (r.url().includes(":9090") && r.status() >= 400) problems.push(r.status() + " " + r.url()); });
page.on("request", (r) => { if (r.url().includes(":9090")) seen.add(new URL(r.url()).pathname); });
page.on("websocket", (w) => seen.add("WS " + new URL(w.url()).pathname));
await page.goto(`${zashboard}/#/setup?hostname=127.0.0.1&port=9090&secret=${token}`);
await page.waitForTimeout(3000);
for (const route of ["proxies", "connections", "rules", "logs", "overview", "settings"]) {
  await page.goto(`${zashboard}/#/${route}`);
  await page.waitForTimeout(2000);
  console.log(route, "body chars:", (await page.innerText("body")).trim().length);
}
console.log([...seen].sort().join("\n"));
// The first /version probe runs before the secret is applied and /storage/zashboard is optional.
console.log("problems:", problems);
await browser.close();
