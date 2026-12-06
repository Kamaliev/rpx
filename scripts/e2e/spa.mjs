// Built-in dashboard check at 360 px in Chromium and Firefox.
// Usage: TOKEN_FILE=token ORIGIN=http://127.0.0.1:9090 node spa.mjs  (needs `npm i playwright`)
import { chromium, firefox } from "playwright";
import fs from "fs";

const token = fs.readFileSync(process.env.TOKEN_FILE || "token", "utf8").trim();
const origin = process.env.ORIGIN || "http://127.0.0.1:9090";
let failed = false;
for (const [name, type] of [["chromium", chromium], ["firefox", firefox]]) {
  const browser = await type.launch();
  const page = await browser.newPage({ viewport: { width: 360, height: 740 } });
  const errors = [];
  page.on("pageerror", (e) => errors.push("pageerror: " + e.message));
  page.on("console", (m) => { if (m.type() === "error") errors.push("console: " + m.text()); });
  await page.goto(origin + "/ui/");
  await page.fill("#admin-token", token);
  await page.keyboard.press("Enter");
  await page.waitForSelector("nav");
  const tabs = await page.$$eval("nav a", (a) => a.map((x) => x.getAttribute("href").slice(1)));
  for (const tab of tabs) {
    await page.goto(origin + "/ui/#" + tab);
    await page.waitForTimeout(600);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    const chars = (await page.innerText("main")).trim().length;
    console.log(name, tab, "overflowX=" + overflow, "chars=" + chars);
    if (overflow > 0 || chars === 0) failed = true;
  }
  if (errors.length) { console.log(name, errors); failed = true; }
  await browser.close();
}
process.exit(failed ? 1 : 0);
