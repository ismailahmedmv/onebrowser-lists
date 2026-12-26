// Prints, as JSON, the selectors from a JSON file that a browser engine
// rejects, so build_blocklists.py can leave them out (one bad selector would
// stop WebKit compiling a whole rule list).
//   node tools/blocklists/check_selectors.mjs selectors.json
// Needs Playwright with Chromium (npm i -g playwright && npx playwright install chromium).
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
let playwright;
try { playwright = require("playwright"); } catch { playwright = require(process.env.PLAYWRIGHT_PATH); }

const selectors = JSON.parse(readFileSync(process.argv[2], "utf8"));
const browser = await playwright.chromium.launch();
const page = await browser.newPage();
const bad = await page.evaluate((list) => {
  const out = [];
  const frag = document.createDocumentFragment();
  for (const s of list) {
    try { frag.querySelector(s); } catch { out.push(s); continue; }
    // WebKit's content blockers accept only standard selectors.
    if (/::|:-webkit-|:-moz-|:-ms-/.test(s)) out.push(s);
  }
  return out;
}, selectors);
await browser.close();
process.stdout.write(JSON.stringify(bad));
