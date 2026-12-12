import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Real-browser accessibility audit (axe-core, WCAG 2.0-2.2 A/AA + best practices, incl. colour
 * contrast) at 1280px and 375px, plus a horizontal-overflow check at 375px.
 *
 *   node scripts/axe-audit.mjs '[{"name":"overview","url":"http://localhost:3000/"}]'
 *
 * Needs Chrome (CHROME_PATH, default: macOS Google Chrome) and a running API + web app.
 * Optional "click": text of a button to press before auditing. Exits 1 on any violation.
 */
const CHROME = process.env.CHROME_PATH ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const AXE = readFileSync(fileURLToPath(new URL("../node_modules/axe-core/axe.min.js", import.meta.url)), "utf8");
const S = mkdtempSync(join(tmpdir(), "scan-axe-"));
const pages = JSON.parse(process.argv[2] ?? "[]");
const sizes = [[1280, 800, false], [375, 800, true]];
const chrome = spawn(CHROME, [
  "--headless=new","--disable-gpu","--no-sandbox","--remote-debugging-port=9334",
  `--user-data-dir=${S}/chrome-axe`,"--hide-scrollbars","about:blank"],{stdio:"ignore"});
const sleep = ms => new Promise(r => setTimeout(r, ms));
let targets;
for (let i=0;i<40;i++){ try{ targets = await (await fetch("http://127.0.0.1:9334/json")).json(); if(targets.find(t=>t.type==="page")) break;}catch{} await sleep(250); }
const ws = new WebSocket(targets.find(t=>t.type==="page").webSocketDebuggerUrl);
await new Promise(r => ws.onopen = r);
let id = 0; const pend = new Map();
ws.onmessage = e => { const m = JSON.parse(e.data); if (m.id && pend.has(m.id)) { pend.get(m.id)(m.result); pend.delete(m.id);} };
const send = (method, params={}) => new Promise(r => { const i=++id; pend.set(i,r); ws.send(JSON.stringify({id:i,method,params})); });
const ev = async (expression) => (await send("Runtime.evaluate",{expression,returnByValue:true,awaitPromise:true})).result?.value;
const out = [];
for (const [w,h,mobile] of sizes) {
  await send("Emulation.setDeviceMetricsOverride",{width:w,height:h,deviceScaleFactor:1,mobile});
  for (const p of pages) {
    await send("Page.navigate",{url:p.url}); await sleep(3500);
    if (p.click) { await ev(`[...document.querySelectorAll('button')].find(b=>b.textContent.trim()===${JSON.stringify(p.click)})?.click()`); await sleep(700); }
    await ev(AXE);
    const res = await ev(`axe.run(document,{runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21a','wcag21aa','wcag22aa','best-practice']}}).then(r=>JSON.stringify({v:r.violations.map(x=>({id:x.id,impact:x.impact,help:x.help,n:x.nodes.length,t:x.nodes.slice(0,3).map(n=>n.target.join(' ')+' | '+(n.failureSummary||'').split('\\n').slice(0,2).join(' '))})),pass:r.passes.length}))`);
    const overflow = await ev(`({sw:document.documentElement.scrollWidth,iw:innerWidth})`);
    out.push({page:p.name,w,overflow,...JSON.parse(res)});
  }
}
let bad = 0;
for (const r of out) {
  const overflow = r.overflow.sw > r.overflow.iw;
  console.log(`${r.page.padEnd(14)} ${String(r.w).padStart(5)}px  violations=${r.v.length}  overflow=${overflow}`);
  for (const v of r.v) console.log(`   - ${v.impact} ${v.id} x${v.n}: ${v.help}`);
  bad += r.v.length + (overflow ? 1 : 0);
}
chrome.kill();
process.exit(bad ? 1 : 0);
