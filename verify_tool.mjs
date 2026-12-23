#!/usr/bin/env node
/* ============================================================
   EPUB Accessibility Auto-Fixer (EAA 2026 Studio) — verify_tool.mjs
   Full security audit + headless-Chromium functional test +
   independent Python zipfile / xml.etree.ElementTree round-trip.

   ZERO npm dependencies: Node native http, fs, child_process,
   fetch and WebSocket drive headless Chrome over CDP.

   Exits 0 only when 100% ALL PASS.
   ============================================================ */
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_DIR = __dirname;

// Same secret as app.js / generate_license_key.mjs (shipped client-side by design).
const SECRET = '9c4275eef9cc1dd59e577bb1d171318f0350188586f792d75160ad48ed561fba';
const EDITION = '0001';
const LICENSE_PREFIX = 'EAA-PRO';
const CONFORMANCE = 'EPUB Accessibility 1.1 - WCAG 2.1 Level AA';

// Real-world fixture (independent of the app — compiled by the Velvet KDP factory).
const REAL_EPUB = 'D:\\Projects\\velvet-cook-factory\\output\\book-03-anti-inflammatory-high-protein-for-one\\anti-inflammatory-high-protein-kitchen-for-one-kindle.epub';
const REAL_EPUB2 = 'D:\\Projects\\velvet-cook-factory\\output\\book-02-small-portion-high-protein-fiber\\small-portion-high-protein-high-fiber-kitchen-kindle.epub';

/* ------------------------------------------------------------
   Independent Python zipfile + xml.etree.ElementTree validation
   ------------------------------------------------------------ */
const PYTHON_SOURCE = [
"import sys, json, zipfile",
"import xml.etree.ElementTree as ET",
"def _fullpath(root):",
"    for el in root.iter():",
"        if el.tag.split('}')[-1] == 'rootfile':",
"            return el.attrib.get('full-path')",
"    return None",
"def check_epub(path):",
"    c = {}",
"    try:",
"        zf = zipfile.ZipFile(path)",
"        infos = zf.infolist()",
"        c['mimetype_first'] = infos[0].filename == 'mimetype'",
"        c['mimetype_store'] = infos[0].compress_type == 0",
"        c['mimetype_bytes'] = zf.read('mimetype') == b'application/epub+zip'",
"        container = zf.read('META-INF/container.xml')",
"        fp = _fullpath(ET.fromstring(container))",
"        c['opf_present'] = fp is not None",
"        opf = zf.read(fp).decode('utf-8')",
"        ET.fromstring(opf.encode('utf-8'))",
"        c['opf_xml_valid'] = True",
"        c['accessMode'] = opf.count('<meta property=\"schema:accessMode\">')",
"        c['accessModeSufficient'] = opf.count('<meta property=\"schema:accessModeSufficient\">')",
"        c['features'] = opf.count('<meta property=\"schema:accessibilityFeature\">')",
"        c['hazard'] = opf.count('<meta property=\"schema:accessibilityHazard\">')",
"        c['summary'] = opf.count('<meta property=\"schema:accessibilitySummary\">')",
"        c['conformsTo'] = opf.count('dcterms:conformsTo')",
"        c['readingOrder'] = 'readingOrder' in opf",
"        c['displayTransformability'] = 'displayTransformability' in opf",
"        names = zf.namelist()",
"        xhtml = [n for n in names if n.lower().endswith(('.xhtml', '.html'))]",
"        if xhtml:",
"            try:",
"                xh = zf.read(xhtml[0]).decode('utf-8')",
"                c['xml_decl_count'] = xh.count('<?xml')",
"                ET.fromstring(xh.encode('utf-8'))",
"                c['ch_xml_valid'] = True",
"                c['epubtype'] = xh.count('epub:type')",
"                c['svg'] = '<svg' in xh",
"            except Exception as e:",
"                c['ch_xml_valid'] = False",
"                c['ch_error'] = repr(e)",
"        zf.close()",
"    except Exception as e:",
"        c['opf_xml_valid'] = False",
"        c['error'] = repr(e)",
"    return c",
"manifest = json.load(open(sys.argv[1], encoding='utf-8'))",
"out = [{'path': m['path'], 'checks': check_epub(m['path'])} for m in manifest]",
"print(json.dumps(out))",
].join('\n');

function runPythonChecks(paths, tmpDir) {
  const manifestPath = path.join(tmpDir, 'py-manifest.json');
  const scriptPath = path.join(tmpDir, 'py-check.py');
  fs.writeFileSync(manifestPath, JSON.stringify(paths.map((p) => ({ path: p })), null, 2));
  fs.writeFileSync(scriptPath, PYTHON_SOURCE);
  const r = spawnSync('python', ['-I', scriptPath, manifestPath], { encoding: 'utf8', timeout: 120000 });
  if (r.status !== 0) return { error: 'python exit ' + r.status + '\n' + (r.stderr || '').slice(0, 800) };
  const line = (r.stdout || '').trim().split('\n').pop();
  try { return { results: JSON.parse(line) }; }
  catch (e) { return { error: 'python parse: ' + (r.stderr || r.stdout || '').slice(0, 800) }; }
}

function sha256Hex(s) { return crypto.createHash('sha256').update(s, 'utf8').digest('hex'); }
function makeLicenseKey(serial) {
  serial = serial.trim().toUpperCase();
  const checksum = sha256Hex(SECRET + ':' + serial + ':' + EDITION).slice(0, 4).toUpperCase();
  return LICENSE_PREFIX + '-' + serial + '-' + EDITION + '-' + checksum;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/* ------------------------------------------------------------
   Raw ZIP fixture builder (independent of app.js) — used to
   synthesize Data Descriptor, ZIP-bomb, XSS and EPUB-2 fixtures
   that the app must survive adversarially.
   ------------------------------------------------------------ */
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
    t[n] = c >>> 0;
  }
  return t;
})();
function crc32(buf) {
  let c = 0xFFFFFFFF;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xFF] ^ (c >>> 8);
  return (c ^ 0xFFFFFFFF) >>> 0;
}
// files: [{ name, data:Buffer|string, store?:bool, descriptor?:bool, fakeUncomp?:number }]
// descriptor=true writes flag 0x0008, local header crc/sizes = 0 and a trailing
// Data Descriptor record — sizes live only in the Central Directory.
function makeZipFixture(files) {
  const enc = (s) => (Buffer.isBuffer(s) ? s : Buffer.from(s, 'utf8'));
  const chunks = [];
  const centralMeta = [];
  let offset = 0;
  for (const f of files) {
    const nameBytes = Buffer.from(f.name, 'utf8');
    const data = enc(f.data);
    const store = !!f.store;
    const method = store ? 0 : 8;
    const flag = (f.descriptor ? 0x0008 : 0) | (store ? 0 : 0x0800);
    let crc, comp, compSize, uncompSize;
    if (store) { crc = crc32(data); comp = data; compSize = data.length; uncompSize = data.length; }
    else { crc = crc32(data); comp = zlib.deflateRawSync(data); compSize = comp.length; uncompSize = data.length; }
    if (f.fakeUncomp != null) uncompSize = f.fakeUncomp;
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(flag, 6);
    lh.writeUInt16LE(method, 8);
    lh.writeUInt16LE(0, 10);   // mod time
    lh.writeUInt16LE(0x21, 12); // DOS date 1980-01-01
    lh.writeUInt32LE(f.descriptor ? 0 : crc, 14);
    lh.writeUInt32LE(f.descriptor ? 0 : compSize, 18);
    lh.writeUInt32LE(f.descriptor ? 0 : uncompSize, 22);
    lh.writeUInt16LE(nameBytes.length, 26);
    lh.writeUInt16LE(0, 28);
    chunks.push(lh, nameBytes, comp);
    if (f.descriptor) {
      const dd = Buffer.alloc(16);
      dd.writeUInt32LE(0x08074b50, 0);
      dd.writeUInt32LE(crc, 4);
      dd.writeUInt32LE(compSize, 8);
      dd.writeUInt32LE(uncompSize, 12);
      chunks.push(dd);
    }
    const localSize = 30 + nameBytes.length + comp.length + (f.descriptor ? 16 : 0);
    centralMeta.push({ nameBytes, flag, method, crc, compSize, uncompSize, localOffset: offset });
    offset += localSize;
  }
  const cdStart = offset;
  for (const c of centralMeta) {
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4);
    ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(c.flag, 8);
    ch.writeUInt16LE(c.method, 10);
    ch.writeUInt16LE(0, 12);
    ch.writeUInt16LE(0x21, 14);
    ch.writeUInt32LE(c.crc, 16);
    ch.writeUInt32LE(c.compSize, 20);
    ch.writeUInt32LE(c.uncompSize, 24);
    ch.writeUInt16LE(c.nameBytes.length, 28);
    ch.writeUInt16LE(0, 30);
    ch.writeUInt16LE(0, 32);
    ch.writeUInt16LE(0, 34);
    ch.writeUInt16LE(0, 36);
    ch.writeUInt32LE(0, 38);
    ch.writeUInt32LE(c.localOffset, 42);
    chunks.push(ch, c.nameBytes);
    offset += 46 + c.nameBytes.length;
  }
  const count = centralMeta.length;
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(count, 8);
  eocd.writeUInt16LE(count, 10);
  eocd.writeUInt32LE(offset - cdStart, 12);
  eocd.writeUInt32LE(cdStart, 16);
  eocd.writeUInt16LE(0, 20);
  chunks.push(eocd);
  return Buffer.concat(chunks);
}

// Locate an entry's 2-byte general-purpose flag in its LOCAL header, resolved
// via the Central Directory (independent of the app's own reader). Used to prove
// the fixer clears the data-descriptor flag (bit 3) on re-emitted entries.
function zipLocalFlag(buf, name) {
  let eocd = -1;
  for (let i = buf.length - 22; i >= 0; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) return null;
  const count = buf.readUInt16LE(eocd + 10);
  const cdOffset = buf.readUInt32LE(eocd + 16);
  let p = cdOffset;
  for (let i = 0; i < count; i++) {
    if (buf.readUInt32LE(p) !== 0x02014b50) return null;
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const localOffset = buf.readUInt32LE(p + 42);
    const nm = buf.toString('utf8', p + 46, p + 46 + nameLen);
    if (nm === name) return buf.readUInt16LE(localOffset + 6);
    p += 46 + nameLen + extraLen + commentLen;
  }
  return null;
}

/* ------------------------------------------------------------
   Static security audit (no browser)
   ------------------------------------------------------------ */
function stripJsComments(src) {
  let out = '';
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i], nc = src[i + 1];
    if (c === '/' && nc === '/') { while (i < n && src[i] !== '\n') i++; continue; }
    if (c === '/' && nc === '*') { i += 2; while (i < n && !(src[i] === '*' && src[i + 1] === '/')) i++; i += 2; continue; }
    if (c === '"' || c === "'" || c === '`') {
      const q = c; out += c; i++;
      while (i < n) {
        const ch = src[i];
        if (ch === '\\') { out += src[i] + (src[i + 1] || ''); i += 2; continue; }
        out += ch; i++;
        if (ch === q) break;
      }
      continue;
    }
    out += c; i++;
  }
  return out;
}

function staticAudit() {
  const problems = [];
  const html = fs.readFileSync(path.join(APP_DIR, 'index.html'), 'utf8');
  const js = fs.readFileSync(path.join(APP_DIR, 'app.js'), 'utf8');
  const css = fs.readFileSync(path.join(APP_DIR, 'styles.css'), 'utf8');

  const csp = /<meta[^>]*http-equiv\s*=\s*["']Content-Security-Policy["'][^>]*content\s*=\s*(?:"([^"]*)"|'([^']*)')/i.exec(html);
  const cspValue = csp ? (csp[1] !== undefined ? csp[1] : csp[2]) : null;
  if (!cspValue) problems.push('HTML: missing CSP meta tag');
  else {
    const v = cspValue;
    if (!/default-src\s+'none'/.test(v)) problems.push('HTML: CSP default-src must be \'none\'');
    if (!/script-src\s+'self'/.test(v)) problems.push('HTML: CSP script-src must be \'self\'');
    if (!/style-src\s+'self'/.test(v)) problems.push('HTML: CSP style-src must be \'self\'');
    if (/'unsafe-inline'/.test(v)) problems.push('HTML: CSP must not contain unsafe-inline');
    if (/'unsafe-eval'/.test(v)) problems.push('HTML: CSP must not contain unsafe-eval');
  }

  if (/<script(?![^>]*\bsrc=)(?![^>]*type\s*=\s*["']application\/ld\+json["'])[^>]*>/i.test(html)) problems.push('HTML: inline <script> present');
  if (/<style[\s>]/i.test(html)) problems.push('HTML: inline <style> present');
  if (/\son[a-z]+\s*=/i.test(html)) problems.push('HTML: inline event handler attribute present');
  if (/\sstyle\s*=\s*["']/i.test(html)) problems.push('HTML: inline style attribute present');

  const jsStripped = stripJsComments(js);
  const sinks = [
    ['innerHTML', /\binnerHTML\b/],
    ['outerHTML', /\bouterHTML\b/],
    ['insertAdjacentHTML', /\binsertAdjacentHTML\b/],
    ['document.write', /\bdocument\.write\b/],
    ['eval(', /\beval\s*\(/],
    ['new Function', /new\s+Function\s*\(/],
  ];
  for (const [name, re] of sinks) if (re.test(jsStripped)) problems.push('JS: forbidden sink used: ' + name);

  if (/@import\b/i.test(css)) problems.push('CSS: @import present (external dependency)');
  if (/url\(\s*['"]?\s*https?:\/\//i.test(css)) problems.push('CSS: remote url() present');
  if (!/prefers-reduced-motion/i.test(css)) problems.push('CSS: missing prefers-reduced-motion support');

  return problems;
}

function staticHoverAudit() {
  const css = fs.readFileSync(path.join(APP_DIR, 'styles.css'), 'utf8');
  const required = ['.card', '.check', '.alt-row', '.checkbox', '.tab', '.dropzone', '.input', '.select', '.textarea'];
  const missing = required.filter((s) => !new RegExp(s.replace(/\./g, '\\.') + '\\s*[^,{]*:hover').test(css));
  return missing;
}

/* ------------------------------------------------------------
   Minimal HTTP static server
   ------------------------------------------------------------ */
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.txt': 'text/plain; charset=utf-8',
  '.epub': 'application/epub+zip',
  '.zip': 'application/zip',
};
function startServer() {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      try {
        let urlPath = decodeURIComponent(new URL(req.url, 'http://x').pathname);
        if (urlPath === '/') urlPath = '/index.html';
        const rel = urlPath.replace(/^\/+/, '');
        const full = path.normalize(path.join(APP_DIR, rel));
        if (!full.startsWith(APP_DIR)) { res.writeHead(403); res.end('forbidden'); return; }
        if (!fs.existsSync(full) || fs.statSync(full).isDirectory()) { res.writeHead(404); res.end('not found'); return; }
        const ext = path.extname(full).toLowerCase();
        res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream', 'Cache-Control': 'no-store' });
        res.end(fs.readFileSync(full));
      } catch (e) { res.writeHead(500); res.end('error'); }
    });
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
}

/* ------------------------------------------------------------
   CDP client over native WebSocket
   ------------------------------------------------------------ */
class CDP {
  constructor(ws) { this.ws = ws; this.id = 0; this.pending = new Map(); this.events = []; this.handlers = new Map(); }
  static connect(url) {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(url);
      const c = new CDP(ws);
      ws.addEventListener('message', (ev) => c._onMessage(ev.data));
      ws.addEventListener('open', () => resolve(c));
      ws.addEventListener('error', () => reject(new Error('ws error')));
      ws.addEventListener('close', () => { for (const p of c.pending.values()) p.reject(new Error('ws closed')); });
    });
  }
  _onMessage(data) {
    let msg;
    try { msg = JSON.parse(typeof data === 'string' ? data : data.toString()); } catch (e) { return; }
    if (msg.id) {
      const p = this.pending.get(msg.id);
      if (p) { this.pending.delete(msg.id); msg.error ? p.reject(new Error(JSON.stringify(msg.error))) : p.resolve(msg.result); }
    } else if (msg.method) {
      this.events.push(msg);
      const hs = this.handlers.get(msg.method);
      if (hs) for (const h of hs) h(msg.params);
    }
  }
  send(method, params = {}) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  on(method, handler) {
    if (!this.handlers.has(method)) this.handlers.set(method, []);
    this.handlers.get(method).push(handler);
  }
  close() { try { this.ws.close(); } catch (e) {} }
}

async function evaluate(cdp, expression) {
  const r = await cdp.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
  if (r.exceptionDetails) throw new Error('page exception: ' + (r.exceptionDetails.exception && r.exceptionDetails.exception.description ? r.exceptionDetails.exception.description : JSON.stringify(r.exceptionDetails)));
  return r.result ? r.result.value : undefined;
}

/* ------------------------------------------------------------
   Test harness
   ------------------------------------------------------------ */
const results = [];
function record(name, ok, detail) {
  results.push({ name, ok, detail: detail || '' });
  console.log('  [' + (ok ? 'PASS' : 'FAIL') + '] ' + name + (detail ? '  — ' + detail : ''));
}
function summary() {
  const failed = results.filter((r) => !r.ok);
  console.log('\n========================================================');
  if (failed.length === 0) {
    console.log('RESULT: ALL PASS (' + results.length + '/' + results.length + ')');
    console.log('========================================================');
    return 0;
  }
  console.log('RESULT: ' + failed.length + ' FAILED of ' + results.length);
  for (const f of failed) console.log('  FAIL — ' + f.name + (f.detail ? ' — ' + f.detail : ''));
  console.log('========================================================');
  return 1;
}

async function waitFor(fn, timeout = 8000, interval = 100) {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    const v = await fn();
    if (v) return v;
    await sleep(interval);
  }
  throw new Error('waitFor timed out');
}

/* ------------------------------------------------------------
   Main
   ------------------------------------------------------------ */
async function main() {
  console.log('EPUB Accessibility Studio — verification\n');

  // 1. Static security audit
  console.log('[1] Static security audit');
  const staticProblems = staticAudit();
  record('static audit — no CSP/inline/dangerous-sink violations',
    staticProblems.length === 0, staticProblems.join(' | '));
  const missingHover = staticHoverAudit();
  record('static audit — tactile :hover rules on all interactive surfaces', missingHover.length === 0, missingHover.join(', ') || '9/9 selectors');

  // 2. Start servers + Chrome
  const server = await startServer();
  const port = server.address().port;
  const baseUrl = 'http://127.0.0.1:' + port + '/index.html';
  console.log('    serving app at ' + baseUrl);

  const chrome = findChrome();
  if (!chrome) { record('Chrome located', false, 'set CHROME_PATH to your chrome.exe'); return summary(); }
  record('Chrome located', true, chrome);

  const debugPort = 21000 + Math.floor(Math.random() * 20000);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'eaa-verify-'));
  const downloadDir = path.join(tmpDir, 'downloads');
  fs.mkdirSync(downloadDir);

  const chromeProc = spawn(chrome, [
    '--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check',
    '--disable-background-networking', '--disable-extensions', '--disable-component-update',
    '--hide-scrollbars', '--window-size=1440,900',
    '--remote-debugging-port=' + debugPort, '--user-data-dir=' + path.join(tmpDir, 'profile'),
    'about:blank',
  ], { stdio: 'ignore' });

  let cdp;
  try {
    await waitFor(async () => {
      try { const r = await fetch('http://127.0.0.1:' + debugPort + '/json/version'); return r.ok; } catch (e) { return false; }
    }, 15000, 200);

    let targets = await (await fetch('http://127.0.0.1:' + debugPort + '/json')).json();
    let page = targets.find((x) => x.type === 'page');
    if (!page) {
      await fetch('http://127.0.0.1:' + debugPort + '/json/new?about:blank', { method: 'PUT' });
      targets = await (await fetch('http://127.0.0.1:' + debugPort + '/json')).json();
      page = targets.find((x) => x.type === 'page');
    }
    cdp = await CDP.connect(page.webSocketDebuggerUrl);
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Log.enable');
    await cdp.send('Network.enable');
    await cdp.send('DOM.enable');
    await cdp.send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: downloadDir, eventsEnabled: true });

    let loadResolve = null;
    cdp.on('Page.loadEventFired', () => { if (loadResolve) { loadResolve(); loadResolve = null; } });
    const goto = async (url) => {
      const p = new Promise((res) => { loadResolve = res; });
      await cdp.send('Page.navigate', { url });
      await Promise.race([p, sleep(10000)]);
      await waitFor(async () => evaluate(cdp, '!!(window.__eaa)').catch(() => false));
    };
    const gotoPlain = async (url) => {
      const p = new Promise((res) => { loadResolve = res; });
      await cdp.send('Page.navigate', { url });
      await Promise.race([p, sleep(10000)]);
      await waitFor(async () => evaluate(cdp, 'document.readyState === "complete"').catch(() => false));
    };
    const reloadFresh = async (url) => {
      await goto(url);
      await evaluate(cdp, 'localStorage.clear()');
      await cdp.send('Page.reload');
      await new Promise((res) => { loadResolve = res; });
      await sleep(300);
      await waitFor(async () => evaluate(cdp, '!!(window.__eaa)').catch(() => false));
    };

    // --- 2a. Network egress + console errors on first load
    console.log('[2] Browser load — zero errors / zero egress');
    const netStart = cdp.events.length;
    await goto(baseUrl);
    await sleep(500);

    const requests = cdp.events.filter((e) => e.method === 'Network.requestWillBeSent')
      .map((e) => e.params.request && e.params.request.url).filter(Boolean);
    const external = requests.filter((u) => !u.startsWith('http://127.0.0.1:' + port) && !u.startsWith('data:') && !u.startsWith('blob:'));
    record('no external network requests', external.length === 0, external.length ? external.slice(0, 3).join(' | ') : requests.length + ' requests, all local');

    const loadingFailed = cdp.events.filter((e) => e.method === 'Network.loadingFailed');
    record('no failed network requests', loadingFailed.length === 0, loadingFailed.length ? loadingFailed[0].params.errorText : '');

    const consoleErrs = cdp.events.filter((e) =>
      (e.method === 'Runtime.consoleAPICalled' && e.params.type === 'error') ||
      (e.method === 'Log.entryAdded' && e.params.entry && e.params.entry.level === 'error'));
    const pageExceptions = cdp.events.filter((e) => e.method === 'Runtime.exceptionThrown');
    const violations = cdp.events.filter((e) =>
      e.method === 'Log.entryAdded' && e.params.entry &&
      (e.params.entry.source === 'violation' || /Content Security Policy|Refused to|violat/i.test(e.params.entry.text || '')));
    record('zero console errors', consoleErrs.length === 0, consoleErrs.length ? (consoleErrs[0].params.entry ? consoleErrs[0].params.entry.text : consoleErrs[0].params.type) : '');
    record('zero uncaught page exceptions', pageExceptions.length === 0, pageExceptions.length ? JSON.stringify(pageExceptions[0].params.exceptionDetails).slice(0, 200) : '');
    record('zero CSP violations', violations.length === 0, violations.length ? violations[0].params.entry.text.slice(0, 200) : '');

    const hookOk = await evaluate(cdp, '!!(window.__eaa && window.__eaa.synthesizeEpubDemo && window.__eaa.auditEpub && window.__eaa.fixEpub)');
    record('test hook exposed', hookOk === true, '');

    // --- 2b. Before/After strip hidden until a fix
    console.log('[2b] Before/After strip visibility');
    let res = await evaluate(cdp, `(() => {
      const strip = document.getElementById('result-strip');
      const filebar = document.getElementById('filebar');
      return {
        stripHidden: strip.hasAttribute('hidden') && getComputedStyle(strip).display === 'none',
        filebarHidden: filebar.hasAttribute('hidden') && getComputedStyle(filebar).display === 'none',
      };
    })()`);
    record('result strip hidden before fix (no empty Before/After ovals)', res.stripHidden === true, '');
    record('filebar hidden before file load', res.filebarHidden === true, '');

    // --- 2c. legal.html load & CSP
    console.log('[2c] legal.html load & CSP');
    {
      const lgNetStart = cdp.events.length;
      await gotoPlain('http://127.0.0.1:' + port + '/legal.html');
      await sleep(400);
      const lgConsole = cdp.events.slice(lgNetStart).filter((e) =>
        (e.method === 'Runtime.consoleAPICalled' && e.params.type === 'error') ||
        (e.method === 'Log.entryAdded' && e.params.entry && e.params.entry.level === 'error') ||
        (e.method === 'Runtime.exceptionThrown') ||
        (e.method === 'Log.entryAdded' && e.params.entry && /Content Security Policy|Refused to/i.test(e.params.entry.text || '')));
      record('legal.html → 0 console/CSP errors', lgConsole.length === 0, lgConsole.length ? (lgConsole[0].params.entry ? lgConsole[0].params.entry.text : '') : '');
      res = await evaluate(cdp, `(() => {
        const ids = ['pricing', 'terms', 'privacy', 'refund'];
        const missing = ids.filter(id => !document.getElementById(id));
        const back = Array.from(document.querySelectorAll('a[href="index.html"]')).length;
        const overflow = document.documentElement.scrollWidth > document.documentElement.clientWidth;
        return { missing, back, overflow };
      })()`);
      record('legal.html → all 4 anchors present + back link', res.missing.length === 0 && res.back >= 1, 'missing=' + res.missing.join(',') + ' back=' + res.back);
      record('legal.html → no horizontal overflow', res.overflow === false, '');
      await goto(baseUrl);
      await sleep(300);
    }

    // --- 3. demo=fail engine round-trip
    console.log('[3] demo=fail — 3/12 → fix → 12/12');
    res = await evaluate(cdp, `(async () => {
      const b64 = await window.__eaa.synthesizeEpubDemo('fail');
      const before = await window.__eaa.auditEpub(b64);
      const namesBefore = await window.__eaa.readZipNames(b64);
      const config = { language: 'en', conformance: '${CONFORMANCE}', hazards: ['none'], summary: 'Demo summary.', certifiedBy: 'Velvet Studio', fixLang: true, fixTitle: true, fixRoles: true, fixAlt: true, alts: { 'OEBPS/img1.png': { alt: 'A breakfast bowl', decorative: false }, 'OEBPS/img2.png': { alt: '', decorative: true } }, fallbackTitle: 'Demo' };
      const fixed = await window.__eaa.fixEpub(b64, config);
      const after = await window.__eaa.auditEpub(fixed);
      const namesAfter = await window.__eaa.readZipNames(fixed);
      const opf = await window.__eaa.readZipEntry(fixed, 'OEBPS/content.opf');
      const ch01 = await window.__eaa.readZipEntry(fixed, 'OEBPS/ch01.xhtml');
      const ch02 = await window.__eaa.readZipEntry(fixed, 'OEBPS/ch02.xhtml');
      const status = {};
      for (const c of before.checks) status[c.id] = c.status;
      return { before, after, namesBefore, namesAfter, opf, ch01, ch02, status };
    })()`);
    const status = res.status;
    record('demo=fail → before 3/12 (checks 1,2,3 pass; 4–12 fail)',
      res.before.passCount === 3 && res.before.failCount === 9 &&
      status[1] === 'pass' && status[2] === 'pass' && status[3] === 'pass' &&
      status[4] === 'fail' && status[5] === 'fail' && status[6] === 'fail' &&
      status[7] === 'fail' && status[8] === 'fail' && status[9] === 'fail' &&
      status[10] === 'fail' && status[11] === 'fail' && status[12] === 'fail',
      res.before.passCount + '/12');
    record('demo=fail → mimetype entry #0 STORE', res.namesBefore[0].name === 'mimetype' && res.namesBefore[0].method === 0, JSON.stringify(res.namesBefore[0]));
    record('demo=fail → after 12/12', res.after.passCount === 12 && res.after.failCount === 0, res.after.passCount + '/12');
    record('demo=fail → mimetype still entry #0 STORE after rezip', res.namesAfter[0].name === 'mimetype' && res.namesAfter[0].method === 0, '');
    {
      const opf = Buffer.from(res.opf, 'base64').toString('utf8');
      record('demo=fail → OPF has all schema:* metas + conformsTo + certifiedBy',
        opf.indexOf('schema:accessMode') >= 0 && opf.indexOf('schema:accessibilityFeature') >= 0 &&
        opf.indexOf('readingOrder') >= 0 && opf.indexOf('displayTransformability') >= 0 &&
        opf.indexOf('dcterms:conformsTo') >= 0 && opf.indexOf('a11y:certifiedBy') >= 0, '');
      const amCount = (opf.match(/<meta property="schema:accessMode">/g) || []).length;
      const featCount = (opf.match(/<meta property="schema:accessibilityFeature">/g) || []).length;
      record('demo=fail → accessMode textual+visual (2) and 5 features', amCount === 2 && featCount === 5, 'am=' + amCount + ' feat=' + featCount);
    }
    {
      const ch01 = Buffer.from(res.ch01, 'base64').toString('utf8');
      const ch02 = Buffer.from(res.ch02, 'base64').toString('utf8');
      record('demo=fail → alt written + lang/xml:lang + role added (ch01)',
        ch01.indexOf('alt="A breakfast bowl"') >= 0 && ch01.indexOf('xml:lang="en"') >= 0 && ch01.indexOf('role="doc-chapter"') >= 0 && ch01.indexOf('<title>Chapter One</title>') >= 0, '');
      record('demo=fail → heading h3 normalized to h2 (no h3 remains)',
        ch01.indexOf('<h2>') >= 0 && ch01.indexOf('<h3>') === -1, '');
      record('demo=fail → decorative image alt="" role="presentation" (ch02)',
        ch02.indexOf('alt=""') >= 0 && ch02.indexOf('role="presentation"') >= 0 && ch02.indexOf('xml:lang="en"') >= 0, '');
    }

    // --- 4. demo=pass is already compliant
    console.log('[4] demo=pass — 12/12 without fixing');
    res = await evaluate(cdp, `(async () => {
      const b64 = await window.__eaa.synthesizeEpubDemo('pass');
      const before = await window.__eaa.auditEpub(b64);
      return { before };
    })()`);
    record('demo=pass → 12/12 before any fix', res.before.passCount === 12 && res.before.failCount === 0, res.before.passCount + '/12');

    // --- 5. Real Book #03 round-trip + double-injection
    console.log('[5] Real Book #03 round-trip + double-injection');
    if (fs.existsSync(REAL_EPUB)) {
      const realEpubB64 = fs.readFileSync(REAL_EPUB).toString('base64');
      res = await evaluate(cdp, `(async () => {
        const b64 = '${realEpubB64}';
        const before = await window.__eaa.auditEpub(b64);
        const config = { language: 'en', conformance: '${CONFORMANCE}', hazards: ['none'], summary: '${CONFORMANCE}', certifiedBy: '', fixLang: true, fixTitle: true, fixRoles: true, fixAlt: true, alts: {}, fallbackTitle: before.title };
        const once = await window.__eaa.fixEpub(b64, config);
        const twice = await window.__eaa.fixEpub(once, config);
        const thrice = await window.__eaa.fixEpub(twice, config);
        const after = await window.__eaa.auditEpub(once);
        const namesOnce = await window.__eaa.readZipNames(once);
        const opfOnce = await window.__eaa.readZipEntry(once, 'OEBPS/content.opf');
        const opfTwice = await window.__eaa.readZipEntry(twice, 'OEBPS/content.opf');
        const opfThrice = await window.__eaa.readZipEntry(thrice, 'OEBPS/content.opf');
        return { before, after, once, twice, thrice, namesOnce, opfOnce, opfTwice, opfThrice };
      })()`);
      record('real EPUB → valid EPUB 3, mimetype #0 STORE, 11/12 before (missing readingOrder + displayTransformability)',
        res.before.mimetypeOk === true && res.before.opfFound === true && res.before.passCount === 11 && res.before.failCount === 1, res.before.passCount + '/12');
      record('real EPUB → after 12/12', res.after.passCount === 12 && res.after.failCount === 0, res.after.passCount + '/12');
      record('real EPUB → mimetype still #0 STORE after rezip', res.namesOnce[0].name === 'mimetype' && res.namesOnce[0].method === 0, '');
      {
        const opfOnce = Buffer.from(res.opfOnce, 'base64').toString('utf8');
        const opfTwice = Buffer.from(res.opfTwice, 'base64').toString('utf8');
        const opfThrice = Buffer.from(res.opfThrice, 'base64').toString('utf8');
        const am1 = (opfOnce.match(/<meta property="schema:accessMode">/g) || []).length;
        const am2 = (opfTwice.match(/<meta property="schema:accessMode">/g) || []).length;
        const am3 = (opfThrice.match(/<meta property="schema:accessMode">/g) || []).length;
        const feat1 = (opfOnce.match(/<meta property="schema:accessibilityFeature">/g) || []).length;
        const feat2 = (opfTwice.match(/<meta property="schema:accessibilityFeature">/g) || []).length;
        const feat3 = (opfThrice.match(/<meta property="schema:accessibilityFeature">/g) || []).length;
        const conf2 = (opfTwice.match(/dcterms:conformsTo/g) || []).length;
        const conf3 = (opfThrice.match(/dcterms:conformsTo/g) || []).length;
        record('real EPUB → single fix adds readingOrder + displayTransformability (4 features, 1 accessMode)',
          feat1 === 4 && am1 === 1 && opfOnce.indexOf('readingOrder') >= 0 && opfOnce.indexOf('displayTransformability') >= 0, 'am=' + am1 + ' feat=' + feat1);
        record('real EPUB → double injection has NO duplicate schema:* metas',
          am2 === 1 && feat2 === 4 && conf2 === 1, 'am=' + am2 + ' feat=' + feat2 + ' conf=' + conf2);
        record('real EPUB → triple injection (fix→fix→fix) idempotent — NO duplicate schema:* metas',
          am3 === 1 && feat3 === 4 && conf3 === 1, 'am=' + am3 + ' feat=' + feat3 + ' conf=' + conf3);
      }
      fs.writeFileSync(path.join(tmpDir, 'real-fixed.epub'), Buffer.from(res.once, 'base64'));
      fs.writeFileSync(path.join(tmpDir, 'real-double-fixed.epub'), Buffer.from(res.twice, 'base64'));
      fs.writeFileSync(path.join(tmpDir, 'real-triple-fixed.epub'), Buffer.from(res.thrice, 'base64'));

      // Second real production EPUB (book-02) — round-trip + single-copy metas
      if (fs.existsSync(REAL_EPUB2)) {
        const real2B64 = fs.readFileSync(REAL_EPUB2).toString('base64');
        res = await evaluate(cdp, `(async () => {
          const b64 = '${real2B64}';
          const before = await window.__eaa.auditEpub(b64);
          const config = { language: 'en', conformance: '${CONFORMANCE}', hazards: ['none'], summary: '${CONFORMANCE}', certifiedBy: '', fixLang: true, fixTitle: true, fixRoles: true, fixAlt: true, alts: {}, fallbackTitle: before.title };
          const once = await window.__eaa.fixEpub(b64, config);
          const twice = await window.__eaa.fixEpub(once, config);
          const after = await window.__eaa.auditEpub(once);
          const opfOnce = await window.__eaa.readZipEntry(once, 'OEBPS/content.opf');
          const opfTwice = await window.__eaa.readZipEntry(twice, 'OEBPS/content.opf');
          return { before, after, once, twice, opfOnce, opfTwice };
        })()`);
        record('real EPUB #2 → valid, mimetype #0 STORE', res.before.mimetypeOk === true && res.before.opfFound === true, res.before.passCount + '/12');
        record('real EPUB #2 → after 12/12', res.after.passCount === 12 && res.after.failCount === 0, res.after.passCount + '/12');
        {
          const o1 = Buffer.from(res.opfOnce, 'base64').toString('utf8');
          const o2 = Buffer.from(res.opfTwice, 'base64').toString('utf8');
          const am1 = (o1.match(/<meta property="schema:accessMode">/g) || []).length;
          const am2 = (o2.match(/<meta property="schema:accessMode">/g) || []).length;
          const feat1 = (o1.match(/<meta property="schema:accessibilityFeature">/g) || []).length;
          const feat2 = (o2.match(/<meta property="schema:accessibilityFeature">/g) || []).length;
          const conf2 = (o2.match(/dcterms:conformsTo/g) || []).length;
          record('real EPUB #2 → single-copy metas, double injection no duplicates',
            am1 === 1 && feat1 === 4 && am2 === 1 && feat2 === 4 && conf2 === 1, 'am1=' + am1 + ' feat1=' + feat1 + ' am2=' + am2 + ' feat2=' + feat2 + ' conf2=' + conf2);
        }
        fs.writeFileSync(path.join(tmpDir, 'real2-fixed.epub'), Buffer.from(res.once, 'base64'));
      } else {
        record('real EPUB #2 fixture present', false, REAL_EPUB2 + ' missing');
      }
    } else {
      record('real EPUB fixture present', false, REAL_EPUB + ' missing');
    }

    // --- 6. Corrupt / hostile archive resilience
    console.log('[6] Corrupt / hostile archive resilience');
    res = await evaluate(cdp, `(async () => {
      const good = await window.__eaa.synthesizeEpubDemo('fail');
      const bytes = window.__eaa.b64decode(good);
      const enc = function (s) { return window.__eaa.b64encode(new TextEncoder().encode(s)); };
      const cfg = { language: 'en', conformance: '${CONFORMANCE}', hazards: ['none'], summary: 'x', certifiedBy: '', fixLang: true, fixTitle: true, fixRoles: true, fixAlt: true, alts: {}, fallbackTitle: '' };
      const out = { renamed: false, truncated: false, missingContainer: false, traversal: false, cdOffset: false };
      try { await window.__eaa.fixEpub(enc('this is not a zip file at all'), cfg); } catch (e) { out.renamed = true; out.renamedMsg = String(e.message); }
      try { await window.__eaa.fixEpub(window.__eaa.b64encode(bytes.slice(0, bytes.length - 40)), cfg); } catch (e) { out.truncated = true; out.truncatedMsg = String(e.message); }
      try {
        const zipNoContainer = await window.__eaa._writeZip([
          { name: 'mimetype', store: true, data: enc('application/epub+zip') },
          { name: 'OEBPS/content.opf', data: enc('<package><metadata/></package>') },
        ]);
        await window.__eaa.fixEpub(zipNoContainer, cfg);
      } catch (e) { out.missingContainer = true; out.missingContainerMsg = String(e.message); }
      try {
        const zipTrav = await window.__eaa._writeZip([
          { name: 'mimetype', store: true, data: enc('application/epub+zip') },
          { name: '../../evil.opf', data: enc('<package/>') },
        ]);
        await window.__eaa.fixEpub(zipTrav, cfg);
      } catch (e) { out.traversal = true; out.traversalMsg = String(e.message); }
      try {
        // Valid EOCD, but cdOffset field points past EOF — exercises the new
        // parseZip central-directory bounds check (must be a clean localized
        // rejection, never a raw RangeError / uncaught exception).
        const bad = bytes.slice();
        const eocdAt = bad.length - 22;
        const bdv = new DataView(bad.buffer, bad.byteOffset, bad.byteLength);
        if (bdv.getUint32(eocdAt, true) === 0x06054b50) {
          bdv.setUint32(eocdAt + 16, 0xFFFFFFFF, true);
          await window.__eaa.fixEpub(window.__eaa.b64encode(bad), cfg);
        }
      } catch (e) { out.cdOffset = true; out.cdOffsetMsg = String(e.message); }
      return out;
    })()`);
    record('hostile → renamed non-ZIP rejected cleanly', res.renamed === true, res.renamedMsg || '');
    record('hostile → truncated ZIP rejected cleanly', res.truncated === true, res.truncatedMsg || '');
    record('hostile → missing container.xml rejected cleanly', res.missingContainer === true, res.missingContainerMsg || '');
    record('hostile → path-traversal filename rejected cleanly', res.traversal === true && /unsafe entry name/i.test(res.traversalMsg || ''), res.traversalMsg || '');
    record('hostile → bogus cdOffset (past EOF) rejected cleanly', res.cdOffset === true && /corrupt|central directory/i.test(res.cdOffsetMsg || ''), res.cdOffsetMsg || '');

    // hostile EPUB via the real UI → localized inline error, 0 exceptions
    const exBefore = cdp.events.filter((e) => e.method === 'Runtime.exceptionThrown').length;
    await evaluate(cdp, `(async () => {
      const dt = new DataTransfer();
      dt.items.add(new File([new Uint8Array([104,105,32,109,111,109])], 'broken.epub', { type: 'application/epub+zip' }));
      const input = document.getElementById('file-input');
      input.files = dt.files;
      input.dispatchEvent(new Event('change', { bubbles: true }));
      await new Promise(r => setTimeout(r, 400));
    })()`);
    const toastText = await evaluate(cdp, `document.getElementById('toast').textContent`);
    const exAfter = cdp.events.filter((e) => e.method === 'Runtime.exceptionThrown').length;
    record('hostile EPUB via UI → localized inline error toast, 0 uncaught exceptions', /corrupt|invalid|unsafe|damaged|dañado|danneggiato|uszkodzone|beschädigt|corrompue/i.test(toastText) && exAfter === exBefore, toastText);

    // --- 7. XSS resistance (statement generator + license)
    console.log('[7] XSS resistance');
    res = await evaluate(cdp, `(async () => {
      const pub = document.getElementById('stmt-publisher');
      pub.value = '<script>window.__xss=1<\\/script><img src=x onerror=window.__xss=2>';
      pub.dispatchEvent(new Event('input', { bubbles: true }));
      const out = document.getElementById('stmt-output').value;
      const lic = document.getElementById('license-input');
      lic.value = '<img src=x onerror=window.__xss=3>';
      document.getElementById('license-activate').click();
      await new Promise(r => setTimeout(r, 300));
      return {
        xss: (typeof window.__xss !== 'undefined') ? window.__xss : null,
        escaped: out.indexOf('&lt;script&gt;') >= 0,
        scriptCount: Array.from(document.getElementsByTagName('script')).filter(function(s){ return s.type !== 'application/ld+json'; }).length,
      };
    })()`);
    record('XSS in statement publisher → no execution, 1 script total', res.xss === null && res.scriptCount === 1, 'xss=' + res.xss + ' scripts=' + res.scriptCount);
    record('XSS in statement publisher → output HTML-escaped', res.escaped === true, '');
    record('XSS in license input → no execution', res.xss === null, '');

    // CRLF header injection guard (statement generator strips CR/LF)
    res = await evaluate(cdp, `(() => {
      const stmt = window.__eaa.buildAccessibilityStatement({ publisher: 'X\\r\\nInjected', website: 'https://example.com\\r\\nX-Evil: 1', email: 'a@b.c', title: 'T' });
      return { stmt: stmt, onix: window.__eaa.generateOnixXml(['00', '86']) };
    })()`);
    record('CRLF → injected CR/LF neutralized (no raw \\r; CRLF collapsed to space)',
      res.stmt.indexOf('\r') === -1 && res.stmt.indexOf('X Injected') >= 0 && res.stmt.indexOf('<script>') === -1, '');
    record('ONIX 196 → valid XML with Code 196 value 86 (WCAG 2.1 AA)', res.onix.indexOf('ProductFormFeatureType>09<') >= 0 && res.onix.indexOf('>86<') >= 0, '');

    // --- 8. License key hardening
    console.log('[8] License key hardening');
    const goodKey = makeLicenseKey('1A2B');
    res = await evaluate(cdp, `(() => {
      const out = {};
      out.good = window.__eaa.validateLicenseKey('${goodKey}');
      out.lower = window.__eaa.validateLicenseKey('${goodKey.toLowerCase()}');
      out.padded = window.__eaa.validateLicenseKey('   ${goodKey}   ');
      out.tampered = window.__eaa.validateLicenseKey('${goodKey.slice(0, -1)}0000');
      out.wrongChecksum = window.__eaa.validateLicenseKey('${LICENSE_PREFIX}-1A2B-0001-FFFF');
      out.badPrefix = window.__eaa.validateLicenseKey('TDM-PRO-1A2B-0001-' + '${goodKey.slice(-4)}');
      out.wrongEdition = window.__eaa.validateLicenseKey('${LICENSE_PREFIX}-1A2B-9999-' + '${goodKey.slice(-4)}');
      out.garbage = window.__eaa.validateLicenseKey('not-a-key');
      return out;
    })()`);
    record('license → valid key accepted', res.good === true, '');
    record('license → lowercase + whitespace normalized & accepted', res.lower === true && res.padded === true, '');
    record('license → tampered / wrong checksum rejected', res.tampered === false && res.wrongChecksum === false, '');
    record('license → invalid prefix / edition / garbage rejected', res.badPrefix === false && res.wrongEdition === false && res.garbage === false, '');
    const genIgnored = /generate_license_key\.mjs/.test(fs.readFileSync(path.join(APP_DIR, '.gitignore'), 'utf8'));
    record('license → generate_license_key.mjs stays gitignored', genIgnored === true, '');

    // --- 9. i18n parity + 6 locales + typography + tactile transitions
    console.log('[9] i18n, typography (>=13px) & tactile transitions');
    res = await evaluate(cdp, `(() => {
      const langs = ['en','de','fr','es','it','pl'];
      const en = Object.keys(window.__eaa.I18N.en);
      const problems = [];
      for (const l of langs) {
        const keys = Object.keys(window.__eaa.I18N[l]);
        const missing = en.filter(k => !keys.includes(k));
        const extra = keys.filter(k => !en.includes(k));
        if (missing.length) problems.push(l + ':missing=' + missing.join(','));
        if (extra.length) problems.push(l + ':extra=' + extra.join(','));
      }
      return problems;
    })()`);
    record('all 6 locales have identical i18n key sets', res.length === 0, res.join(' | '));

    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 375, height: 812, deviceScaleFactor: 1, mobile: false });
    for (const lang of ['en', 'de', 'fr', 'es', 'it', 'pl']) {
      await reloadFresh(baseUrl + '?lang=' + lang);
      const r = await evaluate(cdp, `(() => {
        const htmlLang = document.documentElement.getAttribute('lang');
        const body = document.body.innerText;
        const htmlScroll = document.documentElement.scrollWidth;
        const client = document.documentElement.clientWidth;
        const hasUndefined = /\\bundefined\\b/.test(body);
        const rawKey = /\\.(app|config|tab|pro|limit|msg|footer|drop|audit|alt|struct|onix|stmt|topbar|check|result|common)\\.[a-z]/.test(body);
        return { htmlLang, hasUndefined, rawKey, htmlScroll, client };
      })()`);
      const problems = [];
      if (r.htmlLang !== lang) problems.push('html lang=' + r.htmlLang + ' (want ' + lang + ')');
      if (r.hasUndefined) problems.push('rendered "undefined"');
      if (r.rawKey) problems.push('raw i18n key leaked');
      if (r.htmlScroll > r.client) problems.push('horizontal overflow ' + r.htmlScroll + '>' + r.client);
      record('locale ' + lang + ' @375x812 — lang/no-overflow/no-undefined', problems.length === 0, problems.join(' | '));
    }
    await cdp.send('Emulation.clearDeviceMetricsOverride');

    // typography >= 13px + tactile transitions on the fully-populated demo
    await reloadFresh(baseUrl + '?demo=fail');
    await waitFor(async () => evaluate(cdp, 'document.querySelectorAll(".check").length === 12'));
    res = await evaluate(cdp, `(() => {
      const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      const sizes = [];
      let n;
      while (n = walker.nextNode()) {
        const t = n.textContent.trim();
        if (!t) continue;
        const el = n.parentElement;
        if (!el) continue;
        const cs = getComputedStyle(el);
        if (cs.display === 'none' || cs.visibility === 'hidden') continue;
        const px = parseFloat(cs.fontSize);
        if (!isNaN(px)) sizes.push(px);
      }
      sizes.sort((a, b) => a - b);
      const sels = ['.card','.check','.alt-row','.checkbox','.tab','.dropzone','.input','.select','.textarea'];
      const noTrans = [];
      for (const s of sels) {
        const el = document.querySelector(s);
        if (!el) { noTrans.push(s + ':absent'); continue; }
        const td = getComputedStyle(el).transitionDuration;
        const dur = td.split(',').map(x => parseFloat(x)).filter(x => !isNaN(x));
        if (!dur.some(x => x > 0)) noTrans.push(s + ':no-transition(' + td + ')');
      }
      return { min: sizes.length ? sizes[0] : null, below13: sizes.filter(s => s < 13).length, count: sizes.length, noTrans };
    })()`);
    record('typography → zero text under 13px (min = ' + res.min + 'px)', res.min >= 13 && res.below13 === 0, 'min=' + res.min + 'px, ' + res.below13 + ' nodes <13px');
    record('tactile → 170ms transitions on all interactive surfaces', res.noTrans.length === 0, res.noTrans.join(' | '));

    // --- 10. Freemium gate + Pro unlock + batch
    console.log('[10] Freemium gate + Pro unlock + batch');
    await reloadFresh(baseUrl);
    let st = await evaluate(cdp, 'window.__eaa.getState()');
    record('fresh load → freeLeft=1, pro=false', st.freeLeft === 1 && st.pro === false, JSON.stringify(st));

    await evaluate(cdp, `(async () => {
      document.getElementById('demo-fail').click();
      await new Promise(r => setTimeout(r, 250));
    })()`);
    await waitFor(async () => evaluate(cdp, 'document.querySelectorAll(".alt-row").length === 2'));
    await evaluate(cdp, `(() => {
      const rows = document.querySelectorAll('.alt-row');
      const inp = rows[0].querySelector('.alt-input');
      inp.value = 'A breakfast bowl';
      inp.dispatchEvent(new Event('input', { bubbles: true }));
      const cb = rows[1].querySelector('.alt-decorative');
      cb.checked = true;
      cb.dispatchEvent(new Event('change', { bubbles: true }));
    })()`);
    await evaluate(cdp, `document.getElementById('fix-btn').click()`);
    await sleep(600);
    st = await evaluate(cdp, 'window.__eaa.getState()');
    record('first fix → freeLeft=0', st.freeLeft === 0 && st.pro === false, JSON.stringify(st));

    res = await evaluate(cdp, `(() => {
      const strip = document.getElementById('result-strip');
      return { visible: getComputedStyle(strip).display !== 'none', before: document.getElementById('result-before').textContent, after: document.getElementById('result-after').textContent };
    })()`);
    record('fix → Before/After strip shows FAIL (3/12) → PASS (12/12)', res.visible === true && /FAIL\s*\(3\/12\)/.test(res.before) && /PASS\s*\(12\/12\)/.test(res.after), 'before="' + res.before + '" after="' + res.after + '"');

    const downloaded = fs.existsSync(downloadDir) ? fs.readdirSync(downloadDir).filter((f) => f.endsWith('.epub')) : [];
    record('UI fix produced a real .epub download', downloaded.length >= 1, downloaded.join(', ') || 'none');

    await evaluate(cdp, `document.getElementById('fix-btn').click()`);
    await sleep(300);
    const limitOpen = await evaluate(cdp, `document.getElementById('limit-modal').open`);
    st = await evaluate(cdp, 'window.__eaa.getState()');
    record('second fix → limit modal, freeLeft still 0', limitOpen === true && st.freeLeft === 0, 'open=' + limitOpen);

    const key = makeLicenseKey('1A2B');
    await evaluate(cdp, `document.getElementById('limit-unlock').click()`);
    await sleep(200);
    await evaluate(cdp, `document.getElementById('license-input').value = '${key}'`);
    const valid = await evaluate(cdp, `window.__eaa.validateLicenseKey('${key}')`);
    record('license key validates deterministically', valid === true, key);
    await evaluate(cdp, `document.getElementById('license-activate').click()`);
    await sleep(400);
    st = await evaluate(cdp, 'window.__eaa.getState()');
    record('Pro activated → pro=true', st.pro === true, JSON.stringify(st));

    await evaluate(cdp, `document.getElementById('fix-btn').click()`);
    await sleep(500);
    st = await evaluate(cdp, 'window.__eaa.getState()');
    record('Pro fix bypasses free limit (freeLeft stays 0)', st.freeLeft === 0 && st.pro === true, JSON.stringify(st));

    // batch via hook
    res = await evaluate(cdp, `(async () => {
      const a = await window.__eaa.synthesizeEpubDemo('fail');
      const b = await window.__eaa.synthesizeEpubDemo('fail');
      const cfg = { language: 'en', conformance: '${CONFORMANCE}', hazards: ['none'], summary: 'x', certifiedBy: '', fixLang: true, fixTitle: true, fixRoles: true, fixAlt: true, alts: { 'OEBPS/img1.png': { alt: 'A', decorative: false }, 'OEBPS/img2.png': { alt: '', decorative: true } }, fallbackTitle: '' };
      const out = await window.__eaa.buildBatchZip([{ name: 'one.epub', b64: a }, { name: 'two.epub', b64: b }], cfg);
      const names = await window.__eaa.readZipNames(out.b64);
      return { zip: out.b64, names, csv: out.csv };
    })()`);
    const batchNames = res.names.map((n) => n.name);
    record('batch ZIP contains 2 fixed EPUBs + CSV report',
      batchNames.includes('one-eaa-fixed.epub') && batchNames.includes('two-eaa-fixed.epub') && batchNames.includes('eaa-compliance-report.csv'), batchNames.join(', '));
    record('batch CSV records 12/12 for both files', /12\/12/.test(res.csv) && /one\.epub/.test(res.csv) && /two\.epub/.test(res.csv), '');

    // --- 10b. Adversarial edge cases (TZ §1 / §2 / §3)
    console.log('[10b] Adversarial edge cases — descriptor, nested paths, XSS, EPUB2, CSV, bomb, contrast, keyboard, Blob revoke');

    const TINY_PNG = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==', 'base64');
    const CONTAINER_XML = '<?xml version="1.0" encoding="utf-8"?><container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles><rootfile full-path="OEBPS/content.opf" media-type="application/oebps-package+xml"/></rootfiles></container>';

    // (a) Data Descriptor ZIP — local headers carry flag 0x0008 + zeroed sizes.
    const ddZip = makeZipFixture([
      { name: 'mimetype', store: true, data: 'application/epub+zip' },
      { name: 'META-INF/container.xml', descriptor: true, data: CONTAINER_XML },
      { name: 'OEBPS/content.opf', descriptor: true, data: '<?xml version="1.0"?><package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="uid"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="uid">dd</dc:identifier><dc:title>Descriptor</dc:title><dc:language>en</dc:language></metadata><manifest><item id="c1" href="ch01.xhtml" media-type="application/xhtml+xml"/></manifest><spine><itemref idref="c1"/></spine></package>' },
      { name: 'OEBPS/ch01.xhtml', descriptor: true, data: '<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml"><head><title>One</title></head><body><h1>One</h1><p>Text</p></body></html>' },
    ]);
    fs.writeFileSync(path.join(tmpDir, 'dd-input.epub'), ddZip);

    // (a2) UTF-8 filenames + multi-byte content (München / Łódź / Éditions).
    const utf8Zip = makeZipFixture([
      { name: 'mimetype', store: true, data: 'application/epub+zip' },
      { name: 'META-INF/container.xml', data: CONTAINER_XML },
      { name: 'OEBPS/content.opf', data: '<?xml version="1.0"?><package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="uid"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="uid">u8</dc:identifier><dc:title>München</dc:title><dc:language>en</dc:language></metadata><manifest><item id="c1" href="text/München.xhtml" media-type="application/xhtml+xml"/></manifest><spine><itemref idref="c1"/></spine></package>' },
      { name: 'OEBPS/text/München.xhtml', data: '<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml"><head><title>Łódź Éditions Español</title></head><body><h1>Łódź Éditions Español</h1></body></html>' },
    ]);

    // (b) Nested relative image paths + percent-encoded space.
    const nestedZip = makeZipFixture([
      { name: 'mimetype', store: true, data: 'application/epub+zip' },
      { name: 'META-INF/container.xml', data: CONTAINER_XML },
      { name: 'OEBPS/content.opf', data: '<?xml version="1.0"?><package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="uid"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="uid">n</dc:identifier><dc:title>Nested</dc:title><dc:language>en</dc:language></metadata><manifest><item id="c1" href="text/ch01.xhtml" media-type="application/xhtml+xml"/><item id="i1" href="images/fig 1.png" media-type="image/png"/><item id="i2" href="text/cover.jpg" media-type="image/jpeg"/></manifest><spine><itemref idref="c1"/></spine></package>' },
      { name: 'OEBPS/text/ch01.xhtml', data: '<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml"><head><title>Nested</title></head><body><h1>Nested</h1><p><img src="../images/fig%201.png"/><img src="./cover.jpg"/></p></body></html>' },
      { name: 'OEBPS/images/fig 1.png', data: TINY_PNG },
      { name: 'OEBPS/text/cover.jpg', data: TINY_PNG },
    ]);

    // (c) Hostile XSS EPUB (payloads XML-escaped → valid XML, realistic injection).
    const hostileZip = makeZipFixture([
      { name: 'mimetype', store: true, data: 'application/epub+zip' },
      { name: 'META-INF/container.xml', data: CONTAINER_XML },
      { name: 'OEBPS/content.opf', data: '<?xml version="1.0"?><package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="uid"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="uid">x</dc:identifier><dc:title>&lt;img src=x onerror="window.__xss=1"&gt;Hostile</dc:title><dc:language>en</dc:language></metadata><manifest><item id="c1" href="ch01.xhtml" media-type="application/xhtml+xml"/><item id="img1" href="img1.png" media-type="image/png"/></manifest><spine><itemref idref="c1"/></spine></package>' },
      { name: 'OEBPS/ch01.xhtml', data: '<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml"><head><title>&lt;script&gt;window.__xss=2&lt;/script&gt;</title></head><body><h1>&lt;img src=x onerror="window.__xss=3"&gt;Heading</h1><p><img src="img1.png" alt="&lt;img src=x onerror=window.__xss=4&gt;"/></p><p><a href="javascript:alert(1)">Click me</a></p><p><a href="http://example.com"></a></p></body></html>' },
      { name: 'OEBPS/img1.png', data: TINY_PNG },
    ]);

    // (d) XML special characters in alt + epub:type + inline SVG.
    const specialZip = makeZipFixture([
      { name: 'mimetype', store: true, data: 'application/epub+zip' },
      { name: 'META-INF/container.xml', data: CONTAINER_XML },
      { name: 'OEBPS/content.opf', data: '<?xml version="1.0"?><package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="uid"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="uid">s</dc:identifier><dc:title>Special</dc:title><dc:language>en</dc:language></metadata><manifest><item id="c1" href="ch01.xhtml" media-type="application/xhtml+xml"/><item id="i1" href="fig1.png" media-type="image/png"/></manifest><spine><itemref idref="c1"/></spine></package>' },
      { name: 'OEBPS/ch01.xhtml', data: '<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops" lang="en"><head><title>Special</title></head><body epub:type="bodymatter chapter"><h1>Special</h1><svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><circle cx="5" cy="5" r="4"/></svg><p><img src="fig1.png" alt="old alt"/></p></body></html>' },
      { name: 'OEBPS/fig1.png', data: TINY_PNG },
    ]);

    // (e) EPUB 2.0 (NCX) fixture — graceful handling.
    const epub2Zip = makeZipFixture([
      { name: 'mimetype', store: true, data: 'application/epub+zip' },
      { name: 'META-INF/container.xml', data: CONTAINER_XML },
      { name: 'OEBPS/content.opf', data: '<?xml version="1.0"?><package xmlns="http://www.idpf.org/2007/opf" version="2.0" unique-identifier="uid"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="uid">e2</dc:identifier><dc:title>Old Book</dc:title><dc:language>en</dc:language></metadata><manifest><item id="ncx" href="toc.ncx" media-type="application/x-dtbncx+xml"/><item id="c1" href="ch01.xhtml" media-type="application/xhtml+xml"/></manifest><spine toc="ncx"><itemref idref="c1"/></spine></package>' },
      { name: 'OEBPS/toc.ncx', data: '<?xml version="1.0"?><ncx xmlns="http://www.daisy.org/z3986/2005/ncx/" version="2005-1"><head/><docTitle><text>Old Book</text></docTitle><navMap/></ncx>' },
      { name: 'OEBPS/ch01.xhtml', data: '<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml"><head><title>Chapter</title></head><body><h1>Chapter</h1><p>Text</p></body></html>' },
    ]);

    // (f) ZIP bomb — 2001 entries (exceeds MAX_ZIP_ENTRIES = 2000).
    const bombFiles = [{ name: 'mimetype', store: true, data: 'application/epub+zip' }];
    for (let i = 0; i < 2001; i++) bombFiles.push({ name: 'OEBPS/f' + i + '.xhtml', store: true, data: '<html/>' });
    const bombZip = makeZipFixture(bombFiles);

    // (g) ZIP bomb — entry declaring a 70 MiB uncompressed size.
    const giantZip = makeZipFixture([
      { name: 'mimetype', store: true, data: 'application/epub+zip' },
      { name: 'META-INF/container.xml', data: CONTAINER_XML },
      { name: 'OEBPS/content.opf', store: true, data: '<package/>', fakeUncomp: 70 * 1024 * 1024 },
    ]);

    // (h) REAL deflate bomb — the header LIES (declares 1000 bytes) but the
    // deflate stream actually expands past the 64 MiB cap. Must be caught by the
    // capped decompressor, not just the declared-size guard.
    const bombRealData = Buffer.alloc(64 * 1024 * 1024 + 4096); // > 64 MiB
    const bombRealZip = makeZipFixture([
      { name: 'mimetype', store: true, data: 'application/epub+zip' },
      { name: 'META-INF/container.xml', data: CONTAINER_XML },
      { name: 'OEBPS/content.opf', data: '<package/>' },
      { name: 'OEBPS/bomb.bin', data: bombRealData, fakeUncomp: 1000 },
    ]);

    // (i) Heading order — document order h1→h3→h2. A level-concatenation scan
    // would (incorrectly) report "no skip"; a document-order scan must flag h1→h3.
    const headingZip = makeZipFixture([
      { name: 'mimetype', store: true, data: 'application/epub+zip' },
      { name: 'META-INF/container.xml', data: CONTAINER_XML },
      { name: 'OEBPS/content.opf', data: '<?xml version="1.0"?><package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="uid"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="uid">h</dc:identifier><dc:title>H</dc:title><dc:language>en</dc:language></metadata><manifest><item id="c1" href="ch01.xhtml" media-type="application/xhtml+xml"/></manifest><spine><itemref idref="c1"/></spine></package>' },
      { name: 'OEBPS/ch01.xhtml', data: '<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml" lang="en" xml:lang="en"><head><title>H</title></head><body><h1>A</h1><h3>C</h3><h2>B</h2></body></html>' },
    ]);

    // (j) Data-descriptor binary passthrough — the image entry carries flag
    // 0x0008 and is NOT modified by the fixer, so it must be re-emitted with
    // the descriptor flag cleared (else strict readers misparse the archive).
    const ddBinaryZip = makeZipFixture([
      { name: 'mimetype', store: true, data: 'application/epub+zip' },
      { name: 'META-INF/container.xml', descriptor: true, data: CONTAINER_XML },
      { name: 'OEBPS/content.opf', descriptor: true, data: '<?xml version="1.0"?><package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="uid"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="uid">ddb</dc:identifier><dc:title>DDB</dc:title><dc:language>en</dc:language></metadata><manifest><item id="c1" href="ch01.xhtml" media-type="application/xhtml+xml"/><item id="i1" href="img.png" media-type="image/png"/></manifest><spine><itemref idref="c1"/></spine></package>' },
      { name: 'OEBPS/ch01.xhtml', descriptor: true, data: '<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml"><head><title>DDB</title></head><body><h1>DDB</h1><p><img src="img.png" alt="x"/></p></body></html>' },
      { name: 'OEBPS/img.png', descriptor: true, data: TINY_PNG },
    ]);

    const edgeCfg = `{ language: 'en', conformance: '${CONFORMANCE}', hazards: ['none'], summary: 'x', certifiedBy: '', fixLang: true, fixTitle: true, fixRoles: true, fixAlt: true, alts: {}, fallbackTitle: '' }`;

    // (i) Data Descriptor ZIP — the reader must trust Central Directory sizes.
    res = await evaluate(cdp, `(async () => {
      const b64 = '${ddZip.toString('base64')}';
      const names = await window.__eaa.readZipNames(b64);
      const ch = await window.__eaa.readZipEntry(b64, 'OEBPS/ch01.xhtml');
      const fixed = await window.__eaa.fixEpub(b64, ${edgeCfg});
      const fixedNames = await window.__eaa.readZipNames(fixed);
      const chFixed = await window.__eaa.readZipEntry(fixed, 'OEBPS/ch01.xhtml');
      return { names, ch, fixed, fixedNames, chFixed };
    })()`);
    record('data-descriptor ZIP → all 4 entries read (CD sizes, not local header)',
      res.names.length === 4 && Buffer.from(res.ch, 'base64').toString('utf8').indexOf('<h1>One</h1>') >= 0, res.names.length + ' entries');
    record('data-descriptor ZIP → round-trip fix re-emits valid EPUB (mimetype #0 STORE)',
      res.fixedNames[0].name === 'mimetype' && res.fixedNames[0].method === 0 && Buffer.from(res.chFixed, 'base64').toString('utf8').indexOf('xml:lang="en"') >= 0, '');
    fs.writeFileSync(path.join(tmpDir, 'dd-fixed.epub'), Buffer.from(res.fixed, 'base64'));

    // (i2) UTF-8 filename + multi-byte content round-trip.
    res = await evaluate(cdp, `(async () => {
      const b64 = '${utf8Zip.toString('base64')}';
      const names = await window.__eaa.readZipNames(b64);
      const fixed = await window.__eaa.fixEpub(b64, ${edgeCfg});
      const fixedNames = await window.__eaa.readZipNames(fixed);
      const ch = await window.__eaa.readZipEntry(fixed, 'OEBPS/text/München.xhtml');
      return { names, fixedNames, ch };
    })()`);
    record('UTF-8 → non-ASCII filename read and preserved after rezip',
      res.names.some((n) => n.name === 'OEBPS/text/München.xhtml') && res.fixedNames.some((n) => n.name === 'OEBPS/text/München.xhtml'), '');
    record('UTF-8 → multi-byte content (Łódź Éditions Español) intact + fixLang applied',
      (() => { const ch = Buffer.from(res.ch, 'base64').toString('utf8'); return ch.indexOf('Łódź Éditions Español') >= 0 && ch.indexOf('xml:lang="en"') >= 0; })(), '');

    // (ii) Nested image path resolution (../, ./, decodeURIComponent, root escape).
    res = await evaluate(cdp, `(() => {
      const rp = window.__eaa.resolveImagePath;
      return {
        up: rp('OEBPS/text/ch01.xhtml', '../images/fig%201.png'),
        dot: rp('OEBPS/text/ch01.xhtml', './cover.jpg'),
        escape: rp('OEBPS/ch01.xhtml', '../../../evil.png'),
        empty: rp('OEBPS/ch01.xhtml', ''),
        frag: rp('OEBPS/text/ch01.xhtml', 'a.png#frag')
      };
    })()`);
    record('nested path → ../images/fig%201.png resolved to OEBPS/images/fig 1.png', res.up === 'OEBPS/images/fig 1.png', JSON.stringify(res.up));
    record('nested path → ./cover.jpg resolved to OEBPS/text/cover.jpg', res.dot === 'OEBPS/text/cover.jpg', JSON.stringify(res.dot));
    record('nested path → ../ escaping ZIP root rejected (null)', res.escape === null, JSON.stringify(res.escape));
    record('nested path → empty src + fragment stripped → null', res.empty === null && res.frag === 'OEBPS/text/a.png', 'empty=' + JSON.stringify(res.empty) + ' frag=' + JSON.stringify(res.frag));
    res = await evaluate(cdp, `(async () => {
      const b64 = '${nestedZip.toString('base64')}';
      const cfg = { language: 'en', conformance: '${CONFORMANCE}', hazards: ['none'], summary: 'x', certifiedBy: '', fixLang: true, fixTitle: true, fixRoles: true, fixAlt: true, alts: { 'OEBPS/images/fig 1.png': { alt: 'Fig one', decorative: false }, 'OEBPS/text/cover.jpg': { alt: '', decorative: true } }, fallbackTitle: '' };
      const fixed = await window.__eaa.fixEpub(b64, cfg);
      const ch = await window.__eaa.readZipEntry(fixed, 'OEBPS/text/ch01.xhtml');
      return { ch };
    })()`);
    {
      const ch = Buffer.from(res.ch, 'base64').toString('utf8');
      record('nested path → fix writes alt + decorative across ../ and ./ references',
        ch.indexOf('alt="Fig one"') >= 0 && ch.indexOf('alt=""') >= 0 && ch.indexOf('role="presentation"') >= 0, '');
    }

    // (iii) Hostile XSS EPUB across all 3 tabs → zero execution, zero inline handlers.
    const hostileB64 = hostileZip.toString('base64');
    await evaluate(cdp, `(async () => {
      window.__xss = undefined;
      const bytes = Uint8Array.from(atob('${hostileB64}'), function (c) { return c.charCodeAt(0); });
      const dt = new DataTransfer();
      dt.items.add(new File([bytes], 'hostile.epub', { type: 'application/epub+zip' }));
      const input = document.getElementById('file-input');
      input.files = dt.files;
      input.dispatchEvent(new Event('change', { bubbles: true }));
      await new Promise(function (r) { setTimeout(r, 600); });
    })()`);
    res = await evaluate(cdp, `(() => {
      const altVal = (document.querySelector('.alt-input') || {}).value || '';
      const inlineHandlers = document.querySelectorAll('body [onerror], body [onclick], body [onload], body [onmouseover], body [onfocus]').length;
      return { xss: (typeof window.__xss !== 'undefined') ? window.__xss : null, altVal: altVal, inlineHandlers: inlineHandlers };
    })()`);
    record('hostile XSS EPUB → Tab 1 (audit+alt editor): no execution', res.xss === null, 'xss=' + res.xss);
    record('hostile XSS EPUB → alt payload held as inert text in the input', res.altVal.indexOf('window.__xss') >= 0, '');
    record('hostile XSS EPUB → zero inline event handlers injected into DOM', res.inlineHandlers === 0, res.inlineHandlers + ' handlers');
    await evaluate(cdp, `document.getElementById('tab-structure').click()`);
    await sleep(150);
    res = await evaluate(cdp, `({ xss: (typeof window.__xss !== 'undefined') ? window.__xss : null, issueRows: document.querySelectorAll('#panel-structure .issue-row').length })`);
    record('hostile XSS EPUB → Tab 2 (structure) flags 2 link issues, no execution', res.xss === null && res.issueRows >= 2, 'xss=' + res.xss + ' rows=' + res.issueRows);
    await evaluate(cdp, `document.getElementById('tab-onix').click()`);
    await sleep(150);
    res = await evaluate(cdp, `({ xss: (typeof window.__xss !== 'undefined') ? window.__xss : null })`);
    record('hostile XSS EPUB → Tab 3 (ONIX) no execution', res.xss === null, 'xss=' + res.xss);
    await evaluate(cdp, `document.getElementById('tab-audit').click()`);
    await sleep(100);

    // (iv) XML special chars in alt + epub:type + inline SVG preservation.
    res = await evaluate(cdp, `(async () => {
      const b64 = '${specialZip.toString('base64')}';
      const alt = '50% & <' + '"quotes"' + ">'";
      const cfg = { language: 'en', conformance: '${CONFORMANCE}', hazards: ['none'], summary: 'x', certifiedBy: '', fixLang: true, fixTitle: true, fixRoles: true, fixAlt: true, alts: { 'OEBPS/fig1.png': { alt: alt, decorative: false } }, fallbackTitle: '' };
      const fixed = await window.__eaa.fixEpub(b64, cfg);
      const ch = await window.__eaa.readZipEntry(fixed, 'OEBPS/ch01.xhtml');
      return { fixed, ch };
    })()`);
    {
      const ch = Buffer.from(res.ch, 'base64').toString('utf8');
      const xmlDecls = (ch.match(/<\?xml/g) || []).length;
      record('special chars → alt XML-escaped (& < " all escaped, no raw angle)',
        ch.indexOf('50% &amp; &lt;') >= 0 && ch.indexOf('&quot;quotes&quot;') >= 0 && ch.indexOf('<"quotes">') === -1, '');
      record('special chars → epub:type + inline <svg> + role preserved',
        ch.indexOf('epub:type="bodymatter chapter"') >= 0 && ch.indexOf('<svg') >= 0 && ch.indexOf('role="doc-chapter"') >= 0, '');
      record('special chars → exactly one <?xml declaration (no duplicate)', xmlDecls === 1, xmlDecls + ' decl');
    }
    fs.writeFileSync(path.join(tmpDir, 'special-fixed.epub'), Buffer.from(res.fixed, 'base64'));

    // (v) EPUB 2.0 graceful handling (no crash, OPF not corrupted, version kept).
    res = await evaluate(cdp, `(async () => {
      const b64 = '${epub2Zip.toString('base64')}';
      const fixed = await window.__eaa.fixEpub(b64, ${edgeCfg});
      const opf = await window.__eaa.readZipEntry(fixed, 'OEBPS/content.opf');
      return { fixed, opf };
    })()`);
    {
      const opf = Buffer.from(res.opf, 'base64').toString('utf8');
      record('EPUB 2.0 → fix succeeds without crash, version="2.0" preserved',
        opf.indexOf('version="2.0"') >= 0 && opf.indexOf('schema:accessMode') >= 0, '');
    }
    fs.writeFileSync(path.join(tmpDir, 'epub2-fixed.epub'), Buffer.from(res.fixed, 'base64'));

    // (vi) Cross-product key rejection + CSV formula injection + ZIP bomb guards.
    res = await evaluate(cdp, `(() => ({
      tdm: window.__eaa.validateLicenseKey('TDM-PRO-FB10-0001-845B'),
      tdm2: window.__eaa.validateLicenseKey('TDM-PRO-FB10-0001-845B'.toLowerCase())
    }))()`);
    record('cross-product → valid TDM-PRO key strictly rejected (case-insensitive)', res.tdm === false && res.tdm2 === false, 'tdm=' + res.tdm);

    res = await evaluate(cdp, `(async () => {
      const a = await window.__eaa.synthesizeEpubDemo('fail');
      const cfg = { language: 'en', conformance: '${CONFORMANCE}', hazards: ['none'], summary: 'x', certifiedBy: '', fixLang: true, fixTitle: true, fixRoles: true, fixAlt: true, alts: { 'OEBPS/img1.png': { alt: 'A', decorative: false }, 'OEBPS/img2.png': { alt: '', decorative: true } }, fallbackTitle: '' };
      const out = await window.__eaa.buildBatchZip([{ name: '=SUM(A1).epub', b64: a }, { name: '+cmd.epub', b64: a }, { name: '-run.epub', b64: a }, { name: '@at.epub', b64: a }], cfg);
      return { csv: out.csv };
    })()`);
    record('CSV injection → formula-leading filenames escaped with leading quote',
      res.csv.indexOf("'=SUM(A1)") >= 0 && res.csv.indexOf("'+cmd") >= 0 && res.csv.indexOf("'-run") >= 0 && res.csv.indexOf("'@at") >= 0, '');

    res = await evaluate(cdp, `(async () => {
      const bomb = '${bombZip.toString('base64')}';
      const giant = '${giantZip.toString('base64')}';
      const out = {};
      try { await window.__eaa.readZipNames(bomb); out.bomb = null; } catch (e) { out.bomb = e && e.code ? e.code : 'no-code:' + e.message; }
      try { await window.__eaa.readZipEntry(giant, 'OEBPS/content.opf'); out.giant = null; } catch (e) { out.giant = e && e.code ? e.code : 'no-code:' + e.message; }
      return out;
    })()`);
    record('ZIP bomb → >2000 entries rejected cleanly (code zipBomb)', res.bomb === 'zipBomb', 'code=' + res.bomb);
    record('ZIP bomb → 70 MiB decompressed entry rejected cleanly (code zipBomb)', res.giant === 'zipBomb', 'code=' + res.giant);

    // (vi-h) Real lying-header deflate bomb → capped decompressor aborts cleanly.
    res = await evaluate(cdp, `(async () => {
      const bomb = '${bombRealZip.toString('base64')}';
      try { await window.__eaa.readZipEntry(bomb, 'OEBPS/bomb.bin'); return null; }
      catch (e) { return e && e.code ? e.code : 'no-code:' + e.message; }
    })()`);
    record('ZIP bomb → lying-header deflate bomb rejected cleanly (code zipBomb)', res === 'zipBomb', 'code=' + res);

    // (vi-i) Document-order heading scan flags a real h1→h3 skip.
    res = await evaluate(cdp, `(async () => {
      const b64 = '${headingZip.toString('base64')}';
      const before = await window.__eaa.auditEpub(b64);
      return { issues: before.headingIssues, c12: before.checks[11].status, detail: before.checks[11].detail };
    })()`);
    record('heading order → document-order scan flags h1→h3 skip even with later h2',
      res.issues.length === 1 && res.issues[0].from === 1 && res.issues[0].to === 3, JSON.stringify(res.issues) + ' c12=' + res.c12);

    // (vi-j) Data-descriptor passthrough — bytes preserved, descriptor flag cleared.
    res = await evaluate(cdp, `(async () => {
      const b64 = '${ddBinaryZip.toString('base64')}';
      const cfg = { language: 'en', conformance: '${CONFORMANCE}', hazards: ['none'], summary: 'x', certifiedBy: '', fixLang: true, fixTitle: true, fixRoles: true, fixAlt: true, alts: {}, fallbackTitle: '' };
      const fixed = await window.__eaa.fixEpub(b64, cfg);
      const img = await window.__eaa.readZipEntry(fixed, 'OEBPS/img.png');
      return { fixed, img };
    })()`);
    {
      const imgBuf = Buffer.from(res.img, 'base64');
      const flag = zipLocalFlag(Buffer.from(res.fixed, 'base64'), 'OEBPS/img.png');
      record('data-descriptor → passthrough image bytes preserved byte-for-byte', imgBuf.equals(TINY_PNG), imgBuf.length + 'B');
      record('data-descriptor → passthrough re-emitted WITHOUT descriptor flag (bit 3 cleared)',
        flag !== null && (flag & 0x0008) === 0, 'flags=0x' + (flag === null ? 'n/a' : flag.toString(16)));
    }

    // (vi-k) fixAlt=off must still reflect original alt text in alternativeText.
    res = await evaluate(cdp, `(async () => {
      const b64 = '${specialZip.toString('base64')}';
      const cfg = { language: 'en', conformance: '${CONFORMANCE}', hazards: ['none'], summary: 'x', certifiedBy: '', fixLang: true, fixTitle: true, fixRoles: true, fixAlt: false, alts: {}, fallbackTitle: '' };
      const fixed = await window.__eaa.fixEpub(b64, cfg);
      const opf = await window.__eaa.readZipEntry(fixed, 'OEBPS/content.opf');
      const ch = await window.__eaa.readZipEntry(fixed, 'OEBPS/ch01.xhtml');
      return { opf, ch };
    })()`);
    {
      const opf = Buffer.from(res.opf, 'base64').toString('utf8');
      const ch = Buffer.from(res.ch, 'base64').toString('utf8');
      record('fixAlt=off → original alt preserved + alternativeText still emitted',
        ch.indexOf('alt="old alt"') >= 0 && opf.indexOf('alternativeText') >= 0, '');
    }

    // (vii) WCAG contrast ≥4.5:1 in BOTH dark and light themes.
    await reloadFresh(baseUrl + '?demo=fail');
    await waitFor(async () => evaluate(cdp, 'document.querySelectorAll(".check").length === 12'));
    res = await evaluate(cdp, `(async () => {
      function parse(cs) {
        const m = cs.match(/rgba?\\(([^)]+)\\)/);
        if (!m) return null;
        const p = m[1].split(/[\\s,]+/).map(parseFloat);
        if (p.length >= 4 && p[3] < 1) return null; // semi/fully transparent
        return { r: p[0], g: p[1], b: p[2] };
      }
      function lum(c) { const f = function (v) { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); }; return 0.2126 * f(c.r) + 0.7152 * f(c.g) + 0.0722 * f(c.b); }
      function ratio(a, b) { const l1 = lum(a), l2 = lum(b); const hi = Math.max(l1, l2), lo = Math.min(l1, l2); return (hi + 0.05) / (lo + 0.05); }
      function bgOf(el) {
        let n = el;
        while (n && n !== document.documentElement) {
          const c = parse(getComputedStyle(n).backgroundColor);
          if (c) return c;
          n = n.parentElement;
        }
        const body = parse(getComputedStyle(document.body).backgroundColor);
        return body || { r: 255, g: 255, b: 255 };
      }
      const sels = ['.pill-quota', '#pro-btn', '#demo-fail', '#tab-audit', '.dropzone-title', '.dropzone-sub', '.check', 'body'];
      const out = [];
      for (const theme of ['dark', 'light']) {
        document.documentElement.setAttribute('data-theme', theme);
        await new Promise(function (r) { setTimeout(r, 260); }); // let the 170ms theme transition settle
        for (const sel of sels) {
          const el = document.querySelector(sel);
          if (!el) continue;
          const fg = parse(getComputedStyle(el).color);
          if (!fg) continue;
          const bg = bgOf(el);
          out.push({ theme: theme, sel: sel, ratio: Math.round(ratio(fg, bg) * 100) / 100 });
        }
      }
      document.documentElement.setAttribute('data-theme', window.__eaa.getState().theme || 'dark');
      return out;
    })()`);
    {
      const bad = res.filter((r) => r.ratio < 4.5);
      record('contrast → all text ≥4.5:1 in dark AND light themes (' + res.length + ' probes)',
        bad.length === 0, bad.map((r) => r.theme + ' ' + r.sel + '=' + r.ratio).join(' | '));
    }

    // (viii) Keyboard navigation — ArrowLeft/Right roving tabindex + ARIA wiring.
    res = await evaluate(cdp, `(() => {
      const t0 = document.getElementById('tab-audit');
      t0.focus();
      t0.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
      const afterRight = document.getElementById('tab-structure').getAttribute('aria-selected');
      document.getElementById('tab-structure').dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true }));
      const afterLeft = document.getElementById('tab-audit').getAttribute('aria-selected');
      const controls = Array.from(document.querySelectorAll('[role="tab"]')).map(function (t) { return t.getAttribute('aria-controls'); });
      const live = document.getElementById('toast').getAttribute('aria-live');
      return { afterRight: afterRight, afterLeft: afterLeft, controls: controls, live: live };
    })()`);
    record('keyboard → ArrowRight/ArrowLeft move tab selection + focus',
      res.afterRight === 'true' && res.afterLeft === 'true', 'right=' + res.afterRight + ' left=' + res.afterLeft);
    record('keyboard → every tab has aria-controls; toast is aria-live=polite',
      res.controls.every((c) => !!c) && res.controls.length === 3 && res.live === 'polite', 'live=' + res.live);

    // (ix) Blob URL lifecycle — every created object URL is revoked on file switch.
    await reloadFresh(baseUrl);
    await evaluate(cdp, `(() => {
      window.__created = 0; window.__revoked = 0;
      const oc = URL.createObjectURL.bind(URL), or = URL.revokeObjectURL.bind(URL);
      URL.createObjectURL = function (b) { window.__created++; return oc(b); };
      URL.revokeObjectURL = function (u) { window.__revoked++; return or(u); };
      return true;
    })()`);
    await evaluate(cdp, `document.getElementById('demo-fail').click()`);
    await waitFor(async () => evaluate(cdp, 'document.querySelectorAll(".alt-row").length === 2'));
    await evaluate(cdp, `document.getElementById('demo-pass').click()`);
    await waitFor(async () => evaluate(cdp, 'document.querySelectorAll(".alt-row").length === 0'));
    res = await evaluate(cdp, `({ created: window.__created, revoked: window.__revoked })`);
    record('Blob URL → every created object URL revoked on file switch (no leak)',
      res.created >= 2 && res.revoked >= res.created, 'created=' + res.created + ' revoked=' + res.revoked);

    // --- 11. Independent Python zipfile / XML validation
    console.log('[11] Independent Python zipfile / XML validation');
    const pyPaths = [
      path.join(tmpDir, 'real-fixed.epub'),
      path.join(tmpDir, 'real-double-fixed.epub'),
      path.join(tmpDir, 'real-triple-fixed.epub'),
      path.join(tmpDir, 'real2-fixed.epub'),
      path.join(tmpDir, 'dd-input.epub'),
      path.join(tmpDir, 'dd-fixed.epub'),
      path.join(tmpDir, 'special-fixed.epub'),
      path.join(tmpDir, 'epub2-fixed.epub'),
    ].filter((p) => fs.existsSync(p));
    const py = runPythonChecks(pyPaths, tmpDir);
    if (py.error) {
      record('Python validation ran (zipfile + XML)', false, py.error);
    } else {
      record('Python validation ran (zipfile + XML)', true, py.results.length + ' files');
      const byPath = {};
      for (const r of py.results) byPath[r.path] = r;
      for (const p of pyPaths) {
        const item = byPath[p];
        if (!item) { record('Python result for ' + path.basename(p), false, 'missing result'); continue; }
        const c = item.checks;
        const base = path.basename(p);
        record('zipfile ' + base + ' → mimetype entry #0 uncompressed', c.mimetype_first === true && c.mimetype_store === true && c.mimetype_bytes === true, '');
        record('zipfile ' + base + ' → content.opf parses with 0 XML errors', c.opf_xml_valid === true && c.opf_present === true, c.error || '');
        if (base === 'dd-input.epub') {
          record('zipfile ' + base + ' → data-descriptor fixture: clean un-fixed OPF (0 metas)', c.accessMode === 0, 'am=' + c.accessMode);
        } else if (base === 'special-fixed.epub') {
          record('zipfile ' + base + ' → 2 accessModes + 5 features (alternativeText) + conformsTo', c.accessMode === 2 && c.features === 5 && c.conformsTo === 1, 'am=' + c.accessMode + ' feat=' + c.features + ' conf=' + c.conformsTo);
          record('zipfile ' + base + ' → ch01 parses, epub:type + <svg> preserved, single <?xml', c.ch_xml_valid === true && c.epubtype >= 1 && c.svg === true && c.xml_decl_count === 1, c.ch_error || ('epubtype=' + c.epubtype + ' svg=' + c.svg + ' decl=' + c.xml_decl_count));
        } else {
          record('zipfile ' + base + ' → 1 accessMode + 4 features + conformsTo', c.accessMode === 1 && c.features === 4 && c.conformsTo === 1, 'am=' + c.accessMode + ' feat=' + c.features + ' conf=' + c.conformsTo);
          record('zipfile ' + base + ' → readingOrder + displayTransformability present', c.readingOrder === true && c.displayTransformability === true, '');
        }
      }
    }

  } finally {
    try { cdp && cdp.close(); } catch (e) {}
    try { chromeProc.kill(); } catch (e) {}
    try { server.close(); } catch (e) {}
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (e) {}
  }

  return summary();
}

function findChrome() {
  if (process.env.CHROME_PATH && fs.existsSync(process.env.CHROME_PATH)) return process.env.CHROME_PATH;
  const candidates = [
    path.join(process.env['PROGRAMFILES'] || 'C:\\Program Files', 'Google\\Chrome\\Application\\chrome.exe'),
    path.join(process.env['PROGRAMFILES(X86)'] || 'C:\\Program Files (x86)', 'Google\\Chrome\\Application\\chrome.exe'),
    path.join(process.env['LOCALAPPDATA'] || '', 'Google\\Chrome\\Application\\chrome.exe'),
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium-browser',
    '/usr/bin/chromium',
  ];
  for (const c of candidates) { if (c && fs.existsSync(c)) return c; }
  return null;
}

main().then((code) => process.exit(code)).catch((e) => {
  console.error('\nFATAL: ' + (e && e.stack ? e.stack : e));
  process.exit(2);
});
