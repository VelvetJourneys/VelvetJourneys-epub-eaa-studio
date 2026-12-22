/* ==========================================================================
   EPUB Accessibility Auto-Fixer (EAA 2026 Studio)
   100% browser-local vanilla JS. Zero runtime dependencies, zero uploads,
   zero external requests during EPUB processing. Paddle.js loads lazily ONLY
   when the user explicitly clicks "Get Pro License".
   ========================================================================== */
(function () {
  'use strict';

  /* ----------------------------------------------------------------------
     1. Paddle + licensing constants
     ---------------------------------------------------------------------- */
  const PADDLE_CLIENT_TOKEN = 'live_0185e07a62d266ee62a71af6c64';
  const PADDLE_PRICE_ID = 'pri_01ma2c9cnh5phnzhjvay24x0j3';
  const LICENSE_NAMESPACE = 'EAA';
  const LICENSE_PREFIX = 'EAA-PRO';
  const LICENSE_EDITION = '0001';
  // Client-side shipped secret (same deterministic SHA-256 scheme as tdmrep-studio).
  const LICENSE_SECRET = '9c4275eef9cc1dd59e577bb1d171318f0350188586f792d75160ad48ed561fba';

  const FREE_TOTAL = 1;

  // Hostile-archive / oversized-input guards (ZIP bomb + path-safety defense).
  const MAX_ZIP_ENTRIES = 2000;             // reject archives with > 2,000 entries
  const MAX_UNCOMPRESSED = 64 * 1024 * 1024; // 64 MiB decompressed per entry
  const MAX_EPUB_BYTES = 256 * 1024 * 1024;  // 256 MiB compressed input

  /* ----------------------------------------------------------------------
     2. SHA-256 (synchronous, pure JS — FIPS 180-4)
     ---------------------------------------------------------------------- */
  const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);
  function rotr(x, n) { return ((x >>> n) | (x << (32 - n))) >>> 0; }
  function sha256Hex(str) {
    const msg = new TextEncoder().encode(str);
    const H = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    const l = msg.length;
    const bitLen = l * 8;
    const totalLen = Math.ceil((l + 1 + 8) / 64) * 64;
    const buf = new Uint8Array(totalLen);
    buf.set(msg);
    buf[l] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(totalLen - 8, (bitLen / 0x100000000) >>> 0, false);
    dv.setUint32(totalLen - 4, bitLen >>> 0, false);
    const w = new Uint32Array(64);
    for (let i = 0; i < totalLen; i += 64) {
      for (let t = 0; t < 16; t++) w[t] = dv.getUint32(i + t * 4, false);
      for (let t = 16; t < 64; t++) {
        const s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >>> 3);
        const s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >>> 10);
        w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
      }
      let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (let t = 0; t < 64; t++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = ((e & f) ^ (~e & g)) >>> 0;
        const temp1 = (h + S1 + ch + SHA256_K[t] + w[t]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
        const temp2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + temp1) >>> 0; d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }
    let out = '';
    for (let i = 0; i < 8; i++) out += H[i].toString(16).padStart(8, '0');
    return out;
  }

  /* ----------------------------------------------------------------------
     3. Utilities
     ---------------------------------------------------------------------- */
  function b64ToBytes(b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }
  function bytesToB64(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return btoa(bin);
  }

  const CRC_TABLE = (function () {
    const t = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
      t[n] = c >>> 0;
    }
    return t;
  })();
  function crc32(bytes) {
    let c = 0xFFFFFFFF;
    for (let i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xFF] ^ (c >>> 8);
    return (c ^ 0xFFFFFFFF) >>> 0;
  }

  async function compressRaw(bytes) {
    const stream = new Blob([bytes]).stream().pipeThrough(new CompressionStream('deflate-raw'));
    return new Uint8Array(await new Response(stream).arrayBuffer());
  }
  async function decompressRaw(bytes) {
    // Capped streaming decompression. A hostile archive can lie in its Central
    // Directory (declare a tiny uncompressedSize) while the deflate stream
    // actually expands to gigabytes; without a cap, DecompressionStream would
    // balloon memory and crash the tab. Stream-read and abort past the cap.
    const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
    const reader = stream.getReader();
    const chunks = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_UNCOMPRESSED) {
        try { await reader.cancel(); } catch (e) { /* ignore */ }
        throw Object.assign(new Error('Entry too large'), { code: 'zipBomb' });
      }
      chunks.push(value);
    }
    const out = new Uint8Array(total);
    let w = 0;
    for (const c of chunks) { out.set(c, w); w += c.byteLength; }
    return out;
  }

  function dirname(p) { const i = p.lastIndexOf('/'); return i < 0 ? '' : p.slice(0, i); }
  function basename(p) { const i = p.lastIndexOf('/'); return i < 0 ? p : p.slice(i + 1); }
  function joinPath(base, rel) {
    const parts = base ? base.split('/').filter(Boolean) : [];
    const segs = String(rel).split('/');
    for (const s of segs) {
      if (s === '' || s === '.') continue;
      if (s === '..') parts.pop();
      else parts.push(s);
    }
    return parts.join('/');
  }
  function isSafeZipName(name) {
    if (typeof name !== 'string' || name.length === 0) return false;
    if (name.charCodeAt(0) === 0) return false;
    if (name.indexOf('\0') >= 0) return false;
    if (name.indexOf('\\') >= 0) return false;
    if (name.charAt(0) === '/') return false;
    const parts = name.split('/');
    for (const p of parts) if (p === '..') return false;
    return true;
  }

  // Resolve an image src relative to the chapter's directory (NOT the ZIP root),
  // normalizing "../" and "./", URL-decoding, and rejecting paths that escape
  // above the ZIP root. Returns null when the path is unresolvable.
  function resolveImagePath(chapterAbsPath, src) {
    let s = String(src || '');
    const h = s.indexOf('#');
    if (h >= 0) s = s.slice(0, h);
    const q = s.indexOf('?');
    if (q >= 0) s = s.slice(0, q);
    try { s = decodeURIComponent(s); } catch (e) { /* keep raw on malformed escapes */ }
    if (!s) return null;
    const parts = chapterAbsPath ? chapterAbsPath.split('/').filter(Boolean) : [];
    parts.pop(); // drop the chapter filename → its directory
    const segs = s.split('/');
    for (const seg of segs) {
      if (seg === '' || seg === '.') continue;
      if (seg === '..') {
        if (parts.length === 0) return null; // escapes above ZIP root
        parts.pop();
      } else {
        parts.push(seg);
      }
    }
    return parts.join('/');
  }

  function escapeHtml(s) {
    return String(s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
  function escapeXml(s) {
    return String(s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }

  /* ----------------------------------------------------------------------
     4. ZIP engine (parse + rebuild with real DEFLATE)
     ---------------------------------------------------------------------- */
  function parseZip(bytes) {
    if (!(bytes instanceof Uint8Array) || bytes.length < 22) throw new Error('Not a valid EPUB archive');
    if (bytes.length > MAX_EPUB_BYTES) throw Object.assign(new Error('File too large'), { code: 'tooLarge' });
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    let eocd = -1;
    const min = Math.max(0, bytes.length - 22 - 65536);
    for (let i = bytes.length - 22; i >= min; i--) {
      if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
    }
    if (eocd < 0) throw new Error('Not a valid EPUB archive (no ZIP directory)');
    const count = dv.getUint16(eocd + 10, true);
    if (count > MAX_ZIP_ENTRIES) throw Object.assign(new Error('Too many entries'), { code: 'zipBomb' });
    const cdOffset = dv.getUint32(eocd + 16, true);
    if (cdOffset > bytes.length) throw new Error('Corrupt ZIP central directory offset');
    const entries = [];
    let p = cdOffset;
    for (let i = 0; i < count; i++) {
      // Bounds-check every central-directory record before any DataView read so
      // a malformed offset throws a clean, localizable error instead of a raw
      // RangeError (still caught upstream, but not a friendly message).
      if (p + 46 > bytes.length) throw new Error('Corrupt ZIP central directory');
      if (dv.getUint32(p, true) !== 0x02014b50) throw new Error('Corrupt ZIP central directory');
      const method = dv.getUint16(p + 10, true);
      const flags = dv.getUint16(p + 8, true);
      const crc = dv.getUint32(p + 16, true);
      const compSize = dv.getUint32(p + 20, true);
      const uncompSize = dv.getUint32(p + 24, true);
      const nameLen = dv.getUint16(p + 28, true);
      const extraLen = dv.getUint16(p + 30, true);
      const commentLen = dv.getUint16(p + 32, true);
      const localOffset = dv.getUint32(p + 42, true);
      if (p + 46 + nameLen + extraLen + commentLen > bytes.length) throw new Error('Corrupt ZIP central directory');
      const name = new TextDecoder().decode(bytes.subarray(p + 46, p + 46 + nameLen));
      entries.push({ name, method, flags, crc, compSize, uncompSize, localOffset });
      p += 46 + nameLen + extraLen + commentLen;
    }
    return { bytes, entries, count };
  }

  function readEntryRaw(zip, entry) {
    const dv = new DataView(zip.bytes.buffer, zip.bytes.byteOffset, zip.bytes.byteLength);
    const lp = entry.localOffset;
    if (lp < 0 || lp + 30 > zip.bytes.length) throw new Error('Corrupt ZIP local header: ' + entry.name);
    if (dv.getUint32(lp, true) !== 0x04034b50) throw new Error('Corrupt ZIP local header: ' + entry.name);
    const lNameLen = dv.getUint16(lp + 26, true);
    const lExtraLen = dv.getUint16(lp + 28, true);
    const dataStart = lp + 30 + lNameLen + lExtraLen;
    const dataEnd = dataStart + entry.compSize;
    if (dataEnd > zip.bytes.length) throw new Error('Corrupt ZIP data: ' + entry.name);
    return zip.bytes.subarray(dataStart, dataEnd);
  }

  async function readEntryBytes(zip, name) {
    const entry = zip.entries.find(function (e) { return e.name === name; });
    if (!entry) throw new Error('Entry not found: ' + name);
    if (entry.uncompSize > MAX_UNCOMPRESSED) throw Object.assign(new Error('Entry too large'), { code: 'zipBomb' });
    const raw = readEntryRaw(zip, entry);
    if (entry.method === 0) return raw.slice();
    if (entry.method === 8) return decompressRaw(raw);
    throw new Error('Unsupported compression method ' + entry.method);
  }
  async function readEntryText(zip, name) {
    return new TextDecoder('utf-8').decode(await readEntryBytes(zip, name));
  }

  async function writeZip(entries) {
    // entries: [{ name, data?, store?, raw?, method?, crc?, compSize?, uncompSize?, flags? }]
    const chunks = [];
    const central = [];
    let offset = 0;
    for (const e of entries) {
      const nameBytes = new TextEncoder().encode(e.name);
      let method, flags, data, crc, compSize, uncompSize;
      if (e.store) {
        method = 0; flags = 0; data = e.data; crc = crc32(e.data); compSize = data.length; uncompSize = data.length;
      } else if (e.raw) {
        // Re-emit an untouched entry byte-for-byte, but clear the ZIP data
        // descriptor flag (bit 3, 0x0008): we write real crc/sizes into the
        // local header and append no descriptor record, so leaving bit 3 set
        // would corrupt the archive for strict readers (EPUBCheck, unzip).
        method = e.method; flags = (e.flags || 0) & ~0x0008; data = e.raw; crc = e.crc; compSize = e.compSize; uncompSize = e.uncompSize;
      } else {
        method = 8; flags = 0x0800; const comp = await compressRaw(e.data); data = comp;
        crc = crc32(e.data); compSize = comp.length; uncompSize = e.data.length;
      }
      const lh = new Uint8Array(30);
      const lhdv = new DataView(lh.buffer);
      lhdv.setUint32(0, 0x04034b50, true);
      lhdv.setUint16(4, 20, true);
      lhdv.setUint16(6, flags, true);
      lhdv.setUint16(8, method, true);
      lhdv.setUint16(10, 0, true);
      lhdv.setUint16(12, 0x21, true); // DOS date 1980-01-01
      lhdv.setUint32(14, crc, true);
      lhdv.setUint32(18, compSize, true);
      lhdv.setUint32(22, uncompSize, true);
      lhdv.setUint16(26, nameBytes.length, true);
      lhdv.setUint16(28, 0, true);
      chunks.push(lh, nameBytes, data);
      const localOffset = offset;
      offset += 30 + nameBytes.length + data.length;
      central.push({ nameBytes, flags, method, crc, compSize, uncompSize, localOffset });
    }
    const cdStart = offset;
    for (const c of central) {
      const ch = new Uint8Array(46);
      const chdv = new DataView(ch.buffer);
      chdv.setUint32(0, 0x02014b50, true);
      chdv.setUint16(4, 20, true);
      chdv.setUint16(6, 20, true);
      chdv.setUint16(8, c.flags, true);
      chdv.setUint16(10, c.method, true);
      chdv.setUint16(12, 0, true);
      chdv.setUint16(14, 0x21, true);
      chdv.setUint32(16, c.crc, true);
      chdv.setUint32(20, c.compSize, true);
      chdv.setUint32(24, c.uncompSize, true);
      chdv.setUint16(28, c.nameBytes.length, true);
      chdv.setUint16(30, 0, true);
      chdv.setUint16(32, 0, true);
      chdv.setUint16(34, 0, true);
      chdv.setUint16(36, 0, true);
      chdv.setUint32(38, 0, true);
      chdv.setUint32(42, c.localOffset, true);
      chunks.push(ch, c.nameBytes);
      offset += 46 + c.nameBytes.length;
    }
    const cdSize = offset - cdStart;
    const eocd = new Uint8Array(22);
    const edv = new DataView(eocd.buffer);
    edv.setUint32(0, 0x06054b50, true);
    edv.setUint16(4, 0, true);
    edv.setUint16(6, 0, true);
    edv.setUint16(8, central.length, true);
    edv.setUint16(10, central.length, true);
    edv.setUint32(12, cdSize, true);
    edv.setUint32(16, cdStart, true);
    edv.setUint16(20, 0, true);
    chunks.push(eocd);
    const total = offset + 22;
    const out = new Uint8Array(total);
    let w = 0;
    for (const c of chunks) { out.set(c, w); w += c.length; }
    return out;
  }

  /* ----------------------------------------------------------------------
     5. XML helpers (DOMParser / XMLSerializer — DOM-only, no HTML sinks)
     ---------------------------------------------------------------------- */
  function parseXml(text) {
    const doc = new DOMParser().parseFromString(text, 'application/xml');
    if (doc.getElementsByTagName('parsererror').length) {
      const pe = doc.getElementsByTagName('parsererror')[0];
      throw new Error('XML parse error: ' + pe.textContent.slice(0, 200));
    }
    return doc;
  }
  function serializeXml(doc) {
    return new XMLSerializer().serializeToString(doc);
  }
  // XMLSerializer re-emits any pre-existing XML declaration, so strip it before
  // prepending a canonical one — otherwise a re-fix produces a double `<?xml`.
  function serializeXmlWithDecl(doc) {
    return '<?xml version="1.0" encoding="UTF-8"?>\n'
      + new XMLSerializer().serializeToString(doc).replace(/^\s*<\?xml[^>]*\?>\s*/, '');
  }
  function elsByLocal(root, local) {
    const out = [];
    const all = root.getElementsByTagName('*');
    for (let i = 0; i < all.length; i++) if (all[i].localName === local) out.push(all[i]);
    return out;
  }
  function getXmlLang(el) {
    return el.getAttribute('xml:lang') ||
      el.getAttributeNS('http://www.w3.org/XML/1998/namespace', 'lang');
  }
  const XHTML_NS = 'http://www.w3.org/1999/xhtml';
  const OPF_NS = 'http://www.idpf.org/2007/opf';

  /* ----------------------------------------------------------------------
     6. i18n (6 EU languages)
     ---------------------------------------------------------------------- */
  const I18N = {
    en: {
      'app.title': 'EPUB Accessibility Studio',
      'app.subtitle': 'EU EAA 2026 · EPUB Accessibility 1.1 (WCAG 2.1 AA)',
      'topbar.local': '100% Browser-Local · Zero Upload',
      'topbar.quotaFree': 'Free Fixes: {left} / {total} left',
      'topbar.quotaPro': 'PRO LICENSED',
      'topbar.pro': 'Unlock Pro ($39)',
      'topbar.proDeactivate': 'Deactivate',
      'tab.audit': 'EAA 2026 Auditor & Auto-Fixer',
      'tab.structure': 'Structure, Headings & Contrast Audit',
      'tab.onix': 'ONIX 3.0 & EU Statement Kit',
      'drop.title': 'Drop your .epub here or click to browse',
      'drop.sub': 'Single file (Free) · Batch up to 200 EPUBs (Pro)',
      'drop.demoFail': 'Load Non-Compliant EPUB 3 Demo',
      'drop.demoPass': 'Load Compliant EPUB 3 Demo',
      'drop.clear': 'Clear',
      'audit.headline': '12-Point EAA 2026 Audit',
      'alt.headline': 'Image Alt-Text Editor',
      'alt.desc': 'Preview and edit alt-text for every image. Changes are written into the fixed EPUB.',
      'alt.decorative': 'Decorative image (sets alt="" role="presentation")',
      'alt.altPlaceholder': 'Describe this image…',
      'alt.count': 'Alt-text: {remaining} of {total} remaining',
      'alt.markAllDecorative': 'Mark all remaining as decorative',
      'alt.markedDecorative': 'Marked {n} image(s) as decorative',
      'config.headline': 'Auto-Fix Configuration',
      'config.desc': 'Sensible EAA 2026 defaults are pre-filled.',
      'config.lang': 'Document Language',
      'config.conformance': 'Conformance Level',
      'config.hazards': 'Hazards',
      'config.hazardNone': 'none (no known hazards)',
      'config.hazardFlash': 'noFlashingHazard',
      'config.hazardMotion': 'noMotionSimulationHazard',
      'config.hazardSound': 'noSoundHazard',
      'config.summary': 'Accessibility Summary',
      'config.summaryDefault': 'This publication conforms to the selected level and provides structured navigation, a table of contents and reading order for screen-reader access.',
      'config.certified': 'Certified By (Optional)',
      'config.certifiedPlaceholder': 'Publisher name',
      'config.fixLang': 'Auto-fix missing xml:lang / lang on all XHTML spine files',
      'config.fixTitle': 'Auto-fill empty <title> elements from headings / dc:title',
      'config.fixRoles': 'Add DPUB-ARIA roles (doc-toc / doc-chapter) & fix heading order',
      'config.fixAlt': 'Apply edited image alt-texts & decorative roles',
      'config.fixBtn': 'Auto-Fix & Download EPUB 3',
      'struct.headings': 'Heading Tree Outline',
      'struct.headingsDesc': 'Skipped levels (h1 → h3) are highlighted in amber.',
      'struct.tables': 'Tables & Links Audit',
      'struct.css': 'CSS Zoom / Transformability Check',
      'struct.export': 'Export Audit Report',
      'struct.exportJson': 'Download JSON',
      'struct.exportTxt': 'Download TXT',
      'onix.headline': 'ONIX 3.0 Code 196 XML Generator',
      'onix.desc': 'Maps audited accessibility features to official EDItEUR ONIX Code List 196.',
      'onix.output': 'ONIX XML',
      'onix.copy': 'Copy ONIX XML',
      'onix.download': 'Download onix-196-snippet.xml',
      'stmt.headline': 'EU EAA Public Accessibility Statement Generator',
      'stmt.desc': 'Directive (EU) 2019/882 (EAA) + German BFSG. Inputs are stripped of CR/LF and HTML-escaped.',
      'stmt.publisher': 'Publisher Name',
      'stmt.website': 'Website URL',
      'stmt.email': 'Support Email',
      'stmt.title': 'Book / Catalog Title',
      'stmt.output': 'accessibility.html',
      'stmt.copy': 'Copy',
      'stmt.download': 'Download accessibility.html',
      'footer.pricing': 'Pricing',
      'footer.terms': 'Terms',
      'footer.privacy': 'Privacy',
      'footer.refund': 'Refund',
      'limit.title': 'Free fix limit reached',
      'limit.body': 'You have used your 1 free fix. Unlock unlimited fixes + batch ZIP (up to 200 EPUBs) + ONIX 3.0 export with a one-time Pro license.',
      'limit.close': 'Later',
      'limit.unlock': 'Unlock Pro ($39)',
      'pro.title': 'Activate Pro License',
      'pro.body': 'Paste your license key (EAA-PRO-XXXX-0001-XXXX) or buy a one-time lifetime Pro license.',
      'pro.licenseLabel': 'License key',
      'pro.close': 'Cancel',
      'pro.buy': 'Buy ($39)',
      'pro.activate': 'Activate',
      'result.beforeLabel': 'Before',
      'result.afterLabel': 'After',
      'msg.invalidEpub': 'This file is invalid or corrupt — not a readable EPUB 3 archive.',
      'msg.noFile': 'Please load an EPUB first.',
      'msg.fixed': 'Fixed EPUB downloaded.',
      'msg.proActivated': 'Pro license activated.',
      'msg.proDeactivated': 'Pro license deactivated.',
      'msg.invalidKey': 'Invalid or tampered license key.',
      'msg.copied': 'Copied to clipboard.',
      'msg.batchDone': 'Batch complete.',
      'msg.batchProgress': 'Processing {done}/{total}',
      'msg.fixing': 'Fixing…',
      'msg.tooLarge': 'File is too large to process.',
      'msg.zipBomb': 'Archive rejected: too many files or oversized content.',
      'struct.no-header': 'table without header cells (<th>)',
      'struct.no-caption': 'table without <caption>',
      'struct.empty-href': 'link with empty href',
      'struct.javascript': 'link with javascript: URL',
      'struct.no-text': 'link without accessible text',
      'struct.fixed-font': 'fixed px/pt font-size blocks reflow',
      'struct.overflow-hidden': 'overflow:hidden may clip zoomed content',
      'msg.noImages': 'No images found in this EPUB.',
      'msg.noHeadings': 'No headings found.',
      'msg.noIssues': 'No issues found.',
      'msg.loadError': 'Could not read this file.',
      'check.1.title': 'EPUB Container (mimetype #0 uncompressed)',
      'check.2.title': 'META-INF/container.xml & Path Safety',
      'check.3.title': 'OPF Version & Core Metadata',
      'check.4.title': 'Document Language (xml:lang & lang)',
      'check.5.title': 'Page <title> Elements',
      'check.6.title': 'schema:accessMode',
      'check.7.title': 'schema:accessModeSufficient',
      'check.8.title': 'schema:accessibilityFeature',
      'check.9.title': 'schema:accessibilityHazard',
      'check.10.title': 'schema:accessibilitySummary',
      'check.11.title': 'dcterms:conformsTo (WCAG 2.1 AA)',
      'check.12.title': 'Image alt Coverage & Heading Order'
    },
    de: {
      'app.title': 'EPUB Accessibility Studio',
      'app.subtitle': 'EU EAA 2026 · EPUB Accessibility 1.1 (WCAG 2.1 AA)',
      'topbar.local': '100 % browser-lokal · Kein Upload',
      'topbar.quotaFree': 'Kostenlose Fixes: {left} / {total} übrig',
      'topbar.quotaPro': 'PRO LIZENZ',
      'topbar.pro': 'Pro freischalten (39 $)',
      'topbar.proDeactivate': 'Deaktivieren',
      'tab.audit': 'EAA-2026-Auditor & Auto-Fixer',
      'tab.structure': 'Struktur-, Überschriften- & Kontrast-Audit',
      'tab.onix': 'ONIX 3.0 & EU-Erklärungs-Kit',
      'drop.title': '.epub hier ablegen oder zum Durchsuchen klicken',
      'drop.sub': 'Einzeldatei (kostenlos) · Stapel bis 200 EPUBs (Pro)',
      'drop.demoFail': 'Nicht konforme EPUB-3-Demo laden',
      'drop.demoPass': 'Konforme EPUB-3-Demo laden',
      'drop.clear': 'Leeren',
      'audit.headline': '12-Punkte-EAA-2026-Audit',
      'alt.headline': 'Alt-Text-Editor für Bilder',
      'alt.desc': 'Alt-Text jedes Bildes prüfen und bearbeiten. Änderungen fließen in das korrigierte EPUB ein.',
      'alt.decorative': 'Dekoratives Bild (setzt alt="" role="presentation")',
      'alt.altPlaceholder': 'Dieses Bild beschreiben…',
      'alt.count': 'Alt-Text: {remaining} von {total} verbleibend',
      'alt.markAllDecorative': 'Alle verbleibenden als dekorativ markieren',
      'alt.markedDecorative': '{n} Bild(er) als dekorativ markiert',
      'config.headline': 'Auto-Fix-Konfiguration',
      'config.desc': 'Sinnvolle EAA-2026-Standardwerte sind vorbefüllt.',
      'config.lang': 'Dokumentsprache',
      'config.conformance': 'Konformitätsstufe',
      'config.hazards': 'Gefährdungen',
      'config.hazardNone': 'keine (keine bekannten Gefährdungen)',
      'config.hazardFlash': 'noFlashingHazard',
      'config.hazardMotion': 'noMotionSimulationHazard',
      'config.hazardSound': 'noSoundHazard',
      'config.summary': 'Barrierefreiheits-Zusammenfassung',
      'config.summaryDefault': 'Diese Publikation entspricht der gewählten Stufe und bietet strukturierte Navigation, ein Inhaltsverzeichnis und Lesereihenfolge für Screenreader.',
      'config.certified': 'Zertifiziert von (optional)',
      'config.certifiedPlaceholder': 'Name des Verlags',
      'config.fixLang': 'Fehlendes xml:lang / lang in allen XHTML-Spine-Dateien automatisch ergänzen',
      'config.fixTitle': 'Leere <title>-Elemente aus Überschriften / dc:title automatisch füllen',
      'config.fixRoles': 'DPUB-ARIA-Rollen (doc-toc / doc-chapter) ergänzen & Überschriftenreihenfolge korrigieren',
      'config.fixAlt': 'Bearbeitete Alt-Texte & dekorative Rollen anwenden',
      'config.fixBtn': 'Auto-Fix & EPUB 3 herunterladen',
      'struct.headings': 'Überschriftenbaum-Übersicht',
      'struct.headingsDesc': 'Übersprungene Ebenen (h1 → h3) werden bernsteinfarben hervorgehoben.',
      'struct.tables': 'Tabellen- & Link-Audit',
      'struct.css': 'CSS-Zoom- / Transformierbarkeits-Check',
      'struct.export': 'Audit-Bericht exportieren',
      'struct.exportJson': 'JSON herunterladen',
      'struct.exportTxt': 'TXT herunterladen',
      'onix.headline': 'ONIX-3.0-Code-196-XML-Generator',
      'onix.desc': 'Ordnet geprüfte Barrierefreiheitsmerkmale der offiziellen EDItEUR-ONIX-Codeliste 196 zu.',
      'onix.output': 'ONIX-XML',
      'onix.copy': 'ONIX-XML kopieren',
      'onix.download': 'onix-196-snippet.xml herunterladen',
      'stmt.headline': 'EU-EAA-Generator für öffentliche Barrierefreiheits-Erklärungen',
      'stmt.desc': 'Richtlinie (EU) 2019/882 (EAA) + deutsches BFSG. Eingaben werden von CR/LF bereinigt und HTML-maskiert.',
      'stmt.publisher': 'Verlagsname',
      'stmt.website': 'Website-URL',
      'stmt.email': 'Support-E-Mail',
      'stmt.title': 'Buch- / Katalogtitel',
      'stmt.output': 'accessibility.html',
      'stmt.copy': 'Kopieren',
      'stmt.download': 'accessibility.html herunterladen',
      'footer.pricing': 'Preise',
      'footer.terms': 'AGB',
      'footer.privacy': 'Datenschutz',
      'footer.refund': 'Erstattung',
      'limit.title': 'Kostenloses Limit erreicht',
      'limit.body': 'Sie haben Ihren 1 kostenlosen Fix genutzt. Schalten Sie unbegrenzte Fixes + Stapel-ZIP (bis 200 EPUBs) + ONIX-3.0-Export mit einer einmaligen Pro-Lizenz frei.',
      'limit.close': 'Später',
      'limit.unlock': 'Pro freischalten (39 $)',
      'pro.title': 'Pro-Lizenz aktivieren',
      'pro.body': 'Lizenzschlüssel einfügen (EAA-PRO-XXXX-0001-XXXX) oder eine einmalige lebenslange Pro-Lizenz kaufen.',
      'pro.licenseLabel': 'Lizenzschlüssel',
      'pro.close': 'Abbrechen',
      'pro.buy': 'Kaufen (39 $)',
      'pro.activate': 'Aktivieren',
      'result.beforeLabel': 'Vorher',
      'result.afterLabel': 'Nachher',
      'msg.invalidEpub': 'Diese Datei ist ungültig oder beschädigt — kein lesbares EPUB-3-Archiv.',
      'msg.noFile': 'Bitte zuerst ein EPUB laden.',
      'msg.fixed': 'Korrigiertes EPUB heruntergeladen.',
      'msg.proActivated': 'Pro-Lizenz aktiviert.',
      'msg.proDeactivated': 'Pro-Lizenz deaktiviert.',
      'msg.invalidKey': 'Ungültiger oder manipulierter Lizenzschlüssel.',
      'msg.copied': 'In die Zwischenablage kopiert.',
      'msg.batchDone': 'Stapel abgeschlossen.',
      'msg.batchProgress': 'Verarbeite {done}/{total}',
      'msg.fixing': 'Wird korrigiert…',
      'msg.tooLarge': 'Datei ist zu groß zum Verarbeiten.',
      'msg.zipBomb': 'Archiv abgelehnt: zu viele Dateien oder übermäßig große Inhalte.',
      'struct.no-header': 'Tabelle ohne Kopfzellen (<th>)',
      'struct.no-caption': 'Tabelle ohne <caption>',
      'struct.empty-href': 'Link mit leerem href',
      'struct.javascript': 'Link mit javascript:-URL',
      'struct.no-text': 'Link ohne zugänglichen Text',
      'struct.fixed-font': 'feste px/pt-Schriftgröße blockiert Umbruch',
      'struct.overflow-hidden': 'overflow:hidden kann vergrößerte Inhalte abschneiden',
      'msg.noImages': 'Keine Bilder in diesem EPUB gefunden.',
      'msg.noHeadings': 'Keine Überschriften gefunden.',
      'msg.noIssues': 'Keine Probleme gefunden.',
      'msg.loadError': 'Datei konnte nicht gelesen werden.',
      'check.1.title': 'EPUB-Container (mimetype #0 unkomprimiert)',
      'check.2.title': 'META-INF/container.xml & Pfadsicherheit',
      'check.3.title': 'OPF-Version & Kern-Metadaten',
      'check.4.title': 'Dokumentsprache (xml:lang & lang)',
      'check.5.title': 'Seiten-<title>-Elemente',
      'check.6.title': 'schema:accessMode',
      'check.7.title': 'schema:accessModeSufficient',
      'check.8.title': 'schema:accessibilityFeature',
      'check.9.title': 'schema:accessibilityHazard',
      'check.10.title': 'schema:accessibilitySummary',
      'check.11.title': 'dcterms:conformsTo (WCAG 2.1 AA)',
      'check.12.title': 'Bild-alt-Abdeckung & Überschriftenreihenfolge'
    },
    fr: {
      'app.title': 'EPUB Accessibility Studio',
      'app.subtitle': 'UE EAA 2026 · EPUB Accessibility 1.1 (WCAG 2.1 AA)',
      'topbar.local': '100 % local au navigateur · Zéro envoi',
      'topbar.quotaFree': 'Corrections gratuites : {left} / {total} restantes',
      'topbar.quotaPro': 'LICENCE PRO',
      'topbar.pro': 'Débloquer Pro (39 $)',
      'topbar.proDeactivate': 'Désactiver',
      'tab.audit': 'Auditeur EAA 2026 & correcteur automatique',
      'tab.structure': 'Audit structure, titres & contraste',
      'tab.onix': 'Kit ONIX 3.0 & déclaration UE',
      'drop.title': 'Déposez votre .epub ici ou cliquez pour parcourir',
      'drop.sub': 'Fichier unique (gratuit) · Lot jusqu’à 200 EPUBs (Pro)',
      'drop.demoFail': 'Charger la démo EPUB 3 non conforme',
      'drop.demoPass': 'Charger la démo EPUB 3 conforme',
      'drop.clear': 'Effacer',
      'audit.headline': 'Audit EAA 2026 en 12 points',
      'alt.headline': 'Éditeur de texte alternatif d’image',
      'alt.desc': 'Prévisualisez et modifiez le texte alternatif de chaque image. Les modifications sont écrites dans l’EPUB corrigé.',
      'alt.decorative': 'Image décorative (définit alt="" role="presentation")',
      'alt.altPlaceholder': 'Décrivez cette image…',
      'alt.count': 'Texte alternatif : {remaining} sur {total} restant',
      'alt.markAllDecorative': 'Marquer tout le reste comme décoratif',
      'alt.markedDecorative': '{n} image(s) marquée(s) comme décoratives',
      'config.headline': 'Configuration du correcteur automatique',
      'config.desc': 'Les valeurs par défaut EAA 2026 sont préremplies.',
      'config.lang': 'Langue du document',
      'config.conformance': 'Niveau de conformité',
      'config.hazards': 'Dangers',
      'config.hazardNone': 'aucun (aucun danger connu)',
      'config.hazardFlash': 'noFlashingHazard',
      'config.hazardMotion': 'noMotionSimulationHazard',
      'config.hazardSound': 'noSoundHazard',
      'config.summary': 'Résumé d’accessibilité',
      'config.summaryDefault': 'Cette publication est conforme au niveau choisi et fournit une navigation structurée, une table des matières et un ordre de lecture pour les lecteurs d’écran.',
      'config.certified': 'Certifié par (facultatif)',
      'config.certifiedPlaceholder': 'Nom de l’éditeur',
      'config.fixLang': 'Corriger xml:lang / lang manquant sur tous les fichiers XHTML du spine',
      'config.fixTitle': 'Remplir les éléments <title> vides à partir des titres / dc:title',
      'config.fixRoles': 'Ajouter les rôles DPUB-ARIA (doc-toc / doc-chapter) et corriger l’ordre des titres',
      'config.fixAlt': 'Appliquer les textes alternatifs modifiés et les rôles décoratifs',
      'config.fixBtn': 'Corriger & télécharger l’EPUB 3',
      'struct.headings': 'Arborescence des titres',
      'struct.headingsDesc': 'Les niveaux sautés (h1 → h3) sont surlignés en ambre.',
      'struct.tables': 'Audit des tableaux & liens',
      'struct.css': 'Vérification du zoom / de la transformabilité CSS',
      'struct.export': 'Exporter le rapport d’audit',
      'struct.exportJson': 'Télécharger JSON',
      'struct.exportTxt': 'Télécharger TXT',
      'onix.headline': 'Générateur XML ONIX 3.0 Code 196',
      'onix.desc': 'Mappe les fonctions d’accessibilité auditées vers la liste officielle EDItEUR ONIX Code 196.',
      'onix.output': 'XML ONIX',
      'onix.copy': 'Copier le XML ONIX',
      'onix.download': 'Télécharger onix-196-snippet.xml',
      'stmt.headline': 'Générateur de déclaration publique d’accessibilité UE EAA',
      'stmt.desc': 'Directive (UE) 2019/882 (EAA) + BFSG allemand. Les entrées sont débarrassées des CR/LF et échappées en HTML.',
      'stmt.publisher': 'Nom de l’éditeur',
      'stmt.website': 'URL du site web',
      'stmt.email': 'E-mail d’assistance',
      'stmt.title': 'Titre du livre / catalogue',
      'stmt.output': 'accessibility.html',
      'stmt.copy': 'Copier',
      'stmt.download': 'Télécharger accessibility.html',
      'footer.pricing': 'Tarifs',
      'footer.terms': 'Conditions',
      'footer.privacy': 'Confidentialité',
      'footer.refund': 'Remboursement',
      'limit.title': 'Limite de correction gratuite atteinte',
      'limit.body': 'Vous avez utilisé votre 1 correction gratuite. Débloquez les corrections illimitées + le lot ZIP (jusqu’à 200 EPUBs) + l’export ONIX 3.0 avec une licence Pro à vie.',
      'limit.close': 'Plus tard',
      'limit.unlock': 'Débloquer Pro (39 $)',
      'pro.title': 'Activer la licence Pro',
      'pro.body': 'Collez votre clé de licence (EAA-PRO-XXXX-0001-XXXX) ou achetez une licence Pro à vie.',
      'pro.licenseLabel': 'Clé de licence',
      'pro.close': 'Annuler',
      'pro.buy': 'Acheter (39 $)',
      'pro.activate': 'Activer',
      'result.beforeLabel': 'Avant',
      'result.afterLabel': 'Après',
      'msg.invalidEpub': 'Ce fichier est invalide ou corrompu — ce n’est pas une archive EPUB 3 lisible.',
      'msg.noFile': 'Veuillez d’abord charger un EPUB.',
      'msg.fixed': 'EPUB corrigé téléchargé.',
      'msg.proActivated': 'Licence Pro activée.',
      'msg.proDeactivated': 'Licence Pro désactivée.',
      'msg.invalidKey': 'Clé de licence invalide ou altérée.',
      'msg.copied': 'Copié dans le presse-papiers.',
      'msg.batchDone': 'Lot terminé.',
      'msg.batchProgress': 'Traitement {done}/{total}',
      'msg.fixing': 'Correction…',
      'msg.tooLarge': 'Fichier trop volumineux à traiter.',
      'msg.zipBomb': 'Archive rejetée : trop de fichiers ou contenu surdimensionné.',
      'struct.no-header': 'tableau sans cellules d’en-tête (<th>)',
      'struct.no-caption': 'tableau sans <caption>',
      'struct.empty-href': 'lien avec href vide',
      'struct.javascript': 'lien avec URL javascript:',
      'struct.no-text': 'lien sans texte accessible',
      'struct.fixed-font': 'taille de police fixe px/pt bloque la redistribution',
      'struct.overflow-hidden': 'overflow:hidden peut rogner le contenu agrandi',
      'msg.noImages': 'Aucune image trouvée dans cet EPUB.',
      'msg.noHeadings': 'Aucun titre trouvé.',
      'msg.noIssues': 'Aucun problème trouvé.',
      'msg.loadError': 'Impossible de lire ce fichier.',
      'check.1.title': 'Conteneur EPUB (mimetype #0 non compressé)',
      'check.2.title': 'META-INF/container.xml & sécurité des chemins',
      'check.3.title': 'Version OPF & métadonnées de base',
      'check.4.title': 'Langue du document (xml:lang & lang)',
      'check.5.title': 'Éléments <title> de page',
      'check.6.title': 'schema:accessMode',
      'check.7.title': 'schema:accessModeSufficient',
      'check.8.title': 'schema:accessibilityFeature',
      'check.9.title': 'schema:accessibilityHazard',
      'check.10.title': 'schema:accessibilitySummary',
      'check.11.title': 'dcterms:conformsTo (WCAG 2.1 AA)',
      'check.12.title': 'Couverture alt des images & ordre des titres'
    },
    es: {
      'app.title': 'EPUB Accessibility Studio',
      'app.subtitle': 'UE EAA 2026 · EPUB Accessibility 1.1 (WCAG 2.1 AA)',
      'topbar.local': '100 % local en el navegador · Cero subidas',
      'topbar.quotaFree': 'Arreglos gratis: {left} / {total} restantes',
      'topbar.quotaPro': 'LICENCIA PRO',
      'topbar.pro': 'Desbloquear Pro (39 $)',
      'topbar.proDeactivate': 'Desactivar',
      'tab.audit': 'Auditor EAA 2026 y auto-corrector',
      'tab.structure': 'Auditoría de estructura, encabezados y contraste',
      'tab.onix': 'Kit ONIX 3.0 y declaración UE',
      'drop.title': 'Suelta tu .epub aquí o haz clic para explorar',
      'drop.sub': 'Archivo único (gratis) · Lote de hasta 200 EPUBs (Pro)',
      'drop.demoFail': 'Cargar demo EPUB 3 no conforme',
      'drop.demoPass': 'Cargar demo EPUB 3 conforme',
      'drop.clear': 'Limpiar',
      'audit.headline': 'Auditoría EAA 2026 de 12 puntos',
      'alt.headline': 'Editor de texto alternativo de imágenes',
      'alt.desc': 'Previsualiza y edita el texto alternativo de cada imagen. Los cambios se escriben en el EPUB corregido.',
      'alt.decorative': 'Imagen decorativa (define alt="" role="presentation")',
      'alt.altPlaceholder': 'Describe esta imagen…',
      'alt.count': 'Texto alternativo: {remaining} de {total} restantes',
      'alt.markAllDecorative': 'Marcar el resto como decorativas',
      'alt.markedDecorative': '{n} imagen(es) marcadas como decorativas',
      'config.headline': 'Configuración del auto-corrector',
      'config.desc': 'Los valores predeterminados EAA 2026 ya están rellenados.',
      'config.lang': 'Idioma del documento',
      'config.conformance': 'Nivel de conformidad',
      'config.hazards': 'Peligros',
      'config.hazardNone': 'ninguno (sin peligros conocidos)',
      'config.hazardFlash': 'noFlashingHazard',
      'config.hazardMotion': 'noMotionSimulationHazard',
      'config.hazardSound': 'noSoundHazard',
      'config.summary': 'Resumen de accesibilidad',
      'config.summaryDefault': 'Esta publicación cumple el nivel elegido y ofrece navegación estructurada, índice y orden de lectura para lectores de pantalla.',
      'config.certified': 'Certificado por (opcional)',
      'config.certifiedPlaceholder': 'Nombre del editor',
      'config.fixLang': 'Corregir xml:lang / lang faltante en todos los archivos XHTML del spine',
      'config.fixTitle': 'Rellenar elementos <title> vacíos desde encabezados / dc:title',
      'config.fixRoles': 'Añadir roles DPUB-ARIA (doc-toc / doc-chapter) y corregir el orden de encabezados',
      'config.fixAlt': 'Aplicar textos alternativos editados y roles decorativos',
      'config.fixBtn': 'Auto-corregir y descargar EPUB 3',
      'struct.headings': 'Esquema del árbol de encabezados',
      'struct.headingsDesc': 'Los niveles saltados (h1 → h3) se resaltan en ámbar.',
      'struct.tables': 'Auditoría de tablas y enlaces',
      'struct.css': 'Comprobación de zoom / transformabilidad CSS',
      'struct.export': 'Exportar informe de auditoría',
      'struct.exportJson': 'Descargar JSON',
      'struct.exportTxt': 'Descargar TXT',
      'onix.headline': 'Generador XML ONIX 3.0 Código 196',
      'onix.desc': 'Asigna las funciones de accesibilidad auditadas a la lista oficial EDItEUR ONIX Código 196.',
      'onix.output': 'XML ONIX',
      'onix.copy': 'Copiar XML ONIX',
      'onix.download': 'Descargar onix-196-snippet.xml',
      'stmt.headline': 'Generador de declaración pública de accesibilidad UE EAA',
      'stmt.desc': 'Directiva (UE) 2019/882 (EAA) + BFSG alemán. Las entradas se limpian de CR/LF y se escapan en HTML.',
      'stmt.publisher': 'Nombre del editor',
      'stmt.website': 'URL del sitio web',
      'stmt.email': 'Correo de soporte',
      'stmt.title': 'Título del libro / catálogo',
      'stmt.output': 'accessibility.html',
      'stmt.copy': 'Copiar',
      'stmt.download': 'Descargar accessibility.html',
      'footer.pricing': 'Precios',
      'footer.terms': 'Términos',
      'footer.privacy': 'Privacidad',
      'footer.refund': 'Reembolso',
      'limit.title': 'Límite de arreglo gratuito alcanzado',
      'limit.body': 'Has usado tu 1 arreglo gratuito. Desbloquea arreglos ilimitados + lote ZIP (hasta 200 EPUBs) + exportación ONIX 3.0 con una licencia Pro de por vida.',
      'limit.close': 'Más tarde',
      'limit.unlock': 'Desbloquear Pro (39 $)',
      'pro.title': 'Activar licencia Pro',
      'pro.body': 'Pega tu clave de licencia (EAA-PRO-XXXX-0001-XXXX) o compra una licencia Pro de por vida.',
      'pro.licenseLabel': 'Clave de licencia',
      'pro.close': 'Cancelar',
      'pro.buy': 'Comprar (39 $)',
      'pro.activate': 'Activar',
      'result.beforeLabel': 'Antes',
      'result.afterLabel': 'Después',
      'msg.invalidEpub': 'Este archivo no es válido o está dañado — no es un archivo EPUB 3 legible.',
      'msg.noFile': 'Carga primero un EPUB.',
      'msg.fixed': 'EPUB corregido descargado.',
      'msg.proActivated': 'Licencia Pro activada.',
      'msg.proDeactivated': 'Licencia Pro desactivada.',
      'msg.invalidKey': 'Clave de licencia no válida o alterada.',
      'msg.copied': 'Copiado al portapapeles.',
      'msg.batchDone': 'Lote completado.',
      'msg.batchProgress': 'Procesando {done}/{total}',
      'msg.fixing': 'Corrigiendo…',
      'msg.tooLarge': 'El archivo es demasiado grande para procesar.',
      'msg.zipBomb': 'Archivo rechazado: demasiados archivos o contenido de gran tamaño.',
      'struct.no-header': 'tabla sin celdas de encabezado (<th>)',
      'struct.no-caption': 'tabla sin <caption>',
      'struct.empty-href': 'enlace con href vacío',
      'struct.javascript': 'enlace con URL javascript:',
      'struct.no-text': 'enlace sin texto accesible',
      'struct.fixed-font': 'tamaño de fuente fijo px/pt bloquea el reflujo',
      'struct.overflow-hidden': 'overflow:hidden puede recortar contenido ampliado',
      'msg.noImages': 'No se encontraron imágenes en este EPUB.',
      'msg.noHeadings': 'No se encontraron encabezados.',
      'msg.noIssues': 'No se encontraron problemas.',
      'msg.loadError': 'No se pudo leer este archivo.',
      'check.1.title': 'Contenedor EPUB (mimetype #0 sin comprimir)',
      'check.2.title': 'META-INF/container.xml y seguridad de rutas',
      'check.3.title': 'Versión OPF y metadatos principales',
      'check.4.title': 'Idioma del documento (xml:lang y lang)',
      'check.5.title': 'Elementos <title> de página',
      'check.6.title': 'schema:accessMode',
      'check.7.title': 'schema:accessModeSufficient',
      'check.8.title': 'schema:accessibilityFeature',
      'check.9.title': 'schema:accessibilityHazard',
      'check.10.title': 'schema:accessibilitySummary',
      'check.11.title': 'dcterms:conformsTo (WCAG 2.1 AA)',
      'check.12.title': 'Cobertura alt de imágenes y orden de encabezados'
    },
    it: {
      'app.title': 'EPUB Accessibility Studio',
      'app.subtitle': 'UE EAA 2026 · EPUB Accessibility 1.1 (WCAG 2.1 AA)',
      'topbar.local': '100 % locale nel browser · Zero upload',
      'topbar.quotaFree': 'Correzioni gratuite: {left} / {total} rimaste',
      'topbar.quotaPro': 'LICENZA PRO',
      'topbar.pro': 'Sblocca Pro (39 $)',
      'topbar.proDeactivate': 'Disattiva',
      'tab.audit': 'Auditor EAA 2026 e correttore automatico',
      'tab.structure': 'Audit struttura, intestazioni e contrasto',
      'tab.onix': 'Kit ONIX 3.0 e dichiarazione UE',
      'drop.title': 'Trascina qui il tuo .epub o clicca per sfogliare',
      'drop.sub': 'File singolo (gratis) · Lotto fino a 200 EPUB (Pro)',
      'drop.demoFail': 'Carica demo EPUB 3 non conforme',
      'drop.demoPass': 'Carica demo EPUB 3 conforme',
      'drop.clear': 'Svuota',
      'audit.headline': 'Audit EAA 2026 in 12 punti',
      'alt.headline': 'Editor testo alternativo immagini',
      'alt.desc': 'Anteprima e modifica del testo alternativo di ogni immagine. Le modifiche vengono scritte nell’EPUB corretto.',
      'alt.decorative': 'Immagine decorativa (imposta alt="" role="presentation")',
      'alt.altPlaceholder': 'Descrivi questa immagine…',
      'alt.count': 'Testo alternativo: {remaining} di {total} rimanenti',
      'alt.markAllDecorative': 'Segna tutte le restanti come decorative',
      'alt.markedDecorative': '{n} immagine/i segnate come decorative',
      'config.headline': 'Configurazione correttore automatico',
      'config.desc': 'I valori predefiniti EAA 2026 sono già compilati.',
      'config.lang': 'Lingua del documento',
      'config.conformance': 'Livello di conformità',
      'config.hazards': 'Pericoli',
      'config.hazardNone': 'nessuno (nessun pericolo noto)',
      'config.hazardFlash': 'noFlashingHazard',
      'config.hazardMotion': 'noMotionSimulationHazard',
      'config.hazardSound': 'noSoundHazard',
      'config.summary': 'Sommario di accessibilità',
      'config.summaryDefault': 'Questa pubblicazione è conforme al livello scelto e offre navigazione strutturata, indice e ordine di lettura per gli screen reader.',
      'config.certified': 'Certificato da (facoltativo)',
      'config.certifiedPlaceholder': 'Nome dell’editore',
      'config.fixLang': 'Correggi xml:lang / lang mancante su tutti i file XHTML dello spine',
      'config.fixTitle': 'Riempi gli elementi <title> vuoti da intestazioni / dc:title',
      'config.fixRoles': 'Aggiungi ruoli DPUB-ARIA (doc-toc / doc-chapter) e correggi l’ordine delle intestazioni',
      'config.fixAlt': 'Applica testi alternativi modificati e ruoli decorativi',
      'config.fixBtn': 'Correggi e scarica EPUB 3',
      'struct.headings': 'Struttura ad albero delle intestazioni',
      'struct.headingsDesc': 'I livelli saltati (h1 → h3) sono evidenziati in ambra.',
      'struct.tables': 'Audit tabelle e collegamenti',
      'struct.css': 'Verifica zoom / trasformabilità CSS',
      'struct.export': 'Esporta rapporto di audit',
      'struct.exportJson': 'Scarica JSON',
      'struct.exportTxt': 'Scarica TXT',
      'onix.headline': 'Generatore XML ONIX 3.0 Codice 196',
      'onix.desc': 'Mappa le funzioni di accessibilità verificate sulla lista ufficiale EDItEUR ONIX Codice 196.',
      'onix.output': 'XML ONIX',
      'onix.copy': 'Copia XML ONIX',
      'onix.download': 'Scarica onix-196-snippet.xml',
      'stmt.headline': 'Generatore di dichiarazione pubblica di accessibilità UE EAA',
      'stmt.desc': 'Direttiva (UE) 2019/882 (EAA) + BFSG tedesca. Gli input vengono ripuliti da CR/LF ed escape in HTML.',
      'stmt.publisher': 'Nome dell’editore',
      'stmt.website': 'URL del sito web',
      'stmt.email': 'Email di supporto',
      'stmt.title': 'Titolo libro / catalogo',
      'stmt.output': 'accessibility.html',
      'stmt.copy': 'Copia',
      'stmt.download': 'Scarica accessibility.html',
      'footer.pricing': 'Prezzi',
      'footer.terms': 'Termini',
      'footer.privacy': 'Privacy',
      'footer.refund': 'Rimborso',
      'limit.title': 'Limite di correzioni gratuite raggiunto',
      'limit.body': 'Hai usato la tua 1 correzione gratuita. Sblocca correzioni illimitate + lotto ZIP (fino a 200 EPUB) + esportazione ONIX 3.0 con una licenza Pro a vita.',
      'limit.close': 'Più tardi',
      'limit.unlock': 'Sblocca Pro (39 $)',
      'pro.title': 'Attiva licenza Pro',
      'pro.body': 'Incolla la tua chiave di licenza (EAA-PRO-XXXX-0001-XXXX) o acquista una licenza Pro a vita.',
      'pro.licenseLabel': 'Chiave di licenza',
      'pro.close': 'Annulla',
      'pro.buy': 'Acquista (39 $)',
      'pro.activate': 'Attiva',
      'result.beforeLabel': 'Prima',
      'result.afterLabel': 'Dopo',
      'msg.invalidEpub': 'Questo file non è valido o è danneggiato — non è un archivio EPUB 3 leggibile.',
      'msg.noFile': 'Carica prima un EPUB.',
      'msg.fixed': 'EPUB corretto scaricato.',
      'msg.proActivated': 'Licenza Pro attivata.',
      'msg.proDeactivated': 'Licenza Pro disattivata.',
      'msg.invalidKey': 'Chiave di licenza non valida o manomessa.',
      'msg.copied': 'Copiato negli appunti.',
      'msg.batchDone': 'Lotto completato.',
      'msg.batchProgress': 'Elaborazione {done}/{total}',
      'msg.fixing': 'Correzione…',
      'msg.tooLarge': 'File troppo grande da elaborare.',
      'msg.zipBomb': 'Archivio rifiutato: troppi file o contenuto sovradimensionato.',
      'struct.no-header': 'tabella senza celle di intestazione (<th>)',
      'struct.no-caption': 'tabella senza <caption>',
      'struct.empty-href': 'link con href vuoto',
      'struct.javascript': 'link con URL javascript:',
      'struct.no-text': 'link senza testo accessibile',
      'struct.fixed-font': 'dimensione font fissa px/pt blocca il reflow',
      'struct.overflow-hidden': 'overflow:hidden può tagliare il contenuto ingrandito',
      'msg.noImages': 'Nessuna immagine trovata in questo EPUB.',
      'msg.noHeadings': 'Nessuna intestazione trovata.',
      'msg.noIssues': 'Nessun problema trovato.',
      'msg.loadError': 'Impossibile leggere questo file.',
      'check.1.title': 'Contenitore EPUB (mimetype #0 non compresso)',
      'check.2.title': 'META-INF/container.xml e sicurezza dei percorsi',
      'check.3.title': 'Versione OPF e metadati principali',
      'check.4.title': 'Lingua del documento (xml:lang e lang)',
      'check.5.title': 'Elementi <title> della pagina',
      'check.6.title': 'schema:accessMode',
      'check.7.title': 'schema:accessModeSufficient',
      'check.8.title': 'schema:accessibilityFeature',
      'check.9.title': 'schema:accessibilityHazard',
      'check.10.title': 'schema:accessibilitySummary',
      'check.11.title': 'dcterms:conformsTo (WCAG 2.1 AA)',
      'check.12.title': 'Copertura alt immagini e ordine intestazioni'
    },
    pl: {
      'app.title': 'EPUB Accessibility Studio',
      'app.subtitle': 'UE EAA 2026 · EPUB Accessibility 1.1 (WCAG 2.1 AA)',
      'topbar.local': '100 % lokalnie w przeglądarce · Zero wysyłania',
      'topbar.quotaFree': 'Darmowe poprawki: {left} / {total} pozostało',
      'topbar.quotaPro': 'LICENCJA PRO',
      'topbar.pro': 'Odblokuj Pro (39 $)',
      'topbar.proDeactivate': 'Dezaktywuj',
      'tab.audit': 'Audytor EAA 2026 i auto-poprawki',
      'tab.structure': 'Audyt struktury, nagłówków i kontrastu',
      'tab.onix': 'Zestaw ONIX 3.0 i deklaracja UE',
      'drop.title': 'Upuść tutaj plik .epub lub kliknij, aby przeglądać',
      'drop.sub': 'Pojedynczy plik (za darmo) · Partia do 200 EPUB (Pro)',
      'drop.demoFail': 'Wczytaj demo EPUB 3 niezgodne',
      'drop.demoPass': 'Wczytaj demo EPUB 3 zgodne',
      'drop.clear': 'Wyczyść',
      'audit.headline': 'Audyt EAA 2026 w 12 punktach',
      'alt.headline': 'Edytor tekstu alternatywnego obrazów',
      'alt.desc': 'Podgląd i edycja tekstu alternatywnego każdego obrazu. Zmiany trafiają do poprawionego EPUB.',
      'alt.decorative': 'Obraz dekoracyjny (ustawia alt="" role="presentation")',
      'alt.altPlaceholder': 'Opisz ten obraz…',
      'alt.count': 'Tekst alternatywny: pozostało {remaining} z {total}',
      'alt.markAllDecorative': 'Oznacz pozostałe jako dekoracyjne',
      'alt.markedDecorative': 'Oznaczono {n} obrazów jako dekoracyjne',
      'config.headline': 'Konfiguracja auto-poprawek',
      'config.desc': 'Rozsądne wartości domyślne EAA 2026 są już wypełnione.',
      'config.lang': 'Język dokumentu',
      'config.conformance': 'Poziom zgodności',
      'config.hazards': 'Zagrożenia',
      'config.hazardNone': 'brak (brak znanych zagrożeń)',
      'config.hazardFlash': 'noFlashingHazard',
      'config.hazardMotion': 'noMotionSimulationHazard',
      'config.hazardSound': 'noSoundHazard',
      'config.summary': 'Podsumowanie dostępności',
      'config.summaryDefault': 'Ta publikacja jest zgodna z wybranym poziomem i oferuje ustrukturyzowaną nawigację, spis treści oraz kolejność czytania dla czytników ekranu.',
      'config.certified': 'Certyfikowane przez (opcjonalnie)',
      'config.certifiedPlaceholder': 'Nazwa wydawcy',
      'config.fixLang': 'Automatycznie uzupełnij brakujące xml:lang / lang we wszystkich plikach XHTML spisu',
      'config.fixTitle': 'Automatycznie uzupełnij puste elementy <title> z nagłówków / dc:title',
      'config.fixRoles': 'Dodaj role DPUB-ARIA (doc-toc / doc-chapter) i popraw kolejność nagłówków',
      'config.fixAlt': 'Zastosuj edytowane teksty alternatywne i role dekoracyjne',
      'config.fixBtn': 'Popraw i pobierz EPUB 3',
      'struct.headings': 'Zarys drzewa nagłówków',
      'struct.headingsDesc': 'Pominięte poziomy (h1 → h3) są podświetlone na bursztynowo.',
      'struct.tables': 'Audyt tabel i łączy',
      'struct.css': 'Sprawdzenie zoomu / przekształcalności CSS',
      'struct.export': 'Eksportuj raport audytu',
      'struct.exportJson': 'Pobierz JSON',
      'struct.exportTxt': 'Pobierz TXT',
      'onix.headline': 'Generator XML ONIX 3.0 Kod 196',
      'onix.desc': 'Mapuje skontrolowane funkcje dostępności na oficjalną listę EDItEUR ONIX Kod 196.',
      'onix.output': 'XML ONIX',
      'onix.copy': 'Kopiuj XML ONIX',
      'onix.download': 'Pobierz onix-196-snippet.xml',
      'stmt.headline': 'Generator publicznej deklaracji dostępności UE EAA',
      'stmt.desc': 'Dyrektywa (UE) 2019/882 (EAA) + niemiecki BFSG. Dane wejściowe są oczyszczane z CR/LF i ekranowane w HTML.',
      'stmt.publisher': 'Nazwa wydawcy',
      'stmt.website': 'Adres URL witryny',
      'stmt.email': 'E-mail pomocy technicznej',
      'stmt.title': 'Tytuł książki / katalogu',
      'stmt.output': 'accessibility.html',
      'stmt.copy': 'Kopiuj',
      'stmt.download': 'Pobierz accessibility.html',
      'footer.pricing': 'Cennik',
      'footer.terms': 'Regulamin',
      'footer.privacy': 'Prywatność',
      'footer.refund': 'Zwroty',
      'limit.title': 'Osiągnięto limit darmowych poprawek',
      'limit.body': 'Wykorzystałeś 1 darmową poprawkę. Odblokuj nieograniczone poprawki + partię ZIP (do 200 EPUB) + eksport ONIX 3.0 dzięki jednorazowej licencji Pro.',
      'limit.close': 'Później',
      'limit.unlock': 'Odblokuj Pro (39 $)',
      'pro.title': 'Aktywuj licencję Pro',
      'pro.body': 'Wklej klucz licencyjny (EAA-PRO-XXXX-0001-XXXX) lub kup jednorazową dożywotnią licencję Pro.',
      'pro.licenseLabel': 'Klucz licencyjny',
      'pro.close': 'Anuluj',
      'pro.buy': 'Kup (39 $)',
      'pro.activate': 'Aktywuj',
      'result.beforeLabel': 'Przed',
      'result.afterLabel': 'Po',
      'msg.invalidEpub': 'Ten plik jest nieprawidłowy lub uszkodzony — nie jest czytelnym archiwum EPUB 3.',
      'msg.noFile': 'Najpierw wczytaj plik EPUB.',
      'msg.fixed': 'Poprawiony EPUB pobrany.',
      'msg.proActivated': 'Licencja Pro aktywowana.',
      'msg.proDeactivated': 'Licencja Pro dezaktywowana.',
      'msg.invalidKey': 'Nieprawidłowy lub zmodyfikowany klucz licencyjny.',
      'msg.copied': 'Skopiowano do schowka.',
      'msg.batchDone': 'Partia zakończona.',
      'msg.batchProgress': 'Przetwarzanie {done}/{total}',
      'msg.fixing': 'Poprawianie…',
      'msg.tooLarge': 'Plik jest zbyt duży do przetworzenia.',
      'msg.zipBomb': 'Archiwum odrzucone: zbyt wiele plików lub zbyt duża zawartość.',
      'struct.no-header': 'tabela bez komórek nagłówka (<th>)',
      'struct.no-caption': 'tabela bez <caption>',
      'struct.empty-href': 'link z pustym href',
      'struct.javascript': 'link z adresem javascript:',
      'struct.no-text': 'link bez dostępnego tekstu',
      'struct.fixed-font': 'stały rozmiar czcionki px/pt blokuje przeformatowanie',
      'struct.overflow-hidden': 'overflow:hidden może przycinać powiększoną treść',
      'msg.noImages': 'Nie znaleziono obrazów w tym EPUB.',
      'msg.noHeadings': 'Nie znaleziono nagłówków.',
      'msg.noIssues': 'Nie znaleziono problemów.',
      'msg.loadError': 'Nie udało się odczytać tego pliku.',
      'check.1.title': 'Kontener EPUB (mimetype #0 nieskompresowany)',
      'check.2.title': 'META-INF/container.xml i bezpieczeństwo ścieżek',
      'check.3.title': 'Wersja OPF i metadane podstawowe',
      'check.4.title': 'Język dokumentu (xml:lang i lang)',
      'check.5.title': 'Elementy <title> strony',
      'check.6.title': 'schema:accessMode',
      'check.7.title': 'schema:accessModeSufficient',
      'check.8.title': 'schema:accessibilityFeature',
      'check.9.title': 'schema:accessibilityHazard',
      'check.10.title': 'schema:accessibilitySummary',
      'check.11.title': 'dcterms:conformsTo (WCAG 2.1 AA)',
      'check.12.title': 'Pokrycie alt obrazów i kolejność nagłówków'
    }
  };

  /* ----------------------------------------------------------------------
     7. State
     ---------------------------------------------------------------------- */
  const state = {
    pro: false,
    freeUsed: 0,
    lang: 'en',
    theme: 'light',
    loaded: null,       // { name, size, b64 }
    audit: null,        // last full audit result
    alts: {},           // resolvedPath -> { alt, decorative }
    objectUrls: [],     // blob URLs to revoke on clear
    altEpoch: 0,        // generation counter for alt-thumbnail blob lifecycle
    altRemaining: 0,    // images still missing alt (non-decorative)
    altTotal: 0         // total images in the alt-text editor
  };

  function saveState() {
    try {
      localStorage.setItem('eaa.pro', state.pro ? '1' : '0');
      localStorage.setItem('eaa.freeUsed', String(state.freeUsed));
      localStorage.setItem('eaa.lang', state.lang);
      localStorage.setItem('eaa.theme', state.theme);
    } catch (e) { /* ignore */ }
  }
  function loadState() {
    try {
      state.pro = localStorage.getItem('eaa.pro') === '1';
      state.freeUsed = parseInt(localStorage.getItem('eaa.freeUsed') || '0', 10) || 0;
      const lang = localStorage.getItem('eaa.lang');
      const theme = localStorage.getItem('eaa.theme');
      if (lang && I18N[lang]) state.lang = lang;
      if (theme === 'light' || theme === 'dark') state.theme = theme;
    } catch (e) { /* ignore */ }
  }

  function L(key) {
    return (I18N[state.lang] && I18N[state.lang][key]) || I18N.en[key] || key;
  }

  // Map an engine/guard error to a localized message. Errors thrown by the
  // hostile-archive guards carry a `.code` (e.g. 'zipBomb' / 'tooLarge');
  // everything else falls back to a generic localized message.
  function localizeError(e, fallbackKey) {
    const code = e && e.code;
    if (code) {
      if (I18N[state.lang] && I18N[state.lang]['msg.' + code]) return I18N[state.lang]['msg.' + code];
      if (I18N.en['msg.' + code]) return I18N.en['msg.' + code];
    }
    return L(fallbackKey || 'msg.invalidEpub');
  }

  /* ----------------------------------------------------------------------
     8. License validation
     ---------------------------------------------------------------------- */
  function validateLicenseKey(key) {
    if (typeof key !== 'string') return false;
    key = key.trim().toUpperCase();
    const m = /^EAA-PRO-([0-9A-F]{4})-([0-9A-F]{4})-([0-9A-F]{4})$/.exec(key);
    if (!m) return false;
    const serial = m[1], edition = m[2], checksum = m[3];
    if (edition !== LICENSE_EDITION) return false;
    const digest = sha256Hex(LICENSE_SECRET + ':' + serial + ':' + edition);
    return digest.slice(0, 4).toUpperCase() === checksum;
  }

  /* ----------------------------------------------------------------------
     9. EPUB audit engine (12 checks)
     ---------------------------------------------------------------------- */
  function getManifest(opfDoc) {
    const manifest = {};
    const mEl = elsByLocal(opfDoc, 'manifest')[0];
    if (!mEl) return manifest;
    const items = elsByLocal(mEl, 'item');
    for (const it of items) {
      const id = it.getAttribute('id');
      if (!id) continue;
      manifest[id] = {
        href: it.getAttribute('href') || '',
        mediaType: it.getAttribute('media-type') || '',
        properties: it.getAttribute('properties') || ''
      };
    }
    return manifest;
  }
  function getSpine(opfDoc) {
    const spine = [];
    const sEl = elsByLocal(opfDoc, 'spine')[0];
    if (!sEl) return spine;
    for (const ir of elsByLocal(sEl, 'itemref')) {
      const idref = ir.getAttribute('idref');
      if (idref) spine.push(idref);
    }
    return spine;
  }
  function resolveContainerPath(containerText) {
    const doc = parseXml(containerText);
    for (const el of elsByLocal(doc, 'rootfile')) {
      const fp = el.getAttribute('full-path');
      if (fp) return fp;
    }
    throw new Error('No rootfile in container.xml');
  }
  function getDcText(opfDoc, local) {
    for (const el of elsByLocal(opfDoc, local)) {
      const t = (el.textContent || '').trim();
      if (t) return t;
    }
    return '';
  }
  function collectMetas(opfDoc) {
    const meta = { accessModes: [], accessModeSufficient: [], features: [], hazards: [], summary: '', conformsTo: [] };
    const mEl = elsByLocal(opfDoc, 'metadata')[0];
    if (!mEl) return meta;
    for (const child of mEl.children) {
      if (child.localName === 'meta') {
        const prop = child.getAttribute('property') || '';
        const val = (child.textContent || '').trim();
        if (prop === 'schema:accessMode') meta.accessModes.push(val);
        else if (prop === 'schema:accessModeSufficient') meta.accessModeSufficient.push(val);
        else if (prop === 'schema:accessibilityFeature') meta.features.push(val);
        else if (prop === 'schema:accessibilityHazard') meta.hazards.push(val);
        else if (prop === 'schema:accessibilitySummary') meta.summary = meta.summary || val;
        else if (prop === 'dcterms:conformsTo' || prop === 'schema:conformsTo') meta.conformsTo.push(val);
      } else if (child.localName === 'link') {
        const rel = child.getAttribute('rel') || '';
        if (rel === 'dcterms:conformsTo' || rel === 'schema:conformsTo') {
          meta.conformsTo.push(child.getAttribute('href') || rel);
        }
      }
    }
    return meta;
  }

  function headingLevel(el) {
    const t = el.localName;
    if (t.length === 2 && t[0] === 'h' && t[1] >= '1' && t[1] <= '6') return parseInt(t[1], 10);
    return 0;
  }

  async function runAudit(bytes) {
    const zip = parseZip(bytes);
    const result = {
      mimetypeOk: false, containerOk: false, opfFound: false, opfVersion: null, epub2: false,
      opfPath: null, title: '', language: '',
      checks: [], passCount: 0, warnCount: 0, failCount: 0,
      spine: [], images: [], headingIssues: [],
      tableIssues: [], linkIssues: [], cssIssues: [],
      meta: { accessModes: [], accessModeSufficient: [], features: [], hazards: [], summary: '', conformsTo: [] }
    };
    const checks = [];
    function push(id, status, detail) {
      checks.push({ id, status, detail });
      if (status === 'pass') result.passCount++;
      else if (status === 'warn') result.warnCount++;
      else result.failCount++;
    }

    // --- check 1: mimetype
    let mimetypeValue = '';
    const e0 = zip.entries[0];
    if (e0 && e0.name === 'mimetype') {
      try { mimetypeValue = new TextDecoder().decode(await readEntryBytes(zip, 'mimetype')); } catch (e) {}
    }
    result.mimetypeOk = !!(e0 && e0.name === 'mimetype' && e0.method === 0 && mimetypeValue === 'application/epub+zip');
    push(1, result.mimetypeOk ? 'pass' : 'fail',
      result.mimetypeOk ? 'mimetype is entry #0, STORE (method 0), "application/epub+zip"'
        : 'mimetype must be entry #0, uncompressed (STORE), exact value "application/epub+zip"');

    // --- check 2: container.xml + path safety
    const unsafeNames = zip.entries.map(function (e) { return e.name; }).filter(function (n) { return !isSafeZipName(n); });
    let opfPath = null, containerOk = false, containerDetail = '';
    try {
      const containerText = await readEntryText(zip, 'META-INF/container.xml');
      const fp = resolveContainerPath(containerText);
      if (isSafeZipName(fp)) { opfPath = fp; containerOk = true; }
      else containerDetail = 'unsafe OPF full-path: "' + fp + '"';
    } catch (e) {
      containerDetail = 'container.xml missing or unreadable';
    }
    if (unsafeNames.length) containerDetail = (containerDetail ? containerDetail + ' · ' : '') + 'unsafe entry names: ' + unsafeNames.join(', ');
    result.containerOk = containerOk && unsafeNames.length === 0;
    result.opfPath = opfPath;
    push(2, result.containerOk ? 'pass' : 'fail', result.containerOk ? 'container.xml resolves a safe OPF path (' + opfPath + ')' : (containerDetail || 'no safe OPF path'));

    // --- check 3: OPF version + core metadata
    let opfDoc = null, opfVersion = null, dcTitle = '', dcLanguage = '';
    if (opfPath) {
      try {
        const opfText = await readEntryText(zip, opfPath);
        opfDoc = parseXml(opfText);
        opfVersion = opfDoc.documentElement.getAttribute('version');
        dcTitle = getDcText(opfDoc, 'title');
        dcLanguage = getDcText(opfDoc, 'language');
        result.opfFound = true;
      } catch (e) { /* leave opfDoc null */ }
    }
    result.opfVersion = opfVersion;
    result.title = dcTitle;
    result.language = dcLanguage;
    result.epub2 = !!(opfVersion && opfVersion.indexOf('2') === 0);
    let c3status = 'fail', c3detail = 'content.opf missing or invalid';
    if (opfDoc) {
      if (!opfVersion) { c3status = 'fail'; c3detail = 'OPF missing version attribute'; }
      else if (result.epub2) { c3status = 'warn'; c3detail = 'EPUB ' + opfVersion + ' detected — upgrade to EPUB 3.0 recommended'; }
      else if (opfVersion !== '3.0') { c3status = 'warn'; c3detail = 'OPF version ' + opfVersion; }
      else if (!dcTitle || !dcLanguage) { c3status = 'fail'; c3detail = 'missing ' + (!dcTitle ? 'dc:title' : 'dc:language'); }
      else { c3status = 'pass'; c3detail = 'EPUB 3.0 · dc:title · dc:language'; }
    }
    push(3, c3status, c3detail);

    // --- gather manifest + spine + metadata
    const manifest = opfDoc ? getManifest(opfDoc) : {};
    const spine = opfDoc ? getSpine(opfDoc) : [];
    result.meta = opfDoc ? collectMetas(opfDoc) : result.meta;
    const opfDir = opfPath ? dirname(opfPath) : '';

    // nav href
    let navHref = null;
    for (const id of Object.keys(manifest)) {
      if (manifest[id].properties.indexOf('nav') >= 0) { navHref = manifest[id].href; break; }
    }

    // --- per-spine analysis
    let totalImgs = 0, imgsWithAlt = 0, missingAltImgs = 0, missingLang = 0, missingTitle = 0;
    const missingLangFiles = [], missingTitleFiles = [];
    const headingIssues = [];
    for (const idref of spine) {
      const item = manifest[idref];
      if (!item) continue;
      const href = item.href;
      if (!/\.(x?html|xml)$/i.test(href)) continue;
      const absPath = joinPath(opfDir, href);
      let doc = null;
      try { doc = parseXml(await readEntryText(zip, absPath)); } catch (e) { continue; }
      const htmlEl = doc.documentElement;
      const hasLang = !!(htmlEl && htmlEl.getAttribute('lang'));
      const hasXmlLang = !!(htmlEl && getXmlLang(htmlEl));
      const titleEl = elsByLocal(doc, 'title')[0];
      const titleText = (titleEl && titleEl.textContent || '').trim();
      const sp = { href: absPath, hasLang, hasXmlLang, titleOk: !!titleText, title: titleText };

      if (!hasLang || !hasXmlLang) { missingLang++; missingLangFiles.push(absPath); }
      if (!titleText) { missingTitle++; missingTitleFiles.push(absPath); }

      // images
      for (const img of elsByLocal(doc, 'img')) {
        totalImgs++;
        const src = img.getAttribute('src') || '';
        const alt = img.getAttribute('alt');
        const role = img.getAttribute('role') || '';
        const ariaHidden = img.getAttribute('aria-hidden') || '';
        const decorative = role === 'presentation' || role === 'none' || ariaHidden === 'true';
        const hasAlt = alt !== null && alt.trim() !== '';
        const imgAbs = resolveImagePath(absPath, src);
        if (hasAlt) imgsWithAlt++;
        else if (!decorative) missingAltImgs++;
        if (imgAbs !== null) result.images.push({ chapter: absPath, file: imgAbs, src: src, alt: hasAlt ? alt : '', decorative: decorative, hasAlt: hasAlt });
      }

      // headings — scan in document order (single traversal). Concatenating by
      // level (all h1s, then all h2s, …) would mis-detect skipped levels and
      // garble the Tab 2 outline. XML documents have no `.body` property, so
      // locate the <body> element by local name and fall back to the root.
      const headingRoot = elsByLocal(doc, 'body')[0] || doc.documentElement;
      const headings = [];
      const allEls = headingRoot.getElementsByTagName('*');
      for (let i = 0; i < allEls.length; i++) if (headingLevel(allEls[i])) headings.push(allEls[i]);
      let prev = 0;
      for (const h of headings) {
        const lvl = headingLevel(h);
        if (!lvl) continue;
        if (prev > 0 && lvl > prev + 1) {
          headingIssues.push({ file: absPath, from: prev, to: lvl });
          prev = lvl;
        } else {
          prev = lvl;
        }
        sp.headings = sp.headings || [];
        sp.headings.push({ level: lvl, text: (h.textContent || '').trim().slice(0, 80) });
      }

      // tables & links (Tab 2)
      for (const tbl of elsByLocal(doc, 'table')) {
        if (elsByLocal(tbl, 'th').length === 0) result.tableIssues.push({ file: absPath, kind: 'no-header' });
        if (elsByLocal(tbl, 'caption').length === 0) result.tableIssues.push({ file: absPath, kind: 'no-caption' });
      }
      for (const a of elsByLocal(doc, 'a')) {
        const href = (a.getAttribute('href') || '').trim();
        if (!href) result.linkIssues.push({ file: absPath, kind: 'empty-href' });
        else if (/^javascript:/i.test(href)) result.linkIssues.push({ file: absPath, kind: 'javascript' });
        else if (!(a.textContent || '').trim() && !a.getAttribute('aria-label')) result.linkIssues.push({ file: absPath, kind: 'no-text' });
      }

      result.spine.push(sp);
    }
    result.headingIssues = headingIssues;
    result.images = result.images; // already populated

    // CSS transformability check (Tab 2)
    for (const id of Object.keys(manifest)) {
      const it = manifest[id];
      if (!/text\/css/i.test(it.mediaType)) continue;
      const cssPath = joinPath(opfDir, it.href);
      try {
        const cssText = await readEntryText(zip, cssPath);
        if (/font-size\s*:[^;}]*\d+\s*(px|pt)/i.test(cssText)) result.cssIssues.push({ file: cssPath, kind: 'fixed-font' });
        if (/overflow\s*:\s*hidden/i.test(cssText)) result.cssIssues.push({ file: cssPath, kind: 'overflow-hidden' });
      } catch (e) { /* unreadable CSS — skip */ }
    }

    // --- check 4: language
    push(4, missingLang === 0 ? 'pass' : 'fail',
      missingLang === 0 ? 'all spine documents declare xml:lang & lang'
        : missingLang + ' spine file(s) missing xml:lang/lang: ' + missingLangFiles.join(', '));

    // --- check 5: titles
    push(5, missingTitle === 0 ? 'pass' : 'fail',
      missingTitle === 0 ? 'all spine documents have a non-empty <title>'
        : missingTitle + ' spine file(s) have empty <title>: ' + missingTitleFiles.join(', '));

    // --- check 6: accessMode
    const m = result.meta;
    const hasVisual = m.accessModes.indexOf('visual') >= 0;
    const hasTextual = m.accessModes.indexOf('textual') >= 0;
    const c6ok = hasTextual && (totalImgs === 0 || hasVisual);
    push(6, c6ok ? 'pass' : 'fail',
      c6ok ? 'schema:accessMode present (textual' + (totalImgs > 0 ? ' + visual' : '') + ')'
        : 'schema:accessMode missing' + (totalImgs > 0 && !hasVisual ? ' (visual required — EPUB has images)' : ''));

    // --- check 7: accessModeSufficient
    const c7ok = m.accessModeSufficient.some(function (v) { return v.indexOf('textual') >= 0; });
    push(7, c7ok ? 'pass' : 'fail', c7ok ? 'schema:accessModeSufficient contains textual' : 'schema:accessModeSufficient missing');

    // --- check 8: accessibilityFeature
    const f = m.features;
    const needF = ['structuralNavigation', 'tableOfContents', 'readingOrder', 'displayTransformability'];
    const missingF = needF.filter(function (x) { return f.indexOf(x) < 0; });
    const needAlt = totalImgs > 0 && imgsWithAlt > 0 && f.indexOf('alternativeText') < 0;
    const c8ok = missingF.length === 0 && !needAlt;
    push(8, c8ok ? 'pass' : 'fail',
      c8ok ? 'all required schema:accessibilityFeature present'
        : 'missing: ' + missingF.join(', ') + (needAlt ? ', alternativeText' : ''));

    // --- check 9: hazard
    const c9ok = m.hazards.length > 0 && m.hazards.some(function (v) { return v.length > 0; });
    push(9, c9ok ? 'pass' : 'fail', c9ok ? 'schema:accessibilityHazard: ' + m.hazards.join(', ') : 'schema:accessibilityHazard missing');

    // --- check 10: summary
    const c10ok = !!(m.summary && m.summary.trim().length > 0);
    push(10, c10ok ? 'pass' : 'fail', c10ok ? 'schema:accessibilitySummary present' : 'schema:accessibilitySummary missing');

    // --- check 11: conformsTo
    const c11ok = m.conformsTo.some(function (v) { return /WCAG\s*2|accessibility-20170105|EPUB\s+Accessibility\s+1\.1/i.test(v); });
    push(11, c11ok ? 'pass' : 'fail', c11ok ? 'dcterms:conformsTo: ' + m.conformsTo[0] : 'dcterms:conformsTo (WCAG 2.1 AA) missing');

    // --- check 12: image alt + heading order
    const c12parts = [];
    if (missingAltImgs > 0) c12parts.push(missingAltImgs + ' image(s) missing alt');
    if (headingIssues.length > 0) c12parts.push('skipped heading: ' + headingIssues.map(function (h) { return 'h' + h.from + ' → h' + h.to; }).join(', '));
    const c12ok = c12parts.length === 0;
    push(12, c12ok ? 'pass' : 'fail',
      c12ok ? (totalImgs === 0 ? 'no images; heading order correct' : 'all images have alt; heading order correct') : c12parts.join(' · '));

    result.checks = checks;
    return result;
  }

  /* ----------------------------------------------------------------------
     10. EPUB auto-fixer
     ---------------------------------------------------------------------- */
  function injectMetadata(opfDoc, config, hasImages, hasAlts) {
    const mEl = elsByLocal(opfDoc, 'metadata')[0];
    if (!mEl) return;
    const toRemove = [];
    for (const child of mEl.children) {
      if (child.localName === 'meta') {
        const prop = child.getAttribute('property') || '';
        if (/^(schema:accessMode|schema:accessModeSufficient|schema:accessibilityFeature|schema:accessibilityHazard|schema:accessibilitySummary|schema:conformsTo|dcterms:conformsTo|a11y:certifiedBy)$/.test(prop)) toRemove.push(child);
      } else if (child.localName === 'link') {
        const rel = child.getAttribute('rel') || '';
        if (rel === 'dcterms:conformsTo' || rel === 'schema:conformsTo') toRemove.push(child);
      }
    }
    for (const el of toRemove) el.remove();

    function addMeta(prop, text) {
      const m = opfDoc.createElementNS(OPF_NS, 'meta');
      m.setAttribute('property', prop);
      m.textContent = text;
      mEl.appendChild(m);
    }
    addMeta('schema:accessMode', 'textual');
    if (hasImages) addMeta('schema:accessMode', 'visual');
    addMeta('schema:accessModeSufficient', hasImages ? 'textual,visual' : 'textual');
    addMeta('schema:accessibilityFeature', 'structuralNavigation');
    addMeta('schema:accessibilityFeature', 'tableOfContents');
    addMeta('schema:accessibilityFeature', 'readingOrder');
    addMeta('schema:accessibilityFeature', 'displayTransformability');
    if (hasAlts) addMeta('schema:accessibilityFeature', 'alternativeText');
    for (const h of config.hazards) addMeta('schema:accessibilityHazard', h);
    if (config.summary) addMeta('schema:accessibilitySummary', config.summary);
    addMeta('dcterms:conformsTo', config.conformance);
    if (config.certifiedBy) addMeta('a11y:certifiedBy', config.certifiedBy);
  }

  function normalizeHeadings(doc) {
    let changed = false;
    const body = elsByLocal(doc, 'body')[0] || doc.documentElement;
    const headings = [];
    const all = body.getElementsByTagName('*');
    for (let i = 0; i < all.length; i++) if (headingLevel(all[i])) headings.push(all[i]);
    let prev = 0;
    for (const h of headings) {
      let lvl = headingLevel(h);
      if (prev > 0 && lvl > prev + 1) {
        const newLvl = prev + 1;
        const el = doc.createElementNS(XHTML_NS, 'h' + newLvl);
        for (const a of h.getAttributeNames()) el.setAttribute(a, h.getAttribute(a));
        while (h.firstChild) el.appendChild(h.firstChild);
        h.parentNode.replaceChild(el, h);
        changed = true;
        prev = newLvl;
      } else {
        prev = lvl;
      }
    }
    return changed;
  }

  async function fixEpub(b64, config) {
    const bytes = b64ToBytes(b64);
    const zip = parseZip(bytes);

    for (const e of zip.entries) {
      if (!isSafeZipName(e.name)) throw new Error('Unsafe entry name: ' + e.name);
    }

    const containerText = await readEntryText(zip, 'META-INF/container.xml');
    const opfPath = resolveContainerPath(containerText);
    if (!isSafeZipName(opfPath)) throw new Error('Unsafe OPF path: ' + opfPath);

    const opfText = await readEntryText(zip, opfPath);
    const opfDoc = parseXml(opfText);
    const manifest = getManifest(opfDoc);
    const spine = getSpine(opfDoc);
    const opfDir = dirname(opfPath);

    let navHref = null;
    for (const id of Object.keys(manifest)) {
      if (manifest[id].properties.indexOf('nav') >= 0) { navHref = manifest[id].href; break; }
    }
    if (!navHref) {
      for (const id of Object.keys(manifest)) {
        const b = basename(manifest[id].href).toLowerCase();
        if (b === 'nav.xhtml' || b === 'toc.xhtml' || b === 'nav.html') { navHref = manifest[id].href; break; }
      }
    }

    const modified = new Map();
    let hasImages = false, hasAlts = false;

    for (const idref of spine) {
      const item = manifest[idref];
      if (!item) continue;
      const href = item.href;
      if (!/\.(x?html|xml)$/i.test(href)) continue;
      const absPath = joinPath(opfDir, href);
      let text, doc;
      try { text = await readEntryText(zip, absPath); doc = parseXml(text); } catch (e) { continue; }
      const htmlEl = doc.documentElement;
      let changed = false;

      if (config.fixLang && htmlEl) {
        const lang = (config.language || 'en').toLowerCase();
        if (!htmlEl.getAttribute('lang')) { htmlEl.setAttribute('lang', lang); changed = true; }
        if (!getXmlLang(htmlEl)) {
          htmlEl.setAttributeNS('http://www.w3.org/XML/1998/namespace', 'xml:lang', lang);
          changed = true;
        }
      }

      if (config.fixTitle) {
        const head = elsByLocal(doc, 'head')[0];
        const titleEl = elsByLocal(doc, 'title')[0];
        if (!titleEl || !(titleEl.textContent || '').trim()) {
          if (!titleEl && head) {
            const t = doc.createElementNS(XHTML_NS, 'title');
            const h1 = elsByLocal(doc, 'h1')[0];
            t.textContent = (h1 && h1.textContent || '').trim() || config.fallbackTitle || 'Untitled';
            head.insertBefore(t, head.firstChild);
            changed = true;
          } else if (titleEl) {
            const h1 = elsByLocal(doc, 'h1')[0];
            titleEl.textContent = (h1 && h1.textContent || '').trim() || config.fallbackTitle || 'Untitled';
            changed = true;
          }
        }
      }

      if (config.fixRoles) {
        const body = elsByLocal(doc, 'body')[0] || htmlEl;
        if (body) {
          const isNav = navHref && absPath === joinPath(opfDir, navHref);
          const nav = elsByLocal(doc, 'nav')[0];
          const target = nav || body;
          if (isNav) {
            if (target.getAttribute('role') !== 'doc-toc') { target.setAttribute('role', 'doc-toc'); changed = true; }
          } else {
            if (body.getAttribute('role') !== 'doc-chapter') { body.setAttribute('role', 'doc-chapter'); changed = true; }
          }
        }
        if (normalizeHeadings(doc)) changed = true;
      }

      const docImgs = elsByLocal(doc, 'img');
      if (docImgs.length) hasImages = true;
      for (const img of docImgs) {
        const src = img.getAttribute('src') || '';
        const imgAbs = resolveImagePath(absPath, src);
        if (config.fixAlt && imgAbs !== null) {
          const entry = (config.alts || {})[imgAbs];
          if (entry) {
            if (entry.decorative) {
              img.setAttribute('alt', '');
              img.setAttribute('role', 'presentation');
            } else {
              img.setAttribute('alt', entry.alt || '');
              if (img.getAttribute('role') === 'presentation') img.removeAttribute('role');
            }
            changed = true;
          }
        }
        // Reflect the FINAL image state so schema:accessibilityFeature
        // "alternativeText" stays correct even when fixAlt is off (original
        // alt text is preserved untouched in that case).
        const finalAlt = (img.getAttribute('alt') || '').trim();
        const decorativeNow = img.getAttribute('role') === 'presentation' || img.getAttribute('aria-hidden') === 'true';
        if (finalAlt && !decorativeNow) hasAlts = true;
      }

      if (changed) {
        modified.set(absPath, new TextEncoder().encode(serializeXmlWithDecl(doc)));
      }
    }

    injectMetadata(opfDoc, config, hasImages, hasAlts);
    modified.set(opfPath, new TextEncoder().encode(serializeXmlWithDecl(opfDoc)));

    const entries = [];
    entries.push({ name: 'mimetype', store: true, data: new TextEncoder().encode('application/epub+zip') });
    for (const e of zip.entries) {
      if (e.name === 'mimetype') continue;
      if (modified.has(e.name)) {
        entries.push({ name: e.name, data: modified.get(e.name) });
      } else {
        entries.push({
          name: e.name, raw: readEntryRaw(zip, e), method: e.method,
          crc: e.crc, compSize: e.compSize, uncompSize: e.uncompSize, flags: e.flags
        });
      }
    }
    return bytesToB64(await writeZip(entries));
  }

  /* ----------------------------------------------------------------------
     11. Demo synthesizers (local, zero network)
     ---------------------------------------------------------------------- */
  const TINY_PNG_B64 = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==';

  async function synthesizeEpubDemo(kind) {
    const png = b64ToBytes(TINY_PNG_B64);
    const enc = function (s) { return new TextEncoder().encode(s); };
    const container = '<?xml version="1.0" encoding="utf-8"?>\n<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles><rootfile full-path="OEBPS/content.opf" media-type="application/oebps-package+xml"/></rootfiles></container>';

    let opf, nav, ch01, ch02;
    if (kind === 'pass') {
      opf = '<?xml version="1.0" encoding="utf-8"?>\n<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="uid">\n'
        + '  <metadata xmlns:dc="http://purl.org/dc/elements/1.1/">\n'
        + '    <dc:identifier id="uid">urn:uuid:eaa-demo-pass</dc:identifier>\n'
        + '    <dc:title>Compliant EPUB 3 Demo</dc:title>\n'
        + '    <dc:language>en</dc:language>\n'
        + '    <meta property="schema:accessMode">textual</meta>\n'
        + '    <meta property="schema:accessModeSufficient">textual</meta>\n'
        + '    <meta property="schema:accessibilityFeature">structuralNavigation</meta>\n'
        + '    <meta property="schema:accessibilityFeature">tableOfContents</meta>\n'
        + '    <meta property="schema:accessibilityFeature">readingOrder</meta>\n'
        + '    <meta property="schema:accessibilityFeature">displayTransformability</meta>\n'
        + '    <meta property="schema:accessibilityHazard">none</meta>\n'
        + '    <meta property="schema:accessibilitySummary">Compliant demo publication with structured navigation.</meta>\n'
        + '    <meta property="dcterms:conformsTo">EPUB Accessibility 1.1 - WCAG 2.1 Level AA</meta>\n'
        + '  </metadata>\n'
        + '  <manifest><item id="nav" href="nav.xhtml" media-type="application/xhtml+xml" properties="nav"/><item id="ch01" href="ch01.xhtml" media-type="application/xhtml+xml"/></manifest>\n'
        + '  <spine><itemref idref="nav"/><itemref idref="ch01"/></spine>\n'
        + '</package>\n';
      nav = '<?xml version="1.0" encoding="utf-8"?>\n<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops" lang="en" xml:lang="en"><head><title>Contents</title></head><body><nav epub:type="toc"><ol><li><a href="ch01.xhtml">Chapter One</a></li></ol></nav></body></html>';
      ch01 = '<?xml version="1.0" encoding="utf-8"?>\n<html xmlns="http://www.w3.org/1999/xhtml" lang="en" xml:lang="en"><head><title>Chapter One</title></head><body><h1>Chapter One</h1><h2>Section</h2><p>Text.</p></body></html>';
    } else {
      opf = '<?xml version="1.0" encoding="utf-8"?>\n<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="uid">\n'
        + '  <metadata xmlns:dc="http://purl.org/dc/elements/1.1/">\n'
        + '    <dc:identifier id="uid">urn:uuid:eaa-demo-fail</dc:identifier>\n'
        + '    <dc:title>Non-Compliant EPUB 3 Demo</dc:title>\n'
        + '    <dc:language>en</dc:language>\n'
        + '  </metadata>\n'
        + '  <manifest><item id="nav" href="nav.xhtml" media-type="application/xhtml+xml" properties="nav"/><item id="ch01" href="ch01.xhtml" media-type="application/xhtml+xml"/><item id="ch02" href="ch02.xhtml" media-type="application/xhtml+xml"/><item id="img1" href="img1.png" media-type="image/png"/><item id="img2" href="img2.png" media-type="image/png"/></manifest>\n'
        + '  <spine><itemref idref="nav"/><itemref idref="ch01"/><itemref idref="ch02"/></spine>\n'
        + '</package>\n';
      nav = '<?xml version="1.0" encoding="utf-8"?>\n<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops" lang="en" xml:lang="en"><head><title>Contents</title></head><body><nav epub:type="toc"><ol><li><a href="ch01.xhtml">Chapter One</a></li><li><a href="ch02.xhtml">Chapter Two</a></li></ol></nav></body></html>';
      ch01 = '<?xml version="1.0" encoding="utf-8"?>\n<html xmlns="http://www.w3.org/1999/xhtml"><head><title></title></head><body><h1>Chapter One</h1><p>Intro.</p><h3>Subsection (skipped level)</h3><p><img src="img1.png"/></p></body></html>';
      ch02 = '<?xml version="1.0" encoding="utf-8"?>\n<html xmlns="http://www.w3.org/1999/xhtml"><head><title>Chapter Two</title></head><body><h1>Chapter Two</h1><p><img src="img2.png"/></p></body></html>';
    }

    const entries = [
      { name: 'mimetype', store: true, data: enc('application/epub+zip') },
      { name: 'META-INF/container.xml', data: enc(container) },
      { name: 'OEBPS/content.opf', data: enc(opf) },
      { name: 'OEBPS/nav.xhtml', data: enc(nav) },
      { name: 'OEBPS/ch01.xhtml', data: enc(ch01) }
    ];
    if (kind !== 'pass') {
      entries.push({ name: 'OEBPS/ch02.xhtml', data: enc(ch02) });
      entries.push({ name: 'OEBPS/img1.png', data: png });
      entries.push({ name: 'OEBPS/img2.png', data: png });
    }
    return bytesToB64(await writeZip(entries));
  }

  /* ----------------------------------------------------------------------
     12. ONIX 3.0 Code 196 + EU accessibility statement
     ---------------------------------------------------------------------- */
  const ONIX_FEATURES = [
    { code: '00', label: 'Accessibility summary', key: 'summary', def: true },
    { code: '03', label: 'Conforms to EPUB Accessibility 1.1', key: 'conforms', def: true },
    { code: '10', label: 'No reading system accessibility options actively disabled', key: 'noneDisabled', def: true },
    { code: '11', label: 'Table of contents navigation', key: 'toc', def: true },
    { code: '12', label: 'Index navigation', key: 'index', def: false },
    { code: '13', label: 'Reading order', key: 'readingOrder', def: true },
    { code: '14', label: 'Short alternative descriptions', key: 'altText', def: false },
    { code: '29', label: 'Next/Previous structural navigation', key: 'structural', def: true },
    { code: '86', label: 'WCAG 2.1 Level AA', key: 'wcagAA', def: true },
    { code: '85', label: 'WCAG 2.1 Level A', key: 'wcagA', def: false }
  ];

  function generateOnixXml(selected) {
    const feats = selected || ['00', '03', '10', '11', '13', '29', '86'];
    const lines = [];
    lines.push('<?xml version="1.0" encoding="UTF-8"?>');
    lines.push('<ONIXMessage xmlns="http://ns.editeur.org/onix/3.0/reference" release="3.0">');
    lines.push('  <Product>');
    for (const c of feats) {
      lines.push('    <ProductFormFeature>');
      lines.push('      <ProductFormFeatureType>09</ProductFormFeatureType>');
      lines.push('      <ProductFormFeatureValue>' + escapeXml(c) + '</ProductFormFeatureValue>');
      lines.push('    </ProductFormFeature>');
    }
    lines.push('  </Product>');
    lines.push('</ONIXMessage>');
    return lines.join('\n');
  }

  function buildAccessibilityStatement(input) {
    const clean = function (s) { return String(s == null ? '' : s).replace(/[\r\n]+/g, ' '); };
    const publisher = escapeHtml(clean(input.publisher));
    const website = escapeHtml(clean(input.website));
    const email = escapeHtml(clean(input.email));
    const title = escapeHtml(clean(input.title));
    return '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8"/>\n<meta name="viewport" content="width=device-width, initial-scale=1"/>\n'
      + '<title>Accessibility Statement — ' + title + '</title>\n</head>\n<body>\n'
      + '<h1>Accessibility Statement</h1>\n'
      + '<p><strong>Publisher:</strong> ' + publisher + '</p>\n'
      + '<p><strong>Publication / Catalog:</strong> ' + title + '</p>\n'
      + '<h2>Conformance status</h2>\n'
      + '<p>This publication conforms to EPUB Accessibility 1.1 (WCAG 2.1 Level AA) and meets the requirements of Directive (EU) 2019/882 on the accessibility requirements for products and services (European Accessibility Act).</p>\n'
      + '<h2>Accessibility features</h2>\n'
      + '<ul>\n<li>Structured navigation and reading order</li>\n<li>Table of contents</li>\n<li>Text alternatives for images where meaningful</li>\n<li>Transformable layout that supports text resizing</li>\n</ul>\n'
      + '<h2>Feedback and contact information</h2>\n'
      + '<p>We welcome your feedback on the accessibility of this publication. Contact us:</p>\n'
      + '<ul>\n<li>Email: ' + email + '</li>\n'
      + '<li>Website: ' + website + '</li>\n</ul>\n'
      + '<h2>Enforcement procedure</h2>\n'
      + '<p>If you are not satisfied with our response, you may contact the relevant enforcement authority in your member state.</p>\n'
      + '</body>\n</html>\n';
  }

  /* ----------------------------------------------------------------------
     13. UI rendering (textContent / createElement only — no HTML-injection sinks)
     ---------------------------------------------------------------------- */
  function $(id) { return document.getElementById(id); }

  function el(tag, className, text) {
    const e = document.createElement(tag);
    if (className) e.className = className;
    if (text != null) e.textContent = text;
    return e;
  }

  function renderQuota() {
    const pill = $('quota-pill');
    if (state.pro) { pill.textContent = L('topbar.quotaPro'); pill.classList.add('pro'); }
    else {
      pill.textContent = L('topbar.quotaFree').replace('{left}', Math.max(0, FREE_TOTAL - state.freeUsed)).replace('{total}', FREE_TOTAL);
      pill.classList.remove('pro');
    }
    const btn = $('pro-btn');
    btn.textContent = state.pro ? L('topbar.proDeactivate') : L('topbar.pro');
  }

  function applyI18n() {
    document.documentElement.setAttribute('lang', state.lang);
    const nodes = document.querySelectorAll('[data-i18n]');
    for (const n of nodes) {
      const k = n.getAttribute('data-i18n');
      if (I18N[state.lang] && I18N[state.lang][k]) n.textContent = I18N[state.lang][k];
    }
    const placeholders = document.querySelectorAll('[data-i18n-placeholder]');
    for (const n of placeholders) {
      const k = n.getAttribute('data-i18n-placeholder');
      if (I18N[state.lang] && I18N[state.lang][k]) n.setAttribute('placeholder', I18N[state.lang][k]);
    }
    $('cfg-certified').setAttribute('placeholder', L('config.certifiedPlaceholder'));
    renderQuota();
  }

  function applyTheme() {
    document.documentElement.setAttribute('data-theme', state.theme);
  }

  function showToast(msg, isError) {
    const t = $('toast');
    t.textContent = msg;
    t.classList.toggle('error', !!isError);
    t.hidden = false;
    clearTimeout(showToast._t);
    showToast._t = setTimeout(function () { t.hidden = true; }, 3200);
  }

  function renderChecks(audit) {
    const wrap = $('checks');
    wrap.textContent = '';
    for (const c of audit.checks) {
      const row = el('div', 'check');
      const badge = el('span', 'check-status ' + c.status, c.status.toUpperCase());
      const body = el('div', 'check-body');
      body.appendChild(el('div', 'check-title', L('check.' + c.id + '.title')));
      body.appendChild(el('div', 'check-detail', c.detail));
      row.appendChild(badge);
      row.appendChild(body);
      wrap.appendChild(row);
    }
  }

  function renderAltEditor(audit) {
    const card = $('alt-editor-card');
    const wrap = $('alt-rows');
    // revoke old object URLs and bump the generation so any in-flight async
    // thumbnail decode from a previous load revokes its own blob immediately.
    for (const u of state.objectUrls) { try { URL.revokeObjectURL(u); } catch (e) {} }
    state.objectUrls = [];
    const epoch = (state.altEpoch = (state.altEpoch || 0) + 1);
    state.alts = {};
    wrap.textContent = '';
    if (!audit.images || audit.images.length === 0) { card.hidden = true; return; }
    card.hidden = false;
    const zip = parseZip(b64ToBytes(state.loaded.b64));
    let remaining = 0;
    for (const img of audit.images) {
      const row = el('div', 'alt-row');
      row.setAttribute('data-file', img.file);
      const thumb = el('img', 'alt-thumb');
      thumb.alt = '';
      thumb.setAttribute('loading', 'lazy');
      // try to render the thumbnail
      readEntryBytes(zip, img.file).then(function (bytes) {
        const mime = guessMime(img.file);
        const url = URL.createObjectURL(new Blob([bytes], { type: mime }));
        if (epoch !== state.altEpoch) { URL.revokeObjectURL(url); return; } // superseded
        state.objectUrls.push(url);
        thumb.src = url;
      }).catch(function () { /* no thumbnail */ });
      const meta = el('div', 'alt-meta');
      meta.appendChild(el('div', 'alt-filename', basename(img.file)));
      meta.appendChild(el('div', 'alt-path', img.chapter));
      const input = el('input', 'input');
      input.type = 'text';
      input.value = img.alt || '';
      input.setAttribute('placeholder', L('alt.altPlaceholder'));
      input.setAttribute('data-i18n-placeholder', 'alt.altPlaceholder');
      input.classList.add('alt-input');
      input.addEventListener('input', function () {
        const entry = state.alts[img.file] || { alt: '', decorative: false };
        const wasMissing = !entry.decorative && !(entry.alt || '').trim();
        entry.alt = input.value;
        state.alts[img.file] = entry;
        const isMissing = !entry.decorative && !(entry.alt || '').trim();
        if (wasMissing !== isMissing) { state.altRemaining += isMissing ? 1 : -1; renderAltCount(); }
      });
      const decorativeLabel = el('label', 'checkbox');
      const cb = el('input');
      cb.type = 'checkbox';
      cb.classList.add('alt-decorative');
      cb.checked = img.decorative;
      cb.addEventListener('change', function () {
        const entry = state.alts[img.file] || { alt: '', decorative: false };
        const wasMissing = !entry.decorative && !(entry.alt || '').trim();
        entry.decorative = cb.checked;
        state.alts[img.file] = entry;
        input.disabled = cb.checked;
        const isMissing = !entry.decorative && !(entry.alt || '').trim();
        if (wasMissing !== isMissing) { state.altRemaining += isMissing ? 1 : -1; renderAltCount(); }
      });
      input.disabled = cb.checked;
      decorativeLabel.appendChild(cb);
      const decoText = el('span', null, L('alt.decorative'));
      decoText.setAttribute('data-i18n', 'alt.decorative');
      decorativeLabel.appendChild(decoText);
      meta.appendChild(input);
      meta.appendChild(decorativeLabel);
      row.appendChild(thumb);
      row.appendChild(meta);
      wrap.appendChild(row);
      state.alts[img.file] = { alt: img.alt || '', decorative: img.decorative };
      if (!img.decorative && !(img.alt || '').trim()) remaining++;
    }
    state.altTotal = audit.images.length;
    state.altRemaining = remaining;
    renderAltCount();
  }

  function renderAltCount() {
    const counter = $('alt-count');
    if (!counter) return;
    counter.textContent = L('alt.count')
      .replace('{remaining}', String(state.altRemaining))
      .replace('{total}', String(state.altTotal));
  }

  function markAllRemainingDecorative() {
    const rows = document.querySelectorAll('.alt-row');
    let n = 0;
    for (const row of rows) {
      const file = row.getAttribute('data-file');
      const cur = state.alts[file] || { alt: '', decorative: false };
      if (cur.decorative || (cur.alt || '').trim()) continue;
      state.alts[file] = { alt: '', decorative: true };
      const cb = row.querySelector('.alt-decorative');
      const input = row.querySelector('.alt-input');
      if (cb) cb.checked = true;
      if (input) input.disabled = true;
      n++;
    }
    state.altRemaining = Math.max(0, state.altRemaining - n);
    renderAltCount();
    if (n > 0) showToast(L('alt.markedDecorative').replace('{n}', String(n)));
  }

  function guessMime(name) {
    const ext = (name.split('.').pop() || '').toLowerCase();
    const map = { png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', svg: 'image/svg+xml', webp: 'image/webp' };
    return map[ext] || 'image/png';
  }

  function renderResultStrip(before, after) {
    const strip = $('result-strip');
    const beforeEl = $('result-before');
    const afterEl = $('result-after');
    if (!before || !after) { strip.hidden = true; return; }
    beforeEl.textContent = L('result.beforeLabel') + ': ' + (before.failCount > 0 ? 'FAIL' : 'PASS') + ' (' + before.passCount + '/12)';
    beforeEl.className = 'result-badge ' + (before.failCount > 0 ? 'fail' : 'pass');
    afterEl.textContent = L('result.afterLabel') + ': ' + (after.failCount > 0 ? 'FAIL' : 'PASS') + ' (' + after.passCount + '/12)';
    afterEl.className = 'result-badge ' + (after.failCount > 0 ? 'fail' : 'pass');
    strip.hidden = false;
  }

  function renderStructure() {
    const audit = state.audit;
    const tree = $('heading-tree');
    const tables = $('tables-links');
    const css = $('css-zoom');
    tree.textContent = '';
    tables.textContent = '';
    css.textContent = '';

    if (!audit) {
      tree.appendChild(el('div', 'card-desc', L('msg.noFile')));
      return;
    }

    // heading tree
    let hasHeadings = false;
    for (const sp of audit.spine) {
      if (sp.headings && sp.headings.length) {
        hasHeadings = true;
        const fileLabel = el('div', 'outline-file', sp.href);
        tree.appendChild(fileLabel);
        let prev = 0;
        for (const h of sp.headings) {
          const skip = prev > 0 && h.level > prev + 1;
          const item = el('div', 'outline-item' + (skip ? ' skip' : ''));
          item.textContent = 'h' + h.level + ' · ' + (h.text || '');
          tree.appendChild(item);
          prev = h.level;
        }
      }
    }
    if (!hasHeadings) tree.appendChild(el('div', 'card-desc', L('msg.noHeadings')));

    // tables & links
    function issueRow(issue) {
      const row = el('div', 'issue-row warn');
      row.appendChild(el('span', 'issue-badge', 'WARN'));
      row.appendChild(el('span', null, L('struct.' + issue.kind) + ' — ' + issue.file));
      return row;
    }
    if (audit.tableIssues && audit.tableIssues.length) for (const i of audit.tableIssues) tables.appendChild(issueRow(i));
    if (audit.linkIssues && audit.linkIssues.length) for (const i of audit.linkIssues) tables.appendChild(issueRow(i));
    if ((!audit.tableIssues || !audit.tableIssues.length) && (!audit.linkIssues || !audit.linkIssues.length)) {
      tables.appendChild(el('div', 'card-desc', L('msg.noIssues')));
    }

    // css zoom
    if (audit.cssIssues && audit.cssIssues.length) {
      for (const c of audit.cssIssues) css.appendChild(issueRow(c));
    } else {
      css.appendChild(el('div', 'card-desc', L('msg.noIssues')));
    }
  }

  function renderOnixPanel() {
    const wrap = $('onix-codes');
    wrap.textContent = '';
    let auditFeatures = [];
    if (state.audit && state.audit.meta) {
      const f = state.audit.meta.features || [];
      auditFeatures = f;
    }
    for (const feat of ONIX_FEATURES) {
      const label = el('label', 'checkbox');
      const cb = el('input');
      cb.type = 'checkbox';
      cb.value = feat.code;
      cb.classList.add('onix-code');
      // auto-select based on audit where possible
      if (feat.key === 'altText') cb.checked = auditFeatures.indexOf('alternativeText') >= 0;
      else if (feat.key === 'toc') cb.checked = auditFeatures.indexOf('tableOfContents') >= 0 || feat.def;
      else if (feat.key === 'readingOrder') cb.checked = auditFeatures.indexOf('readingOrder') >= 0 || feat.def;
      else if (feat.key === 'structural') cb.checked = auditFeatures.indexOf('structuralNavigation') >= 0 || feat.def;
      else if (feat.key === 'wcagAA') cb.checked = true;
      else cb.checked = feat.def;
      cb.addEventListener('change', updateOnixOutput);
      label.appendChild(cb);
      label.appendChild(el('span', null, feat.code + ' — ' + feat.label));
      wrap.appendChild(label);
    }
    updateOnixOutput();
  }

  function updateOnixOutput() {
    const selected = [];
    for (const cb of document.querySelectorAll('.onix-code')) {
      if (cb.checked) selected.push(cb.value);
    }
    $('onix-output').value = generateOnixXml(selected);
  }

  function updateStatementOutput() {
    const input = {
      publisher: $('stmt-publisher').value,
      website: $('stmt-website').value,
      email: $('stmt-email').value,
      title: $('stmt-title').value
    };
    $('stmt-output').value = buildAccessibilityStatement(input);
  }

  /* ----------------------------------------------------------------------
     14. Load / fix / download flows
     ---------------------------------------------------------------------- */
  function clearLoaded() {
    state.loaded = null;
    state.audit = null;
    state.alts = {};
    for (const u of state.objectUrls) { try { URL.revokeObjectURL(u); } catch (e) {} }
    state.objectUrls = [];
    $('filebar').hidden = true;
    $('alt-editor-card').hidden = true;
    $('alt-rows').textContent = '';
    $('checks').textContent = '';
    $('result-strip').hidden = true;
    $('heading-tree').textContent = '';
    $('tables-links').textContent = '';
    $('css-zoom').textContent = '';
  }

  async function loadB64(b64, name, size) {
    clearLoaded();
    try {
      const bytes = b64ToBytes(b64);
      const audit = await runAudit(bytes);
      state.loaded = { name: name, size: size || bytes.length, b64: b64 };
      state.audit = audit;
      // config defaults
      const lang = audit.language || 'en';
      $('cfg-lang').value = lang;
      if (!($('cfg-summary').value || '').trim()) {
        $('cfg-summary').value = I18N[state.lang]['config.summaryDefault'] || I18N.en['config.summaryDefault'];
      }
      renderChecks(audit);
      renderAltEditor(audit);
      renderResultStrip(null, null);
      renderStructure();
      renderOnixPanel();
      // filebar
      $('filebar-name').textContent = name || 'demo.epub';
      $('filebar-size').textContent = formatSize(state.loaded.size);
      $('filebar').hidden = false;
      return audit;
    } catch (e) {
      clearLoaded();
      showToast(localizeError(e), true);
      throw e;
    }
  }

  function formatSize(n) {
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    return (n / 1024 / 1024).toFixed(2) + ' MB';
  }

  function collectConfig() {
    const hazards = [];
    if ($('cfg-hazard-none').checked) hazards.push('none');
    if ($('cfg-hazard-flash').checked) hazards.push('noFlashingHazard');
    if ($('cfg-hazard-motion').checked) hazards.push('noMotionSimulationHazard');
    if ($('cfg-hazard-sound').checked) hazards.push('noSoundHazard');
    if (hazards.length === 0) hazards.push('none');
    return {
      language: ($('cfg-lang').value || 'en').trim().toLowerCase() || 'en',
      conformance: $('cfg-conformance').value,
      hazards: hazards,
      summary: $('cfg-summary').value,
      certifiedBy: ($('cfg-certified').value || '').trim(),
      fixLang: $('cfg-fix-lang').checked,
      fixTitle: $('cfg-fix-title').checked,
      fixRoles: $('cfg-fix-roles').checked,
      fixAlt: $('cfg-fix-alt').checked,
      alts: state.alts,
      fallbackTitle: state.audit ? state.audit.title : ''
    };
  }

  function downloadBytes(bytes, name, mime) {
    const blob = new Blob([bytes], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 2000);
  }

  async function handleFix() {
    if (!state.loaded) { showToast(L('msg.noFile'), true); return; }
    if (!state.pro && state.freeUsed >= FREE_TOTAL) { $('limit-modal').showModal(); return; }
    const btn = $('fix-btn');
    const originalLabel = btn.textContent;
    btn.disabled = true;
    btn.setAttribute('aria-busy', 'true');
    btn.textContent = L('msg.fixing');
    try {
      const config = collectConfig();
      const fixedB64 = await fixEpub(state.loaded.b64, config);
      const after = await runAudit(b64ToBytes(fixedB64));
      renderResultStrip(state.audit, after);
      const base = (state.loaded.name || 'epub').replace(/\.epub$/i, '');
      downloadBytes(b64ToBytes(fixedB64), base + '-eaa-fixed.epub', 'application/epub+zip');
      if (!state.pro) { state.freeUsed++; saveState(); renderQuota(); }
      showToast(L('msg.fixed'));
      $('result-strip').scrollIntoView({ behavior: 'smooth', block: 'center' });
    } catch (e) {
      showToast(localizeError(e, 'msg.loadError'), true);
    } finally {
      btn.disabled = false;
      btn.removeAttribute('aria-busy');
      btn.textContent = originalLabel;
    }
  }

  /* ----------------------------------------------------------------------
     15. Batch mode (Pro)
     ---------------------------------------------------------------------- */
  // Spreadsheet-formula-injection safe CSV cell escaping (OWASP): cells that
  // begin with =,+,-,@ or a tab are prefixed with a single quote; cells that
  // contain a comma/quote/newline are double-quoted.
  function csvCell(v) {
    let s = String(v == null ? '' : v);
    if (/^[=+\-@\t]/.test(s)) s = "'" + s;
    if (/[",\r\n]/.test(s)) s = '"' + s.replace(/"/g, '""') + '"';
    return s;
  }

  async function buildBatchZip(items, config, onProgress) {
    // items: [{ name, b64 }]
    const fixed = [];
    const reportRows = [['file', 'before', 'after', 'language', 'alts_fixed', 'status']];
    const total = items.length;
    for (let i = 0; i < total; i++) {
      const it = items[i];
      // Yield to the browser event loop between files so the progress bar
      // paints and the tab stays responsive even for a 200-EPUB batch.
      await new Promise(function (r) { setTimeout(r, 0); });
      try {
        const before = await runAudit(b64ToBytes(it.b64));
        const fixedB64 = await fixEpub(it.b64, config);
        const after = await runAudit(b64ToBytes(fixedB64));
        const base = (it.name || 'epub').replace(/\.epub$/i, '');
        const outName = base + '-eaa-fixed.epub';
        fixed.push({ name: outName, data: b64ToBytes(fixedB64) });
        reportRows.push([
          it.name, before.passCount + '/12', after.passCount + '/12',
          (before.language || ''), String((before.images || []).filter(function (i) { return !i.hasAlt; }).length), after.failCount === 0 ? 'fixed' : 'review'
        ]);
      } catch (e) {
        reportRows.push([it.name, '-', '-', '-', '-', 'skipped-error']);
      }
      if (onProgress) onProgress(i + 1, total, it.name);
    }
    const csv = reportRows.map(function (r) { return r.map(csvCell).join(','); }).join('\n');
    const entries = [];
    entries.push({ name: 'mimetype', store: true, data: new TextEncoder().encode('application/zip') });
    for (const f of fixed) entries.push({ name: f.name, data: f.data });
    entries.push({ name: 'eaa-compliance-report.csv', data: new TextEncoder().encode(csv) });
    const zipBytes = await writeZip(entries);
    return { b64: bytesToB64(zipBytes), csv: csv };
  }

  /* ----------------------------------------------------------------------
     16. License / Paddle
     ---------------------------------------------------------------------- */
  function loadPaddle() {
    if (window.Paddle) return Promise.resolve(window.Paddle);
    return new Promise(function (resolve, reject) {
      const s = document.createElement('script');
      s.src = 'https://cdn.paddle.com/paddle/v2/paddle.js';
      s.onload = function () {
        try {
          window.Paddle.Initialize({
            token: PADDLE_CLIENT_TOKEN,
            eventCallback: function (ev) {
              if (ev && ev.name === 'checkout.completed') {
                showToast('Payment confirmed! Your Pro license key has been emailed to you.');
              }
            }
          });
          resolve(window.Paddle);
        } catch (e) { reject(e); }
      };
      s.onerror = function () { reject(new Error('Paddle failed to load')); };
      document.head.appendChild(s);
    });
  }
  function openCheckout() {
    if (PADDLE_PRICE_ID.indexOf('REPLACE') === 0) {
      window.location.href = 'legal.html#pricing';
      return;
    }
    const proModal = $('#pro-modal');
    if (proModal && proModal.open) proModal.close();
    loadPaddle().then(function () {
      window.Paddle.Checkout.open({
        items: [{ priceId: PADDLE_PRICE_ID, quantity: 1 }],
        settings: {
          displayMode: 'overlay',
          theme: state.theme === 'light' ? 'light' : 'dark',
          locale: state.lang || 'en'
        }
      });
    }).catch(function (e) {
      showToast(e && e.message ? e.message : 'Checkout unavailable', true);
    });
  }

  function activateLicense(key) {
    if (validateLicenseKey(key)) {
      state.pro = true;
      saveState();
      renderQuota();
      $('pro-modal').close();
      showToast(L('msg.proActivated'));
      return true;
    }
    showToast(L('msg.invalidKey'), true);
    return false;
  }

  /* ----------------------------------------------------------------------
     17. Tab / theme / lang wiring + event listeners
     ---------------------------------------------------------------------- */
  function switchTab(name) {
    const tabs = { audit: $('panel-audit'), structure: $('panel-structure'), onix: $('panel-onix') };
    const buttons = { audit: $('tab-audit'), structure: $('tab-structure'), onix: $('tab-onix') };
    for (const k of Object.keys(tabs)) {
      const active = (k === name);
      tabs[k].hidden = !active;
      buttons[k].classList.toggle('active', active);
      buttons[k].setAttribute('aria-selected', active ? 'true' : 'false');
      buttons[k].tabIndex = active ? 0 : -1;
    }
  }

  function bindEvents() {
    // tabs
    for (const id of ['audit', 'structure', 'onix']) {
      $('tab-' + id).addEventListener('click', function () { switchTab(id); });
    }
    // ARIA tabs pattern: ArrowLeft/ArrowRight move focus + selection (roving tabindex).
    const tabOrder = ['audit', 'structure', 'onix'];
    document.querySelector('.tabs').addEventListener('keydown', function (e) {
      if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
      e.preventDefault();
      const current = e.target && e.target.getAttribute ? e.target.getAttribute('data-tab') : null;
      let idx = tabOrder.indexOf(current);
      if (idx < 0) idx = 0;
      idx = e.key === 'ArrowRight' ? (idx + 1) % tabOrder.length : (idx - 1 + tabOrder.length) % tabOrder.length;
      switchTab(tabOrder[idx]);
      $('tab-' + tabOrder[idx]).focus();
    });
    // theme
    $('theme-toggle').addEventListener('click', function () {
      state.theme = state.theme === 'dark' ? 'light' : 'dark';
      applyTheme(); saveState();
    });
    // language
    $('lang-select').addEventListener('change', function () {
      state.lang = $('lang-select').value;
      applyI18n(); saveState();
      if (state.audit) { renderChecks(state.audit); renderStructure(); renderOnixPanel(); renderAltCount(); }
    });
    $('lang-select').value = state.lang;

    // dropzone + file input
    const dropzone = $('dropzone');
    const fileInput = $('file-input');
    const fileInputBatch = $('file-input-batch');
    // Pro users get the multi-file picker ("Batch up to 200 EPUBs"); Free users
    // get the single-file picker. Both inputs feed the same handleFiles() path.
    const picker = function () { return state.pro ? fileInputBatch : fileInput; };
    dropzone.addEventListener('click', function () { picker().click(); });
    dropzone.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); picker().click(); } });
    dropzone.addEventListener('dragover', function (e) { e.preventDefault(); dropzone.classList.add('dragover'); });
    dropzone.addEventListener('dragleave', function () { dropzone.classList.remove('dragover'); });
    dropzone.addEventListener('drop', function (e) {
      e.preventDefault(); dropzone.classList.remove('dragover');
      handleFiles(e.dataTransfer.files);
    });
    fileInput.addEventListener('change', function () { handleFiles(fileInput.files); fileInput.value = ''; });
    fileInputBatch.addEventListener('change', function () { handleFiles(fileInputBatch.files); fileInputBatch.value = ''; });

    // demo buttons
    $('demo-fail').addEventListener('click', async function () {
      loadB64(await synthesizeEpubDemo('fail'), 'non-compliant-demo.epub', 0);
    });
    $('demo-pass').addEventListener('click', async function () {
      loadB64(await synthesizeEpubDemo('pass'), 'compliant-demo.epub', 0);
    });
    $('filebar-clear').addEventListener('click', clearLoaded);

    // fix
    $('fix-btn').addEventListener('click', handleFix);

    // alt-text editor helper
    $('alt-mark-decorative').addEventListener('click', markAllRemainingDecorative);

    // export reports
    $('export-json').addEventListener('click', function () {
      if (!state.audit) { showToast(L('msg.noFile'), true); return; }
      downloadBytes(new TextEncoder().encode(JSON.stringify(state.audit, null, 2)), 'eaa-audit-report.json', 'application/json');
    });
    $('export-txt').addEventListener('click', function () {
      if (!state.audit) { showToast(L('msg.noFile'), true); return; }
      const lines = state.audit.checks.map(function (c) { return c.status.toUpperCase() + ' #' + c.id + ' ' + L('check.' + c.id + '.title') + ' — ' + c.detail; });
      downloadBytes(new TextEncoder().encode(lines.join('\n')), 'eaa-audit-report.txt', 'text/plain');
    });

    // ONIX + statement
    $('onix-copy').addEventListener('click', async function () {
      try { await navigator.clipboard.writeText($('onix-output').value); showToast(L('msg.copied')); }
      catch (e) { $('onix-output').select(); }
    });
    $('onix-download').addEventListener('click', function () {
      downloadBytes(new TextEncoder().encode($('onix-output').value), 'onix-196-snippet.xml', 'application/xml');
    });
    $('stmt-copy').addEventListener('click', async function () {
      try { await navigator.clipboard.writeText($('stmt-output').value); showToast(L('msg.copied')); }
      catch (e) { $('stmt-output').select(); }
    });
    $('stmt-download').addEventListener('click', function () {
      downloadBytes(new TextEncoder().encode($('stmt-output').value), 'accessibility.html', 'text/html');
    });
    for (const id of ['stmt-publisher', 'stmt-website', 'stmt-email', 'stmt-title']) {
      $(id).addEventListener('input', updateStatementOutput);
    }
    updateStatementOutput();

    // license modals
    $('pro-btn').addEventListener('click', function () {
      if (state.pro) { state.pro = false; saveState(); renderQuota(); showToast(L('msg.proDeactivated')); return; }
      $('pro-modal').showModal();
    });
    $('limit-unlock').addEventListener('click', function () { $('limit-modal').close(); $('pro-modal').showModal(); });
    $('limit-close').addEventListener('click', function () { $('limit-modal').close(); });
    $('license-close').addEventListener('click', function () { $('pro-modal').close(); });
    $('license-buy').addEventListener('click', function () { $('pro-modal').close(); openCheckout(); });
    $('license-activate').addEventListener('click', function () { activateLicense($('license-input').value); });
  }

  async function handleFiles(files) {
    let list = Array.prototype.slice.call(files).filter(function (f) { return /\.epub$/i.test(f.name); });
    if (list.length === 0) { showToast(L('msg.invalidEpub'), true); return; }
    if (list.length > 200) list = list.slice(0, 200); // Pro batch ceiling (matches UI copy)
    if (list.length > 1 && !state.pro) {
      showToast(L('topbar.quotaFree').replace('{left}', Math.max(0, FREE_TOTAL - state.freeUsed)).replace('{total}', FREE_TOTAL) + ' — Pro ' + L('config.fixBtn'), true);
      return;
    }
    if (list.length > 1 && state.pro) { await handleBatch(list); return; }
    const f = list[0];
    if (f.size > MAX_EPUB_BYTES) { showToast(L('msg.tooLarge'), true); return; }
    try {
      const buf = await f.arrayBuffer();
      await loadB64(bytesToB64(new Uint8Array(buf)), f.name, f.size);
    } catch (e) {
      showToast(localizeError(e), true);
    }
  }

  async function handleBatch(files) {
    const prog = $('batch-progress');
    prog.hidden = false;
    $('batch-fill').style.width = '0%';
    const config = collectConfig();
    const items = [];
    for (let i = 0; i < files.length; i++) {
      if (files[i].size > MAX_EPUB_BYTES) {
        showToast(L('msg.tooLarge'), true);
        prog.hidden = true;
        return;
      }
      const buf = await files[i].arrayBuffer();
      items.push({ name: files[i].name, b64: bytesToB64(new Uint8Array(buf)) });
    }
    try {
      const out = await buildBatchZip(items, config, function (done, total, name) {
        $('batch-fill').style.width = Math.round(done / total * 100) + '%';
        $('batch-label').textContent = L('msg.batchProgress').replace('{done}', done).replace('{total}', total) + ' · ' + name;
      });
      $('batch-fill').style.width = '100%';
      $('batch-label').textContent = L('msg.batchDone') + ' (' + items.length + ')';
      downloadBytes(b64ToBytes(out.b64), 'eaa-batch-fixed.zip', 'application/zip');
    } catch (e) {
      showToast(localizeError(e, 'msg.loadError'), true);
    }
    setTimeout(function () { prog.hidden = true; }, 2500);
  }

  /* ----------------------------------------------------------------------
     18. Boot
     ---------------------------------------------------------------------- */
  function boot() {
    loadState();
    // URL params
    const params = new URLSearchParams(window.location.search);
    const langParam = params.get('lang');
    if (langParam && I18N[langParam]) state.lang = langParam;
    applyTheme();
    applyI18n();
    bindEvents();
    switchTab('audit');
    renderOnixPanel();

    // test hook
    window.__eaa = {
      I18N: I18N,
      synthesizeEpubDemo: synthesizeEpubDemo,
      auditEpub: function (b64) { return runAudit(b64ToBytes(b64)); },
      fixEpub: fixEpub,
      readZipNames: async function (b64) {
        const zip = parseZip(b64ToBytes(b64));
        return zip.entries.map(function (e) { return { name: e.name, method: e.method }; });
      },
      readZipEntry: async function (b64, name) { return bytesToB64(await readEntryBytes(parseZip(b64ToBytes(b64)), name)); },
      b64decode: b64ToBytes,
      b64encode: function (bytes) { return bytesToB64(bytes); },
      resolveImagePath: resolveImagePath,
      _writeZip: async function (entries) { return bytesToB64(await writeZip(entries)); },
      validateLicenseKey: validateLicenseKey,
      getState: function () { return { pro: state.pro, freeLeft: Math.max(0, FREE_TOTAL - state.freeUsed), freeTotal: FREE_TOTAL, freeUsed: state.freeUsed, lang: state.lang, theme: state.theme, loaded: !!state.loaded }; },
      generateOnixXml: generateOnixXml,
      buildAccessibilityStatement: buildAccessibilityStatement,
      buildBatchZip: buildBatchZip
    };

    // auto-demo via ?demo=
    const demoParam = params.get('demo');
    if (demoParam === 'fail') synthesizeEpubDemo('fail').then(function (b64) { return loadB64(b64, 'non-compliant-demo.epub', 0); });
    else if (demoParam === 'pass') synthesizeEpubDemo('pass').then(function (b64) { return loadB64(b64, 'compliant-demo.epub', 0); });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
