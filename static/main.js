// Owner: Person 3 (Frontend)

const USE_MOCK = false;

/* ==========================================================================
   Cinder frontend — Playfair & DES
   --------------------------------------------------------------------------
   USE_MOCK = true  -> every /api/* call is answered in the browser by a demo
                       stub. Nothing is encrypted or stored on a server.
   USE_MOCK = false -> real fetch() calls to the Flask backend.

   Security notes:
   - Playfair keywords, DES keys, and link passwords live only in form fields
     and memory. They are never persisted to localStorage/sessionStorage.
   - User-provided content is written with textContent, never innerHTML.
   ========================================================================== */

(function () {
  'use strict';

  /* ------------------------------------------------------------------ *
   * Constants
   * ------------------------------------------------------------------ */
  const MAX_FILE_BYTES = 16 * 1024 * 1024;
  const MAX_TEXT_CHARS = 5000;
  const MOCK_PASSWORD = 'cinder2026';
  const MOCK_DROPS_STORE = 'cinder_mock_drops';

  const API = {
    keysGenerate: '/api/keys/generate',
    drop: '/api/drop',
    benchmark: '/api/benchmark',
    info: (id) => '/api/drop/' + encodeURIComponent(id) + '/info',
    unlock: (id) => '/api/drop/' + encodeURIComponent(id) + '/unlock',
  };

  const ALGO_LABELS = {
    PLAYFAIR: 'Playfair (5×5)',
    DES: 'DES-CBC (64-bit)',
  };

  /* ------------------------------------------------------------------ *
   * Small DOM & validation helpers
   * ------------------------------------------------------------------ */
  const $ = (selector, root) => (root || document).querySelector(selector);

  function formatBytes(bytes) {
    if (!Number.isFinite(bytes)) return '-';
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
    return (bytes / (1024 * 1024)).toFixed(2) + ' MB';
  }

  function pad2(n) { return String(n).padStart(2, '0'); }

  function isNetworkError(err) { return err instanceof TypeError; }

  function errorMessage(err) {
    if (isNetworkError(err)) return 'Could not reach the server. Check your connection and try again.';
    return (err && err.message) ? err.message : 'Something went wrong. Please try again.';
  }

  function isValidDesKey(raw) {
    if (typeof raw !== 'string' || !raw) return false;
    const trimmed = raw.trim();
    if (/^[0-9a-fA-F]{16}$/.test(trimmed)) return true;
    const enc = new TextEncoder();
    return enc.encode(raw).length === 8 || enc.encode(trimmed).length === 8;
  }

  function randomHexBytes(n) {
    const bytes = new Uint8Array(n);
    crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  }

  function hexToGroupedBits(hexStr) {
    const clean = String(hexStr || '').replace(/[^0-9a-fA-F]/g, '');
    const groups = [];
    for (let i = 0; i < clean.length; i += 2) {
      const byteVal = parseInt(clean.slice(i, i + 2), 16);
      if (Number.isFinite(byteVal)) {
        groups.push('Byte ' + (i / 2 + 1) + ' (0x' + clean.slice(i, i + 2).toUpperCase() + '): ' + byteVal.toString(2).padStart(8, '0'));
      }
    }
    return groups.join('\n');
  }

  /* ------------------------------------------------------------------ *
   * Toasts
   * ------------------------------------------------------------------ */
  const TOAST_ICONS = {
    success: 'bi-check-circle',
    danger: 'bi-x-octagon',
    info: 'bi-info-circle',
    warning: 'bi-exclamation-triangle',
  };

  function showToast(message, type) {
    const stack = $('#toastStack');
    if (!stack) return;
    const kind = TOAST_ICONS[type] ? type : 'info';

    const toast = document.createElement('div');
    toast.className = 'toast-x ' + kind;
    toast.setAttribute('role', kind === 'danger' ? 'alert' : 'status');

    const icon = document.createElement('i');
    icon.className = 'bi ' + TOAST_ICONS[kind];
    icon.setAttribute('aria-hidden', 'true');

    const text = document.createElement('div');
    text.className = 't-msg';
    text.textContent = message;

    const close = document.createElement('button');
    close.type = 'button';
    close.className = 't-close';
    close.setAttribute('aria-label', 'Dismiss notification');
    close.textContent = '\u00d7';

    const remove = () => toast.remove();
    close.addEventListener('click', remove);

    toast.append(icon, text, close);
    stack.appendChild(toast);
    while (stack.children.length > 4) stack.firstElementChild.remove();
    setTimeout(remove, kind === 'danger' ? 9000 : 5000);
  }

  /* ------------------------------------------------------------------ *
   * Button loading state & Clipboard
   * ------------------------------------------------------------------ */
  function setLoading(button, isLoading, loadingText) {
    if (!button) return;
    const label = $('.btn-label', button);
    if (isLoading) {
      button.disabled = true;
      button.setAttribute('aria-busy', 'true');
      if (label) {
        button.dataset.originalLabel = label.textContent;
        if (loadingText) label.textContent = loadingText;
      }
      if (!$('.btn-spinner', button)) {
        const spinner = document.createElement('span');
        spinner.className = 'btn-spinner';
        spinner.setAttribute('aria-hidden', 'true');
        button.prepend(spinner);
      }
    } else {
      button.disabled = false;
      button.removeAttribute('aria-busy');
      const spinner = $('.btn-spinner', button);
      if (spinner) spinner.remove();
      if (label && button.dataset.originalLabel) {
        label.textContent = button.dataset.originalLabel;
        delete button.dataset.originalLabel;
      }
    }
  }

  async function copyToClipboard(text, button, successMessage) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        const helper = document.createElement('textarea');
        helper.value = text;
        helper.setAttribute('readonly', '');
        helper.style.position = 'fixed';
        helper.style.opacity = '0';
        document.body.appendChild(helper);
        helper.select();
        const ok = document.execCommand('copy');
        helper.remove();
        if (!ok) throw new Error('copy failed');
      }
      showToast(successMessage || 'Copied to clipboard.', 'success');
      flashLabel(button, 'Copied');
    } catch (err) {
      showToast('Could not copy automatically. Select the text and copy it manually.', 'danger');
    }
  }

  function flashLabel(button, text) {
    const label = button && $('.btn-label', button);
    if (!label || button.dataset.flashing) return;
    const original = label.textContent;
    button.dataset.flashing = '1';
    label.textContent = text;
    setTimeout(() => {
      label.textContent = original;
      delete button.dataset.flashing;
    }, 1500);
  }

  /* ------------------------------------------------------------------ *
   * File download helpers
   * ------------------------------------------------------------------ */
  function sanitizeFilename(name, fallback) {
    const cleaned = String(name || '')
      .replace(/[\\/:*?"<>|\u0000-\u001f]/g, '_')
      .replace(/^\.+/, '')
      .trim()
      .slice(0, 200);
    return cleaned || fallback || 'download.bin';
  }

  function downloadBlob(blob, filename) {
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = sanitizeFilename(filename);
    link.style.display = 'none';
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function filenameFromDisposition(header) {
    if (!header) return '';
    const star = /filename\*=UTF-8''([^;]+)/i.exec(header);
    if (star) { try { return decodeURIComponent(star[1]); } catch (e) { /* fall through */ } }
    const plain = /filename="?([^";]+)"?/i.exec(header);
    return plain ? plain[1] : '';
  }

  /* ------------------------------------------------------------------ *
   * API layer
   * ------------------------------------------------------------------ */
  async function apiRequest(path, options) {
    const opts = options || {};
    const method = opts.method || 'GET';
    if (USE_MOCK) return mockApi(path, method, opts);

    const init = { method: method, headers: { Accept: 'application/json, application/octet-stream, */*' } };
    if (opts.json) {
      init.headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(opts.json);
    } else if (opts.formData) {
      init.body = opts.formData;
    }
    return fetch(path, init);
  }

  async function readJson(response) {
    try { return await response.json(); } catch (e) { return null; }
  }

  async function describeFailure(response) {
    const data = await readJson(response);
    const serverMessage = data && (data.error || data.message);
    if (typeof serverMessage === 'string' && serverMessage) return serverMessage;
    return 'The server returned an error (HTTP ' + response.status + '). Please try again.';
  }

  function pick(obj, keys) {
    for (const key of keys) {
      if (obj && obj[key] !== undefined && obj[key] !== null) return obj[key];
    }
    return undefined;
  }

  function normalizeCreate(data, fallbackAlgo) {
    if (!data || typeof data !== 'object') return null;
    const dropId = pick(data, ['drop_id', 'id']);
    let link = pick(data, ['link', 'url', 'share_link', 'share_url']);
    if (typeof link !== 'string' && typeof dropId === 'string') link = location.origin + '/drop/' + encodeURIComponent(dropId);
    if (typeof link !== 'string' || !link) return null;
    if (link.charAt(0) === '/') link = location.origin + link;
    const algo = String(pick(data, ['algo']) || fallbackAlgo || 'PLAYFAIR').toUpperCase();
    return {
      dropId: dropId,
      algo: algo,
      link: link,
      timeMs: Number(pick(data, ['time_ms', 'encryption_ms', 'encryption_time_ms', 'encryption_time'])),
      size: Number(pick(data, ['size_bytes', 'ciphertext_size', 'ciphertext_bytes', 'size'])),
    };
  }

  function normalizeBenchRow(raw, fallbackName, fallbackKey) {
    if (!raw || typeof raw !== 'object') return null;
    const time = Number(pick(raw, ['time_ms', 'encryption_ms', 'encryption_time_ms', 'encryption_time']));
    const size = Number(pick(raw, ['size_bytes', 'output_size', 'output_bytes', 'ciphertext_size', 'size']));
    if (!Number.isFinite(time) || !Number.isFinite(size)) return null;
    const keySize = pick(raw, ['key_size', 'key_bits']);
    return {
      name: String(pick(raw, ['algo', 'algorithm', 'name']) || fallbackName),
      keySize: keySize === undefined ? fallbackKey : (typeof keySize === 'number' ? keySize + '-bit' : String(keySize)),
      time: time,
      size: size,
    };
  }

  function normalizeBenchmark(data) {
    if (!data || typeof data !== 'object') return null;
    const pf = normalizeBenchRow(data.playfair || data.PLAYFAIR, 'Playfair', '5×5 Matrix');
    const des = normalizeBenchRow(data.des || data.DES, 'DES-CBC', '64-bit (56-bit eff.)');
    if (!pf && !des) return null;
    return { playfair: pf, des: des };
  }

  function normalizeInfo(data) {
    if (!data || typeof data !== 'object') return null;
    const algo = String(pick(data, ['algo', 'algorithm']) || '').toUpperCase();
    if (!algo) return null;
    const filename = typeof data.filename === 'string' && data.filename ? data.filename : '';
    const contentType = String(pick(data, ['content_type', 'type']) || '').toLowerCase();
    const maxReads = Math.max(1, Number(pick(data, ['max_reads'])) || 1);
    const rawRemaining = pick(data, ['remaining_reads']);
    const remainingReads = rawRemaining === undefined ? maxReads : Math.max(0, Number(rawRemaining) || 0);
    return {
      algo: algo,
      isFile: contentType === 'file' || Boolean(filename),
      filename: filename,
      expiresAt: pick(data, ['expires_at', 'expires']),
      hasPassword: data.has_password === true,
      maxReads: maxReads,
      remainingReads: remainingReads,
    };
  }

  /* ==========================================================================
     Mock API (DEMO ONLY)
     ========================================================================== */
  const mockPresetExpiry = Date.now() + (29 * 60 + 44) * 1000;

  function mockDelay(ms) { return new Promise((resolve) => setTimeout(resolve, ms)); }

  function mockJson(body, status) {
    return new Response(JSON.stringify(body), {
      status: status || 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  function loadMockDrops() {
    try { return JSON.parse(sessionStorage.getItem(MOCK_DROPS_STORE) || '{}'); } catch (e) { return {}; }
  }

  function saveMockDrop(id, meta) {
    try {
      const all = loadMockDrops();
      all[id] = meta;
      sessionStorage.setItem(MOCK_DROPS_STORE, JSON.stringify(all));
    } catch (e) { /* ignore storage restrictions */ }
  }

  function mockDropMeta(id) {
    const presets = {
      'mock-id-123': { algo: 'PLAYFAIR', content_type: 'text', filename: null, has_password: true, expires_at: new Date(mockPresetExpiry).toISOString() },
    };
    if (presets[id]) return presets[id];
    const saved = loadMockDrops()[id];
    if (saved && new Date(saved.expires_at).getTime() > Date.now()) return saved;
    return null;
  }

  function payloadSizeOf(formData) {
    const file = formData.get('file');
    if (file && typeof file === 'object' && 'size' in file) return file.size;
    return new TextEncoder().encode(String(formData.get('text') || '')).length;
  }

  async function mockApi(path, method, opts) {
    await mockDelay(300 + Math.random() * 300);

    if (path === API.keysGenerate && method === 'POST') {
      return mockJson({ des_key: randomHexBytes(8) }, 200);
    }

    if (path === API.drop && method === 'POST') {
      const fd = opts.formData;
      if (!(fd instanceof FormData)) return mockJson({ error: 'Invalid request.' }, 400);
      const algo = String(fd.get('algo') || '').toUpperCase();
      if (algo !== 'PLAYFAIR' && algo !== 'DES') return mockJson({ error: 'Unknown algorithm.' }, 400);
      if (algo === 'PLAYFAIR' && !/[A-Za-z]/.test(String(fd.get('keyword') || ''))) {
        return mockJson({ error: 'A Playfair keyword is required.' }, 400);
      }
      if (algo === 'DES' && !isValidDesKey(String(fd.get('des_key') || ''))) {
        return mockJson({ error: 'DES key must be 8 characters or 16 hex characters.' }, 400);
      }
      const bytes = payloadSizeOf(fd);
      if (!bytes) return mockJson({ error: 'There is nothing to encrypt.' }, 400);

      const id = 'mock-' + randomHexBytes(4).toLowerCase();
      const days = Number(fd.get('expire_days')) || 0;
      const hours = Number(fd.get('expire_hours')) || 0;
      const mins = Number(fd.get('expire_minutes')) || 0;
      const minutes = (days * 1440 + hours * 60 + mins) || 5;
      const maxReads = Math.max(1, Number(fd.get('max_reads')) || 1);
      saveMockDrop(id, {
        algo: algo,
        content_type: fd.get('type') === 'file' ? 'file' : 'text',
        filename: fd.get('file') && fd.get('file').name ? fd.get('file').name : null,
        has_password: Boolean(fd.get('password')),
        expires_at: new Date(Date.now() + minutes * 60000).toISOString(),
        max_reads: maxReads,
        remaining_reads: maxReads,
      });
      const outSize = algo === 'DES' ? (Math.floor(bytes / 8) + 1) * 8 : (bytes % 2 === 0 ? bytes : bytes + 1);
      return mockJson({
        drop_id: id,
        algo: algo,
        link: location.origin + '/drop/' + id,
        time_ms: Math.round((0.5 + Math.random() * 2.0) * 100) / 100,
        size_bytes: outSize,
      }, 200);
    }

    if (path === API.benchmark && method === 'POST') {
      const fd = opts.formData;
      const bytes = fd instanceof FormData ? payloadSizeOf(fd) : 0;
      if (!bytes) return mockJson({ error: 'There is nothing to benchmark.' }, 400);
      return mockJson({
        playfair: { algo: 'Playfair', key_size: '5x5 Matrix', time_ms: 0.25, size_bytes: bytes % 2 === 0 ? bytes : bytes + 1 },
        des: { algo: 'DES-CBC', key_size: '64-bit (56-bit eff.)', time_ms: 0.85, size_bytes: (Math.floor(bytes / 8) + 1) * 8 },
      });
    }

    const infoMatch = /^\/api\/drop\/([^/]+)\/info$/.exec(path);
    if (infoMatch && method === 'GET') {
      const id = decodeURIComponent(infoMatch[1]);
      const meta = mockDropMeta(id);
      if (!meta) return mockJson({ error: 'Not found.' }, 404);
      return mockJson(Object.assign({ drop_id: id }, meta));
    }

    const unlockMatch = /^\/api\/drop\/([^/]+)\/unlock$/.exec(path);
    if (unlockMatch && method === 'POST') {
      const id = decodeURIComponent(unlockMatch[1]);
      const meta = mockDropMeta(id);
      if (!meta) return mockJson({ error: 'Not found.' }, 404);

      const body = opts.json || {};
      if (meta.has_password && body.password !== MOCK_PASSWORD) return mockJson({ error: 'Incorrect password or key.' }, 401);
      if (meta.algo === 'DES' && !isValidDesKey(String(body.des_key || ''))) return mockJson({ error: 'Incorrect password or key.' }, 401);
      if (meta.algo === 'PLAYFAIR' && !/[A-Za-z]/.test(String(body.keyword || ''))) return mockJson({ error: 'Incorrect password or key.' }, 401);

      if (meta.content_type === 'file') {
        const demoFile = new Blob(['DEMO FILE\nGenerated in browser mock mode.\n'], { type: 'application/octet-stream' });
        return new Response(demoFile, {
          status: 200,
          headers: {
            'Content-Type': 'application/octet-stream',
            'Content-Disposition': 'attachment; filename="' + (meta.filename || 'demo.txt') + '"',
          },
        });
      }
      return mockJson({ text: 'DEMO TEXT: generated in mock mode.' });
    }

    return mockJson({ error: 'Unknown mock endpoint.' }, 404);
  }

  function showMockBanner(page) {
    const banner = $('#mockBanner');
    if (!USE_MOCK || !banner) return;
    let text = 'Demo mode: responses are simulated in your browser. Nothing is really encrypted or destroyed.';
    if (page === 'receive') {
      text += ' Try /drop/mock-id-123 (password ' + MOCK_PASSWORD + ', any Playfair keyword).';
    }
    banner.textContent = text;
    banner.hidden = false;
  }

  /* ==========================================================================
     Page: Key & Square Lab (/keys)
     ========================================================================== */
  function buildPlayfairSquare(keyword) {
    const alphabet = 'ABCDEFGHIKLMNOPQRSTUVWXYZ';
    const seen = [];
    const letters = String(keyword || '').toUpperCase().replace(/J/g, 'I').replace(/[^A-Z]/g, '');
    for (const ch of letters) {
      if (!seen.includes(ch)) seen.push(ch);
    }
    if (!seen.length) return null;
    for (const ch of alphabet) {
      if (!seen.includes(ch)) seen.push(ch);
    }
    const rows = [];
    for (let i = 0; i < 25; i += 5) rows.push(seen.slice(i, i + 5).join('   '));
    return rows.join('\n');
  }

  function initKeysPage() {
    const keywordInput = $('#squareKeyword');
    const squareOut = $('#squareOut');
    const buildBtn = $('#buildSquareBtn');
    const copySquareBtn = $('#copySquareBtn');
    const genServerDesBtn = $('#genServerDesBtn');
    const desKeyOut = $('#desKeyOut');
    const desKeyBitsOut = $('#desKeyBitsOut');
    const copyGeneratedDesBtn = $('#copyGeneratedDesBtn');
    const errorBox = $('#keysError');

    buildBtn.addEventListener('click', () => {
      errorBox.hidden = true;
      const square = buildPlayfairSquare(keywordInput.value);
      if (!square) {
        $('#keysErrorText').textContent = 'Enter a Playfair keyword that contains at least one letter.';
        errorBox.hidden = false;
        squareOut.textContent = 'The square will appear here.';
        copySquareBtn.disabled = true;
        return;
      }
      squareOut.textContent = square;
      copySquareBtn.disabled = false;
    });

    copySquareBtn.addEventListener('click', () => copyToClipboard(squareOut.textContent, copySquareBtn, 'Playfair square copied.'));

    genServerDesBtn.addEventListener('click', async () => {
      errorBox.hidden = true;
      setLoading(genServerDesBtn, true, 'Generating...');
      try {
        const resp = await apiRequest(API.keysGenerate, { method: 'POST' });
        if (!resp.ok) throw new Error(await describeFailure(resp));
        const data = await readJson(resp);
        const keyHex = data && data.des_key ? String(data.des_key).toUpperCase() : randomHexBytes(8);
        desKeyOut.value = keyHex;
        desKeyBitsOut.textContent = hexToGroupedBits(keyHex);
        copyGeneratedDesBtn.disabled = false;
        showToast('64-bit DES key generated.', 'success');
      } catch (err) {
        $('#keysErrorText').textContent = errorMessage(err);
        errorBox.hidden = false;
      } finally {
        setLoading(genServerDesBtn, false);
      }
    });

    copyGeneratedDesBtn.addEventListener('click', () => copyToClipboard(desKeyOut.value, copyGeneratedDesBtn, 'DES key copied.'));
  }

  /* ==========================================================================
     Page: Create and send a secret (/)
     ========================================================================== */
  function initIndexPage() {
    const form = $('#secretForm');
    const tabText = $('#tabText');
    const tabFile = $('#tabFile');
    const panelText = $('#panelText');
    const panelFile = $('#panelFile');
    const textArea = $('#secretText');
    const charCount = $('#charCount');
    const fileInput = $('#secretFile');
    const fileMeta = $('#fileMeta');
    const algoSelect = $('#algo');
    const expireDays = $('#expireDays');
    const expireHours = $('#expireHours');
    const expireMinutes = $('#expireMinutes');
    const maxReadsInput = $('#maxReads');
    const keywordSection = $('#keywordSection');
    const keywordInput = $('#playfairKeyword');
    const desKeySection = $('#desKeySection');
    const desKeyInput = $('#desKeyInput');
    const genDesKeyBtn = $('#genDesKeyBtn');
    const copyDesKeyBtn = $('#copyDesKeyBtn');
    const password = $('#linkPassword');
    const submitBtn = $('#submitBtn');
    const formError = $('#formError');
    const resultCard = $('#resultCard');

    let payloadMode = 'text';

    function setPayloadMode(mode) {
      if (mode === 'file' && algoSelect.value === 'PLAYFAIR') {
        mode = 'text';
      }
      payloadMode = mode;
      const isText = mode === 'text';
      tabText.classList.toggle('is-active', isText);
      tabText.setAttribute('aria-selected', String(isText));
      tabFile.classList.toggle('is-active', !isText);
      tabFile.setAttribute('aria-selected', String(!isText));
      panelText.hidden = !isText;
      panelFile.hidden = isText;
    }

    function syncAlgoUI() {
      const isDes = algoSelect.value === 'DES';
      keywordSection.hidden = isDes;
      desKeySection.hidden = !isDes;
      tabFile.disabled = !isDes;
      if (!isDes && payloadMode === 'file') {
        setPayloadMode('text');
      }
    }

    tabText.addEventListener('click', () => setPayloadMode('text'));
    tabFile.addEventListener('click', () => setPayloadMode('file'));
    algoSelect.addEventListener('change', syncAlgoUI);

    function updateCount() {
      const length = textArea.value.length;
      charCount.textContent = length + ' / ' + MAX_TEXT_CHARS + ' chars';
      charCount.style.color = length > MAX_TEXT_CHARS ? '#b91c1c' : '';
    }
    textArea.addEventListener('input', updateCount);

    fileInput.addEventListener('change', () => {
      const file = fileInput.files && fileInput.files[0];
      if (!file) {
        fileMeta.textContent = 'No file selected.';
        return;
      }
      fileMeta.textContent = file.name + ' (' + formatBytes(file.size) + ')';
    });

    genDesKeyBtn.addEventListener('click', async () => {
      try {
        const resp = await apiRequest(API.keysGenerate, { method: 'POST' });
        if (resp.ok) {
          const data = await readJson(resp);
          if (data && data.des_key) {
            desKeyInput.value = String(data.des_key).toUpperCase();
            showToast('Random 64-bit DES key generated.', 'success');
            return;
          }
        }
      } catch (e) { /* fall back to local CSPRNG */ }
      desKeyInput.value = randomHexBytes(8);
      showToast('Random 64-bit DES key generated.', 'success');
    });

    copyDesKeyBtn.addEventListener('click', () => {
      if (!desKeyInput.value.trim()) {
        showToast('Enter or generate a DES key first.', 'warning');
        return;
      }
      copyToClipboard(desKeyInput.value.trim(), copyDesKeyBtn, 'DES key copied.');
    });

    function validateDropPayload() {
      const algo = algoSelect.value;
      if (payloadMode === 'text') {
        const value = textArea.value;
        if (!value.trim()) return { field: textArea, message: 'Enter the secret text to encrypt.' };
        if (algo === 'PLAYFAIR' && !/[A-Za-z]/.test(value)) {
          return { field: textArea, message: 'Playfair needs at least one letter (A–Z). Switch to DES to encrypt digits or symbols.' };
        }
        if (value.length > MAX_TEXT_CHARS) {
          return { field: textArea, message: 'The text is too long (limit ' + MAX_TEXT_CHARS + ' characters).' };
        }
      } else {
        const file = fileInput.files && fileInput.files[0];
        if (!file) return { field: fileInput, message: 'Choose a file to encrypt.' };
        if (file.size === 0) return { field: fileInput, message: 'The selected file is empty.' };
        if (file.size > MAX_FILE_BYTES) {
          return { field: fileInput, message: 'File exceeds the 16 MB limit (' + formatBytes(file.size) + ').' };
        }
      }

      if (algo === 'PLAYFAIR') {
        const kw = keywordInput.value.trim();
        if (!kw) return { field: keywordInput, message: 'Enter a Playfair keyword.' };
        if (!/[A-Za-z]/.test(kw)) return { field: keywordInput, message: 'The Playfair keyword must contain at least one letter.' };
      } else {
        if (!desKeyInput.value.trim()) return { field: desKeyInput, message: 'Enter or generate a 64-bit DES key.' };
        if (!isValidDesKey(desKeyInput.value)) {
          return { field: desKeyInput, message: 'DES key must be exactly 8 characters (64 bits) or 16 hexadecimal characters.' };
        }
      }
      return null;
    }

    function parseWholeNumber(input) {
      const raw = String(input.value || '').trim();
      if (raw === '') return 0;
      if (!/^\d+$/.test(raw)) return NaN;
      return Number(raw);
    }

    function validateExpiryAndReads() {
      const days = parseWholeNumber(expireDays);
      if (!Number.isInteger(days) || days < 0) return { field: expireDays, message: 'Days must be 0 or a positive whole number.' };
      const hours = parseWholeNumber(expireHours);
      if (!Number.isInteger(hours) || hours < 0) return { field: expireHours, message: 'Hours must be 0 or a positive whole number.' };
      const mins = parseWholeNumber(expireMinutes);
      if (!Number.isInteger(mins) || mins < 0) return { field: expireMinutes, message: 'Minutes must be 0 or a positive whole number.' };

      const totalMinutes = days * 1440 + hours * 60 + mins;
      if (totalMinutes <= 0) return { field: expireMinutes, message: 'Set an expiration time of at least 1 minute.' };
      if (totalMinutes > 365 * 1440) return { field: expireDays, message: 'Expiration time cannot exceed 365 days.' };

      const maxReads = parseWholeNumber(maxReadsInput);
      if (!Number.isInteger(maxReads) || maxReads < 1 || maxReads > 1000) {
        return { field: maxReadsInput, message: 'Max opens must be a whole number between 1 and 1000.' };
      }

      return { days, hours, mins, maxReads };
    }

    function showFormError(message) {
      $('#formErrorText').textContent = message;
      formError.hidden = false;
    }
    function clearFormError() {
      formError.hidden = true;
      [textArea, fileInput, keywordInput, desKeyInput, expireDays, expireHours, expireMinutes, maxReadsInput]
        .forEach((f) => f.removeAttribute('aria-invalid'));
    }
    function markInvalid(problem) {
      problem.field.setAttribute('aria-invalid', 'true');
      problem.field.focus();
    }

    /* --- submit --- */
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      clearFormError();
      resultCard.hidden = true;

      const problem = validateDropPayload();
      if (problem) { showFormError(problem.message); markInvalid(problem); return; }

      const expiryCheck = validateExpiryAndReads();
      if (expiryCheck.field) { showFormError(expiryCheck.message); markInvalid(expiryCheck); return; }

      const algo = algoSelect.value;
      const fd = new FormData();
      fd.append('algo', algo);
      if (payloadMode === 'text') {
        fd.append('type', 'text');
        fd.append('text', textArea.value);
      } else {
        fd.append('type', 'file');
        fd.append('file', fileInput.files[0]);
      }

      if (algo === 'PLAYFAIR') {
        fd.append('keyword', keywordInput.value.trim());
      } else {
        fd.append('des_key', desKeyInput.value.trim());
      }

      if (password.value) fd.append('password', password.value);
      fd.append('expire_days', String(expiryCheck.days));
      fd.append('expire_hours', String(expiryCheck.hours));
      fd.append('expire_minutes', String(expiryCheck.mins));
      fd.append('max_reads', String(expiryCheck.maxReads));

      setLoading(submitBtn, true, 'Encrypting...');
      try {
        const response = await apiRequest(API.drop, { method: 'POST', formData: fd });
        if (!response.ok) throw new Error(await describeFailure(response));
        const result = normalizeCreate(await readJson(response), algo);
        if (!result) throw new Error('The server response did not include a share link.');
        showResult(result);
        showToast(USE_MOCK ? 'Demo link created. Nothing was encrypted.' : 'Burn link created.', USE_MOCK ? 'warning' : 'success');
        textArea.value = '';
        fileInput.value = '';
        fileMeta.textContent = 'No file selected.';
        password.value = '';
        updateCount();
      } catch (err) {
        showFormError(errorMessage(err));
        showToast(errorMessage(err), 'danger');
      } finally {
        setLoading(submitBtn, false);
      }
    });

    function showResult(result) {
      $('#shareLink').value = result.link;
      $('#statAlgo').textContent = ALGO_LABELS[result.algo] || result.algo;
      $('#statTime').textContent = Number.isFinite(result.timeMs) ? result.timeMs + ' ms' : 'n/a';
      $('#statSize').textContent = Number.isFinite(result.size) ? result.size.toLocaleString() + ' bytes' : 'n/a';
      $('#mockResultNote').hidden = !USE_MOCK;

      resultCard.hidden = false;
      resultCard.focus({ preventScroll: true });
      resultCard.scrollIntoView({ block: 'nearest' });
    }

    $('#copyLinkBtn').addEventListener('click', (e) => copyToClipboard($('#shareLink').value, e.currentTarget, 'Link copied.'));

    /* --- Playfair vs. DES benchmark --- */
    const benchBtn = $('#benchBtn');
    const benchBody = $('#benchBody');
    const benchError = $('#benchError');

    function showBenchError(message) {
      $('#benchErrorText').textContent = message;
      benchError.hidden = false;
    }

    benchBtn.addEventListener('click', async () => {
      benchError.hidden = true;
      if (payloadMode !== 'text') {
        showBenchError('Switch to Secret Text above to compare Playfair and DES (Playfair encrypts alphabetic text).');
        return;
      }
      const value = textArea.value;
      if (!value.trim() || !/[A-Za-z]/.test(value)) {
        showBenchError('Enter a text message containing at least one letter (A–Z) above to benchmark Playfair vs. DES.');
        markInvalid({ field: textArea });
        return;
      }
      if (keywordInput.value.trim() && !/[A-Za-z]/.test(keywordInput.value)) {
        showBenchError('Playfair keyword must contain at least one letter.');
        markInvalid({ field: keywordInput });
        return;
      }
      if (desKeyInput.value.trim() && !isValidDesKey(desKeyInput.value)) {
        showBenchError('Entered DES key must be 8 characters or 16 hex characters (or leave blank for a random benchmark key).');
        markInvalid({ field: desKeyInput });
        return;
      }

      const fd = new FormData();
      fd.append('type', 'text');
      fd.append('text', value);
      if (keywordInput.value.trim()) fd.append('keyword', keywordInput.value.trim());
      if (desKeyInput.value.trim()) fd.append('des_key', desKeyInput.value.trim());

      setLoading(benchBtn, true, 'Measuring...');
      try {
        const response = await apiRequest(API.benchmark, { method: 'POST', formData: fd });
        if (!response.ok) throw new Error(await describeFailure(response));
        const rows = normalizeBenchmark(await readJson(response));
        if (!rows || !rows.playfair || !rows.des) throw new Error('The server response did not include Playfair and DES results.');
        renderBenchmark(rows);
        showToast('Playfair vs. DES benchmark finished.', 'success');
      } catch (err) {
        showBenchError(errorMessage(err));
        showToast(errorMessage(err), 'danger');
      } finally {
        setLoading(benchBtn, false);
      }
    });

    function benchRow(row, tagText, tagClass, fast) {
      const tr = document.createElement('tr');

      const nameCell = document.createElement('th');
      nameCell.scope = 'row';
      nameCell.textContent = row.name;
      const tag = document.createElement('span');
      tag.className = 'pill-tag ' + tagClass;
      tag.textContent = tagText;
      nameCell.appendChild(tag);

      const keyCell = document.createElement('td');
      keyCell.className = 'mono';
      keyCell.textContent = row.keySize;

      const timeCell = document.createElement('td');
      const pill = document.createElement('span');
      pill.className = 'pill ' + (fast ? 'pill-fast' : 'pill-slow');
      pill.textContent = row.time + ' ms';
      timeCell.appendChild(pill);

      const sizeCell = document.createElement('td');
      sizeCell.className = 'mono';
      sizeCell.textContent = row.size.toLocaleString() + ' bytes';

      tr.append(nameCell, keyCell, timeCell, sizeCell);
      return tr;
    }

    function renderBenchmark(rows) {
      const pfFaster = rows.playfair.time <= rows.des.time;
      benchBody.replaceChildren(
        benchRow(rows.playfair, 'Classical', 'good', pfFaster),
        benchRow(rows.des, 'Feistel 16R', 'good', !pfFaster)
      );
      $('#benchMockNote').hidden = !USE_MOCK;
    }

    syncAlgoUI();
    updateCount();
  }

  /* ==========================================================================
     Page: Receive a secret (/drop/<drop_id>)
     ========================================================================== */
  function initReceivePage() {
    const wrap = $('.receive-wrap');
    const pathId = decodeURIComponent(location.pathname.split('/').filter(Boolean).pop() || '');
    const dropId = pathId || wrap.dataset.dropId || '';

    const VIEWS = ['loadingView', 'infoCard', 'unlockForm', 'textResult', 'fileResult', 'goneView', 'errorView'];

    const unlockForm = $('#unlockForm');
    const unlockBtn = $('#unlockBtn');
    const passwordInput = $('#unlockPassword');
    const keywordGroup = $('#keywordGroup');
    const keywordInput = $('#playfairKeywordInput');
    const desKeyGroup = $('#desKeyGroup');
    const desKeyUnlockInput = $('#desKeyUnlockInput');

    let info = null;
    let countdownTimer = null;
    let fileBlob = null;
    let fileName = '';

    function show(ids) {
      VIEWS.forEach((id) => { $('#' + id).hidden = !ids.includes(id); });
    }

    function stopCountdown() {
      if (countdownTimer) { clearInterval(countdownTimer); countdownTimer = null; }
    }

    function startCountdown(expiresAt) {
      stopCountdown();
      const target = new Date(expiresAt).getTime();
      const box = $('#countdown');
      if (!Number.isFinite(target)) { box.hidden = true; return; }
      box.hidden = false;
      const dayBox = $('#cdDayBox');
      const hrBox = $('#cdHrBox');
      const tick = () => {
        const remaining = target - Date.now();
        if (remaining <= 0) { showGone(); return; }
        const totalSec = Math.floor(remaining / 1000);
        const days = Math.floor(totalSec / 86400);
        const hours = Math.floor((totalSec % 86400) / 3600);
        const mins = Math.floor((totalSec % 3600) / 60);
        const secs = totalSec % 60;
        dayBox.hidden = days === 0;
        hrBox.hidden = days === 0 && hours === 0;
        $('#cdDay').textContent = days >= 100 ? String(days) : pad2(days);
        $('#cdHr').textContent = pad2(hours);
        $('#cdMin').textContent = pad2(mins);
        $('#cdSec').textContent = pad2(secs);
      };
      tick();
      countdownTimer = setInterval(tick, 1000);
    }

    function formatReadsStatus(remaining, max) {
      if (remaining <= 0) return '0 of ' + max + ' (burned)';
      if (max === 1) return '1 of 1 (burns after reading)';
      return remaining + ' of ' + max;
    }

    function renderInfo(data) {
      $('#dropIdText').textContent = dropId;
      $('#algoBadge').textContent = ALGO_LABELS[data.algo] || data.algo;
      $('#typeBadge').textContent = data.isFile ? 'File' : 'Secret Message';
      $('#filenameRow').hidden = !data.isFile || !data.filename;
      $('#filenameText').textContent = data.filename;
      const expiry = new Date(data.expiresAt);
      $('#expiresText').textContent = Number.isFinite(expiry.getTime()) ? expiry.toLocaleString() : 'Unknown';
      $('#readsStatus').textContent = formatReadsStatus(data.remainingReads, data.maxReads);
      $('#passwordStatus').textContent = data.hasPassword ? 'Required' : 'Not required';
      $('#burnWarningText').textContent = data.remainingReads <= 1
        ? 'Opening this secret successfully will permanently destroy the server copy.'
        : 'Opening this secret will use 1 of ' + data.remainingReads + ' remaining opens. It will be destroyed after the last open.';

      $('#passwordGroup').hidden = !data.hasPassword;
      const isDes = data.algo === 'DES';
      keywordGroup.hidden = isDes;
      desKeyGroup.hidden = !isDes;
    }

    function showUnlockError(message) {
      $('#unlockErrorText').textContent = message;
      $('#unlockError').hidden = false;
    }
    function clearUnlockError() { $('#unlockError').hidden = true; }

    function showGone() {
      stopCountdown();
      show(['goneView']);
      $('#goneView').focus({ preventScroll: true });
    }

    function showInfoError(message) {
      stopCountdown();
      $('#errorViewText').textContent = message;
      show(['errorView']);
    }

    function clearSensitiveFields() {
      passwordInput.value = '';
      keywordInput.value = '';
      desKeyUnlockInput.value = '';
    }

    function successBannerText(remainingReads, burned) {
      if (USE_MOCK) {
        return 'Demo result. Mock mode does not decrypt anything or destroy anything on a server.';
      }
      if (burned || remainingReads <= 0) {
        return 'Decrypted successfully. Server copy has been permanently destroyed.';
      }
      return 'Decrypted successfully. ' + remainingReads + ' ' + (remainingReads === 1 ? 'open' : 'opens') + ' remaining before destruction.';
    }

    function applyPostUnlockState(remainingReads, burned) {
      const rem = Number.isFinite(remainingReads) ? Math.max(0, remainingReads) : 0;
      const isBurned = burned !== undefined ? Boolean(burned) : rem <= 0;
      if (info) {
        info.remainingReads = rem;
        $('#readsStatus').textContent = formatReadsStatus(rem, info.maxReads);
      }
      if (isBurned) {
        stopCountdown();
        $('#countdown').hidden = true;
      }
      return { rem, isBurned };
    }

    function showTextResult(text, remainingReads, burned) {
      const state = applyPostUnlockState(remainingReads, burned);
      $('#plainText').textContent = text;
      $('#successBanner').textContent = successBannerText(state.rem, state.isBurned);
      clearSensitiveFields();
      show(['infoCard', 'textResult']);
      $('#textResult').focus({ preventScroll: true });
    }

    function showFileResult(blob, filename, remainingReads, burned) {
      const state = applyPostUnlockState(remainingReads, burned);
      fileBlob = blob;
      fileName = sanitizeFilename(filename, 'secret.bin');
      $('#fileResultName').textContent = fileName;
      $('#fileBanner').textContent = USE_MOCK
        ? 'Demo download. Mock mode does not decrypt anything or destroy anything on a server.'
        : successBannerText(state.rem, state.isBurned);
      clearSensitiveFields();
      show(['infoCard', 'fileResult']);
      downloadBlob(fileBlob, fileName);
      showToast('Decrypted file downloaded as ' + fileName + '.', 'success');
      $('#fileResult').focus({ preventScroll: true });
    }

    async function loadInfo() {
      show(['loadingView']);
      try {
        const response = await apiRequest(API.info(dropId));
        if (response.status === 404) { showGone(); return; }
        if (!response.ok) { showInfoError(await describeFailure(response)); return; }
        const parsed = normalizeInfo(await readJson(response));
        if (!parsed) { showInfoError('The server sent incomplete information about this secret.'); return; }
        info = parsed;
        renderInfo(info);
        clearUnlockError();
        show(['infoCard', 'unlockForm']);
        startCountdown(info.expiresAt);
        if (USE_MOCK) setSwitcherState('form');
      } catch (err) {
        showInfoError(errorMessage(err));
      }
    }
    $('#retryInfoBtn').addEventListener('click', loadInfo);

    function validateUnlock() {
      if (info.hasPassword && !passwordInput.value) return { field: passwordInput, message: 'Enter the link password.' };
      if (info.algo === 'DES') {
        if (!desKeyUnlockInput.value.trim()) return { field: desKeyUnlockInput, message: 'Enter the 64-bit DES key.' };
        if (!isValidDesKey(desKeyUnlockInput.value)) {
          return { field: desKeyUnlockInput, message: 'DES key must be 8 characters (64 bits) or 16 hexadecimal characters.' };
        }
      } else {
        const key = keywordInput.value.trim();
        if (!key) return { field: keywordInput, message: 'Enter the Playfair keyword.' };
        if (!/[A-Za-z]/.test(key)) return { field: keywordInput, message: 'The keyword must contain at least one letter.' };
      }
      return null;
    }

    unlockForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      clearUnlockError();
      [passwordInput, keywordInput, desKeyUnlockInput].forEach((f) => f.removeAttribute('aria-invalid'));

      const problem = validateUnlock();
      if (problem) {
        showUnlockError(problem.message);
        problem.field.setAttribute('aria-invalid', 'true');
        problem.field.focus();
        return;
      }

      const payload = {};
      if (info.hasPassword) payload.password = passwordInput.value;
      if (info.algo === 'DES') {
        payload.des_key = desKeyUnlockInput.value.trim();
      } else {
        payload.keyword = keywordInput.value.trim();
      }

      setLoading(unlockBtn, true, 'Unlocking...');
      try {
        const response = await apiRequest(API.unlock(dropId), { method: 'POST', json: payload });

        if (response.status === 401) {
          showUnlockError('Incorrect password or key. Check what you entered and try again. The secret has not been destroyed.');
          return;
        }
        if (response.status === 404) { showGone(); return; }
        if (!response.ok) { showUnlockError(await describeFailure(response)); return; }

        const contentType = (response.headers.get('Content-Type') || '').toLowerCase();
        if (!info.isFile && contentType.includes('application/json')) {
          const data = await readJson(response);
          const text = data && pick(data, ['text', 'plaintext', 'message']);
          if (typeof text !== 'string') { showUnlockError('The server response did not include the decrypted text.'); return; }
          const rem = data.remaining_reads !== undefined ? Number(data.remaining_reads) : 0;
          const burned = data.burned !== undefined ? Boolean(data.burned) : rem <= 0;
          showTextResult(text, rem, burned);
        } else {
          const blob = await response.blob();
          const name = info.filename || filenameFromDisposition(response.headers.get('Content-Disposition'));
          const remHeader = response.headers.get('X-Remaining-Reads');
          const burnedHeader = response.headers.get('X-Burned');
          const rem = remHeader !== null ? Number(remHeader) : 0;
          const burned = burnedHeader !== null ? burnedHeader === 'true' : rem <= 0;
          showFileResult(blob, name, rem, burned);
        }
      } catch (err) {
        showUnlockError(errorMessage(err));
      } finally {
        setLoading(unlockBtn, false);
      }
    });

    $('#copyTextBtn').addEventListener('click', (e) => copyToClipboard($('#plainText').textContent, e.currentTarget, 'Message copied.'));
    $('#saveAgainBtn').addEventListener('click', () => { if (fileBlob) downloadBlob(fileBlob, fileName); });

    function setSwitcherState(state) {
      document.querySelectorAll('#mockSwitcher .state-btn').forEach((b) => b.classList.toggle('is-active', b.dataset.state === state));
    }

    function ensureDemoInfo() {
      if (info) return;
      info = { algo: 'PLAYFAIR', isFile: false, filename: '', expiresAt: new Date(Date.now() + (29 * 60 + 44) * 1000).toISOString(), hasPassword: true, maxReads: 1, remainingReads: 1 };
      renderInfo(info);
    }

    if (USE_MOCK) {
      $('#mockSwitcher').hidden = false;
      $('#mockSwitcher').addEventListener('click', (event) => {
        const btn = event.target.closest('.state-btn');
        if (!btn) return;
        const state = btn.dataset.state;
        setSwitcherState(state);
        if (state === 'form') { loadInfo(); return; }
        ensureDemoInfo();
        if (state === '401') {
          show(['infoCard', 'unlockForm']);
          startCountdown(info.expiresAt);
          showUnlockError('Incorrect password or key. Check what you entered and try again. The secret has not been destroyed.');
        } else if (state === 'ok') {
          showTextResult('DEMO TEXT: sample output for previewing layout.');
        } else if (state === '404') {
          showGone();
        }
      });
    }

    if (!dropId) { showGone(); return; }
    loadInfo();
  }

  /* ------------------------------------------------------------------ *
   * Bootstrap the right page
   * ------------------------------------------------------------------ */
  document.addEventListener('DOMContentLoaded', () => {
    const page = document.body.dataset.page;
    showMockBanner(page);
    if (page === 'index') initIndexPage();
    else if (page === 'keys') initKeysPage();
    else if (page === 'receive') initReceivePage();
  });
})();
