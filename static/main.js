// Owner: Person 3 (Frontend)

const USE_MOCK = false;

/* ==========================================================================
   Cinder frontend
   --------------------------------------------------------------------------
   USE_MOCK = true  -> every /api/* call is answered in the browser by a demo
                       stub (see "Mock API"). Nothing is encrypted, nothing is
                       sent to a server, and nothing is really destroyed.
   USE_MOCK = false -> real fetch() calls to the Flask backend.

   Security notes:
   - Private keys, passwords and Vernam keys live only in form fields / memory.
     They are never written to localStorage/sessionStorage and never logged.
   - User-provided content is written with textContent, never innerHTML.
   ========================================================================== */

(function () {
  'use strict';

  /* ------------------------------------------------------------------ *
   * Constants
   * ------------------------------------------------------------------ */
  const MAX_FILE_BYTES = 16 * 1024 * 1024; // matches "Max payload: 16 MB" in the UI
  const MAX_PEM_BYTES = 64 * 1024;
  const MAX_TEXT_CHARS = 5000;
  const MAX_VERNAM_CHARS = 500;
  const MOCK_PASSWORD = 'cinder2026';
  const MOCK_VERNAM_KEY = 'a3f19c0b7e42d855';
  const MOCK_DROPS_STORE = 'cinder_mock_drops'; // demo metadata only, never keys or passwords

  const API = {
    keys: '/api/keys/generate',
    drop: '/api/drop',
    benchmark: '/api/benchmark',
    info: (id) => '/api/drop/' + encodeURIComponent(id) + '/info',
    unlock: (id) => '/api/drop/' + encodeURIComponent(id) + '/unlock',
  };

  /* ------------------------------------------------------------------ *
   * Small DOM helpers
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

  /** Turn any thrown value into a message that tells the person what to do. */
  function errorMessage(err) {
    if (isNetworkError(err)) return 'Could not reach the server. Check your connection and try again.';
    return (err && err.message) ? err.message : 'Something went wrong. Please try again.';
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
   * Button loading state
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

  /* ------------------------------------------------------------------ *
   * Clipboard
   * ------------------------------------------------------------------ */
  async function copyToClipboard(text, button, successMessage) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        // Fallback for http:// pages and older browsers.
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
   * File reading, validation and downloads
   * ------------------------------------------------------------------ */
  function readFileAsText(file, maxBytes) {
    return new Promise((resolve, reject) => {
      if (file.size > maxBytes) {
        reject(new Error('That file is too large (' + formatBytes(file.size) + '). PEM files are usually under 4 KB.'));
        return;
      }
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result || ''));
      reader.onerror = () => reject(new Error('Could not read that file.'));
      reader.readAsText(file);
    });
  }

  /** Returns an error message, or '' when the PEM text looks valid. */
  function validatePem(text, kind) {
    const value = (text || '').trim();
    if (!value) return kind === 'public' ? 'Paste or load the recipient public key.' : 'Paste or load your private key.';
    const pattern = kind === 'public'
      ? /-----BEGIN (RSA )?PUBLIC KEY-----[\s\S]+-----END (RSA )?PUBLIC KEY-----/
      : /-----BEGIN (RSA |ENCRYPTED )?PRIVATE KEY-----[\s\S]+-----END (RSA |ENCRYPTED )?PRIVATE KEY-----/;
    if (!pattern.test(value)) {
      return kind === 'public'
        ? 'That does not look like a PEM public key. It should start with -----BEGIN PUBLIC KEY-----.'
        : 'That does not look like a PEM private key. It should start with -----BEGIN RSA PRIVATE KEY-----.';
    }
    return '';
  }

  function isValidHexKey(value) {
    return /^[0-9a-fA-F]+$/.test(value) && value.length % 2 === 0;
  }

  /** Keep only safe characters so a server-supplied name cannot escape the download folder. */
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
    setTimeout(() => URL.revokeObjectURL(url), 1000); // release the temporary URL
  }

  function downloadTextFile(filename, text) {
    downloadBlob(new Blob([text], { type: 'application/x-pem-file' }), filename);
  }

  function filenameFromDisposition(header) {
    if (!header) return '';
    const star = /filename\*=UTF-8''([^;]+)/i.exec(header);
    if (star) { try { return decodeURIComponent(star[1]); } catch (e) { /* fall through */ } }
    const plain = /filename="?([^";]+)"?/i.exec(header);
    return plain ? plain[1] : '';
  }

  /** Wire a "Load .pem" button + hidden file input to a textarea. */
  function wirePemLoader(button, fileInput, textarea, kind) {
    button.addEventListener('click', () => fileInput.click());
    fileInput.addEventListener('change', async () => {
      const file = fileInput.files && fileInput.files[0];
      if (!file) return;
      try {
        const text = await readFileAsText(file, MAX_PEM_BYTES);
        const problem = validatePem(text, kind);
        if (problem) {
          showToast(problem, 'danger');
        } else {
          textarea.value = text.trim();
          showToast('Loaded ' + file.name + '.', 'success');
        }
      } catch (err) {
        showToast(errorMessage(err), 'danger');
      } finally {
        fileInput.value = ''; // allow re-selecting the same file
      }
    });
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
      init.body = opts.formData; // never set Content-Type by hand: the browser adds the multipart boundary
    }
    return fetch(path, init);
  }

  async function readJson(response) {
    try { return await response.json(); } catch (e) { return null; }
  }

  /** Build a readable message from a failed Response. */
  async function describeFailure(response) {
    if (response.status === 501) {
      return 'This feature is not available on the server yet. Set USE_MOCK = true in static/main.js to preview the interface.';
    }
    const data = await readJson(response);
    const serverMessage = data && (data.error || data.message);
    if (typeof serverMessage === 'string' && serverMessage) return serverMessage;
    return 'The server returned an error (HTTP ' + response.status + '). Please try again.';
  }

  /* ---- Response normalisers: tolerate small naming differences, reject malformed data ---- */

  function pick(obj, keys) {
    for (const key of keys) {
      if (obj && obj[key] !== undefined && obj[key] !== null) return obj[key];
    }
    return undefined;
  }

  function normalizeCreate(data) {
    if (!data || typeof data !== 'object') return null;
    const dropId = pick(data, ['drop_id', 'id']);
    let link = pick(data, ['link', 'url', 'share_link', 'share_url']);
    if (typeof link !== 'string' && typeof dropId === 'string') link = location.origin + '/drop/' + encodeURIComponent(dropId);
    if (typeof link !== 'string' || !link) return null;
    // The backend returns a relative path (/drop/<id>); make it a full shareable URL.
    if (link.charAt(0) === '/') link = location.origin + link;
    return {
      link: link,
      timeMs: Number(pick(data, ['time_ms', 'encryption_ms', 'encryption_time_ms', 'encryption_time'])),
      size: Number(pick(data, ['size_bytes', 'ciphertext_size', 'ciphertext_bytes', 'size'])),
      vernamKey: typeof data.vernam_key === 'string' ? data.vernam_key : '',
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
    let aes = data.aes || data.AES;
    let des = data.des || data.DES;
    const list = Array.isArray(data) ? data : data.results;
    if (Array.isArray(list)) {
      const find = (word) => list.find((r) => r && /aes|des/i.test(String(r.algo || r.algorithm || r.name)) && String(r.algo || r.algorithm || r.name).toLowerCase().includes(word));
      aes = aes || find('aes');
      des = des || find('des');
    }
    const aesRow = normalizeBenchRow(aes, 'AES-256', '256-bit');
    const desRow = normalizeBenchRow(des, 'DES', '56-bit');
    return aesRow && desRow ? { aes: aesRow, des: desRow } : null;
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
     Returns real Response objects so the page code follows the same path as
     with the live backend. No cryptography happens here and nothing is really
     stored, so "burning" a secret is never simulated.
     ========================================================================== */

  const mockPresetExpiry = Date.now() + (29 * 60 + 44) * 1000;

  function mockDelay(ms) { return new Promise((resolve) => setTimeout(resolve, ms)); }

  function mockJson(body, status) {
    return new Response(JSON.stringify(body), {
      status: status || 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  function randomBytes(n) {
    const bytes = new Uint8Array(n);
    crypto.getRandomValues(bytes);
    return bytes;
  }

  function toHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  function randomBase64Lines(lineCount, firstLine) {
    const lines = [firstLine];
    for (let i = 1; i < lineCount; i++) {
      let line = btoa(String.fromCharCode.apply(null, randomBytes(48)));
      lines.push(line.slice(0, 64));
    }
    return lines.join('\n');
  }

  function mockKeyPair() {
    // The "DEMOONLY" marker is how the mock unlock endpoint recognises a key from the demo generator.
    const marker = 'DEMOONLYNOTAREALKEYDEMOONLYNOTAREALKEYDEMOONLYNOTAREALKEY000';
    return {
      public_key: '-----BEGIN PUBLIC KEY-----\n' + randomBase64Lines(7, marker) + '\n-----END PUBLIC KEY-----\n',
      private_key: '-----BEGIN RSA PRIVATE KEY-----\n' + randomBase64Lines(24, marker) + '\n-----END RSA PRIVATE KEY-----\n',
    };
  }

  function loadMockDrops() {
    try { return JSON.parse(sessionStorage.getItem(MOCK_DROPS_STORE) || '{}'); } catch (e) { return {}; }
  }

  function saveMockDrop(id, meta) {
    try {
      const all = loadMockDrops();
      all[id] = meta;
      sessionStorage.setItem(MOCK_DROPS_STORE, JSON.stringify(all));
    } catch (e) { /* storage unavailable: the demo link simply will not resolve later */ }
  }

  function mockDropMeta(id) {
    const presets = {
      'mock-id-123': { algo: 'AES', content_type: 'text', filename: null, has_password: true, expires_at: new Date(mockPresetExpiry).toISOString() },
      'mock-file': { algo: 'DES', content_type: 'file', filename: 'quarterly-report.txt', has_password: false, expires_at: new Date(mockPresetExpiry).toISOString() },
      'mock-vernam': { algo: 'VERNAM', content_type: 'text', filename: null, has_password: false, expires_at: new Date(mockPresetExpiry).toISOString() },
    };
    if (presets[id]) return presets[id];
    const saved = loadMockDrops()[id];
    if (saved && new Date(saved.expires_at).getTime() > Date.now()) return saved;
    return null; // includes mock-expired, mock-burned and anything unknown
  }

  function payloadSizeOf(formData) {
    const file = formData.get('file');
    if (file && typeof file === 'object' && 'size' in file) return file.size;
    return new TextEncoder().encode(String(formData.get('text') || '')).length;
  }

  function mockCipherSize(algo, bytes) {
    if (algo === 'VERNAM') return bytes;
    const block = algo === 'DES' ? 8 : 16;
    return Math.ceil((bytes + 1) / block) * block + 256; // padded data + 256-byte RSA-wrapped key
  }

  async function mockApi(path, method, opts) {
    await mockDelay(500 + Math.random() * 500);

    if (path === API.keys && method === 'POST') {
      return mockJson(mockKeyPair());
    }

    if (path === API.drop && method === 'POST') {
      const fd = opts.formData;
      if (!(fd instanceof FormData)) return mockJson({ error: 'Invalid request.' }, 400);
      const algo = String(fd.get('algo') || '');
      if (!['AES', 'DES', 'VERNAM'].includes(algo)) return mockJson({ error: 'Unknown algorithm.' }, 400);
      if (algo !== 'VERNAM' && !fd.get('public_key')) return mockJson({ error: 'A recipient public key is required.' }, 400);
      const bytes = payloadSizeOf(fd);
      if (!bytes) return mockJson({ error: 'There is nothing to encrypt.' }, 400);

      const id = 'mock-' + toHex(randomBytes(4));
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
      const body = {
        drop_id: id,
        link: location.origin + '/drop/' + id,
        encryption_ms: Math.round((0.6 + Math.random() * 2.4) * 10) / 10,
        ciphertext_size: mockCipherSize(algo, bytes),
      };
      if (algo === 'VERNAM') body.vernam_key = toHex(randomBytes(bytes)); // demo bytes, not a working pad
      return mockJson(body, 201);
    }

    if (path === API.benchmark && method === 'POST') {
      const fd = opts.formData;
      const bytes = fd instanceof FormData ? payloadSizeOf(fd) : 0;
      if (!bytes) return mockJson({ error: 'There is nothing to benchmark.' }, 400);
      const aesMs = 0.8 + Math.random() * 1.2;
      return mockJson({
        aes: { algo: 'AES-256', key_size: 256, encryption_ms: Math.round(aesMs * 10) / 10, output_size: mockCipherSize('AES', bytes) },
        des: { algo: 'DES', key_size: 56, encryption_ms: Math.round(aesMs * (2 + Math.random()) * 10) / 10, output_size: mockCipherSize('DES', bytes) },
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
      if (meta.algo === 'VERNAM') {
        const key = String(body.vernam_key || '');
        const wrong = !isValidHexKey(key) || (id === 'mock-vernam' && key.toLowerCase() !== MOCK_VERNAM_KEY);
        if (wrong) return mockJson({ error: 'Incorrect password or key.' }, 401);
      } else if (!String(body.private_key || '').includes('DEMOONLY')) {
        return mockJson({ error: 'Incorrect password or key.' }, 401);
      }

      if (meta.content_type === 'file') {
        const demoFile = new Blob(['DEMO FILE\nThis content was generated in your browser by mock mode.\nNo real decryption took place.\n'], { type: 'application/octet-stream' });
        return new Response(demoFile, {
          status: 200,
          headers: {
            'Content-Type': 'application/octet-stream',
            'Content-Disposition': 'attachment; filename="' + (meta.filename || 'demo.txt') + '"',
          },
        });
      }
      return mockJson({ text: 'DEMO TEXT: this message was generated by mock mode. It was not decrypted from anything.' });
    }

    return mockJson({ error: 'Unknown mock endpoint.' }, 404);
  }

  /* ------------------------------------------------------------------ *
   * Demo-mode banner
   * ------------------------------------------------------------------ */
  function showMockBanner(page) {
    const banner = $('#mockBanner');
    if (!USE_MOCK || !banner) return;
    let text = 'Demo mode: responses are simulated in your browser. Nothing is really encrypted or destroyed.';
    if (page === 'receive') {
      text += ' Try /drop/mock-id-123 (password ' + MOCK_PASSWORD + ', private key from the demo Key Generator), '
        + '/drop/mock-file, /drop/mock-vernam (key ' + MOCK_VERNAM_KEY + '), /drop/mock-expired, /drop/mock-burned.';
    }
    banner.textContent = text;
    banner.hidden = false;
  }

  /* ==========================================================================
     Page: RSA Key Generator (/keys)
     ========================================================================== */
  function initKeysPage() {
    const generateBtn = $('#generateBtn');
    const pubOut = $('#publicKeyOut');
    const privOut = $('#privateKeyOut');
    const buttons = {
      copyPub: $('#copyPubBtn'), dlPub: $('#dlPubBtn'),
      copyPriv: $('#copyPrivBtn'), dlPriv: $('#dlPrivBtn'),
    };
    const errorBox = $('#keysError');

    const setKeyButtons = (enabled) => Object.values(buttons).forEach((b) => { b.disabled = !enabled; });

    generateBtn.addEventListener('click', async () => {
      errorBox.hidden = true;
      setLoading(generateBtn, true, 'Generating...');
      setKeyButtons(false);
      pubOut.value = '';
      privOut.value = '';
      try {
        const response = await apiRequest(API.keys, { method: 'POST' });
        if (!response.ok) throw new Error(await describeFailure(response));
        const data = await readJson(response);
        if (!data || typeof data.public_key !== 'string' || typeof data.private_key !== 'string') {
          throw new Error('The server response did not include a key pair.');
        }
        pubOut.value = data.public_key;
        privOut.value = data.private_key;
        setKeyButtons(true);
        showToast(USE_MOCK ? 'Demo key pair shown. These are not real keys.' : 'New 2048-bit RSA key pair generated.', USE_MOCK ? 'warning' : 'success');
      } catch (err) {
        $('#keysErrorText').textContent = errorMessage(err);
        errorBox.hidden = false;
        showToast(errorMessage(err), 'danger');
      } finally {
        setLoading(generateBtn, false);
      }
    });

    buttons.copyPub.addEventListener('click', () => copyToClipboard(pubOut.value, buttons.copyPub, 'Public key copied.'));
    buttons.copyPriv.addEventListener('click', () => copyToClipboard(privOut.value, buttons.copyPriv, 'Private key copied. Store it somewhere safe.'));
    buttons.dlPub.addEventListener('click', () => {
      downloadTextFile('public_key.pem', pubOut.value);
      showToast('Downloading public_key.pem.', 'success');
    });
    buttons.dlPriv.addEventListener('click', () => {
      downloadTextFile('private_key.pem', privOut.value);
      showToast('Downloading private_key.pem. Keep this file private.', 'success');
    });
  }

  /* ==========================================================================
     Page: Create and send a secret (/)
     ========================================================================== */
  function initIndexPage() {
    const form = $('#secretForm');
    const tabs = { text: $('#tabText'), file: $('#tabFile') };
    const panels = { text: $('#panelText'), file: $('#panelFile') };
    const textArea = $('#secretText');
    const charCount = $('#charCount');
    const fileInput = $('#secretFile');
    const fileInfo = $('#fileInfo');
    const algoSelect = $('#algo');
    const expireDays = $('#expireDays');
    const expireHours = $('#expireHours');
    const expireMinutes = $('#expireMinutes');
    const maxReadsInput = $('#maxReads');
    const pubKeySection = $('#pubKeySection');
    const pubKey = $('#publicKey');
    const password = $('#linkPassword');
    const vernamWarning = $('#vernamWarning');
    const submitBtn = $('#submitBtn');
    const formError = $('#formError');
    const resultCard = $('#resultCard');

    let mode = 'text';

    const isVernam = () => algoSelect.value === 'VERNAM';
    const textLimit = () => (isVernam() ? MAX_VERNAM_CHARS : MAX_TEXT_CHARS);

    /* --- payload mode --- */
    function setMode(next) {
      mode = next;
      Object.keys(tabs).forEach((key) => {
        const active = key === mode;
        tabs[key].classList.toggle('is-active', active);
        tabs[key].setAttribute('aria-selected', String(active));
        panels[key].hidden = !active;
      });
    }
    tabs.text.addEventListener('click', () => setMode('text'));
    tabs.file.addEventListener('click', () => { if (!isVernam()) setMode('file'); });

    /* --- algorithm: Vernam hides the key + file inputs --- */
    function applyAlgorithm() {
      const vernam = isVernam();
      pubKeySection.hidden = vernam;
      vernamWarning.hidden = !vernam;
      $('#vernamLimit').textContent = String(MAX_VERNAM_CHARS);
      tabs.file.disabled = vernam;
      tabs.file.setAttribute('aria-disabled', String(vernam));
      if (vernam) setMode('text');
      textArea.maxLength = textLimit();
      updateCount();
    }
    algoSelect.addEventListener('change', applyAlgorithm);

    function updateCount() {
      const length = textArea.value.length;
      charCount.textContent = length + ' / ' + textLimit() + ' chars';
      charCount.style.color = length > textLimit() ? '#b91c1c' : '';
    }
    textArea.addEventListener('input', updateCount);

    /* --- file picker --- */
    fileInput.addEventListener('change', () => {
      const file = fileInput.files && fileInput.files[0];
      if (!file) { fileInfo.textContent = 'No file selected.'; return; }
      if (file.size > MAX_FILE_BYTES) {
        showToast('That file is ' + formatBytes(file.size) + '. The limit is 16 MB.', 'danger');
        fileInput.value = '';
        fileInfo.textContent = 'No file selected.';
        return;
      }
      if (file.size === 0) {
        showToast('That file is empty.', 'danger');
        fileInput.value = '';
        fileInfo.textContent = 'No file selected.';
        return;
      }
      fileInfo.textContent = file.name + ' (' + formatBytes(file.size) + ')';
    });

    wirePemLoader($('#loadPemBtn'), $('#pemFile'), pubKey, 'public');

    /* --- validation shared by submit and benchmark --- */
    function validatePayload(algo, needsKey) {
      if (mode === 'text') {
        const value = textArea.value;
        if (!value.trim()) return { field: textArea, message: 'Enter the secret text to encrypt.' };
        if (value.length > (algo === 'VERNAM' ? MAX_VERNAM_CHARS : MAX_TEXT_CHARS)) {
          return { field: textArea, message: 'The text is too long for this algorithm (limit ' + (algo === 'VERNAM' ? MAX_VERNAM_CHARS : MAX_TEXT_CHARS) + ' characters).' };
        }
      } else {
        const file = fileInput.files && fileInput.files[0];
        if (!file) return { field: fileInput, message: 'Choose a file to encrypt.' };
        if (file.size > MAX_FILE_BYTES) return { field: fileInput, message: 'The file is larger than 16 MB.' };
      }
      if (needsKey) {
        const problem = validatePem(pubKey.value, 'public');
        if (problem) return { field: pubKey, message: problem };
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
      if (totalMinutes <= 0) {
        return { field: expireMinutes, message: 'Set an expiration time of at least 1 minute.' };
      }
      if (totalMinutes > 365 * 1440) {
        return { field: expireDays, message: 'Expiration time cannot exceed 365 days.' };
      }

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
      [textArea, fileInput, pubKey, expireDays, expireHours, expireMinutes, maxReadsInput].forEach((f) => f.removeAttribute('aria-invalid'));
    }
    function markInvalid(problem) {
      problem.field.setAttribute('aria-invalid', 'true');
      problem.field.focus();
    }

    function appendPayload(fd) {
      fd.append('type', mode);
      if (mode === 'text') fd.append('text', textArea.value);
      else fd.append('file', fileInput.files[0]);
    }

    /* --- submit --- */
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      clearFormError();
      resultCard.hidden = true;

      const algo = algoSelect.value;
      const problem = validatePayload(algo, algo !== 'VERNAM');
      if (problem) { showFormError(problem.message); markInvalid(problem); return; }

      const expiryCheck = validateExpiryAndReads();
      if (expiryCheck.field) { showFormError(expiryCheck.message); markInvalid(expiryCheck); return; }

      const fd = new FormData();
      fd.append('algo', algo);
      appendPayload(fd);
      if (algo !== 'VERNAM') fd.append('public_key', pubKey.value.trim());
      if (password.value) fd.append('password', password.value);
      fd.append('expire_days', String(expiryCheck.days));
      fd.append('expire_hours', String(expiryCheck.hours));
      fd.append('expire_minutes', String(expiryCheck.mins));
      fd.append('max_reads', String(expiryCheck.maxReads));

      setLoading(submitBtn, true, 'Encrypting...');
      try {
        const response = await apiRequest(API.drop, { method: 'POST', formData: fd });
        if (!response.ok) throw new Error(await describeFailure(response));
        const result = normalizeCreate(await readJson(response));
        if (!result) throw new Error('The server response did not include a share link.');
        showResult(result, algo);
        showToast(USE_MOCK ? 'Demo link created. Nothing was encrypted.' : 'Burn link created.', USE_MOCK ? 'warning' : 'success');
        // Do not leave the plaintext sitting in the page after it has been submitted.
        textArea.value = '';
        fileInput.value = '';
        fileInfo.textContent = 'No file selected.';
        password.value = '';
        updateCount();
      } catch (err) {
        showFormError(errorMessage(err));
        showToast(errorMessage(err), 'danger');
      } finally {
        setLoading(submitBtn, false);
      }
    });

    function showResult(result, algo) {
      $('#shareLink').value = result.link;
      $('#statTime').textContent = Number.isFinite(result.timeMs) ? result.timeMs + ' ms' : 'n/a';
      $('#statSize').textContent = Number.isFinite(result.size) ? result.size.toLocaleString() + ' bytes' : 'n/a';

      const showVernam = algo === 'VERNAM' && Boolean(result.vernamKey);
      $('#vernamKeyBlock').hidden = !showVernam;
      $('#vernamKey').value = showVernam ? result.vernamKey : '';
      $('#mockResultNote').hidden = !USE_MOCK;

      resultCard.hidden = false;
      resultCard.focus({ preventScroll: true });
      resultCard.scrollIntoView({ block: 'nearest' });
    }

    $('#copyLinkBtn').addEventListener('click', (e) => copyToClipboard($('#shareLink').value, e.currentTarget, 'Link copied.'));
    $('#copyVernamBtn').addEventListener('click', (e) => copyToClipboard($('#vernamKey').value, e.currentTarget, 'Vernam key copied.'));

    /* --- AES vs DES benchmark --- */
    const benchBtn = $('#benchBtn');
    const benchBody = $('#benchBody');
    const benchError = $('#benchError');

    function showBenchError(message) {
      $('#benchErrorText').textContent = message;
      benchError.hidden = false;
    }

    benchBtn.addEventListener('click', async () => {
      benchError.hidden = true;
      if (isVernam()) {
        showBenchError('The benchmark compares AES and DES. Change the algorithm to AES or DES, then try again.');
        return;
      }
      const problem = validatePayload(algoSelect.value, true);
      if (problem) { showBenchError(problem.message); markInvalid(problem); return; }

      const fd = new FormData();
      appendPayload(fd);
      fd.append('public_key', pubKey.value.trim());

      setLoading(benchBtn, true, 'Comparing...');
      try {
        const response = await apiRequest(API.benchmark, { method: 'POST', formData: fd });
        if (!response.ok) throw new Error(await describeFailure(response));
        const rows = normalizeBenchmark(await readJson(response));
        if (!rows) throw new Error('The server response did not include AES and DES results.');
        renderBenchmark(rows);
        showToast('Benchmark finished.', 'success');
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
      benchBody.replaceChildren(
        benchRow(rows.aes, 'Recommended', 'good', rows.aes.time <= rows.des.time),
        benchRow(rows.des, 'Legacy', 'bad', rows.des.time < rows.aes.time)
      );
      $('#benchMockNote').hidden = !USE_MOCK;
    }

    applyAlgorithm();
  }

  /* ==========================================================================
     Page: Receive a secret (/drop/<drop_id>)
     ========================================================================== */
  function initReceivePage() {
    const wrap = $('.receive-wrap');
    const pathId = decodeURIComponent(location.pathname.split('/').filter(Boolean).pop() || '');
    const dropId = pathId || wrap.dataset.dropId || '';

    const VIEWS = ['loadingView', 'infoCard', 'unlockForm', 'textResult', 'fileResult', 'goneView', 'errorView'];
    const ALGO_LABELS = { AES: 'AES-256 + RSA', DES: 'DES + RSA', VERNAM: 'Vernam OTP' };

    const unlockForm = $('#unlockForm');
    const unlockBtn = $('#unlockBtn');
    const passwordInput = $('#unlockPassword');
    const privateKeyInput = $('#privateKey');
    const vernamInput = $('#vernamKeyInput');

    let info = null;
    let countdownTimer = null;
    let fileBlob = null;
    let fileName = '';

    function show(ids) {
      VIEWS.forEach((id) => { $('#' + id).hidden = !ids.includes(id); });
    }

    /* --- countdown --- */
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

    /* --- rendering --- */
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
      const vernam = data.algo === 'VERNAM';
      $('#privateKeyGroup').hidden = vernam;
      $('#vernamGroup').hidden = !vernam;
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
      privateKeyInput.value = '';
      vernamInput.value = '';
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

    /* --- load metadata --- */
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

    /* --- unlock --- */
    wirePemLoader($('#loadPrivPemBtn'), $('#privPemFile'), privateKeyInput, 'private');

    function validateUnlock() {
      if (info.hasPassword && !passwordInput.value) return { field: passwordInput, message: 'Enter the link password.' };
      if (info.algo === 'VERNAM') {
        const key = vernamInput.value.trim();
        if (!key) return { field: vernamInput, message: 'Enter the Vernam hex key.' };
        if (!isValidHexKey(key)) return { field: vernamInput, message: 'The Vernam key must be hex characters (0-9, a-f) with an even length.' };
      } else {
        const problem = validatePem(privateKeyInput.value, 'private');
        if (problem) return { field: privateKeyInput, message: problem };
      }
      return null;
    }

    unlockForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      clearUnlockError();
      [passwordInput, privateKeyInput, vernamInput].forEach((f) => f.removeAttribute('aria-invalid'));

      const problem = validateUnlock();
      if (problem) {
        showUnlockError(problem.message);
        problem.field.setAttribute('aria-invalid', 'true');
        problem.field.focus();
        return;
      }

      const payload = {};
      if (info.hasPassword) payload.password = passwordInput.value;
      if (info.algo === 'VERNAM') payload.vernam_key = vernamInput.value.trim();
      else payload.private_key = privateKeyInput.value.trim();

      setLoading(unlockBtn, true, 'Unlocking...');
      try {
        const response = await apiRequest(API.unlock(dropId), { method: 'POST', json: payload });

        if (response.status === 401) {
          showUnlockError('Incorrect password or key. Check what you entered and try again. The secret has not been destroyed.');
          return;
        }
        if (response.status === 404) { showGone(); return; }
        if (!response.ok) { showUnlockError(await describeFailure(response)); return; }

        // Text drops come back as JSON; file drops are always a binary download
        // (even if the file itself happens to be a .json file).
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

    /* --- demo-only state switcher --- */
    function setSwitcherState(state) {
      document.querySelectorAll('#mockSwitcher .state-btn').forEach((b) => b.classList.toggle('is-active', b.dataset.state === state));
    }

    function ensureDemoInfo() {
      if (info) return;
      info = { algo: 'AES', isFile: false, filename: '', expiresAt: new Date(Date.now() + (29 * 60 + 44) * 1000).toISOString(), hasPassword: true };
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
          showTextResult('DEMO TEXT: this is sample output for previewing the layout. Nothing was decrypted.');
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
