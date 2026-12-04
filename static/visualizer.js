/* Interactive Step-by-Step Algorithm Visualizer for Cinder */
(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function showToast(message, type) {
    const stack = $('toastStack');
    if (!stack) return;
    const icons = {
      success: 'bi-check-circle-fill',
      danger: 'bi-x-octagon-fill',
      info: 'bi-info-circle-fill',
      warning: 'bi-exclamation-triangle-fill',
    };
    const toast = document.createElement('div');
    toast.className = 'toast-x ' + (type || 'info');
    toast.setAttribute('role', type === 'danger' ? 'alert' : 'status');
    toast.innerHTML =
      `<i class="bi ${icons[type] || icons.info}" aria-hidden="true"></i>` +
      `<div class="t-msg">${esc(message)}</div>` +
      `<button type="button" class="t-close" aria-label="Close">&times;</button>`;
    toast.querySelector('.t-close').addEventListener('click', () => toast.remove());
    stack.appendChild(toast);
    setTimeout(() => toast.remove(), 4200);
  }

  async function copyText(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      showToast((label || 'Value') + ' copied to clipboard.', 'success');
    } catch {
      showToast('Could not copy automatically. Select and copy manually.', 'danger');
    }
  }

  /* ------------------------------------------------------------------ *
   * State
   * ------------------------------------------------------------------ */
  const state = {
    algo: 'DES',
    data: null,
    mode: 'encrypt',
    stepIndex: 0,
    showAll: false,
    playTimer: null,
  };

  function currentSteps() {
    if (!state.data || !state.data.modes || !state.data.modes[state.mode]) return [];
    return state.data.modes[state.mode].steps || [];
  }

  function stopAutoPlay() {
    if (state.playTimer) {
      clearInterval(state.playTimer);
      state.playTimer = null;
    }
    const btn = $('autoPlayBtn');
    if (btn) {
      btn.querySelector('.btn-label').textContent = 'Auto-Play';
      const icon = btn.querySelector('i');
      if (icon) icon.className = 'bi bi-play-circle';
    }
  }

  /* ------------------------------------------------------------------ *
   * Visual Step Renderers
   * ------------------------------------------------------------------ */
  function renderStepVisual(step) {
    const d = step.data || {};
    switch (step.visual_type) {
      case 'blocks_pad': {
        const blocksHtml = (d.blocks || []).map((b, i) =>
          `<div class="viz-chip ${i === 0 ? 'hi' : ''}"><span>${esc(b)}</span><small>Block ${i + 1}</small></div>`
        ).join('');
        return `
          <div class="viz-flow">
            <div class="viz-box">
              <div class="viz-box-label">Plaintext (UTF-8)</div>
              <div class="viz-box-val">${esc(d.plaintext)}</div>
            </div>
            <div class="viz-arrow">→</div>
            <div class="viz-box">
              <div class="viz-box-label">Raw Hex Bytes</div>
              <div class="viz-box-val">${esc(d.raw_hex)}</div>
            </div>
            <div class="viz-arrow">→</div>
            <div class="viz-box accent">
              <div class="viz-box-label">+ ${d.pad_len} PKCS#7 Pad Byte(s) (0x${esc(d.pad_byte)})</div>
              <div class="viz-box-val">${esc(d.padded_hex)}</div>
            </div>
          </div>
          <div>
            <div class="viz-box-label mb-1">64-Bit (8-Byte) Blocks</div>
            <div class="viz-chips">${blocksHtml}</div>
          </div>
          <div class="viz-box">
            <div class="viz-box-label">Block 1 in Binary (64 bits)</div>
            <div class="viz-box-val">${esc(d.first_block_bits)}</div>
          </div>`;
      }

      case 'des_key_schedule': {
        const rows = (d.subkeys || []).map((sk) => `
          <tr>
            <td class="mono fw-bold">K${sk.round}</td>
            <td class="mono">&lt;&lt; ${sk.shift}</td>
            <td class="mono">${esc(sk.c_hex)}</td>
            <td class="mono">${esc(sk.d_hex)}</td>
            <td class="mono fw-bold">${esc(sk.key_hex)}</td>
          </tr>`).join('');
        return `
          <div class="viz-flow">
            <div class="viz-box accent">
              <div class="viz-box-label">64-Bit DES Key (Hex)</div>
              <div class="viz-box-val">${esc(d.key_hex)}</div>
            </div>
            <div class="viz-arrow">→</div>
            <div class="viz-box">
              <div class="viz-box-label">After PC-1 (56 Effective Bits)</div>
              <div class="viz-box-val">${esc(d.pc1_hex)}</div>
            </div>
          </div>
          <div class="viz-table-wrap">
            <table class="viz-table">
              <thead>
                <tr><th>Subkey</th><th>Left Shift</th><th>Cᵢ (28-bit)</th><th>Dᵢ (28-bit)</th><th>48-Bit Subkey (PC-2)</th></tr>
              </thead>
              <tbody>${rows}</tbody>
            </table>
          </div>`;
      }

      case 'des_ip': {
        const isEnc = d.mode === 'encrypt';
        return `
          <div class="viz-flow">
            <div class="viz-box">
              <div class="viz-box-label">${isEnc ? 'Plaintext Block 1' : 'Ciphertext Block 1'}</div>
              <div class="viz-box-val">${esc(d.block_hex)}</div>
            </div>
            ${isEnc ? `
              <div class="viz-arrow">⊕</div>
              <div class="viz-box">
                <div class="viz-box-label">64-Bit IV</div>
                <div class="viz-box-val">${esc(d.iv_hex)}</div>
              </div>
              <div class="viz-arrow">=</div>
              <div class="viz-box">
                <div class="viz-box-label">CBC Input</div>
                <div class="viz-box-val">${esc(d.xored_hex)}</div>
              </div>` : ''}
            <div class="viz-arrow">→ IP →</div>
            <div class="viz-box accent">
              <div class="viz-box-label">Left Half L₀ (32-bit)</div>
              <div class="viz-box-val">${esc(d.l0_hex)}</div>
            </div>
            <div class="viz-box accent">
              <div class="viz-box-label">Right Half R₀ (32-bit)</div>
              <div class="viz-box-val">${esc(d.r0_hex)}</div>
            </div>
          </div>`;
      }

      case 'des_feistel': {
        const uid = esc(step.id);
        const rounds = d.rounds || [];
        const rowsHtml = rounds.map((r) => `
          <tr>
            <td class="mono fw-bold">#${r.round}</td>
            <td class="mono">${esc(r.subkey_label)}</td>
            <td class="mono">${esc(r.l_in)}</td>
            <td class="mono">${esc(r.r_in)}</td>
            <td class="mono">${esc(r.sbox)}</td>
            <td class="mono">${esc(r.f_out)}</td>
            <td class="mono fw-bold">${esc(r.l_out)}</td>
            <td class="mono fw-bold">${esc(r.r_out)}</td>
          </tr>`).join('');
        return `
          <div class="viz-inspector" data-inspector="des" data-step-id="${uid}">
            <div class="viz-inspector-bar">
              <div>
                <span class="tag-dark me-2" data-role="roundBadge">Round 1 / 16</span>
                <span class="small-meta mono" data-role="subkeyBadge">Using ${esc(rounds[0]?.subkey_label || 'K1')}</span>
              </div>
              <div class="d-flex align-items-center gap-2">
                <button type="button" class="btn-ghost btn-sm-x" data-action="prev-round">←</button>
                <input type="range" class="viz-range" min="0" max="${Math.max(0, rounds.length - 1)}" value="0" data-role="roundSlider" aria-label="Select DES round">
                <button type="button" class="btn-ghost btn-sm-x" data-action="next-round">→</button>
              </div>
            </div>
            <div data-role="roundBody"></div>
          </div>
          <details>
            <summary class="small-meta fw-bold" style="cursor:pointer;">View all 16 Feistel rounds table</summary>
            <div class="viz-table-wrap mt-2">
              <table class="viz-table">
                <thead>
                  <tr><th>Round</th><th>Key</th><th>Lᵢ₋₁</th><th>Rᵢ₋₁</th><th>S-Box</th><th>P-Box f()</th><th>Lᵢ</th><th>Rᵢ</th></tr>
                </thead>
                <tbody>${rowsHtml}</tbody>
              </table>
            </div>
          </details>`;
      }

      case 'des_final': {
        const isEnc = d.mode === 'encrypt';
        const chainRows = (d.block_flow || []).map((b) => isEnc ? `
          <tr>
            <td class="mono fw-bold">Block ${b.block_index}</td>
            <td class="mono">${esc(b.plain_hex)}</td>
            <td class="mono">${esc(b.iv_or_prev_hex)}</td>
            <td class="mono fw-bold">${esc(b.cipher_hex)}</td>
          </tr>` : `
          <tr>
            <td class="mono fw-bold">Block ${b.block_index}</td>
            <td class="mono">${esc(b.cipher_hex)}</td>
            <td class="mono">${esc(b.raw_des_out_hex)}</td>
            <td class="mono">${esc(b.iv_or_prev_hex)}</td>
            <td class="mono fw-bold">${esc(b.plain_hex)}</td>
          </tr>`).join('');
        return `
          <div class="viz-flow">
            <div class="viz-box">
              <div class="viz-box-label">Swapped R₁₆ || L₁₆</div>
              <div class="viz-box-val">${esc(d.swapped_hex)}</div>
            </div>
            <div class="viz-arrow">→ IP⁻¹ →</div>
            <div class="viz-box accent">
              <div class="viz-box-label">Block 1 Output</div>
              <div class="viz-box-val">${esc(d.block1_out_hex)}</div>
            </div>
          </div>
          <div class="viz-table-wrap">
            <table class="viz-table">
              <thead>
                ${isEnc
                  ? '<tr><th>Block</th><th>Padded Plaintext</th><th>XOR IV / Prev C</th><th>Ciphertext Block</th></tr>'
                  : '<tr><th>Block</th><th>Ciphertext</th><th>DES⁻¹ Output</th><th>XOR IV / Prev C</th><th>Recovered Block</th></tr>'}
              </thead>
              <tbody>${chainRows}</tbody>
            </table>
          </div>
          ${isEnc ? `
            <div class="viz-flow">
              <div class="viz-box dark">
                <div class="viz-box-label">Final DES-CBC Ciphertext (Hex)</div>
                <div class="viz-box-val">${esc(d.ciphertext_hex)}</div>
              </div>
              <div class="viz-box">
                <div class="viz-box-label">Base64 Ciphertext</div>
                <div class="viz-box-val">${esc(d.ciphertext_b64)}</div>
              </div>
            </div>` : ''}`;
      }

      case 'des_dec_input': {
        const blocksHtml = (d.blocks || []).map((b, i) =>
          `<div class="viz-chip hi"><span>${esc(b)}</span><small>C${i + 1}</small></div>`
        ).join('');
        return `
          <div class="viz-flow">
            <div class="viz-box dark">
              <div class="viz-box-label">Received Ciphertext (Hex)</div>
              <div class="viz-box-val">${esc(d.ciphertext_hex)}</div>
            </div>
            <div class="viz-box accent">
              <div class="viz-box-label">Shared 64-Bit Key</div>
              <div class="viz-box-val">${esc(d.key_hex)}</div>
            </div>
            <div class="viz-box">
              <div class="viz-box-label">64-Bit IV</div>
              <div class="viz-box-val">${esc(d.iv_hex)}</div>
            </div>
          </div>
          <div>
            <div class="viz-box-label mb-1">64-Bit Ciphertext Blocks</div>
            <div class="viz-chips">${blocksHtml}</div>
          </div>`;
      }

      case 'rsa_keygen': {
        return `
          <div class="viz-flow">
            <div class="viz-box accent">
              <div class="viz-box-label">Secret Prime p</div>
              <div class="viz-box-val">${Number(d.p).toLocaleString()}</div>
            </div>
            <div class="viz-arrow">×</div>
            <div class="viz-box accent">
              <div class="viz-box-label">Secret Prime q</div>
              <div class="viz-box-val">${Number(d.q).toLocaleString()}</div>
            </div>
            <div class="viz-arrow">=</div>
            <div class="viz-box dark">
              <div class="viz-box-label">Public Modulus n = p × q</div>
              <div class="viz-box-val">${Number(d.n).toLocaleString()}</div>
            </div>
            <div class="viz-box">
              <div class="viz-box-label">Euler's Totient φ(n) = (p−1)(q−1)</div>
              <div class="viz-box-val">${Number(d.phi).toLocaleString()}</div>
            </div>
          </div>`;
      }

      case 'rsa_keypair': {
        return `
          <div class="viz-flow">
            <div class="viz-box accent">
              <div class="viz-box-label">Public Key (e, n) — Share Openly</div>
              <div class="viz-box-val">e = ${Number(d.e).toLocaleString()}<br>n = ${Number(d.n).toLocaleString()}</div>
            </div>
            <div class="viz-box dark">
              <div class="viz-box-label">Private Key (d, n) — Keep Secret</div>
              <div class="viz-box-val">d = ${Number(d.d).toLocaleString()}<br>n = ${Number(d.n).toLocaleString()}</div>
            </div>
            <div class="viz-box ok">
              <div class="viz-box-label">Modular Inverse Check</div>
              <div class="viz-box-val">(e × d) mod φ(n) = 1 ✓</div>
            </div>
          </div>`;
      }

      case 'rsa_bytes': {
        const chips = (d.items || []).map((it) =>
          `<div class="viz-chip"><strong>${esc(it.char)}</strong><small>m = ${it.m}</small></div>`
        ).join('');
        return `
          <div class="viz-chips">${chips}</div>
          ${d.truncated ? `<p class="small-meta mb-0">Showing first ${d.items.length} of ${d.total_count} UTF-8 bytes (all ${d.total_count} bytes are encrypted).</p>` : ''}`;
      }

      case 'rsa_modexp': {
        const isEnc = d.direction === 'encrypt';
        const rows = (d.items || []).map((it) => isEnc ? `
          <tr>
            <td class="mono">#${it.index}</td>
            <td class="mono fw-bold">${esc(it.char)}</td>
            <td class="mono">${it.m}</td>
            <td class="mono">${it.m}^${d.exponent_val} mod ${d.n}</td>
            <td class="mono fw-bold">${it.c.toLocaleString()}</td>
            <td class="mono">0x${esc(it.c_hex)}</td>
          </tr>` : `
          <tr>
            <td class="mono">#${it.index}</td>
            <td class="mono">${it.c.toLocaleString()}</td>
            <td class="mono">${it.c}^${d.exponent_val} mod ${d.n}</td>
            <td class="mono fw-bold">${it.m}</td>
            <td class="mono fw-bold">${esc(it.char)}</td>
          </tr>`).join('');
        return `
          <div class="viz-table-wrap">
            <table class="viz-table">
              <thead>
                ${isEnc
                  ? '<tr><th>#</th><th>Char</th><th>m</th><th>Computation (mᵉ mod n)</th><th>Ciphertext c</th><th>Hex</th></tr>'
                  : '<tr><th>#</th><th>Ciphertext c</th><th>Computation (cᵈ mod n)</th><th>Recovered m</th><th>Char</th></tr>'}
              </thead>
              <tbody>${rows}</tbody>
            </table>
          </div>
          ${d.truncated ? `<p class="small-meta mb-0">Showing first ${d.items.length} of ${d.total_count} bytes.</p>` : ''}`;
      }

      case 'rsa_cipher_out':
      case 'rsa_dec_input': {
        const chips = (d.cipher_ints_preview || []).map((c, i) =>
          `<div class="viz-chip hi"><span>${Number(c).toLocaleString()}</span><small>c${i + 1}</small></div>`
        ).join('');
        return `
          ${d.d ? `
            <div class="viz-box dark">
              <div class="viz-box-label">Loaded Private Key (d, n)</div>
              <div class="viz-box-val">d = ${Number(d.d).toLocaleString()}  |  n = ${Number(d.n).toLocaleString()}</div>
            </div>` : ''}
          <div>
            <div class="viz-box-label mb-1">Ciphertext Integers (${d.total_count} total)</div>
            <div class="viz-chips">${chips}</div>
          </div>
          <div class="viz-flow">
            <div class="viz-box dark">
              <div class="viz-box-label">Packed Ciphertext (Hex)</div>
              <div class="viz-box-val">${esc(d.ciphertext_hex)}</div>
            </div>
            <div class="viz-box">
              <div class="viz-box-label">Base64</div>
              <div class="viz-box-val">${esc(d.ciphertext_b64)}</div>
            </div>
          </div>`;
      }

      case 'hash_input': {
        return `
          <div class="viz-flow">
            <div class="viz-box accent">
              <div class="viz-box-label">Input Plaintext</div>
              <div class="viz-box-val">${esc(d.plaintext)}</div>
            </div>
            <div class="viz-arrow">→</div>
            <div class="viz-box">
              <div class="viz-box-label">UTF-8 Hex (${d.byte_len} bytes / ${d.bit_len} bits)</div>
              <div class="viz-box-val">${esc(d.raw_hex)}</div>
            </div>
          </div>
          <div class="viz-box">
            <div class="viz-box-label">Binary Bitstream${d.truncated ? ' (first 12 bytes)' : ''}</div>
            <div class="viz-box-val">${esc(d.bits_preview)}${d.truncated ? ' …' : ''}</div>
          </div>`;
      }

      case 'hash_padding': {
        return `
          <div class="viz-pad-bar">
            <div class="viz-pad-seg msg" style="flex: 3;">Message (${d.msg_bytes} B)</div>
            <div class="viz-pad-seg one" style="flex: 1;">0x80 (1 B)</div>
            <div class="viz-pad-seg zeros" style="flex: 3;">0x00 × ${d.zero_pad_bytes} B</div>
            <div class="viz-pad-seg len" style="flex: 2;">Length: ${d.bit_len} bits (8 B)</div>
          </div>
          <div class="viz-box">
            <div class="viz-box-label">Padded 512-Bit Block 1 (64 Bytes / 128 Hex Chars)</div>
            <div class="viz-box-val">${esc(d.padded_hex_block1)}</div>
          </div>`;
      }

      case 'hash_schedule': {
        const words = (d.w_words || []).map((w, i) => `
          <div class="viz-chip ${i < 16 ? 'hi' : ''}">
            <span>${esc(w)}</span>
            <small>W${i}</small>
          </div>`).join('');
        return `
          <div class="small-meta">
            <span class="badge-algo me-2">W₀–W₁₅</span> From 512-bit block directly &nbsp;
            <span class="badge-type">W₁₆–W₆₃</span> Expanded via σ₀ &amp; σ₁
          </div>
          <div class="viz-chips" style="max-height: 16rem; overflow-y: auto; padding: 2px;">${words}</div>`;
      }

      case 'hash_rounds': {
        const uid = esc(step.id);
        const rounds = d.rounds || [];
        return `
          <div class="viz-inspector" data-inspector="sha256" data-step-id="${uid}">
            <div class="viz-inspector-bar">
              <div>
                <span class="tag-dark me-2" data-role="roundBadge">Round 1 / 64</span>
                <span class="small-meta mono" data-role="kwBadge">K₁ = ${esc(rounds[0]?.k || '')} · W₁ = ${esc(rounds[0]?.w || '')}</span>
              </div>
              <div class="d-flex align-items-center gap-2">
                <button type="button" class="btn-ghost btn-sm-x" data-action="prev-round">←</button>
                <input type="range" class="viz-range" min="0" max="${Math.max(0, rounds.length - 1)}" value="0" data-role="roundSlider" aria-label="Select SHA-256 round">
                <button type="button" class="btn-ghost btn-sm-x" data-action="next-round">→</button>
              </div>
            </div>
            <div data-role="roundBody"></div>
          </div>`;
      }

      case 'hash_avalanche': {
        let highlightedTampered = '';
        const orig = d.digest || '';
        const tamp = d.tampered_digest || '';
        for (let i = 0; i < tamp.length; i++) {
          const ch = esc(tamp[i]);
          highlightedTampered += (tamp[i] !== orig[i]) ? `<span class="diff-ch">${ch}</span>` : ch;
        }
        return `
          <div class="viz-box dark">
            <div class="viz-box-label">Final SHA-256 Digest (256 bits / 64 hex chars)</div>
            <div class="viz-box-val">${esc(orig)}</div>
          </div>
          <div class="viz-box">
            <div class="viz-box-label">Avalanche Effect Test — 1 Character Changed: "${esc(d.plaintext)}" → "${esc(d.tampered_msg)}"</div>
            <div class="viz-diff-hex mt-1">${highlightedTampered}</div>
            <div class="mt-2 d-flex flex-wrap align-items-center gap-2">
              <span class="tag-dark">${d.diff_bits} / 256 bits flipped (${d.diff_pct}%)</span>
              <span class="small-meta">Highlighted hex nibbles changed from the original digest.</span>
            </div>
          </div>`;
      }

      case 'hash_oneway': {
        const items = (d.reasons || []).map((r) => `<li>${esc(r)}</li>`).join('');
        return `
          <div class="note note-warn">
            <i class="bi bi-exclamation-triangle-fill" aria-hidden="true"></i>
            <div>
              <strong>Hashing has no decryption step.</strong>
              <ul class="mb-0 mt-1 ps-3">${items}</ul>
            </div>
          </div>
          <div class="viz-flow">
            <div class="viz-box dark">
              <div class="viz-box-label">Stored Digest</div>
              <div class="viz-box-val">${esc(d.digest)}</div>
            </div>
            <div class="viz-arrow">↛</div>
            <div class="viz-box err">
              <div class="viz-box-label">Inverse Function</div>
              <div class="viz-box-val">DOES NOT EXIST (One-Way Trapdoor)</div>
            </div>
          </div>`;
      }

      case 'hash_verify': {
        return `
          <div class="viz-flow">
            <div class="viz-box ok">
              <div class="viz-box-label">Valid Input: "${esc(d.valid_candidate)}"</div>
              <div class="viz-box-val mb-2">${esc(d.valid_digest)}</div>
              <span class="pill pill-fast">MATCH ✓ (Digest == Stored)</span>
            </div>
            <div class="viz-box err">
              <div class="viz-box-label">Tampered Input: "${esc(d.tampered_candidate)}"</div>
              <div class="viz-box-val mb-2">${esc(d.tampered_digest)}</div>
              <span class="pill pill-slow">MISMATCH ✗ (Rejected)</span>
            </div>
          </div>`;
      }

      case 'hash_bcrypt': {
        return `
          <div class="viz-box">
            <div class="viz-box-label">Live Cinder bcrypt Hash Anatomy</div>
            <div class="viz-bcrypt-parts mt-2">
              <span class="viz-bcrypt-part alg" title="Algorithm version">${esc(d.algorithm_id)}<br><small>Version</small></span>
              <span class="viz-bcrypt-part cost" title="Cost factor 2^12">${esc(d.cost_factor)}$<br><small>Cost (2¹²)</small></span>
              <span class="viz-bcrypt-part salt" title="Random 128-bit salt">${esc(d.salt_part)}<br><small>Random Salt (22 chars)</small></span>
              <span class="viz-bcrypt-part hash" title="Derived password hash">${esc(d.hash_part)}<br><small>Derived Hash (31 chars)</small></span>
            </div>
          </div>
          <div class="viz-flow">
            <div class="viz-box ok">
              <div class="viz-box-label">verify_password("${esc(d.plaintext)}")</div>
              <div class="viz-box-val">${d.verified_valid ? 'TRUE — Access Granted ✓' : 'FALSE'}</div>
            </div>
            <div class="viz-box err">
              <div class="viz-box-label">verify_password("${esc(d.tampered_candidate)}")</div>
              <div class="viz-box-val">${d.verified_tampered ? 'TRUE' : 'FALSE — Access Denied ✗'}</div>
            </div>
          </div>`;
      }

      case 'recovered_result': {
        return `
          <div class="viz-flow">
            ${d.padded_hex ? `
              <div class="viz-box">
                <div class="viz-box-label">Padded Hex (${d.pad_len} pad byte stripped)</div>
                <div class="viz-box-val">${esc(d.padded_hex)}</div>
              </div>
              <div class="viz-arrow">→</div>` : ''}
            <div class="viz-box">
              <div class="viz-box-label">Recovered UTF-8 Bytes</div>
              <div class="viz-box-val">${esc(d.unpadded_hex)}</div>
            </div>
            <div class="viz-arrow">→</div>
            <div class="viz-box ok">
              <div class="viz-box-label">Recovered Plaintext ${d.matches_original ? '— Exact Match ✓' : ''}</div>
              <div class="viz-box-val">${esc(d.recovered_text)}</div>
            </div>
          </div>`;
      }

      default:
        return '';
    }
  }

  /* ------------------------------------------------------------------ *
   * Interactive Inspectors (DES 16 Rounds & SHA-256 64 Rounds)
   * ------------------------------------------------------------------ */
  function bindInspectors(container, steps) {
    const stepMap = new Map(steps.map((s) => [s.id, s]));

    container.querySelectorAll('.viz-inspector').forEach((el) => {
      const type = el.dataset.inspector;
      const step = stepMap.get(el.dataset.stepId);
      if (!step || !step.data || !step.data.rounds) return;
      const rounds = step.data.rounds;
      let idx = 0;

      const slider = el.querySelector('[data-role="roundSlider"]');
      const badge = el.querySelector('[data-role="roundBadge"]');
      const body = el.querySelector('[data-role="roundBody"]');

      function renderRound() {
        const r = rounds[idx];
        if (!r) return;
        if (slider) slider.value = String(idx);
        if (badge) badge.textContent = `Round ${r.round} / ${rounds.length}`;

        if (type === 'des') {
          const skBadge = el.querySelector('[data-role="subkeyBadge"]');
          if (skBadge) skBadge.textContent = `Subkey ${r.subkey_label} = ${r.subkey_hex}`;
          body.innerHTML = `
            <div class="viz-flow">
              <div class="viz-box">
                <div class="viz-box-label">Input L${r.round - 1} / R${r.round - 1}</div>
                <div class="viz-box-val">L: ${esc(r.l_in)}<br>R: ${esc(r.r_in)}</div>
              </div>
              <div class="viz-arrow">→</div>
              <div class="viz-box">
                <div class="viz-box-label">E(R) → ⊕ ${esc(r.subkey_label)}</div>
                <div class="viz-box-val">E: ${esc(r.expanded)}<br>⊕: ${esc(r.xored)}</div>
              </div>
              <div class="viz-arrow">→</div>
              <div class="viz-box">
                <div class="viz-box-label">S-Box → P-Box f()</div>
                <div class="viz-box-val">S: ${esc(r.sbox)}<br>P: ${esc(r.f_out)}</div>
              </div>
              <div class="viz-arrow">→</div>
              <div class="viz-box accent">
                <div class="viz-box-label">Output L${r.round} / R${r.round}</div>
                <div class="viz-box-val">L: ${esc(r.l_out)}<br>R: ${esc(r.r_out)}</div>
              </div>
            </div>`;
        } else if (type === 'sha256') {
          const kwBadge = el.querySelector('[data-role="kwBadge"]');
          if (kwBadge) kwBadge.textContent = `K${r.round} = ${r.k} · W${r.round} = ${r.w}`;
          const regs = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'];
          body.innerHTML = `
            <div class="viz-reg-grid">
              ${regs.map((k) => `<div class="viz-reg"><strong>Reg ${k}</strong><code>${esc(r[k])}</code></div>`).join('')}
            </div>`;
        }
      }

      if (slider) {
        slider.addEventListener('input', () => {
          idx = Number(slider.value);
          renderRound();
        });
      }
      const prevBtn = el.querySelector('[data-action="prev-round"]');
      const nextBtn = el.querySelector('[data-action="next-round"]');
      if (prevBtn) prevBtn.addEventListener('click', () => { idx = Math.max(0, idx - 1); renderRound(); });
      if (nextBtn) nextBtn.addEventListener('click', () => { idx = Math.min(rounds.length - 1, idx + 1); renderRound(); });

      renderRound();
    });
  }

  /* ------------------------------------------------------------------ *
   * Main Render
   * ------------------------------------------------------------------ */
  function renderSummary() {
    const d = state.data;
    if (!d) return;
    $('vizAlgoTitleText').textContent = d.title;
    $('vizAlgoBadge').textContent = d.algo;

    const s = d.summary || {};
    let stats = [];
    if (d.algo === 'DES') {
      stats = [
        { k: 'Key & Block', v: `${s.key_size} / ${s.block_size}` },
        { k: 'DES Key (Hex)', v: s.key_hex, mono: true },
        { k: 'IV (Hex)', v: s.iv_hex, mono: true },
        { k: 'Ciphertext (Hex)', v: s.ciphertext_hex.slice(0, 24) + (s.ciphertext_hex.length > 24 ? '…' : ''), mono: true, copy: s.ciphertext_hex },
      ];
    } else if (d.algo === 'RSA') {
      stats = [
        { k: 'Primes (p, q)', v: `${Number(s.p).toLocaleString()}, ${Number(s.q).toLocaleString()}`, mono: true },
        { k: 'Modulus n', v: Number(s.n).toLocaleString(), mono: true },
        { k: 'Public e / Private d', v: `${Number(s.e).toLocaleString()} / ${Number(s.d).toLocaleString()}`, mono: true },
        { k: 'Bytes Encrypted', v: `${s.byte_count} byte(s)` },
      ];
    } else {
      stats = [
        { k: 'Output Size', v: s.output_size },
        { k: 'Reversible?', v: s.reversible },
        { k: 'Avalanche Flip', v: `${s.avalanche_diff_bits}/256 bits (${s.avalanche_diff_pct}%)` },
        { k: 'SHA-256 Digest', v: s.digest.slice(0, 24) + '…', mono: true, copy: s.digest },
      ];
    }

    $('vizSummaryStats').innerHTML = stats.map((st) => `
      <div>
        <dt>${esc(st.k)}</dt>
        <dd class="${st.mono ? 'mono' : ''}" style="font-size: ${st.mono ? '.88rem' : '1.05rem'}; overflow-wrap: anywhere;">
          ${esc(st.v)}
          ${st.copy ? `<button type="button" class="btn-ghost btn-sm-x ms-1 copy-stat-btn" data-copy="${esc(st.copy)}" title="Copy full value"><i class="bi bi-clipboard"></i></button>` : ''}
        </dd>
      </div>`).join('');

    $('vizSummaryStats').querySelectorAll('.copy-stat-btn').forEach((btn) => {
      btn.addEventListener('click', () => copyText(btn.dataset.copy, 'Output'));
    });

    // Update mode tab labels
    $('modeEncryptLabel').textContent = d.modes.encrypt.label;
    $('modeDecryptLabel').textContent = d.modes.decrypt.label;
  }

  function renderSteps() {
    const steps = currentSteps();
    if (!steps.length) return;

    if (state.stepIndex >= steps.length) state.stepIndex = steps.length - 1;
    if (state.stepIndex < 0) state.stepIndex = 0;

    // Update mode buttons
    const encBtn = $('modeEncryptBtn');
    const decBtn = $('modeDecryptBtn');
    encBtn.classList.toggle('is-active', state.mode === 'encrypt');
    encBtn.setAttribute('aria-selected', String(state.mode === 'encrypt'));
    decBtn.classList.toggle('is-active', state.mode === 'decrypt');
    decBtn.setAttribute('aria-selected', String(state.mode === 'decrypt'));

    // Update toolbar controls
    $('stepCounterPill').textContent = state.showAll
      ? `All ${steps.length} Steps`
      : `Step ${state.stepIndex + 1} / ${steps.length}`;
    $('prevStepBtn').disabled = state.showAll || state.stepIndex === 0;
    $('nextStepBtn').disabled = state.showAll || state.stepIndex >= steps.length - 1;
    $('toggleAllBtn').querySelector('.btn-label').textContent = state.showAll ? 'Step-by-Step View' : 'Show All Steps';

    // Render clickable pipeline
    const pipe = $('vizPipeline');
    pipe.innerHTML = steps.map((s, i) => {
      const cls = state.showAll
        ? 'is-active'
        : (i === state.stepIndex ? 'is-active' : (i < state.stepIndex ? 'is-done' : ''));
      return `
        <button type="button" class="viz-pipe-node ${cls}" data-step-idx="${i}">
          <span class="viz-pipe-num">${String(i + 1).padStart(2, '0')}</span>
          <span class="viz-pipe-title">${esc(s.title)}</span>
        </button>`;
    }).join('');

    pipe.querySelectorAll('.viz-pipe-node').forEach((btn) => {
      btn.addEventListener('click', () => {
        stopAutoPlay();
        state.showAll = false;
        state.stepIndex = Number(btn.dataset.stepIdx);
        renderSteps();
      });
    });

    // Render visible step card(s)
    const toRender = state.showAll ? steps.map((s, i) => ({ s, i })) : [{ s: steps[state.stepIndex], i: state.stepIndex }];
    const stage = $('vizStage');
    stage.innerHTML = toRender.map(({ s, i }) => `
      <article class="viz-step-card">
        <div class="viz-step-head">
          <h3 class="viz-step-title">
            <span class="num">${String(i + 1).padStart(2, '0')}</span>
            <span>${esc(s.title)}</span>
          </h3>
          <span class="small-meta mono">Step ${i + 1} of ${steps.length}</span>
        </div>
        <div class="viz-step-body">
          <p class="viz-step-sub">${esc(s.subtitle)}</p>
          <div class="viz-formula">${esc(s.formula)}</div>
          ${renderStepVisual(s)}
        </div>
      </article>`).join('');

    bindInspectors(stage, steps);
  }

  /* ------------------------------------------------------------------ *
   * API Call & Event Wiring
   * ------------------------------------------------------------------ */
  async function runVisualization() {
    const errBox = $('vizError');
    const errText = $('vizErrorText');
    errBox.hidden = true;

    const message = $('vizMessage').value;
    if (!message) {
      errText.textContent = 'Please enter a message to demonstrate.';
      errBox.hidden = false;
      $('vizMessage').focus();
      return;
    }

    stopAutoPlay();
    const btn = $('createStepsBtn');
    const origHtml = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<span class="btn-spinner" aria-hidden="true"></span><span>Building Steps…</span>';

    try {
      const resp = await fetch('/api/visualize', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message, algo: state.algo }),
      });
      const json = await resp.json();
      if (!resp.ok) {
        throw new Error(json.error || 'Could not create visualization steps.');
      }

      state.data = json;
      state.mode = 'encrypt';
      state.stepIndex = 0;

      $('vizEmpty').hidden = true;
      $('vizWorkspace').hidden = false;

      renderSummary();
      renderSteps();
      showToast(`${json.algo} steps created for Encryption and Decryption.`, 'success');
      $('vizWorkspace').scrollIntoView({ behavior: 'smooth', block: 'start' });
    } catch (err) {
      errText.textContent = err.message || 'Something went wrong.';
      errBox.hidden = false;
      showToast(err.message || 'Failed to generate steps.', 'danger');
    } finally {
      btn.disabled = false;
      btn.innerHTML = origHtml;
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    if (document.body.dataset.page !== 'visualizer') return;

    // Algorithm selector buttons
    document.querySelectorAll('.viz-algo-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.algo = btn.dataset.algo;
        document.querySelectorAll('.viz-algo-btn').forEach((b) => {
          const active = b === btn;
          b.classList.toggle('is-active', active);
          b.setAttribute('aria-checked', String(active));
        });
      });
    });

    // Form submit ("Create Steps")
    $('vizForm').addEventListener('submit', (e) => {
      e.preventDefault();
      runVisualization();
    });

    // Mode switchers (Encryption / Decryption)
    [$('modeEncryptBtn'), $('modeDecryptBtn')].forEach((btn) => {
      btn.addEventListener('click', () => {
        if (!state.data) return;
        stopAutoPlay();
        state.mode = btn.dataset.mode;
        state.stepIndex = 0;
        renderSteps();
      });
    });

    // Step playback controls
    $('prevStepBtn').addEventListener('click', () => {
      stopAutoPlay();
      if (state.stepIndex > 0) {
        state.stepIndex -= 1;
        renderSteps();
      }
    });

    $('nextStepBtn').addEventListener('click', () => {
      stopAutoPlay();
      const steps = currentSteps();
      if (state.stepIndex < steps.length - 1) {
        state.stepIndex += 1;
        renderSteps();
      }
    });

    $('resetStepsBtn').addEventListener('click', () => {
      stopAutoPlay();
      state.showAll = false;
      state.stepIndex = 0;
      renderSteps();
    });

    $('toggleAllBtn').addEventListener('click', () => {
      stopAutoPlay();
      state.showAll = !state.showAll;
      renderSteps();
    });

    $('autoPlayBtn').addEventListener('click', () => {
      const steps = currentSteps();
      if (!steps.length) return;
      if (state.playTimer) {
        stopAutoPlay();
        return;
      }
      state.showAll = false;
      if (state.stepIndex >= steps.length - 1) {
        state.stepIndex = 0;
        renderSteps();
      }
      const btn = $('autoPlayBtn');
      btn.querySelector('.btn-label').textContent = 'Pause';
      const icon = btn.querySelector('i');
      if (icon) icon.className = 'bi bi-pause-circle';

      state.playTimer = setInterval(() => {
        if (state.stepIndex < steps.length - 1) {
          state.stepIndex += 1;
          renderSteps();
        } else {
          stopAutoPlay();
        }
      }, 2200);
    });
  });
})();
