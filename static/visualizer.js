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
    renderFlowGraph();
    renderTransformGraph();
  }

  /* ------------------------------------------------------------------ *
   * Right Half — Graph 1: Live Algorithm Flow Graph (Interactive SVG)
   * ------------------------------------------------------------------ */
  function svgNodeBox(x, y, w, h, stepIdx, activeIdx, showAll, title, sub, tag, specialFill) {
    const isActive = showAll || stepIdx === activeIdx;
    const isDone = !showAll && stepIdx < activeIdx;
    const fill = specialFill
      ? specialFill
      : (isActive ? '#ffd500' : (isDone ? '#dcfce7' : '#ffffff'));
    const shadowFill = isActive ? '#0a0a0a' : '#27272a';
    const cls = `svg-node ${isActive ? 'is-active' : ''}`;
    const shortSub = sub && sub.length > 28 ? sub.slice(0, 27) + '…' : (sub || '');
    return `
      <g class="${cls}" data-jump-step="${stepIdx}" role="button" tabindex="0">
        <rect x="${x + 4}" y="${y + 4}" width="${w}" height="${h}" fill="${shadowFill}" />
        <rect x="${x}" y="${y}" width="${w}" height="${h}" fill="${fill}" stroke="#0a0a0a" stroke-width="${isActive ? 3 : 2}" />
        ${tag ? `
          <rect x="${x + 6}" y="${y + 6}" width="32" height="16" fill="#0a0a0a" />
          <text x="${x + 22}" y="${y + 17}" fill="#ffd500" font-size="9.5" font-weight="700" text-anchor="middle" class="svg-mono">${esc(tag)}</text>
        ` : ''}
        <text x="${x + (tag ? 44 : 10)}" y="${y + 18}" fill="#0a0a0a" font-size="11.5" font-weight="700">${esc(title)}</text>
        ${shortSub ? `<text x="${x + 10}" y="${y + h - 10}" fill="#3f3f46" font-size="9.5" class="svg-mono">${esc(shortSub)}</text>` : ''}
      </g>`;
  }

  function svgDefs() {
    return `
      <defs>
        <marker id="vizArrow" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#0a0a0a" />
        </marker>
        <marker id="vizArrowBlue" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#2563eb" />
        </marker>
        <marker id="vizArrowRed" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#dc2626" />
        </marker>
      </defs>`;
  }

  function renderFlowGraph() {
    const host = $('vizFlowGraph');
    const titleEl = $('vizFlowGraphTitle');
    if (!host || !state.data) return;

    const algo = state.data.algo;
    const mode = state.mode;
    const g = state.data.graph_data || {};
    const s = state.data.summary || {};
    const active = state.stepIndex;
    const all = state.showAll;
    let svg = '';

    if (algo === 'DES' && mode === 'encrypt') {
      titleEl.textContent = 'DES Encryption Flow Graph';
      svg = `
        <svg class="viz-svg" viewBox="0 0 540 330" aria-label="DES encryption flow graph">
          ${svgDefs()}
          <!-- Track headers -->
          <text x="14" y="16" fill="#52525b" font-size="10" font-weight="700">PLAINTEXT TRACK</text>
          <text x="306" y="16" fill="#2563eb" font-size="10" font-weight="700">KEY SCHEDULE TRACK</text>

          <!-- Arrows -->
          <line x1="145" y1="74" x2="145" y2="96" stroke="#0a0a0a" stroke-width="2" marker-end="url(#vizArrow)" />
          <line x1="145" y1="148" x2="145" y2="170" stroke="#0a0a0a" stroke-width="2" marker-end="url(#vizArrow)" />
          <line x1="145" y1="226" x2="145" y2="252" stroke="#0a0a0a" stroke-width="2" marker-end="url(#vizArrow)" />
          <!-- Key feeds Feistel rounds -->
          <path d="M 415 148 L 415 198 L 282 198" fill="none" stroke="#2563eb" stroke-width="2.2" stroke-dasharray="5 3" marker-end="url(#vizArrowBlue)" />
          <text x="348" y="191" fill="#2563eb" font-size="9.5" font-weight="700" text-anchor="middle" class="svg-mono">K1 … K16 (48-bit)</text>

          ${svgNodeBox(14, 24, 262, 50, 0, active, all, 'Plaintext → 64b Blocks', 'B1: ' + (g.plain_block1_hex || ''), '01')}
          ${svgNodeBox(14, 100, 262, 48, 2, active, all, 'CBC (⊕ IV) & IP Split', 'L0:' + (g.l0_enc || '') + ' R0:' + (g.r0_enc || ''), '03')}
          ${svgNodeBox(14, 174, 262, 52, 3, active, all, '16 Feistel Rounds (K1→K16)', 'E(R) ⊕ Ki → S-Box → P-Box', '04')}
          ${svgNodeBox(14, 256, 262, 52, 4, active, all, 'Swap, IP⁻¹ → Ciphertext', 'C1: ' + (g.cipher_block1_hex || ''), '05')}

          ${svgNodeBox(306, 62, 220, 86, 1, active, all, '64b Key → PC-1 → PC-2', 'Key: ' + (g.key_hex || ''), '02')}
          <text x="316" y="114" fill="#3f3f46" font-size="9" class="svg-mono">56b PC1: ${(g.pc1_hex || '').slice(0, 14)}</text>
          <text x="316" y="128" fill="#3f3f46" font-size="9" class="svg-mono">K1: ${g.k1_hex || ''} … K16: ${g.k16_hex || ''}</text>
        </svg>`;
    } else if (algo === 'DES' && mode === 'decrypt') {
      titleEl.textContent = 'DES Decryption Flow Graph';
      svg = `
        <svg class="viz-svg" viewBox="0 0 540 350" aria-label="DES decryption flow graph">
          ${svgDefs()}
          <text x="14" y="16" fill="#52525b" font-size="10" font-weight="700">CIPHERTEXT → PLAINTEXT TRACK</text>
          <text x="316" y="16" fill="#2563eb" font-size="10" font-weight="700">REVERSED SUBKEYS</text>

          <line x1="145" y1="70" x2="145" y2="88" stroke="#0a0a0a" stroke-width="2" marker-end="url(#vizArrow)" />
          <line x1="145" y1="138" x2="145" y2="156" stroke="#0a0a0a" stroke-width="2" marker-end="url(#vizArrow)" />
          <line x1="145" y1="208" x2="145" y2="226" stroke="#0a0a0a" stroke-width="2" marker-end="url(#vizArrow)" />
          <line x1="145" y1="276" x2="145" y2="294" stroke="#0a0a0a" stroke-width="2" marker-end="url(#vizArrow)" />
          <path d="M 415 112 L 415 184 L 282 184" fill="none" stroke="#2563eb" stroke-width="2.2" stroke-dasharray="5 3" marker-end="url(#vizArrowBlue)" />
          <text x="352" y="177" fill="#2563eb" font-size="9.5" font-weight="700" text-anchor="middle" class="svg-mono">K16 → K1 (Reversed)</text>

          ${svgNodeBox(14, 24, 262, 46, 0, active, all, 'Load Ciphertext & IV', 'C1: ' + (g.cipher_block1_hex || ''), '01')}
          ${svgNodeBox(14, 92, 262, 46, 1, active, all, 'Initial Permutation (IP)', 'L0:' + (g.l0_dec || '') + ' R0:' + (g.r0_dec || ''), '02')}
          ${svgNodeBox(14, 160, 262, 48, 2, active, all, '16 Reverse Feistel Rounds', 'Undo rounds using K16…K1', '03')}
          ${svgNodeBox(14, 230, 262, 46, 3, active, all, 'Swap, IP⁻¹ & CBC ⊕ IV', 'IV: ' + (g.iv_hex || ''), '04')}
          ${svgNodeBox(14, 298, 262, 44, 4, active, all, 'Unpad → Recovered Text', '"' + (s.recovered_text || '') + '"', '05')}

          <rect x="316" y="42" width="206" height="70" fill="#faf7f0" stroke="#0a0a0a" stroke-width="2" />
          <text x="326" y="61" fill="#0a0a0a" font-size="11" font-weight="700">Same 64-Bit Key</text>
          <text x="326" y="79" fill="#3f3f46" font-size="9.5" class="svg-mono">Key: ${g.key_hex || ''}</text>
          <text x="326" y="96" fill="#2563eb" font-size="9.5" class="svg-mono">Order: K16 → K15 → … → K1</text>
        </svg>`;
    } else if (algo === 'RSA' && mode === 'encrypt') {
      titleEl.textContent = 'RSA Encryption Flow Graph';
      svg = `
        <svg class="viz-svg" viewBox="0 0 540 315" aria-label="RSA encryption flow graph">
          ${svgDefs()}
          <text x="14" y="16" fill="#2563eb" font-size="10" font-weight="700">ASYMMETRIC KEY GENERATION</text>
          <text x="294" y="16" fill="#52525b" font-size="10" font-weight="700">PLAINTEXT TRACK</text>

          <line x1="135" y1="74" x2="135" y2="96" stroke="#2563eb" stroke-width="2" marker-end="url(#vizArrowBlue)" />
          <path d="M 135 152 L 135 198 L 160 198" fill="none" stroke="#2563eb" stroke-width="2.2" stroke-dasharray="5 3" marker-end="url(#vizArrowBlue)" />
          <path d="M 408 134 L 408 198 L 386 198" fill="none" stroke="#0a0a0a" stroke-width="2" marker-end="url(#vizArrow)" />
          <line x1="270" y1="226" x2="270" y2="248" stroke="#0a0a0a" stroke-width="2" marker-end="url(#vizArrow)" />

          ${svgNodeBox(14, 24, 242, 50, 0, active, all, 'Primes p, q → n, φ(n)', 'n = ' + Number(g.n || 0).toLocaleString(), '01')}
          ${svgNodeBox(14, 100, 242, 52, 1, active, all, 'Public (e,n) & Private (d,n)', 'e=' + g.e + ' · d=' + g.d, '02')}
          ${svgNodeBox(294, 80, 230, 54, 2, active, all, 'Plaintext → Integers m', (g.total_count || 0) + ' byte(s) m ∈ [0..255]', '03')}
          ${svgNodeBox(164, 174, 218, 52, 3, active, all, 'Encrypt: c = mᵉ mod n', 'Uses Public Key (e, n)', '04')}
          ${svgNodeBox(140, 252, 266, 50, 4, active, all, 'Packed RSA Ciphertext', (s.ciphertext_hex || '').slice(0, 24) + '…', '05')}
        </svg>`;
    } else if (algo === 'RSA' && mode === 'decrypt') {
      titleEl.textContent = 'RSA Decryption Flow Graph';
      svg = `
        <svg class="viz-svg" viewBox="0 0 540 270" aria-label="RSA decryption flow graph">
          ${svgDefs()}
          <line x1="270" y1="80" x2="270" y2="108" stroke="#0a0a0a" stroke-width="2" marker-end="url(#vizArrow)" />
          <line x1="270" y1="166" x2="270" y2="194" stroke="#0a0a0a" stroke-width="2" marker-end="url(#vizArrow)" />

          ${svgNodeBox(40, 24, 460, 56, 0, active, all, 'Ciphertext Integers c + Private Key (d, n)', 'd = ' + Number(g.d || 0).toLocaleString() + ' | n = ' + Number(g.n || 0).toLocaleString(), '01')}
          ${svgNodeBox(40, 112, 460, 54, 1, active, all, 'Private Modular Exponentiation: m = cᵈ mod n', 'Euler Theorem: (mᵉ)ᵈ ≡ m (mod n)', '02')}
          ${svgNodeBox(40, 198, 460, 54, 2, active, all, 'Decode UTF-8 Bytes → Recovered Plaintext', '"' + (s.recovered_text || '') + '"', '03')}
        </svg>`;
    } else if (algo === 'HASHING' && mode === 'encrypt') {
      titleEl.textContent = 'SHA-256 Hashing Flow Graph';
      svg = `
        <svg class="viz-svg" viewBox="0 0 540 345" aria-label="SHA-256 hashing flow graph">
          ${svgDefs()}
          <line x1="270" y1="64" x2="270" y2="82" stroke="#0a0a0a" stroke-width="2" marker-end="url(#vizArrow)" />
          <line x1="270" y1="130" x2="270" y2="148" stroke="#0a0a0a" stroke-width="2" marker-end="url(#vizArrow)" />
          <line x1="270" y1="196" x2="270" y2="214" stroke="#0a0a0a" stroke-width="2" marker-end="url(#vizArrow)" />
          <line x1="270" y1="262" x2="270" y2="280" stroke="#0a0a0a" stroke-width="2" marker-end="url(#vizArrow)" />

          ${svgNodeBox(30, 16, 480, 48, 0, active, all, 'Plaintext → UTF-8 Bytes & Bits', (g.msg_bytes || 0) + ' bytes = ' + (g.bit_len || 0) + ' bits', '01')}
          ${svgNodeBox(30, 86, 480, 44, 1, active, all, '512-Bit Padding (Msg + 0x80 + Zeros + Len)', 'Zero pad: ' + (g.zero_pad_bytes || 0) + ' bytes', '02')}
          ${svgNodeBox(30, 152, 480, 44, 2, active, all, 'Message Schedule Expansion (W0 → W63)', '16 input words → 64 words via σ0, σ1', '03')}
          ${svgNodeBox(30, 218, 480, 44, 3, active, all, '64 Compression Rounds (a…h + Ki + Wi)', 'No key — one-way Ch, Maj, Σ0, Σ1 mixing', '04')}
          ${svgNodeBox(30, 284, 480, 48, 4, active, all, 'Final 256-Bit Digest & Avalanche Effect', (s.digest || '').slice(0, 32) + '…', '05')}
        </svg>`;
    } else {
      titleEl.textContent = 'Hashing Verification & One-Way Graph';
      svg = `
        <svg class="viz-svg" viewBox="0 0 540 280" aria-label="Hashing verification flow graph">
          ${svgDefs()}
          <line x1="270" y1="78" x2="270" y2="104" stroke="#dc2626" stroke-width="2" stroke-dasharray="4 3" marker-end="url(#vizArrowRed)" />
          <line x1="270" y1="166" x2="270" y2="192" stroke="#0a0a0a" stroke-width="2" marker-end="url(#vizArrow)" />

          ${svgNodeBox(30, 20, 480, 58, 0, active, all, 'One-Way Trapdoor (Cannot Decrypt)', 'Digest ↛ Plaintext (Information destroyed)', '01')}
          ${svgNodeBox(30, 108, 480, 58, 1, active, all, 'Hash & Compare Verification', 'SHA-256(candidate) == stored → MATCH / MISMATCH', '02')}
          ${svgNodeBox(30, 196, 480, 58, 2, active, all, 'Cinder Salted Password Hash (bcrypt)', 'Salt: ' + (g.salt_part || '').slice(0, 14) + '… · Cost: 2^' + (g.cost_factor || '12'), '03')}
        </svg>`;
    }

    host.innerHTML = svg;

    // Make SVG nodes interactive: clicking jumps directly to that step
    host.querySelectorAll('.svg-node[data-jump-step]').forEach((node) => {
      const jump = () => {
        const idx = Number(node.getAttribute('data-jump-step'));
        if (!Number.isNaN(idx)) {
          stopAutoPlay();
          state.showAll = false;
          state.stepIndex = idx;
          renderSteps();
        }
      };
      node.addEventListener('click', jump);
      node.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); jump(); }
      });
    });
  }

  /* ------------------------------------------------------------------ *
   * Right Half — Graph 2: Plaintext & Key Transformation Graphs
   * ------------------------------------------------------------------ */
  function renderTransformGraph() {
    const host = $('vizTransformGraph');
    const titleEl = $('vizTransformGraphTitle');
    const metaEl = $('vizTransformGraphMeta');
    if (!host || !state.data) return;

    const algo = state.data.algo;
    const mode = state.mode;
    const g = state.data.graph_data || {};

    if (algo === 'DES') {
      titleEl.textContent = 'Plaintext Diffusion & Key Schedule Graph';
      metaEl.textContent = mode === 'encrypt' ? 'Encrypt: 16 Rounds' : 'Decrypt: K16 → K1';

      const series = mode === 'encrypt' ? (g.enc_diffusion || []) : (g.dec_diffusion || []);
      const W = 500, H = 165, padL = 36, padR = 12, padT = 16, padB = 26;
      const plotW = W - padL - padR;
      const plotH = H - padT - padB;
      const barW = Math.max(10, (plotW / Math.max(1, series.length)) - 6);

      const bars = series.map((pt, i) => {
        const x = padL + i * (plotW / series.length) + 3;
        const bh = Math.max(2, (pt.pct / 100) * plotH);
        const y = padT + plotH - bh;
        const fill = pt.pct >= 45 ? '#ffd500' : '#2563eb';
        return `
          <g>
            <title>Round ${pt.round} (${pt.subkey_label}): ${pt.bits_changed}/64 bits changed (${pt.pct}%)</title>
            <rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW.toFixed(1)}" height="${bh.toFixed(1)}" fill="${fill}" stroke="#0a0a0a" stroke-width="1.5" />
            <text x="${(x + barW / 2).toFixed(1)}" y="${H - 8}" font-size="8.5" text-anchor="middle" fill="#0a0a0a" class="svg-mono">R${pt.round}</text>
          </g>`;
      }).join('');

      const y50 = padT + plotH * 0.5;
      host.innerHTML = `
        <div class="viz-graph-subpanel mt-0">
          <div class="viz-graph-subhead">
            <span>Plaintext Bit Diffusion Across 16 Feistel Rounds</span>
            <span class="mono">% of 64 bits changed</span>
          </div>
          <svg class="viz-svg" viewBox="0 0 ${W} ${H}" aria-label="DES plaintext bit diffusion chart">
            <line x1="${padL}" y1="${padT}" x2="${padL}" y2="${padT + plotH}" stroke="#0a0a0a" stroke-width="1.5" />
            <line x1="${padL}" y1="${padT + plotH}" x2="${W - padR}" y2="${padT + plotH}" stroke="#0a0a0a" stroke-width="1.5" />
            <line x1="${padL}" y1="${y50}" x2="${W - padR}" y2="${y50}" stroke="#dc2626" stroke-width="1.2" stroke-dasharray="4 3" />
            <text x="${padL - 4}" y="${padT + 6}" font-size="8.5" text-anchor="end" fill="#52525b" class="svg-mono">100%</text>
            <text x="${padL - 4}" y="${y50 + 3}" font-size="8.5" text-anchor="end" fill="#dc2626" class="svg-mono">50%</text>
            <text x="${padL - 4}" y="${padT + plotH}" font-size="8.5" text-anchor="end" fill="#52525b" class="svg-mono">0%</text>
            ${bars}
          </svg>
          <div class="viz-legend">
            <span class="viz-legend-item"><span class="viz-swatch" style="background:#ffd500;"></span>High diffusion (≥45% bits flipped)</span>
            <span class="viz-legend-item"><span class="viz-swatch" style="background:#2563eb;"></span>Early round</span>
          </div>
        </div>

        <div class="viz-graph-subpanel">
          <div class="viz-graph-subhead">
            <span>What Happens to the Key (64b → 56b → 48b)</span>
            <span class="mono">PC-1 &amp; PC-2</span>
          </div>
          <svg class="viz-svg" viewBox="0 0 500 108" aria-label="DES key bit reduction graph">
            <rect x="10" y="8" width="480" height="24" fill="#ffffff" stroke="#0a0a0a" stroke-width="2" />
            <text x="18" y="24" font-size="10" font-weight="700" class="svg-mono">64-bit Raw Key: ${esc(g.key_hex || '')} (includes 8 parity bits)</text>

            <rect x="10" y="42" width="420" height="24" fill="#fef9c3" stroke="#0a0a0a" stroke-width="2" />
            <text x="18" y="58" font-size="10" font-weight="700" class="svg-mono">56-bit PC-1 (C0 28b | D0 28b): ${esc(g.pc1_hex || '')}</text>

            <rect x="10" y="76" width="360" height="24" fill="#ffd500" stroke="#0a0a0a" stroke-width="2" />
            <text x="18" y="92" font-size="10" font-weight="700" class="svg-mono">48-bit Subkeys (PC-2): K1=${esc(g.k1_hex || '')} … K16=${esc(g.k16_hex || '')}</text>
          </svg>
        </div>`;
    } else if (algo === 'RSA') {
      titleEl.textContent = 'Plaintext m → Ciphertext c & Key Graph';
      metaEl.textContent = mode === 'encrypt' ? 'm → c = mᵉ mod n' : 'c → m = cᵈ mod n';

      const items = g.items || [];
      const maxC = Math.max(1, ...items.map((it) => Number(it.c || 0)));
      const W = 500, H = 175, padL = 38, padR = 12, padT = 18, padB = 30;
      const plotW = W - padL - padR;
      const plotH = H - padT - padB;
      const groupW = plotW / Math.max(1, items.length);
      const bw = Math.max(6, Math.min(14, (groupW - 8) / 2));

      const logScale = (val) => {
        const denom = Math.log10(maxC + 10);
        return denom > 0 ? Math.log10(Math.max(1, val) + 1) / denom : 0;
      };

      const bars = items.map((it, i) => {
        const gx = padL + i * groupW + (groupW - (bw * 2 + 2)) / 2;
        const hM = Math.max(4, logScale(it.m) * plotH);
        const hC = Math.max(4, logScale(it.c) * plotH);
        const yM = padT + plotH - hM;
        const yC = padT + plotH - hC;
        const firstX = mode === 'encrypt' ? gx : gx + bw + 2;
        const secondX = mode === 'encrypt' ? gx + bw + 2 : gx;
        return `
          <g>
            <title>'${esc(it.char)}': Plaintext m=${it.m} ↔ Ciphertext c=${Number(it.c).toLocaleString()}</title>
            <rect x="${firstX.toFixed(1)}" y="${yM.toFixed(1)}" width="${bw.toFixed(1)}" height="${hM.toFixed(1)}" fill="#2563eb" stroke="#0a0a0a" stroke-width="1.3" />
            <rect x="${secondX.toFixed(1)}" y="${yC.toFixed(1)}" width="${bw.toFixed(1)}" height="${hC.toFixed(1)}" fill="#ffd500" stroke="#0a0a0a" stroke-width="1.3" />
            <text x="${(gx + bw + 1).toFixed(1)}" y="${H - 12}" font-size="9.5" font-weight="700" text-anchor="middle" fill="#0a0a0a" class="svg-mono">${esc(it.char)}</text>
            <text x="${(gx + bw + 1).toFixed(1)}" y="${H - 2}" font-size="7.5" text-anchor="middle" fill="#52525b" class="svg-mono">${it.m}</text>
          </g>`;
      }).join('');

      host.innerHTML = `
        <div class="viz-graph-subpanel mt-0">
          <div class="viz-graph-subhead">
            <span>Plaintext Byte (m) vs Ciphertext Integer (c) — Log Scale</span>
            <span class="mono">mod ${Number(g.n || 0).toLocaleString()}</span>
          </div>
          <svg class="viz-svg" viewBox="0 0 ${W} ${H}" aria-label="RSA plaintext vs ciphertext value chart">
            <line x1="${padL}" y1="${padT}" x2="${padL}" y2="${padT + plotH}" stroke="#0a0a0a" stroke-width="1.5" />
            <line x1="${padL}" y1="${padT + plotH}" x2="${W - padR}" y2="${padT + plotH}" stroke="#0a0a0a" stroke-width="1.5" />
            <text x="${padL - 4}" y="${padT + 8}" font-size="8" text-anchor="end" fill="#52525b" class="svg-mono">10⁹</text>
            <text x="${padL - 4}" y="${padT + plotH * 0.55}" font-size="8" text-anchor="end" fill="#52525b" class="svg-mono">10⁴</text>
            <text x="${padL - 4}" y="${padT + plotH}" font-size="8" text-anchor="end" fill="#52525b" class="svg-mono">0</text>
            ${bars}
          </svg>
          <div class="viz-legend">
            <span class="viz-legend-item"><span class="viz-swatch" style="background:#2563eb;"></span>Plaintext m (0–255)</span>
            <span class="viz-legend-item"><span class="viz-swatch" style="background:#ffd500;"></span>Ciphertext c = mᵉ mod n</span>
          </div>
        </div>

        <div class="viz-graph-subpanel">
          <div class="viz-graph-subhead">
            <span>What Happens to the RSA Keys</span>
            <span class="mono">(e × d) mod φ(n) = 1</span>
          </div>
          <svg class="viz-svg" viewBox="0 0 500 104" aria-label="RSA key relationship graph">
            ${svgDefs()}
            <rect x="8" y="10" width="136" height="36" fill="#faf7f0" stroke="#0a0a0a" stroke-width="2" />
            <text x="16" y="25" font-size="9.5" font-weight="700">Secret Primes</text>
            <text x="16" y="39" font-size="9" class="svg-mono">p=${g.p}, q=${g.q}</text>

            <line x1="144" y1="28" x2="176" y2="28" stroke="#0a0a0a" stroke-width="2" marker-end="url(#vizArrow)" />

            <rect x="180" y="10" width="144" height="36" fill="#ffffff" stroke="#0a0a0a" stroke-width="2" />
            <text x="188" y="25" font-size="9.5" font-weight="700">Modulus &amp; Totient</text>
            <text x="188" y="39" font-size="8.5" class="svg-mono">n=${Number(g.n || 0).toLocaleString()}</text>

            <line x1="324" y1="22" x2="352" y2="22" stroke="#0a0a0a" stroke-width="2" marker-end="url(#vizArrow)" />
            <line x1="252" y1="46" x2="252" y2="64" stroke="#0a0a0a" stroke-width="2" marker-end="url(#vizArrow)" />

            <rect x="356" y="6" width="136" height="40" fill="#ffd500" stroke="#0a0a0a" stroke-width="2" />
            <text x="364" y="21" font-size="9.5" font-weight="700">Public Key (Lock)</text>
            <text x="364" y="36" font-size="8.5" class="svg-mono">e=${g.e}</text>

            <rect x="130" y="66" width="362" height="32" fill="#0a0a0a" stroke="#0a0a0a" stroke-width="2" />
            <text x="140" y="86" fill="#ffd500" font-size="9.5" font-weight="700" class="svg-mono">Private Key (Unlock): d = ${Number(g.d || 0).toLocaleString()}   |   φ(n) = ${Number(g.phi || 0).toLocaleString()}</text>
          </svg>
        </div>`;
    } else {
      titleEl.textContent = 'Plaintext Diffusion & 256-Bit Avalanche Graph';
      metaEl.textContent = `${g.diff_bits || 0}/256 bits flipped (${g.diff_pct || 0}%)`;

      const series = g.round_diffusion || [];
      const W = 500, H = 145, padL = 36, padR = 14, padT = 14, padB = 24;
      const plotW = W - padL - padR;
      const plotH = H - padT - padB;

      const pts = series.map((pt, i) => {
        const x = padL + (i / Math.max(1, series.length - 1)) * plotW;
        const y = padT + plotH - (pt.pct / 100) * plotH;
        return { x, y, pt };
      });
      const polyPoints = pts.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' ');
      const areaPoints = pts.length
        ? `${pts[0].x.toFixed(1)},${(padT + plotH).toFixed(1)} ${polyPoints} ${pts[pts.length - 1].x.toFixed(1)},${(padT + plotH).toFixed(1)}`
        : '';
      const dots = pts.map((p) => `
        <g>
          <title>Round ${p.pt.round}: ${p.pt.bits_changed}/256 bits changed (${p.pt.pct}%)</title>
          <circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="3.5" fill="#ffd500" stroke="#0a0a0a" stroke-width="1.5" />
          ${(p.pt.round === 1 || p.pt.round % 16 === 0)
            ? `<text x="${p.x.toFixed(1)}" y="${H - 6}" font-size="8.5" text-anchor="middle" fill="#0a0a0a" class="svg-mono">R${p.pt.round}</text>`
            : ''}
        </g>`).join('');

      const y50 = padT + plotH * 0.5;
      const origBits = g.bits_orig || '';
      const tampBits = g.bits_tamp || '';
      let bitCells = '';
      for (let i = 0; i < origBits.length; i++) {
        const flipped = origBits[i] !== tampBits[i];
        const cls = flipped ? 'is-flipped' : (origBits[i] === '1' ? 'is-one' : '');
        bitCells += `<span class="viz-bit-cell ${cls}" title="Bit ${i + 1}: ${origBits[i]} → ${tampBits[i]}${flipped ? ' (flipped)' : ''}"></span>`;
      }

      host.innerHTML = `
        <div class="viz-graph-subpanel mt-0">
          <div class="viz-graph-subhead">
            <span>Plaintext State Mixing Across 64 SHA-256 Rounds</span>
            <span class="mono">% of 256 bits mixed</span>
          </div>
          <svg class="viz-svg" viewBox="0 0 ${W} ${H}" aria-label="SHA-256 64-round state diffusion curve">
            <line x1="${padL}" y1="${padT}" x2="${padL}" y2="${padT + plotH}" stroke="#0a0a0a" stroke-width="1.5" />
            <line x1="${padL}" y1="${padT + plotH}" x2="${W - padR}" y2="${padT + plotH}" stroke="#0a0a0a" stroke-width="1.5" />
            <line x1="${padL}" y1="${y50}" x2="${W - padR}" y2="${y50}" stroke="#dc2626" stroke-width="1.2" stroke-dasharray="4 3" />
            <text x="${padL - 4}" y="${padT + 6}" font-size="8.5" text-anchor="end" fill="#52525b" class="svg-mono">100%</text>
            <text x="${padL - 4}" y="${y50 + 3}" font-size="8.5" text-anchor="end" fill="#dc2626" class="svg-mono">50%</text>
            <text x="${padL - 4}" y="${padT + plotH}" font-size="8.5" text-anchor="end" fill="#52525b" class="svg-mono">0%</text>
            ${areaPoints ? `<polygon points="${areaPoints}" fill="rgba(255,213,0,0.32)" />` : ''}
            ${polyPoints ? `<polyline points="${polyPoints}" fill="none" stroke="#0a0a0a" stroke-width="2.2" />` : ''}
            ${dots}
          </svg>
        </div>

        <div class="viz-graph-subpanel">
          <div class="viz-graph-subhead">
            <span>256-Bit Avalanche Matrix (1-Char Change)</span>
            <span class="mono">${g.diff_bits || 0} / 256 flipped</span>
          </div>
          <div class="viz-bit-grid">${bitCells}</div>
          <div class="viz-legend">
            <span class="viz-legend-item"><span class="viz-swatch" style="background:#ffd500;"></span>Flipped bit</span>
            <span class="viz-legend-item"><span class="viz-swatch" style="background:#27272a;"></span>Unchanged 1</span>
            <span class="viz-legend-item"><span class="viz-swatch" style="background:#ffffff;"></span>Unchanged 0</span>
          </div>
        </div>

        <div class="viz-graph-subpanel">
          <div class="viz-graph-subhead">
            <span>Key vs Salt (Hashing Has No Decryption Key)</span>
            <span class="mono">SHA-256 vs bcrypt</span>
          </div>
          <div class="viz-flow">
            <div class="viz-box">
              <div class="viz-box-label">SHA-256 Key</div>
              <div class="viz-box-val">None (0-bit, Unkeyed)</div>
            </div>
            <div class="viz-box accent">
              <div class="viz-box-label">Cinder bcrypt Salt</div>
              <div class="viz-box-val">128-bit Random Salt (${esc((g.salt_part || '').slice(0, 12))}…)</div>
            </div>
          </div>
        </div>`;
    }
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
