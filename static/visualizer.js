/* Interactive Step-by-Step Algorithm Visualizer for Cinder (Playfair & DES) */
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
    algo: 'PLAYFAIR',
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
   * Playfair 5x5 Matrix HTML helper
   * ------------------------------------------------------------------ */
  function renderPlayfairGrid(square, kwSet, inCoords, outCoords) {
    if (!Array.isArray(square)) return '';
    const cells = [];
    for (let r = 0; r < square.length; r++) {
      for (let c = 0; c < square[r].length; c++) {
        const ch = square[r][c];
        const isIn = inCoords && inCoords.some(([ir, ic]) => ir === r && ic === c);
        const isOut = outCoords && outCoords.some(([or, oc]) => or === r && oc === c);
        let cls = 'pf-cell';
        if (isIn && isOut) cls += ' is-both';
        else if (isOut) cls += ' is-out';
        else if (isIn) cls += ' is-in';
        else if (kwSet && kwSet.has(ch)) cls += ' is-kw';
        const display = ch === 'I' ? 'I/J' : ch;
        cells.push(`<div class="${cls}"><span>${esc(display)}</span><small>(${r},${c})</small></div>`);
      }
    }
    return `<div class="pf-grid" aria-label="Playfair 5 by 5 key matrix">${cells.join('')}</div>`;
  }

  /* ------------------------------------------------------------------ *
   * Visual Step Renderers (Playfair & DES)
   * ------------------------------------------------------------------ */
  function renderStepVisual(step) {
    const d = step.data || {};
    switch (step.visual_type) {
      /* ==================== PLAYFAIR VISUALS ==================== */
      case 'playfair_square': {
        const kwList = d.keyword_unique || [];
        const kwSet = new Set(kwList);
        return `
          <div class="d-flex flex-wrap align-items-center gap-4">
            ${renderPlayfairGrid(d.square, kwSet, null, null)}
            <div style="flex: 1 1 14rem; min-width: 0;">
              <div class="viz-flow mb-2">
                <div class="viz-box">
                  <div class="viz-box-label">Raw Keyword</div>
                  <div class="viz-box-val">${esc(d.keyword_raw)}</div>
                </div>
                <div class="viz-arrow">→</div>
                <div class="viz-box accent">
                  <div class="viz-box-label">Unique Letters (J→I)</div>
                  <div class="viz-box-val">${esc(kwList.join(' '))}</div>
                </div>
              </div>
              <div class="viz-legend">
                <span class="viz-legend-item"><span class="viz-swatch" style="background:#fef9c3;"></span>Keyword cells (${kwList.length})</span>
                <span class="viz-legend-item"><span class="viz-swatch" style="background:#ffffff;"></span>Remaining alphabet (${25 - kwList.length})</span>
              </div>
            </div>
          </div>`;
      }

      case 'playfair_digraphs': {
        const chips = (d.digraphs || []).slice(0, 40).map((dg, i) =>
          `<div class="viz-chip ${i === 0 ? 'hi' : ''}"><span>${esc(dg)}</span><small>Pair ${i + 1}</small></div>`
        ).join('');
        return `
          <div class="viz-flow">
            <div class="viz-box">
              <div class="viz-box-label">Original Input</div>
              <div class="viz-box-val">${esc(d.plaintext)}</div>
            </div>
            <div class="viz-arrow">→</div>
            <div class="viz-box">
              <div class="viz-box-label">Letters A–Z (J→I)</div>
              <div class="viz-box-val">${esc(d.cleaned_letters)}</div>
            </div>
            <div class="viz-arrow">→</div>
            <div class="viz-box accent">
              <div class="viz-box-label">Prepared (+${d.filler_count} X/Z Fillers)</div>
              <div class="viz-box-val">${esc(d.prepared)}</div>
            </div>
          </div>
          <div>
            <div class="viz-box-label mb-1">2-Letter Digraph Pairs (${(d.digraphs || []).length} total)</div>
            <div class="viz-chips">${chips}</div>
          </div>`;
      }

      case 'playfair_rules': {
        const uid = esc(step.id);
        const pairs = d.pairs || [];
        const rowsHtml = pairs.map((p) => `
          <tr>
            <td class="mono fw-bold">#${p.index}</td>
            <td class="mono fw-bold">${esc(p.in_pair)}</td>
            <td class="mono">(${p.pos_a[0]},${p.pos_a[1]}) &amp; (${p.pos_b[0]},${p.pos_b[1]})</td>
            <td>${esc(p.rule_label)}</td>
            <td class="mono">(${p.out_pos_a[0]},${p.out_pos_a[1]}) &amp; (${p.out_pos_b[0]},${p.out_pos_b[1]})</td>
            <td class="mono fw-bold">${esc(p.out_pair)}</td>
          </tr>`).join('');
        return `
          <div class="viz-inspector" data-inspector="playfair" data-step-id="${uid}">
            <div class="viz-inspector-bar">
              <div>
                <span class="tag-dark me-2" data-role="roundBadge">Pair 1 / ${pairs.length}</span>
                <span class="small-meta mono" data-role="ruleBadge">${esc(pairs[0]?.rule_label || '')}</span>
              </div>
              <div class="d-flex align-items-center gap-2">
                <button type="button" class="btn-ghost btn-sm-x" data-action="prev-round">←</button>
                <input type="range" class="viz-range" min="0" max="${Math.max(0, pairs.length - 1)}" value="0" data-role="roundSlider" aria-label="Select Playfair digraph">
                <button type="button" class="btn-ghost btn-sm-x" data-action="next-round">→</button>
              </div>
            </div>
            <div data-role="roundBody"></div>
          </div>
          <details>
            <summary class="small-meta fw-bold" style="cursor:pointer;">View all ${pairs.length} digraph transformations table</summary>
            <div class="viz-table-wrap mt-2">
              <table class="viz-table">
                <thead>
                  <tr><th>#</th><th>Input Pair</th><th>Input Coords</th><th>Rule Applied</th><th>Output Coords</th><th>Output Pair</th></tr>
                </thead>
                <tbody>${rowsHtml}</tbody>
              </table>
            </div>
          </details>`;
      }

      case 'playfair_output': {
        const chips = (d.cipher_digraphs || []).slice(0, 40).map((dg, i) =>
          `<div class="viz-chip hi"><span>${esc(dg)}</span><small>C${i + 1}</small></div>`
        ).join('');
        return `
          <div>
            <div class="viz-box-label mb-1">Encrypted Digraphs</div>
            <div class="viz-chips">${chips}</div>
          </div>
          <div class="viz-box dark">
            <div class="viz-box-label">Final Playfair Ciphertext (${d.size_bytes} bytes)</div>
            <div class="viz-box-val">${esc(d.ciphertext)}</div>
          </div>`;
      }

      case 'playfair_dec_input': {
        const kwSet = new Set(d.keyword_unique || []);
        const chips = (d.cipher_digraphs || []).slice(0, 40).map((dg, i) =>
          `<div class="viz-chip hi"><span>${esc(dg)}</span><small>C${i + 1}</small></div>`
        ).join('');
        return `
          <div class="d-flex flex-wrap align-items-start gap-4">
            ${renderPlayfairGrid(d.square, kwSet, null, null)}
            <div style="flex: 1 1 14rem; min-width: 0;">
              <div class="viz-box dark mb-2">
                <div class="viz-box-label">Received Ciphertext</div>
                <div class="viz-box-val">${esc(d.ciphertext)}</div>
              </div>
              <div class="viz-box-label mb-1">Ciphertext Digraphs</div>
              <div class="viz-chips">${chips}</div>
            </div>
          </div>`;
      }

      /* ==================== DES VISUALS ==================== */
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
              <div class="viz-box-label">Recovered UTF-8 Hex</div>
              <div class="viz-box-val">${esc(d.unpadded_hex)}</div>
            </div>
            <div class="viz-arrow">→</div>
            <div class="viz-box ok">
              <div class="viz-box-label">Recovered Plaintext ${d.matches_original ? '— Verified Match ✓' : ''}</div>
              <div class="viz-box-val">${esc(d.recovered_text)}</div>
            </div>
          </div>`;
      }

      default:
        return '';
    }
  }

  /* ------------------------------------------------------------------ *
   * Interactive Inspectors (Playfair Digraphs & DES 16 Rounds)
   * ------------------------------------------------------------------ */
  function bindInspectors(container, steps) {
    const stepMap = new Map(steps.map((s) => [s.id, s]));

    container.querySelectorAll('.viz-inspector').forEach((el) => {
      const type = el.dataset.inspector;
      const step = stepMap.get(el.dataset.stepId);
      if (!step || !step.data) return;

      const items = type === 'playfair' ? (step.data.pairs || []) : (step.data.rounds || []);
      if (!items.length) return;
      let idx = 0;

      const slider = el.querySelector('[data-role="roundSlider"]');
      const badge = el.querySelector('[data-role="roundBadge"]');
      const body = el.querySelector('[data-role="roundBody"]');

      function renderItem() {
        const it = items[idx];
        if (!it) return;
        if (slider) slider.value = String(idx);

        if (type === 'playfair') {
          if (badge) badge.textContent = `Pair ${it.index} / ${items.length}`;
          const ruleBadge = el.querySelector('[data-role="ruleBadge"]');
          if (ruleBadge) ruleBadge.textContent = it.rule_label;
          const kwSet = new Set(step.data.keyword_unique || []);
          const gridHtml = renderPlayfairGrid(
            step.data.square,
            kwSet,
            [it.pos_a, it.pos_b],
            [it.out_pos_a, it.out_pos_b]
          );
          body.innerHTML = `
            <div class="d-flex flex-wrap align-items-center gap-4">
              ${gridHtml}
              <div style="flex: 1 1 13rem; min-width: 0;">
                <div class="viz-flow mb-2">
                  <div class="viz-box" style="background:#dbeafe;">
                    <div class="viz-box-label">Input Digraph</div>
                    <div class="viz-box-val">${esc(it.in_a)} (${it.pos_a[0]},${it.pos_a[1]}) · ${esc(it.in_b)} (${it.pos_b[0]},${it.pos_b[1]})</div>
                  </div>
                  <div class="viz-arrow">→</div>
                  <div class="viz-box accent">
                    <div class="viz-box-label">Output Digraph</div>
                    <div class="viz-box-val">${esc(it.out_a)} (${it.out_pos_a[0]},${it.out_pos_a[1]}) · ${esc(it.out_b)} (${it.out_pos_b[0]},${it.out_pos_b[1]})</div>
                  </div>
                </div>
                <div class="viz-legend">
                  <span class="viz-legend-item"><span class="viz-swatch" style="background:#dbeafe;"></span>Input pair (${esc(it.in_pair)})</span>
                  <span class="viz-legend-item"><span class="viz-swatch" style="background:#ffd500;"></span>Output pair (${esc(it.out_pair)})</span>
                </div>
              </div>
            </div>`;
        } else if (type === 'des') {
          if (badge) badge.textContent = `Round ${it.round} / ${items.length}`;
          const skBadge = el.querySelector('[data-role="subkeyBadge"]');
          if (skBadge) skBadge.textContent = `Subkey ${it.subkey_label} = ${it.subkey_hex}`;
          body.innerHTML = `
            <div class="viz-flow">
              <div class="viz-box">
                <div class="viz-box-label">Input L${it.round - 1} / R${it.round - 1}</div>
                <div class="viz-box-val">L: ${esc(it.l_in)}<br>R: ${esc(it.r_in)}</div>
              </div>
              <div class="viz-arrow">→</div>
              <div class="viz-box">
                <div class="viz-box-label">E(R) → ⊕ ${esc(it.subkey_label)}</div>
                <div class="viz-box-val">E: ${esc(it.expanded)}<br>⊕: ${esc(it.xored)}</div>
              </div>
              <div class="viz-arrow">→</div>
              <div class="viz-box">
                <div class="viz-box-label">S-Box → P-Box f()</div>
                <div class="viz-box-val">S: ${esc(it.sbox)}<br>P: ${esc(it.f_out)}</div>
              </div>
              <div class="viz-arrow">→</div>
              <div class="viz-box accent">
                <div class="viz-box-label">Output L${it.round} / R${it.round}</div>
                <div class="viz-box-val">L: ${esc(it.l_out)}<br>R: ${esc(it.r_out)}</div>
              </div>
            </div>`;
        }
      }

      if (slider) {
        slider.addEventListener('input', () => {
          idx = Number(slider.value);
          renderItem();
        });
      }
      const prevBtn = el.querySelector('[data-action="prev-round"]');
      const nextBtn = el.querySelector('[data-action="next-round"]');
      if (prevBtn) prevBtn.addEventListener('click', () => { idx = Math.max(0, idx - 1); renderItem(); });
      if (nextBtn) nextBtn.addEventListener('click', () => { idx = Math.min(items.length - 1, idx + 1); renderItem(); });

      renderItem();
    });
  }

  /* ------------------------------------------------------------------ *
   * Main Summary & Steps Render
   * ------------------------------------------------------------------ */
  function renderSummary() {
    const d = state.data;
    if (!d) return;
    $('vizAlgoTitleText').textContent = d.title;
    $('vizAlgoBadge').textContent = d.algo;

    const s = d.summary || {};
    let stats = [];
    if (d.algo === 'PLAYFAIR') {
      const ct = s.ciphertext || '';
      stats = [
        { k: 'Key Matrix', v: s.key_size },
        { k: 'Digraph Pairs', v: `${s.digraph_count} pair(s) (+${s.filler_count} X/Z filler)` },
        { k: 'Prepared Text', v: (s.prepared_text || '').slice(0, 24) + ((s.prepared_text || '').length > 24 ? '…' : ''), mono: true },
        { k: 'Ciphertext', v: ct.slice(0, 24) + (ct.length > 24 ? '…' : ''), mono: true, copy: ct },
      ];
    } else {
      const ctHex = s.ciphertext_hex || '';
      stats = [
        { k: 'Key & Block', v: `${s.key_size} / ${s.block_size}` },
        { k: 'DES Key (Hex)', v: s.key_hex, mono: true, copy: s.key_hex },
        { k: 'IV (Hex)', v: s.iv_hex, mono: true },
        { k: 'Ciphertext (Hex)', v: ctHex.slice(0, 24) + (ctHex.length > 24 ? '…' : ''), mono: true, copy: ctHex },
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

    $('modeEncryptLabel').textContent = d.modes.encrypt.label;
    $('modeDecryptLabel').textContent = d.modes.decrypt.label;
  }

  function renderSteps() {
    const steps = currentSteps();
    if (!steps.length) return;

    if (state.stepIndex >= steps.length) state.stepIndex = steps.length - 1;
    if (state.stepIndex < 0) state.stepIndex = 0;

    const encBtn = $('modeEncryptBtn');
    const decBtn = $('modeDecryptBtn');
    encBtn.classList.toggle('is-active', state.mode === 'encrypt');
    encBtn.setAttribute('aria-selected', String(state.mode === 'encrypt'));
    decBtn.classList.toggle('is-active', state.mode === 'decrypt');
    decBtn.setAttribute('aria-selected', String(state.mode === 'decrypt'));

    $('stepCounterPill').textContent = state.showAll
      ? `All ${steps.length} Steps`
      : `Step ${state.stepIndex + 1} / ${steps.length}`;
    $('prevStepBtn').disabled = state.showAll || state.stepIndex === 0;
    $('nextStepBtn').disabled = state.showAll || state.stepIndex >= steps.length - 1;
    $('toggleAllBtn').querySelector('.btn-label').textContent = state.showAll ? 'Step-by-Step View' : 'Show All Steps';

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
  function svgNodeBox(x, y, w, h, stepIdx, activeIdx, showAll, title, sub, tag) {
    const isActive = showAll || stepIdx === activeIdx;
    const isDone = !showAll && stepIdx < activeIdx;
    const fill = isActive ? '#ffd500' : (isDone ? '#dcfce7' : '#ffffff');
    const shadowFill = isActive ? '#0a0a0a' : '#27272a';
    const cls = `svg-node ${isActive ? 'is-active' : ''}`;
    const shortSub = sub && sub.length > 30 ? sub.slice(0, 29) + '…' : (sub || '');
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

    if (algo === 'PLAYFAIR' && mode === 'encrypt') {
      titleEl.textContent = 'Playfair Encryption Flow Graph';
      svg = `
        <svg class="viz-svg" viewBox="0 0 540 275" aria-label="Playfair encryption flow graph">
          ${svgDefs()}
          <text x="14" y="16" fill="#2563eb" font-size="10" font-weight="700">5×5 KEY SQUARE</text>
          <text x="274" y="16" fill="#52525b" font-size="10" font-weight="700">DIGRAPH TRACK</text>

          <path d="M 135 80 L 135 148 L 154 148" fill="none" stroke="#2563eb" stroke-width="2.2" stroke-dasharray="5 3" marker-end="url(#vizArrowBlue)" />
          <path d="M 398 80 L 398 148 L 386 148" fill="none" stroke="#0a0a0a" stroke-width="2" marker-end="url(#vizArrow)" />
          <line x1="270" y1="176" x2="270" y2="202" stroke="#0a0a0a" stroke-width="2" marker-end="url(#vizArrow)" />

          ${svgNodeBox(14, 26, 240, 52, 0, active, all, 'Build 5×5 Key Square', 'Keyword: ' + (g.keyword_unique || ''), '01')}
          ${svgNodeBox(274, 26, 250, 52, 1, active, all, 'Normalize & Form Digraphs', (g.digraph_count || 0) + ' pair(s): ' + (g.prepared_preview || ''), '02')}
          ${svgNodeBox(158, 122, 224, 52, 2, active, all, '3 Matrix Rules (+1 / Rect)', 'Row→Right · Col→Down · Rect→Swap', '03')}
          ${svgNodeBox(120, 206, 300, 52, 3, active, all, 'Playfair Ciphertext Output', g.ciphertext_preview || '', '04')}
        </svg>`;
    } else if (algo === 'PLAYFAIR' && mode === 'decrypt') {
      titleEl.textContent = 'Playfair Decryption Flow Graph';
      svg = `
        <svg class="viz-svg" viewBox="0 0 540 265" aria-label="Playfair decryption flow graph">
          ${svgDefs()}
          <line x1="270" y1="80" x2="270" y2="106" stroke="#0a0a0a" stroke-width="2" marker-end="url(#vizArrow)" />
          <line x1="270" y1="162" x2="270" y2="188" stroke="#0a0a0a" stroke-width="2" marker-end="url(#vizArrow)" />

          ${svgNodeBox(40, 24, 460, 54, 0, active, all, 'Split Ciphertext Digraphs + 5×5 Square', (g.digraph_count || 0) + ' pair(s) | Key: ' + (g.keyword_unique || ''), '01')}
          ${svgNodeBox(40, 108, 460, 52, 1, active, all, 'Inverse Matrix Rules (−1 / Rect Swap)', 'Row→Left · Col→Up · Rect→Swap Columns', '02')}
          ${svgNodeBox(40, 192, 460, 52, 2, active, all, 'Recovered Prepared Plaintext', '"' + (s.recovered_text || '') + '"', '03')}
        </svg>`;
    } else if (algo === 'DES' && mode === 'encrypt') {
      titleEl.textContent = 'DES Encryption Flow Graph';
      svg = `
        <svg class="viz-svg" viewBox="0 0 540 330" aria-label="DES encryption flow graph">
          ${svgDefs()}
          <text x="14" y="16" fill="#52525b" font-size="10" font-weight="700">PLAINTEXT TRACK</text>
          <text x="306" y="16" fill="#2563eb" font-size="10" font-weight="700">KEY SCHEDULE TRACK</text>

          <line x1="145" y1="74" x2="145" y2="96" stroke="#0a0a0a" stroke-width="2" marker-end="url(#vizArrow)" />
          <line x1="145" y1="148" x2="145" y2="170" stroke="#0a0a0a" stroke-width="2" marker-end="url(#vizArrow)" />
          <line x1="145" y1="226" x2="145" y2="252" stroke="#0a0a0a" stroke-width="2" marker-end="url(#vizArrow)" />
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
    } else {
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
    }

    host.innerHTML = svg;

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

    if (algo === 'PLAYFAIR') {
      titleEl.textContent = 'Digraph Rules & 5×5 Key Square Graph';
      metaEl.textContent = `${g.digraph_count || 0} Digraph(s)`;

      const rc = g.rule_counts || { row: 0, col: 0, rect: 0 };
      const total = Math.max(1, (rc.row || 0) + (rc.col || 0) + (rc.rect || 0));
      const categories = [
        { label: 'Same Row', count: rc.row || 0, color: '#2563eb' },
        { label: 'Same Column', count: rc.col || 0, color: '#16a34a' },
        { label: 'Rectangle', count: rc.rect || 0, color: '#ffd500' },
      ];

      const barsSvg = categories.map((cat, idx) => {
        const y = 16 + idx * 36;
        const maxW = 300;
        const w = Math.max(6, Math.round((cat.count / total) * maxW));
        const pct = Math.round((cat.count / total) * 100);
        return `
          <g>
            <text x="10" y="${y + 16}" font-size="10.5" font-weight="700" fill="#0a0a0a">${esc(cat.label)}</text>
            <rect x="110" y="${y}" width="${w}" height="22" fill="${cat.color}" stroke="#0a0a0a" stroke-width="1.8" />
            <text x="${118 + w}" y="${y + 15}" font-size="10" font-weight="700" fill="#0a0a0a" class="svg-mono">${cat.count} (${pct}%)</text>
          </g>`;
      }).join('');

      const pairs = mode === 'encrypt' ? (g.enc_pairs || []) : (g.dec_pairs || []);
      const pairChips = pairs.slice(0, 10).map((p) =>
        `<div class="viz-chip"><strong>${esc(p.in_pair)} → ${esc(p.out_pair)}</strong><small>${esc(p.rule_code.toUpperCase())}</small></div>`
      ).join('');

      host.innerHTML = `
        <div class="viz-graph-subpanel mt-0">
          <div class="viz-graph-subhead">
            <span>Playfair Rule Distribution Across Digraphs</span>
            <span class="mono">${mode === 'encrypt' ? 'Encrypt (+1)' : 'Decrypt (−1)'}</span>
          </div>
          <svg class="viz-svg" viewBox="0 0 500 124" aria-label="Playfair rule distribution bar chart">
            ${barsSvg}
          </svg>
        </div>

        <div class="viz-graph-subpanel">
          <div class="viz-graph-subhead">
            <span>Live Digraph Mapping (${mode === 'encrypt' ? 'Plain → Cipher' : 'Cipher → Plain'})</span>
            <span class="mono">Key: ${esc(g.keyword_unique || '')}</span>
          </div>
          <div class="viz-chips">${pairChips}</div>
        </div>`;
    } else {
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
    const key = $('vizKey') ? $('vizKey').value.trim() : '';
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
        body: JSON.stringify({ message, algo: state.algo, key: key || null }),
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

    $('vizForm').addEventListener('submit', (e) => {
      e.preventDefault();
      runVisualization();
    });

    [$('modeEncryptBtn'), $('modeDecryptBtn')].forEach((btn) => {
      btn.addEventListener('click', () => {
        if (!state.data) return;
        stopAutoPlay();
        state.mode = btn.dataset.mode;
        state.stepIndex = 0;
        renderSteps();
      });
    });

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
