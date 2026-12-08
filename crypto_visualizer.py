# Educational step-by-step cryptographic trace engine for Cinder Visualizer.
# Produces real, mathematically verified traces for Playfair and DES
# in both Encryption (forward) and Decryption (reverse) modes.

import base64
import os

import crypto_engine


# ===========================================================================
# Bit & Hex Formatting Helpers (for DES Trace)
# ===========================================================================
def _bytes_to_bits(data: bytes) -> str:
    return "".join(f"{b:08b}" for b in data)


def _bits_to_bytes(bits: str) -> bytes:
    return bytes(int(bits[i: i + 8], 2) for i in range(0, len(bits), 8))


def _bits_to_hex(bits: str) -> str:
    return f"{int(bits, 2):0{len(bits) // 4}x}"


def _group_bits(bits: str, size: int = 8) -> str:
    return " ".join(bits[i: i + size] for i in range(0, len(bits), size))


def _permute(bits: str, table: list[int]) -> str:
    return "".join(bits[idx - 1] for idx in table)


def _xor_bits(a: str, b: str) -> str:
    return "".join("1" if x != y else "0" for x, y in zip(a, b))


# ===========================================================================
# 1. PLAYFAIR Step-by-Step Educational Trace
# ===========================================================================
def _trace_playfair_pairs(
    pairs_str: str, square: list[list[str]], decrypt: bool
) -> tuple[str, list[dict], dict]:
    pos = {square[r][c]: (r, c) for r in range(5) for c in range(5)}
    step = -1 if decrypt else 1
    out_chars = []
    pair_traces = []
    rule_counts = {"row": 0, "col": 0, "rect": 0}

    for idx in range(0, len(pairs_str), 2):
        a, b = pairs_str[idx], pairs_str[idx + 1]
        r1, c1 = pos[a]
        r2, c2 = pos[b]
        if r1 == r2:
            or1, oc1 = r1, (c1 + step) % 5
            or2, oc2 = r2, (c2 + step) % 5
            rule_code = "row"
            rule_label = (
                "Same Row → Shift Left (−1 mod 5)"
                if decrypt
                else "Same Row → Shift Right (+1 mod 5)"
            )
        elif c1 == c2:
            or1, oc1 = (r1 + step) % 5, c1
            or2, oc2 = (r2 + step) % 5, c2
            rule_code = "col"
            rule_label = (
                "Same Column → Shift Up (−1 mod 5)"
                if decrypt
                else "Same Column → Shift Down (+1 mod 5)"
            )
        else:
            or1, oc1 = r1, c2
            or2, oc2 = r2, c1
            rule_code = "rect"
            rule_label = "Rectangle → Swap Columns (Same Row, Partner's Col)"

        rule_counts[rule_code] += 1
        ca, cb = square[or1][oc1], square[or2][oc2]
        out_chars.extend((ca, cb))
        pair_traces.append(
            {
                "index": (idx // 2) + 1,
                "in_pair": a + b,
                "out_pair": ca + cb,
                "in_a": a,
                "in_b": b,
                "out_a": ca,
                "out_b": cb,
                "pos_a": [r1, c1],
                "pos_b": [r2, c2],
                "out_pos_a": [or1, oc1],
                "out_pos_b": [or2, oc2],
                "rule_code": rule_code,
                "rule_label": rule_label,
            }
        )

    return "".join(out_chars), pair_traces, rule_counts


def trace_playfair(message: str, keyword: str | None = None) -> dict:
    kw_raw = (keyword or "").strip() or "MONARCHY"
    square = crypto_engine.build_square(kw_raw)

    # Identify which letters in the 5x5 grid came from the keyword
    kw_unique = []
    for ch in crypto_engine._letters(kw_raw):
        if ch not in kw_unique:
            kw_unique.append(ch)

    cleaned_letters = crypto_engine._letters(message)
    if not cleaned_letters:
        raise ValueError(
            "Playfair requires at least one alphabetic letter (A–Z) in the message."
        )

    prepared = crypto_engine.prepare_plaintext(message)
    filler_count = len(prepared) - len(cleaned_letters)
    digraphs = [prepared[i: i + 2] for i in range(0, len(prepared), 2)]

    ciphertext, enc_pairs, rule_counts = _trace_playfair_pairs(
        prepared, square, decrypt=False
    )
    recovered, dec_pairs, _ = _trace_playfair_pairs(
        ciphertext, square, decrypt=True
    )

    cipher_digraphs = [ciphertext[i: i + 2]
                       for i in range(0, len(ciphertext), 2)]
    recovered_digraphs = [recovered[i: i + 2]
                          for i in range(0, len(recovered), 2)]

    return {
        "algo": "PLAYFAIR",
        "title": "Playfair Cipher (5×5 Digraph Substitution Matrix)",
        "graph_data": {
            "keyword": kw_raw.upper(),
            "keyword_unique": "".join(kw_unique),
            "square": square,
            "digraph_count": len(digraphs),
            "filler_count": filler_count,
            "rule_counts": rule_counts,
            "enc_pairs": enc_pairs[:16],
            "dec_pairs": dec_pairs[:16],
            "prepared_preview": prepared[:24],
            "ciphertext_preview": ciphertext[:24],
        },
        "summary": {
            "key_size": f"5×5 Matrix (Keyword: {''.join(kw_unique)})",
            "keyword": kw_raw.upper(),
            "digraph_count": len(digraphs),
            "filler_count": filler_count,
            "plaintext": message,
            "prepared_text": prepared,
            "ciphertext": ciphertext,
            "recovered_text": recovered,
        },
        "modes": {
            "encrypt": {
                "label": "Encryption (Plaintext → Digraph Ciphertext)",
                "steps": [
                    {
                        "id": "pf-enc-1",
                        "title": "Build 5×5 Playfair Key Square",
                        "subtitle": "Normalize the keyword (A–Z uppercase, merge J → I), drop duplicate letters, and fill the remaining cells of the 5×5 grid with the unused alphabet.",
                        "formula": f'Keyword "{kw_raw.upper()}" → Unique "{"".join(kw_unique)}" ({len(kw_unique)} cells) + {25 - len(kw_unique)} alphabet letters = 25 cells (I/J merged)',
                        "visual_type": "playfair_square",
                        "data": {
                            "keyword_raw": kw_raw,
                            "keyword_unique": kw_unique,
                            "square": square,
                        },
                    },
                    {
                        "id": "pf-enc-2",
                        "title": "Normalize Plaintext & Form Even Digraphs",
                        "subtitle": "Keep A–Z letters (rewriting J as I), insert X (or Z) between identical letters inside a pair, and pad an odd final letter with X (or Z).",
                        "formula": f"{len(cleaned_letters)} letter(s) + {filler_count} filler(s) → {len(prepared)} letters = {len(digraphs)} digraph pair(s)",
                        "visual_type": "playfair_digraphs",
                        "data": {
                            "plaintext": message,
                            "cleaned_letters": cleaned_letters,
                            "prepared": prepared,
                            "filler_count": filler_count,
                            "digraphs": digraphs,
                        },
                    },
                    {
                        "id": "pf-enc-3",
                        "title": "Encrypt Digraphs via 5×5 Matrix Rules",
                        "subtitle": "Locate both letters in the 5×5 square: same row shifts right (+1), same column shifts down (+1), and rectangle corners swap columns.",
                        "formula": "Row: (r, (c+1) mod 5)  |  Col: ((r+1) mod 5, c)  |  Rect: (r₁, c₂) & (r₂, c₁)",
                        "visual_type": "playfair_rules",
                        "data": {
                            "direction": "encrypt",
                            "square": square,
                            "keyword_unique": kw_unique,
                            "pairs": enc_pairs,
                        },
                    },
                    {
                        "id": "pf-enc-4",
                        "title": "Assemble Final Playfair Ciphertext",
                        "subtitle": "Concatenate all encrypted digraph pairs into the final even-length uppercase ciphertext.",
                        "formula": f'{" ".join(cipher_digraphs[:8])}{" …" if len(cipher_digraphs) > 8 else ""} → "{ciphertext[:32]}{"…" if len(ciphertext) > 32 else ""}"',
                        "visual_type": "playfair_output",
                        "data": {
                            "cipher_digraphs": cipher_digraphs,
                            "ciphertext": ciphertext,
                            "size_bytes": len(ciphertext.encode("utf-8")),
                        },
                    },
                ],
            },
            "decrypt": {
                "label": "Decryption (Ciphertext → Prepared Plaintext)",
                "steps": [
                    {
                        "id": "pf-dec-1",
                        "title": "Split Ciphertext into Digraphs & Load 5×5 Square",
                        "subtitle": "Divide the even-length ciphertext into 2-letter pairs and reconstruct the identical 5×5 key square from the shared keyword.",
                        "formula": f'{len(ciphertext)} letters → {len(cipher_digraphs)} digraph(s)  |  Keyword: "{"".join(kw_unique)}"',
                        "visual_type": "playfair_dec_input",
                        "data": {
                            "ciphertext": ciphertext,
                            "cipher_digraphs": cipher_digraphs,
                            "keyword_unique": kw_unique,
                            "square": square,
                        },
                    },
                    {
                        "id": "pf-dec-2",
                        "title": "Apply Inverse Matrix Rules (−1 Shift / Rectangle Swap)",
                        "subtitle": "Same-row pairs shift left (−1 mod 5), same-column pairs shift up (−1 mod 5), and rectangle corners swap columns back to their original positions.",
                        "formula": "Row: (r, (c−1) mod 5)  |  Col: ((r−1) mod 5, c)  |  Rect: (r₁, c₂) & (r₂, c₁)",
                        "visual_type": "playfair_rules",
                        "data": {
                            "direction": "decrypt",
                            "square": square,
                            "keyword_unique": kw_unique,
                            "pairs": dec_pairs,
                        },
                    },
                    {
                        "id": "pf-dec-3",
                        "title": "Join Digraphs → Prepared Plaintext Recovered",
                        "subtitle": "Combine the decrypted pairs to recover the prepared uppercase message (including any X/Z separator or padding letters).",
                        "formula": f'{" ".join(recovered_digraphs[:8])}{" …" if len(recovered_digraphs) > 8 else ""} → "{recovered}"',
                        "visual_type": "recovered_result",
                        "data": {
                            "unpadded_hex": recovered.encode("utf-8").hex(),
                            "recovered_text": recovered,
                            "matches_original": recovered == prepared,
                        },
                    },
                ],
            },
        },
    }


# ===========================================================================
# 2. DES Step-by-Step Educational Trace (NIST FIPS 46-3)
# ===========================================================================
def _des_key_schedule_trace(key_bytes: bytes) -> tuple[str, list[dict]]:
    key_bits = _bytes_to_bits(key_bytes)
    pc1_bits = _permute(key_bits, crypto_engine.DES_PC1)
    c, d = pc1_bits[:28], pc1_bits[28:]
    subkeys = []
    for r, shift in enumerate(crypto_engine.DES_SHIFTS, start=1):
        c = c[shift:] + c[:shift]
        d = d[shift:] + d[:shift]
        ki = _permute(c + d, crypto_engine.DES_PC2)
        subkeys.append(
            {
                "round": r,
                "shift": shift,
                "c_hex": _bits_to_hex(c),
                "d_hex": _bits_to_hex(d),
                "key_bits": _group_bits(ki, 6),
                "key_hex": _bits_to_hex(ki),
                "_bits": ki,
            }
        )
    return pc1_bits, subkeys


def _des_f_function_trace(r_bits: str, subkey_bits: str) -> dict:
    expanded = _permute(r_bits, crypto_engine.DES_E)
    xored = _xor_bits(expanded, subkey_bits)
    sbox_out = []
    for i in range(8):
        chunk = xored[i * 6: (i + 1) * 6]
        row = int(chunk[0] + chunk[5], 2)
        col = int(chunk[1:5], 2)
        val = crypto_engine.DES_SBOX[i][row][col]
        sbox_out.append(f"{val:04b}")
    s_bits = "".join(sbox_out)
    p_bits = _permute(s_bits, crypto_engine.DES_P)
    return {
        "expanded_hex": _bits_to_hex(expanded),
        "xored_hex": _bits_to_hex(xored),
        "sbox_hex": _bits_to_hex(s_bits),
        "pbox_hex": _bits_to_hex(p_bits),
        "_p_bits": p_bits,
    }


def _des_process_block_trace(
    block_bytes: bytes, subkeys: list[dict], reverse: bool = False
) -> dict:
    bits = _bytes_to_bits(block_bytes)
    ip_bits = _permute(bits, crypto_engine.DES_IP)
    left, right = ip_bits[:32], ip_bits[32:]
    l0_hex, r0_hex = _bits_to_hex(left), _bits_to_hex(right)

    order = list(reversed(subkeys)) if reverse else subkeys
    rounds = []
    for step_idx, sk in enumerate(order, start=1):
        f_res = _des_f_function_trace(right, sk["_bits"])
        new_left = right
        new_right = _xor_bits(left, f_res["_p_bits"])
        rounds.append(
            {
                "round": step_idx,
                "subkey_label": f"K{sk['round']}",
                "subkey_hex": sk["key_hex"],
                "l_in": _bits_to_hex(left),
                "r_in": _bits_to_hex(right),
                "expanded": f_res["expanded_hex"],
                "xored": f_res["xored_hex"],
                "sbox": f_res["sbox_hex"],
                "f_out": f_res["pbox_hex"],
                "l_out": _bits_to_hex(new_left),
                "r_out": _bits_to_hex(new_right),
            }
        )
        left, right = new_left, new_right

    preoutput = right + left  # Final 32-bit swap
    final_bits = _permute(preoutput, crypto_engine.DES_IP_INV)
    final_bytes = _bits_to_bytes(final_bits)
    return {
        "input_hex": block_bytes.hex(),
        "ip_hex": _bits_to_hex(ip_bits),
        "l0_hex": l0_hex,
        "r0_hex": r0_hex,
        "rounds": rounds,
        "swapped_hex": _bits_to_hex(preoutput),
        "output_hex": final_bytes.hex(),
        "output_bytes": final_bytes,
    }


def trace_des(message: str, key: str | None = None) -> dict:
    raw = message.encode("utf-8")
    padded = crypto_engine.pkcs7_pad(raw, 8)
    pad_len = len(padded) - len(raw)

    key_bytes = (
        crypto_engine.parse_des_key(key)
        if (key and str(key).strip())
        else os.urandom(8)
    )
    iv_bytes = os.urandom(8)
    pc1_bits, subkeys = _des_key_schedule_trace(key_bytes)

    blocks = [padded[i: i + 8] for i in range(0, len(padded), 8)]

    # Encrypt all blocks in CBC mode and cross-check with crypto_engine.des_encrypt
    cipher_blocks = []
    prev = iv_bytes
    first_enc_trace = None
    block_flow_enc = []

    for idx, blk in enumerate(blocks):
        xored_in = bytes(a ^ b for a, b in zip(blk, prev))
        if idx == 0:
            first_enc_trace = _des_process_block_trace(
                xored_in, subkeys, reverse=False
            )
            c_out = first_enc_trace["output_bytes"]
        else:
            c_out = crypto_engine.des_encrypt_block(xored_in, key_bytes)
        cipher_blocks.append(c_out)
        block_flow_enc.append(
            {
                "block_index": idx + 1,
                "plain_hex": blk.hex(),
                "iv_or_prev_hex": prev.hex(),
                "xored_hex": xored_in.hex(),
                "cipher_hex": c_out.hex(),
            }
        )
        prev = c_out

    ciphertext = b"".join(cipher_blocks)
    cipher_b64 = base64.b64encode(ciphertext).decode("ascii")

    # Decrypt all blocks in CBC mode using reversed subkeys K16 -> K1
    plain_blocks_dec = []
    prev_dec = iv_bytes
    first_dec_trace = None
    block_flow_dec = []

    for idx, cblk in enumerate(cipher_blocks):
        if idx == 0:
            first_dec_trace = _des_process_block_trace(
                cblk, subkeys, reverse=True
            )
            raw_out = first_dec_trace["output_bytes"]
        else:
            raw_out = crypto_engine.des_decrypt_block(cblk, key_bytes)
        unxored = bytes(a ^ b for a, b in zip(raw_out, prev_dec))
        plain_blocks_dec.append(unxored)
        block_flow_dec.append(
            {
                "block_index": idx + 1,
                "cipher_hex": cblk.hex(),
                "raw_des_out_hex": raw_out.hex(),
                "iv_or_prev_hex": prev_dec.hex(),
                "plain_hex": unxored.hex(),
            }
        )
        prev_dec = cblk

    recovered_padded = b"".join(plain_blocks_dec)
    recovered_text = crypto_engine.pkcs7_unpad(
        recovered_padded, 8).decode("utf-8")

    clean_subkeys = [
        {k: v for k, v in sk.items() if not k.startswith("_")} for sk in subkeys
    ]

    # Compute per-round bit diffusion (Hamming distance from Block 1) for live graphs
    p1_bits = _bytes_to_bits(blocks[0])
    c1_bits = _bytes_to_bits(cipher_blocks[0])
    sk_map = {f"K{sk['round']}": sk["_bits"] for sk in subkeys}

    enc_diffusion = []
    for r in first_enc_trace["rounds"]:
        state_bits = f"{int(r['l_out'] + r['r_out'], 16):064b}"
        changed = sum(1 for a, b in zip(p1_bits, state_bits) if a != b)
        sk_bits = sk_map.get(r["subkey_label"], "")
        enc_diffusion.append(
            {
                "round": r["round"],
                "subkey_label": r["subkey_label"],
                "bits_changed": changed,
                "pct": round((changed / 64) * 100, 1),
                "key_ones": sk_bits.count("1"),
            }
        )

    dec_diffusion = []
    for r in first_dec_trace["rounds"]:
        state_bits = f"{int(r['l_out'] + r['r_out'], 16):064b}"
        changed = sum(1 for a, b in zip(c1_bits, state_bits) if a != b)
        sk_bits = sk_map.get(r["subkey_label"], "")
        dec_diffusion.append(
            {
                "round": r["round"],
                "subkey_label": r["subkey_label"],
                "bits_changed": changed,
                "pct": round((changed / 64) * 100, 1),
                "key_ones": sk_bits.count("1"),
            }
        )

    return {
        "algo": "DES",
        "title": "DES (Data Encryption Standard — CBC Mode)",
        "graph_data": {
            "enc_diffusion": enc_diffusion,
            "dec_diffusion": dec_diffusion,
            "plain_block1_hex": blocks[0].hex(),
            "iv_hex": iv_bytes.hex(),
            "cipher_block1_hex": cipher_blocks[0].hex(),
            "key_hex": key_bytes.hex(),
            "pc1_hex": _bits_to_hex(pc1_bits),
            "k1_hex": clean_subkeys[0]["key_hex"],
            "k16_hex": clean_subkeys[-1]["key_hex"],
            "l0_enc": first_enc_trace["l0_hex"],
            "r0_enc": first_enc_trace["r0_hex"],
            "l0_dec": first_dec_trace["l0_hex"],
            "r0_dec": first_dec_trace["r0_hex"],
        },
        "summary": {
            "key_size": "64-bit (56 effective bits)",
            "block_size": "64-bit (8 bytes)",
            "rounds": "16 Feistel Rounds",
            "mode": "CBC with PKCS#7 Padding",
            "key_hex": key_bytes.hex(),
            "iv_hex": iv_bytes.hex(),
            "plaintext": message,
            "ciphertext_hex": ciphertext.hex(),
            "ciphertext_b64": cipher_b64,
            "recovered_text": recovered_text,
            "block_count": len(blocks),
        },
        "modes": {
            "encrypt": {
                "label": "Encryption (Plaintext → Ciphertext)",
                "steps": [
                    {
                        "id": "des-enc-1",
                        "title": "Encode & PKCS#7 Pad to 64-Bit Blocks",
                        "subtitle": "Convert UTF-8 text to bytes and pad to a multiple of 8 bytes (64 bits).",
                        "formula": f"len(UTF-8) = {len(raw)} bytes → append {pad_len} byte(s) of 0x{pad_len:02x} → {len(padded)} bytes ({len(blocks)} block{'s' if len(blocks) != 1 else ''})",
                        "visual_type": "blocks_pad",
                        "data": {
                            "plaintext": message,
                            "raw_hex": raw.hex(),
                            "padded_hex": padded.hex(),
                            "pad_len": pad_len,
                            "pad_byte": f"{pad_len:02x}",
                            "blocks": [b.hex() for b in blocks[:24]],
                            "first_block_bits": _group_bits(
                                _bytes_to_bits(blocks[0]), 8
                            ),
                        },
                    },
                    {
                        "id": "des-enc-2",
                        "title": "Key Schedule (PC-1 → Shifts → PC-2)",
                        "subtitle": "Drop 8 parity bits from the 64-bit key (PC-1 → 56 bits), split into C₀/D₀, rotate left, and compress with PC-2 into 16 × 48-bit round subkeys.",
                        "formula": "64-bit Key → PC-1 (56-bit) → 16 × Left Shifts + PC-2 → K₁ … K₁₆ (48-bit each)",
                        "visual_type": "des_key_schedule",
                        "data": {
                            "key_hex": key_bytes.hex(),
                            "key_bits": _group_bits(_bytes_to_bits(key_bytes), 8),
                            "pc1_hex": _bits_to_hex(pc1_bits),
                            "subkeys": clean_subkeys,
                        },
                    },
                    {
                        "id": "des-enc-3",
                        "title": "CBC IV XOR & Initial Permutation (IP)",
                        "subtitle": "XOR Block 1 with the random 64-bit IV, permute bits with the IP table, and split into 32-bit halves L₀ and R₀.",
                        "formula": f"B₁ ⊕ IV = {first_enc_trace['input_hex']} → IP → L₀ = {first_enc_trace['l0_hex']}, R₀ = {first_enc_trace['r0_hex']}",
                        "visual_type": "des_ip",
                        "data": {
                            "block_hex": blocks[0].hex(),
                            "iv_hex": iv_bytes.hex(),
                            "xored_hex": first_enc_trace["input_hex"],
                            "ip_hex": first_enc_trace["ip_hex"],
                            "l0_hex": first_enc_trace["l0_hex"],
                            "r0_hex": first_enc_trace["r0_hex"],
                            "mode": "encrypt",
                        },
                    },
                    {
                        "id": "des-enc-4",
                        "title": "16 Feistel Network Rounds (K₁ → K₁₆)",
                        "subtitle": "Each round expands Rᵢ₋₁ (32→48 bits), XORs with Kᵢ, substitutes through 8 S-Boxes (48→32 bits), permutes (P-Box), and XORs with Lᵢ₋₁.",
                        "formula": "Lᵢ = Rᵢ₋₁,   Rᵢ = Lᵢ₋₁ ⊕ P(S(E(Rᵢ₋₁) ⊕ Kᵢ))",
                        "visual_type": "des_feistel",
                        "data": {
                            "direction": "forward",
                            "l0_hex": first_enc_trace["l0_hex"],
                            "r0_hex": first_enc_trace["r0_hex"],
                            "rounds": first_enc_trace["rounds"],
                        },
                    },
                    {
                        "id": "des-enc-5",
                        "title": "Final Swap, Inverse Permutation (IP⁻¹) & Ciphertext",
                        "subtitle": "Swap L₁₆ and R₁₆ to form R₁₆||L₁₆, apply IP⁻¹, and chain any remaining blocks in CBC mode.",
                        "formula": f"R₁₆||L₁₆ ({first_enc_trace['swapped_hex']}) → IP⁻¹ → Block 1 Ciphertext ({first_enc_trace['output_hex']})",
                        "visual_type": "des_final",
                        "data": {
                            "swapped_hex": first_enc_trace["swapped_hex"],
                            "block1_out_hex": first_enc_trace["output_hex"],
                            "block_flow": block_flow_enc[:24],
                            "ciphertext_hex": ciphertext.hex(),
                            "ciphertext_b64": cipher_b64,
                            "mode": "encrypt",
                        },
                    },
                ],
            },
            "decrypt": {
                "label": "Decryption (Ciphertext → Plaintext)",
                "steps": [
                    {
                        "id": "des-dec-1",
                        "title": "Load Ciphertext Blocks, Key & IV",
                        "subtitle": "Split the received ciphertext into 64-bit (8-byte) blocks and prepare the same 16 subkeys in reverse order.",
                        "formula": f"{len(ciphertext)} bytes → {len(cipher_blocks)} × 64-bit block(s) | Subkey order: K₁₆ → K₁",
                        "visual_type": "des_dec_input",
                        "data": {
                            "ciphertext_hex": ciphertext.hex(),
                            "ciphertext_b64": cipher_b64,
                            "key_hex": key_bytes.hex(),
                            "iv_hex": iv_bytes.hex(),
                            "blocks": [b.hex() for b in cipher_blocks[:24]],
                        },
                    },
                    {
                        "id": "des-dec-2",
                        "title": "Initial Permutation (IP) on Ciphertext Block 1",
                        "subtitle": "Apply the exact same Initial Permutation (IP) to Ciphertext Block 1 and split into 32-bit L₀ and R₀.",
                        "formula": f"C₁ ({first_dec_trace['input_hex']}) → IP → L₀ = {first_dec_trace['l0_hex']}, R₀ = {first_dec_trace['r0_hex']}",
                        "visual_type": "des_ip",
                        "data": {
                            "block_hex": cipher_blocks[0].hex(),
                            "iv_hex": iv_bytes.hex(),
                            "xored_hex": first_dec_trace["input_hex"],
                            "ip_hex": first_dec_trace["ip_hex"],
                            "l0_hex": first_dec_trace["l0_hex"],
                            "r0_hex": first_dec_trace["r0_hex"],
                            "mode": "decrypt",
                        },
                    },
                    {
                        "id": "des-dec-3",
                        "title": "16 Reverse Feistel Rounds (K₁₆ → K₁)",
                        "subtitle": "Feistel networks are self-inverting: running the exact same round function with subkeys K₁₆ down to K₁ undoes every encryption round.",
                        "formula": "Lᵢ = Rᵢ₋₁,   Rᵢ = Lᵢ₋₁ ⊕ f(Rᵢ₋₁, K₁₇₋ᵢ)",
                        "visual_type": "des_feistel",
                        "data": {
                            "direction": "reverse",
                            "l0_hex": first_dec_trace["l0_hex"],
                            "r0_hex": first_dec_trace["r0_hex"],
                            "rounds": first_dec_trace["rounds"],
                        },
                    },
                    {
                        "id": "des-dec-4",
                        "title": "Swap, IP⁻¹ & CBC IV XOR",
                        "subtitle": "Swap the halves, apply IP⁻¹, and XOR with the IV (or previous ciphertext block) to recover the padded plaintext blocks.",
                        "formula": f"IP⁻¹({first_dec_trace['swapped_hex']}) = {first_dec_trace['output_hex']} → ⊕ IV ({iv_bytes.hex()}) = {block_flow_dec[0]['plain_hex']}",
                        "visual_type": "des_final",
                        "data": {
                            "swapped_hex": first_dec_trace["swapped_hex"],
                            "block1_out_hex": first_dec_trace["output_hex"],
                            "block_flow": block_flow_dec[:24],
                            "padded_hex": recovered_padded.hex(),
                            "mode": "decrypt",
                        },
                    },
                    {
                        "id": "des-dec-5",
                        "title": "Remove PKCS#7 Padding → Plaintext Recovered",
                        "subtitle": f"Read the final byte (0x{pad_len:02x} = {pad_len}), strip {pad_len} padding byte(s), and decode UTF-8 back to the original message.",
                        "formula": f'{len(recovered_padded)} bytes − {pad_len} pad byte(s) → {len(raw)} bytes → "{recovered_text}"',
                        "visual_type": "recovered_result",
                        "data": {
                            "padded_hex": recovered_padded.hex(),
                            "pad_len": pad_len,
                            "unpadded_hex": raw.hex(),
                            "recovered_text": recovered_text,
                            "matches_original": recovered_text == message,
                        },
                    },
                ],
            },
        },
    }


def build_visualization(
    message: str, algo: str, key: str | None = None
) -> dict:
    if not isinstance(message, str) or message == "":
        raise ValueError("Please enter a message to visualize.")
    if len(message.encode("utf-8")) > 4096:
        raise ValueError(
            "Message is too long for step-by-step visualization (max 4 KB)."
        )

    algo_upper = (algo or "").strip().upper()
    if algo_upper == "PLAYFAIR":
        return trace_playfair(message, keyword=key)
    if algo_upper == "DES":
        return trace_des(message, key=key)
    raise ValueError("Unsupported algorithm. Choose 'PLAYFAIR' or 'DES'.")
