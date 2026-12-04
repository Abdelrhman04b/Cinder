# Educational step-by-step cryptographic trace engine for Cinder Visualizer.
# Produces real, mathematically verified traces for DES, RSA, and SHA-256 Hashing
# in both Encryption (forward) and Decryption / Verification (reverse) modes.

import base64
import hashlib
import math
import os
import struct

from Crypto.Util.number import getPrime

import auth_hash

# ===========================================================================
# DES Standard Tables (NIST FIPS 46-3)
# ===========================================================================
_DES_IP = [
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7,
]

_DES_IP_INV = [
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9, 49, 17, 57, 25,
]

_DES_E = [
    32, 1, 2, 3, 4, 5,
    4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32, 1,
]

_DES_P = [
    16, 7, 20, 21, 29, 12, 28, 17,
    1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9,
    19, 13, 30, 6, 22, 11, 4, 25,
]

_DES_PC1 = [
    57, 49, 41, 33, 25, 17, 9,
    1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27,
    19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
    7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
]

_DES_PC2 = [
    14, 17, 11, 24, 1, 5,
    3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8,
    16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32,
]

_DES_SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

_DES_SBOX = [
    # S1
    [
        [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
        [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
        [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
        [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    ],
    # S2
    [
        [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
        [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
        [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
        [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    ],
    # S3
    [
        [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
        [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
        [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
        [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    ],
    # S4
    [
        [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
        [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
        [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
        [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    ],
    # S5
    [
        [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
        [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
        [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
        [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    ],
    # S6
    [
        [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
        [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
        [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
        [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    ],
    # S7
    [
        [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
        [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
        [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
        [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    ],
    # S8
    [
        [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
        [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
        [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
        [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
    ],
]


def _bytes_to_bits(data: bytes) -> str:
    return "".join(f"{b:08b}" for b in data)


def _bits_to_bytes(bits: str) -> bytes:
    return bytes(int(bits[i : i + 8], 2) for i in range(0, len(bits), 8))


def _bits_to_hex(bits: str) -> str:
    return f"{int(bits, 2):0{len(bits) // 4}x}"


def _group_bits(bits: str, size: int = 8) -> str:
    return " ".join(bits[i : i + size] for i in range(0, len(bits), size))


def _permute(bits: str, table: list[int]) -> str:
    return "".join(bits[idx - 1] for idx in table)


def _xor_bits(a: str, b: str) -> str:
    return "".join("1" if x != y else "0" for x, y in zip(a, b))


def _des_key_schedule(key_bytes: bytes) -> tuple[str, list[dict]]:
    key_bits = _bytes_to_bits(key_bytes)
    pc1_bits = _permute(key_bits, _DES_PC1)
    c, d = pc1_bits[:28], pc1_bits[28:]
    subkeys = []
    for r, shift in enumerate(_DES_SHIFTS, start=1):
        c = c[shift:] + c[:shift]
        d = d[shift:] + d[:shift]
        ki = _permute(c + d, _DES_PC2)
        subkeys.append({
            "round": r,
            "shift": shift,
            "c_hex": _bits_to_hex(c),
            "d_hex": _bits_to_hex(d),
            "key_bits": _group_bits(ki, 6),
            "key_hex": _bits_to_hex(ki),
            "_bits": ki,
        })
    return pc1_bits, subkeys


def _des_f_function(r_bits: str, subkey_bits: str) -> dict:
    expanded = _permute(r_bits, _DES_E)
    xored = _xor_bits(expanded, subkey_bits)
    sbox_out = []
    for i in range(8):
        chunk = xored[i * 6 : (i + 1) * 6]
        row = int(chunk[0] + chunk[5], 2)
        col = int(chunk[1:5], 2)
        val = _DES_SBOX[i][row][col]
        sbox_out.append(f"{val:04b}")
    s_bits = "".join(sbox_out)
    p_bits = _permute(s_bits, _DES_P)
    return {
        "expanded_hex": _bits_to_hex(expanded),
        "xored_hex": _bits_to_hex(xored),
        "sbox_hex": _bits_to_hex(s_bits),
        "pbox_hex": _bits_to_hex(p_bits),
        "_p_bits": p_bits,
    }


def _des_process_block(block_bytes: bytes, subkeys: list[dict], reverse: bool = False) -> dict:
    bits = _bytes_to_bits(block_bytes)
    ip_bits = _permute(bits, _DES_IP)
    left, right = ip_bits[:32], ip_bits[32:]
    l0_hex, r0_hex = _bits_to_hex(left), _bits_to_hex(right)

    order = list(reversed(subkeys)) if reverse else subkeys
    rounds = []
    for step_idx, sk in enumerate(order, start=1):
        f_res = _des_f_function(right, sk["_bits"])
        new_left = right
        new_right = _xor_bits(left, f_res["_p_bits"])
        rounds.append({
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
        })
        left, right = new_left, new_right

    preoutput = right + left  # Final 32-bit swap
    final_bits = _permute(preoutput, _DES_IP_INV)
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


def _pkcs7_pad(data: bytes, block_size: int = 8) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def _pkcs7_unpad(data: bytes, block_size: int = 8) -> bytes:
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise ValueError("Invalid padding")
    return data[:-pad_len]


def trace_des(message: str) -> dict:
    raw = message.encode("utf-8")
    padded = _pkcs7_pad(raw, 8)
    pad_len = len(padded) - len(raw)

    key_bytes = os.urandom(8)
    iv_bytes = os.urandom(8)
    pc1_bits, subkeys = _des_key_schedule(key_bytes)

    blocks = [padded[i : i + 8] for i in range(0, len(padded), 8)]

    # Encrypt all blocks in CBC mode (matching Cinder's DES-CBC)
    cipher_blocks = []
    prev = iv_bytes
    first_enc_trace = None
    block_flow_enc = []

    for idx, blk in enumerate(blocks):
        xored_in = bytes(a ^ b for a, b in zip(blk, prev))
        tr = _des_process_block(xored_in, subkeys, reverse=False)
        if idx == 0:
            first_enc_trace = tr
        cipher_blocks.append(tr["output_bytes"])
        block_flow_enc.append({
            "block_index": idx + 1,
            "plain_hex": blk.hex(),
            "iv_or_prev_hex": prev.hex(),
            "xored_hex": xored_in.hex(),
            "cipher_hex": tr["output_hex"],
        })
        prev = tr["output_bytes"]

    ciphertext = b"".join(cipher_blocks)
    cipher_b64 = base64.b64encode(ciphertext).decode("ascii")

    # Decrypt all blocks in CBC mode using reversed subkeys K16 -> K1
    plain_blocks_dec = []
    prev_dec = iv_bytes
    first_dec_trace = None
    block_flow_dec = []

    for idx, cblk in enumerate(cipher_blocks):
        tr = _des_process_block(cblk, subkeys, reverse=True)
        if idx == 0:
            first_dec_trace = tr
        unxored = bytes(a ^ b for a, b in zip(tr["output_bytes"], prev_dec))
        plain_blocks_dec.append(unxored)
        block_flow_dec.append({
            "block_index": idx + 1,
            "cipher_hex": cblk.hex(),
            "raw_des_out_hex": tr["output_hex"],
            "iv_or_prev_hex": prev_dec.hex(),
            "plain_hex": unxored.hex(),
        })
        prev_dec = cblk

    recovered_padded = b"".join(plain_blocks_dec)
    recovered_text = _pkcs7_unpad(recovered_padded, 8).decode("utf-8")

    clean_subkeys = [
        {k: v for k, v in sk.items() if not k.startswith("_")}
        for sk in subkeys
    ]

    # Compute per-round bit diffusion (Hamming distance from plaintext block 1) for graphs
    p1_bits = _bytes_to_bits(blocks[0])
    c1_bits = _bytes_to_bits(cipher_blocks[0])
    sk_map = {f"K{sk['round']}": sk["_bits"] for sk in subkeys}

    enc_diffusion = []
    for r in first_enc_trace["rounds"]:
        state_bits = f"{int(r['l_out'] + r['r_out'], 16):064b}"
        changed = sum(1 for a, b in zip(p1_bits, state_bits) if a != b)
        sk_bits = sk_map.get(r["subkey_label"], "")
        enc_diffusion.append({
            "round": r["round"],
            "subkey_label": r["subkey_label"],
            "bits_changed": changed,
            "pct": round((changed / 64) * 100, 1),
            "key_ones": sk_bits.count("1"),
        })

    dec_diffusion = []
    for r in first_dec_trace["rounds"]:
        state_bits = f"{int(r['l_out'] + r['r_out'], 16):064b}"
        changed = sum(1 for a, b in zip(c1_bits, state_bits) if a != b)
        sk_bits = sk_map.get(r["subkey_label"], "")
        dec_diffusion.append({
            "round": r["round"],
            "subkey_label": r["subkey_label"],
            "bits_changed": changed,
            "pct": round((changed / 64) * 100, 1),
            "key_ones": sk_bits.count("1"),
        })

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
                            "blocks": [b.hex() for b in blocks],
                            "first_block_bits": _group_bits(_bytes_to_bits(blocks[0]), 8),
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
                            "block_flow": block_flow_enc,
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
                            "blocks": [b.hex() for b in cipher_blocks],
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
                            "block_flow": block_flow_dec,
                            "padded_hex": recovered_padded.hex(),
                            "mode": "decrypt",
                        },
                    },
                    {
                        "id": "des-dec-5",
                        "title": "Remove PKCS#7 Padding → Plaintext Recovered",
                        "subtitle": f"Read the final byte (0x{pad_len:02x} = {pad_len}), strip {pad_len} padding byte(s), and decode UTF-8 back to the original message.",
                        "formula": f"{len(recovered_padded)} bytes − {pad_len} pad byte(s) → {len(raw)} bytes → \"{recovered_text}\"",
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


# ===========================================================================
# RSA Educational Trace (Real Prime Math, Human-Readable Numbers)
# ===========================================================================
def _generate_educational_rsa():
    """Generate two distinct 16-bit primes so n ~ 32-bit (human-readable math)."""
    e = 65537
    while True:
        p = getPrime(16)
        q = getPrime(16)
        if p == q:
            continue
        n = p * q
        phi = (p - 1) * (q - 1)
        if n > 65535 and math.gcd(e, phi) == 1:
            d = pow(e, -1, phi)
            return p, q, n, phi, e, d


def trace_rsa(message: str) -> dict:
    p, q, n, phi, e, d = _generate_educational_rsa()
    raw = message.encode("utf-8")

    # Encrypt every UTF-8 byte m as c = m^e mod n
    enc_items = []
    cipher_ints = []
    for idx, byte_val in enumerate(raw):
        c_val = pow(byte_val, e, n)
        cipher_ints.append(c_val)
        ch_display = chr(byte_val) if 32 <= byte_val <= 126 else f"0x{byte_val:02x}"
        enc_items.append({
            "index": idx + 1,
            "char": ch_display,
            "m": byte_val,
            "c": c_val,
            "c_hex": f"{c_val:08x}",
        })

    # Decrypt every ciphertext integer c as m = c^d mod n
    dec_items = []
    recovered_bytes = bytearray()
    for idx, c_val in enumerate(cipher_ints):
        m_val = pow(c_val, d, n)
        recovered_bytes.append(m_val)
        ch_display = chr(m_val) if 32 <= m_val <= 126 else f"0x{m_val:02x}"
        dec_items.append({
            "index": idx + 1,
            "c": c_val,
            "c_hex": f"{c_val:08x}",
            "m": m_val,
            "char": ch_display,
        })

    recovered_text = bytes(recovered_bytes).decode("utf-8")
    cipher_bytes = b"".join(struct.pack(">I", c) for c in cipher_ints)
    cipher_hex = cipher_bytes.hex()
    cipher_b64 = base64.b64encode(cipher_bytes).decode("ascii")

    # Keep visual tables snappy for very long messages while still encrypting all bytes
    display_limit = 24

    return {
        "algo": "RSA",
        "title": "RSA (Asymmetric Public-Key Cryptography)",
        "graph_data": {
            "p": p,
            "q": q,
            "n": n,
            "phi": phi,
            "e": e,
            "d": d,
            "items": enc_items[:12],
            "total_count": len(enc_items),
        },
        "summary": {
            "key_size": "32-bit Educational Modulus (2048-bit in Cinder prod)",
            "p": str(p),
            "q": str(q),
            "n": str(n),
            "phi": str(phi),
            "e": str(e),
            "d": str(d),
            "plaintext": message,
            "byte_count": len(raw),
            "ciphertext_hex": cipher_hex,
            "ciphertext_b64": cipher_b64,
            "recovered_text": recovered_text,
        },
        "modes": {
            "encrypt": {
                "label": "Encryption (Public Key: e, n)",
                "steps": [
                    {
                        "id": "rsa-enc-1",
                        "title": "Generate Prime Pair & Compute Modulus",
                        "subtitle": "Pick two secret random prime numbers p and q, multiply them to form public modulus n, and calculate Euler's totient φ(n).",
                        "formula": f"n = p × q = {p:,} × {q:,} = {n:,}   |   φ(n) = (p − 1)(q − 1) = {phi:,}",
                        "visual_type": "rsa_keygen",
                        "data": {
                            "p": p,
                            "q": q,
                            "n": n,
                            "phi": phi,
                            "e": e,
                            "d": d,
                            "verify_ed_mod_phi": (e * d) % phi,
                        },
                    },
                    {
                        "id": "rsa-enc-2",
                        "title": "Derive Public Key (e, n) & Private Key (d, n)",
                        "subtitle": "Choose public exponent e coprime to φ(n), then compute its modular inverse d such that (e × d) mod φ(n) = 1.",
                        "formula": f"Public Key = ({e:,}, {n:,})   |   Private Key = ({d:,}, {n:,})   |   (e × d) mod φ(n) = {(e * d) % phi}",
                        "visual_type": "rsa_keypair",
                        "data": {
                            "e": e,
                            "d": d,
                            "n": n,
                            "phi": phi,
                        },
                    },
                    {
                        "id": "rsa-enc-3",
                        "title": "Encode Message Characters to Integers (m < n)",
                        "subtitle": "RSA operates on integers smaller than modulus n. Each UTF-8 byte of the message becomes an integer m.",
                        "formula": f"\"{message[:32]}{'…' if len(message) > 32 else ''}\" → {len(raw)} integer byte(s) m ∈ [0, 255] < {n:,}",
                        "visual_type": "rsa_bytes",
                        "data": {
                            "plaintext": message,
                            "items": enc_items[:display_limit],
                            "total_count": len(enc_items),
                            "truncated": len(enc_items) > display_limit,
                        },
                    },
                    {
                        "id": "rsa-enc-4",
                        "title": "Modular Exponentiation: c = mᵉ mod n",
                        "subtitle": "Raise every plaintext integer m to the public exponent e modulo n. Anyone with the public key can compute this, but reversing it without d is hard.",
                        "formula": f"cᵢ = mᵢ^{e} mod {n:,}",
                        "visual_type": "rsa_modexp",
                        "data": {
                            "direction": "encrypt",
                            "exponent_name": "e",
                            "exponent_val": e,
                            "n": n,
                            "items": enc_items[:display_limit],
                            "total_count": len(enc_items),
                            "truncated": len(enc_items) > display_limit,
                        },
                    },
                    {
                        "id": "rsa-enc-5",
                        "title": "Pack Ciphertext Output",
                        "subtitle": "Serialize the encrypted integers into a hex / Base64 payload safe to transmit over an untrusted channel.",
                        "formula": f"{len(cipher_ints)} encrypted integer(s) → {len(cipher_bytes)} bytes ({len(cipher_hex)} hex chars)",
                        "visual_type": "rsa_cipher_out",
                        "data": {
                            "cipher_ints_preview": cipher_ints[:12],
                            "total_count": len(cipher_ints),
                            "ciphertext_hex": cipher_hex,
                            "ciphertext_b64": cipher_b64,
                        },
                    },
                ],
            },
            "decrypt": {
                "label": "Decryption (Private Key: d, n)",
                "steps": [
                    {
                        "id": "rsa-dec-1",
                        "title": "Receive Ciphertext & Load Private Key (d, n)",
                        "subtitle": "Parse the ciphertext integers and load the secret private exponent d that only the recipient holds.",
                        "formula": f"Private Key = (d = {d:,}, n = {n:,})   |   {len(cipher_ints)} ciphertext integer(s)",
                        "visual_type": "rsa_dec_input",
                        "data": {
                            "d": d,
                            "n": n,
                            "ciphertext_hex": cipher_hex,
                            "ciphertext_b64": cipher_b64,
                            "cipher_ints_preview": cipher_ints[:12],
                            "total_count": len(cipher_ints),
                        },
                    },
                    {
                        "id": "rsa-dec-2",
                        "title": "Modular Exponentiation: m = cᵈ mod n",
                        "subtitle": "Because e × d ≡ 1 (mod φ(n)), Euler's Theorem guarantees (mᵉ)ᵈ ≡ m (mod n), recovering every original byte.",
                        "formula": f"mᵢ = cᵢ^{d} mod {n:,}",
                        "visual_type": "rsa_modexp",
                        "data": {
                            "direction": "decrypt",
                            "exponent_name": "d",
                            "exponent_val": d,
                            "n": n,
                            "items": dec_items[:display_limit],
                            "total_count": len(dec_items),
                            "truncated": len(dec_items) > display_limit,
                        },
                    },
                    {
                        "id": "rsa-dec-3",
                        "title": "Decode Integers → Plaintext Recovered",
                        "subtitle": "Convert the recovered integers back into UTF-8 bytes and reconstruct the exact original message.",
                        "formula": f"{len(recovered_bytes)} bytes → \"{recovered_text}\"",
                        "visual_type": "recovered_result",
                        "data": {
                            "unpadded_hex": bytes(recovered_bytes).hex(),
                            "recovered_text": recovered_text,
                            "matches_original": recovered_text == message,
                        },
                    },
                ],
            },
        },
    }


# ===========================================================================
# SHA-256 Educational Trace (Real FIPS 180-4 Step-by-Step + Avalanche + bcrypt)
# ===========================================================================
_SHA256_K = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
]

_SHA256_H0 = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
]


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def _sha256_trace_core(raw: bytes) -> dict:
    bit_len = len(raw) * 8
    padded = bytearray(raw)
    padded.append(0x80)
    zero_pad_bytes = 0
    while (len(padded) % 64) != 56:
        padded.append(0x00)
        zero_pad_bytes += 1
    padded.extend(struct.pack(">Q", bit_len))
    padded_bytes = bytes(padded)

    blocks = [padded_bytes[i : i + 64] for i in range(0, len(padded_bytes), 64)]
    h = list(_SHA256_H0)

    first_block_w = None
    first_block_rounds = None

    for b_idx, blk in enumerate(blocks):
        w = list(struct.unpack(">16I", blk))
        for i in range(16, 64):
            s0 = _rotr32(w[i - 15], 7) ^ _rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3)
            s1 = _rotr32(w[i - 2], 17) ^ _rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10)
            w.append((w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF)

        a, b, c, d, e, f, g, hh = h
        rounds = []
        for i in range(64):
            S1 = _rotr32(e, 6) ^ _rotr32(e, 11) ^ _rotr32(e, 25)
            ch = (e & f) ^ ((~e & 0xFFFFFFFF) & g)
            temp1 = (hh + S1 + ch + _SHA256_K[i] + w[i]) & 0xFFFFFFFF
            S0 = _rotr32(a, 2) ^ _rotr32(a, 13) ^ _rotr32(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (S0 + maj) & 0xFFFFFFFF

            hh = g
            g = f
            f = e
            e = (d + temp1) & 0xFFFFFFFF
            d = c
            c = b
            b = a
            a = (temp1 + temp2) & 0xFFFFFFFF

            if b_idx == 0:
                rounds.append({
                    "round": i + 1,
                    "k": f"{_SHA256_K[i]:08x}",
                    "w": f"{w[i]:08x}",
                    "a": f"{a:08x}",
                    "b": f"{b:08x}",
                    "c": f"{c:08x}",
                    "d": f"{d:08x}",
                    "e": f"{e:08x}",
                    "f": f"{f:08x}",
                    "g": f"{g:08x}",
                    "h": f"{hh:08x}",
                })

        h = [(x + y) & 0xFFFFFFFF for x, y in zip(h, [a, b, c, d, e, f, g, hh])]
        if b_idx == 0:
            first_block_w = [f"{word:08x}" for word in w]
            first_block_rounds = rounds

    digest = "".join(f"{x:08x}" for x in h)
    return {
        "bit_len": bit_len,
        "zero_pad_bytes": zero_pad_bytes,
        "padded_hex": padded_bytes.hex(),
        "block_count": len(blocks),
        "initial_h": [f"{x:08x}" for x in _SHA256_H0],
        "final_h": [f"{x:08x}" for x in h],
        "w_words": first_block_w,
        "rounds": first_block_rounds,
        "digest": digest,
    }


def _flip_last_char(message: str) -> str:
    if not message:
        return "!"
    last = message[-1]
    alt = chr(ord(last) ^ 1)
    if not alt.isprintable():
        alt = "X" if last != "X" else "Y"
    return message[:-1] + alt


def trace_hashing(message: str) -> dict:
    raw = message.encode("utf-8")
    core = _sha256_trace_core(raw)

    # Avalanche comparison with 1-character / 1-bit modified message
    tampered_msg = _flip_last_char(message)
    tampered_digest = hashlib.sha256(tampered_msg.encode("utf-8")).hexdigest()

    bits_orig = f"{int(core['digest'], 16):0256b}"
    bits_tamp = f"{int(tampered_digest, 16):0256b}"
    diff_bits = sum(1 for a, b in zip(bits_orig, bits_tamp) if a != b)
    diff_pct = round((diff_bits / 256) * 100, 1)

    # Also compute Cinder's bcrypt password hash (bcrypt truncates at 72 bytes)
    bcrypt_input = message.encode("utf-8")[:72].decode("utf-8", errors="ignore")
    bcrypt_hash = auth_hash.hash_password(bcrypt_input)
    bcrypt_verified = auth_hash.verify_password(bcrypt_input, bcrypt_hash)
    bcrypt_tampered_ok = auth_hash.verify_password(
        tampered_msg.encode("utf-8")[:72].decode("utf-8", errors="ignore"),
        bcrypt_hash,
    )

    # Compute SHA-256 register diffusion across rounds 1..64 vs initial H0..H7
    init_state_bits = "".join(f"{int(x, 16):032b}" for x in core["initial_h"])
    round_diffusion = []
    for r in core["rounds"]:
        if r["round"] == 1 or r["round"] % 4 == 0:
            st_bits = "".join(f"{int(r[k], 16):032b}" for k in ("a", "b", "c", "d", "e", "f", "g", "h"))
            changed = sum(1 for a, b in zip(init_state_bits, st_bits) if a != b)
            round_diffusion.append({
                "round": r["round"],
                "bits_changed": changed,
                "pct": round((changed / 256) * 100, 1),
            })

    return {
        "algo": "HASHING",
        "title": "Cryptographic Hashing (SHA-256 & bcrypt)",
        "graph_data": {
            "bits_orig": bits_orig,
            "bits_tamp": bits_tamp,
            "diff_bits": diff_bits,
            "diff_pct": diff_pct,
            "round_diffusion": round_diffusion,
            "msg_bytes": len(raw),
            "zero_pad_bytes": core["zero_pad_bytes"],
            "bit_len": core["bit_len"],
            "tampered_msg": tampered_msg,
            "salt_part": bcrypt_hash[7:29],
            "cost_factor": bcrypt_hash[4:6],
        },
        "summary": {
            "output_size": "256-bit (64 hex chars)",
            "block_size": "512-bit (64 bytes)",
            "rounds": "64 Compression Rounds",
            "reversible": "No (One-Way Function)",
            "plaintext": message,
            "digest": core["digest"],
            "avalanche_diff_bits": diff_bits,
            "avalanche_diff_pct": diff_pct,
            "bcrypt_hash": bcrypt_hash,
        },
        "modes": {
            "encrypt": {
                "label": "Hashing (Plaintext → Fixed 256-Bit Digest)",
                "steps": [
                    {
                        "id": "hash-enc-1",
                        "title": "Convert Message to UTF-8 Bytes & Bits",
                        "subtitle": "Encode the input message into raw bytes and binary bits before padding.",
                        "formula": f"\"{message[:32]}{'…' if len(message) > 32 else ''}\" → {len(raw)} byte(s) = {core['bit_len']} bits",
                        "visual_type": "hash_input",
                        "data": {
                            "plaintext": message,
                            "raw_hex": raw.hex(),
                            "byte_len": len(raw),
                            "bit_len": core["bit_len"],
                            "bits_preview": _group_bits(_bytes_to_bits(raw[:12]), 8),
                            "truncated": len(raw) > 12,
                        },
                    },
                    {
                        "id": "hash-enc-2",
                        "title": "SHA-256 Padding to 512-Bit Block(s)",
                        "subtitle": "Append a single '1' bit (0x80), pad with 0x00 bytes until length ≡ 448 (mod 512), and append the 64-bit big-endian bit length.",
                        "formula": f"{len(raw)}B msg + 1B (0x80) + {core['zero_pad_bytes']}B zeros + 8B length ({core['bit_len']} bits) = {core['block_count'] * 64} bytes ({core['block_count']} × 512-bit block)",
                        "visual_type": "hash_padding",
                        "data": {
                            "msg_bytes": len(raw),
                            "zero_pad_bytes": core["zero_pad_bytes"],
                            "bit_len": core["bit_len"],
                            "len_hex": f"{core['bit_len']:016x}",
                            "block_count": core["block_count"],
                            "padded_hex_block1": core["padded_hex"][:128],
                        },
                    },
                    {
                        "id": "hash-enc-3",
                        "title": "Message Schedule Expansion (W₀ → W₆₃)",
                        "subtitle": "Split the 512-bit block into 16 × 32-bit words (W₀…W₁₅), then expand to 64 words using bitwise rotations and shifts (σ₀, σ₁).",
                        "formula": "Wᵢ = Wᵢ₋₁₆ + σ₀(Wᵢ₋₁₅) + Wᵢ₋₇ + σ₁(Wᵢ₋₂)  (mod 2³²)",
                        "visual_type": "hash_schedule",
                        "data": {
                            "w_words": core["w_words"],
                        },
                    },
                    {
                        "id": "hash-enc-4",
                        "title": "64 Compression Rounds (State a…h)",
                        "subtitle": "Initialize registers a…h from H₀…H₇ and mix them 64 times with round constants Kᵢ and schedule words Wᵢ using Ch, Maj, Σ₀, Σ₁.",
                        "formula": "T₁ = h + Σ₁(e) + Ch(e,f,g) + Kᵢ + Wᵢ,   T₂ = Σ₀(a) + Maj(a,b,c)",
                        "visual_type": "hash_rounds",
                        "data": {
                            "initial_h": core["initial_h"],
                            "final_h": core["final_h"],
                            "rounds": core["rounds"],
                        },
                    },
                    {
                        "id": "hash-enc-5",
                        "title": "Final 256-Bit Digest & Avalanche Effect",
                        "subtitle": "Concatenate H₀||H₁||…||H₇ into the 64-character hex digest. Changing even 1 character completely scrambles ~50% of all 256 bits.",
                        "formula": f"SHA-256 = {core['digest'][:24]}…  ({diff_bits}/256 bits = {diff_pct}% flip on 1-char edit)",
                        "visual_type": "hash_avalanche",
                        "data": {
                            "plaintext": message,
                            "digest": core["digest"],
                            "tampered_msg": tampered_msg,
                            "tampered_digest": tampered_digest,
                            "diff_bits": diff_bits,
                            "diff_pct": diff_pct,
                            "final_h": core["final_h"],
                        },
                    },
                ],
            },
            "decrypt": {
                "label": "Decryption? (One-Way & Verification)",
                "steps": [
                    {
                        "id": "hash-dec-1",
                        "title": "Why Hashing Cannot Be Decrypted",
                        "subtitle": "Unlike DES and RSA, hashing is a one-way compression function — there is no key and no mathematical inverse.",
                        "formula": "Infinite Inputs ({0,1}*)  ──[SHA-256]──▶  Fixed 256-bit Space (2²⁵⁶)  (No Inverse!)",
                        "visual_type": "hash_oneway",
                        "data": {
                            "digest": core["digest"],
                            "reasons": [
                                "Information loss (Pigeonhole Principle): arbitrary-length inputs are compressed into a fixed 256-bit digest.",
                                "Non-invertible mixing: 64 rounds of modulo-2³² addition, bit shifts, and Ch/Maj destroy any reversible path.",
                                "No secret key: anyone can hash data forward, but nobody can run SHA-256 backward to recover the plaintext.",
                            ],
                        },
                    },
                    {
                        "id": "hash-dec-2",
                        "title": "Verification Instead of Decryption (Hash & Compare)",
                        "subtitle": "To check if a candidate message or password is valid, re-hash the candidate and compare the two digests.",
                        "formula": "Valid  ⟺  SHA-256(candidate) == stored_digest",
                        "visual_type": "hash_verify",
                        "data": {
                            "stored_digest": core["digest"],
                            "valid_candidate": message,
                            "valid_digest": core["digest"],
                            "tampered_candidate": tampered_msg,
                            "tampered_digest": tampered_digest,
                        },
                    },
                    {
                        "id": "hash-dec-3",
                        "title": "Salted Password Hashing in Cinder (bcrypt)",
                        "subtitle": "For drop passwords, Cinder uses bcrypt: a random 128-bit salt + adaptive cost factor (2¹² rounds) prevents rainbow-table attacks.",
                        "formula": "bcrypt(password, random_salt, cost=12) → $2b$12$<22-char salt><31-char hash>",
                        "visual_type": "hash_bcrypt",
                        "data": {
                            "plaintext": bcrypt_input,
                            "bcrypt_hash": bcrypt_hash,
                            "algorithm_id": bcrypt_hash[:4],
                            "cost_factor": bcrypt_hash[4:6],
                            "salt_part": bcrypt_hash[7:29],
                            "hash_part": bcrypt_hash[29:],
                            "verified_valid": bcrypt_verified,
                            "verified_tampered": bcrypt_tampered_ok,
                            "tampered_candidate": tampered_msg,
                        },
                    },
                ],
            },
        },
    }


def build_visualization(message: str, algo: str) -> dict:
    if not isinstance(message, str) or message == "":
        raise ValueError("Please enter a message to visualize.")
    if len(message.encode("utf-8")) > 4096:
        raise ValueError("Message is too long for step-by-step visualization (max 4 KB).")

    algo_upper = (algo or "").strip().upper()
    if algo_upper == "DES":
        return trace_des(message)
    if algo_upper == "RSA":
        return trace_rsa(message)
    if algo_upper in ("HASHING", "HASH", "SHA256", "SHA-256"):
        return trace_hashing(message)
    raise ValueError("Unsupported algorithm. Choose 'DES', 'RSA', or 'HASHING'.")
