# Owner: Person 1 (Crypto)
# Playfair cipher and DES (Data Encryption Standard, NIST FIPS 46-3),

import os
import time

# ===========================================================================
# 1. PLAYFAIR CIPHER (5x5 Digraph Matrix, I/J Merged)
# ===========================================================================

# 25-letter alphabet. J is merged with I so the key fits a 5x5 square.
_ALPHABET = "ABCDEFGHIKLMNOPQRSTUVWXYZ"


def _letters(text: str) -> str:
    """Uppercase A-Z letters, with J rewritten as I. Everything else is dropped."""
    if not isinstance(text, str):
        raise ValueError("Input must be a string")
    out = []
    for ch in text.upper():
        if ch == "J":
            out.append("I")
        elif "A" <= ch <= "Z":
            out.append(ch)
    return "".join(out)


def build_square(keyword: str) -> list[list[str]]:
    """
    Build the 5x5 Playfair square.

    The keyword is written first, skipping repeated letters, then the rest of
    the alphabet (without J) fills the remaining cells.
    """
    if not isinstance(keyword, str) or not keyword.strip():
        raise ValueError("Playfair keyword is required")

    seen = []
    for ch in _letters(keyword):
        if ch not in seen:
            seen.append(ch)
    if not seen:
        raise ValueError("Playfair keyword must contain at least one letter")

    for ch in _ALPHABET:
        if ch not in seen:
            seen.append(ch)
    return [seen[i : i + 5] for i in range(0, 25, 5)]


def prepare_plaintext(text: str) -> str:
    """
    Turn a message into Playfair digraphs.

    Double letters inside a pair are split by inserting X (or Z when the
    letter is already X). An odd-length result is padded the same way.
    """
    letters = list(_letters(text))
    if not letters:
        raise ValueError("Text must contain at least one letter")

    prepared = []
    for ch in letters:
        if prepared and len(prepared) % 2 == 1 and prepared[-1] == ch:
            prepared.append("X" if ch != "X" else "Z")
        prepared.append(ch)
    if len(prepared) % 2 == 1:
        prepared.append("Z" if prepared[-1] == "X" else "X")
    return "".join(prepared)


def _positions(square: list[list[str]]) -> dict[str, tuple[int, int]]:
    return {square[row][col]: (row, col) for row in range(5) for col in range(5)}


def _transform_pairs(pairs: str, square: list[list[str]], decrypt: bool) -> str:
    """Shift each digraph inside the square. Decrypt moves the opposite way."""
    pos = _positions(square)
    step = -1 if decrypt else 1
    out = []
    for index in range(0, len(pairs), 2):
        first, second = pairs[index], pairs[index + 1]
        row1, col1 = pos[first]
        row2, col2 = pos[second]
        if row1 == row2:
            out.append(square[row1][(col1 + step) % 5])
            out.append(square[row2][(col2 + step) % 5])
        elif col1 == col2:
            out.append(square[(row1 + step) % 5][col1])
            out.append(square[(row2 + step) % 5][col2])
        else:
            out.append(square[row1][col2])
            out.append(square[row2][col1])
    return "".join(out)


def playfair_encrypt(text: str, keyword: str) -> dict:
    """
    Encrypt text with the Playfair cipher.

    Returns:
        {
            "ciphertext": str,   # Uppercase letters, even length
            "time_ms": float,
            "size_bytes": int
        }
    """
    start = time.perf_counter()
    square = build_square(keyword)
    ciphertext = _transform_pairs(prepare_plaintext(text), square, decrypt=False)
    return {
        "ciphertext": ciphertext,
        "time_ms": round((time.perf_counter() - start) * 1000, 3),
        "size_bytes": len(ciphertext.encode("utf-8")),
    }


def playfair_decrypt(ciphertext: str, keyword: str) -> str:
    """
    Decrypt Playfair ciphertext with the same keyword.

    The result is the prepared letter string, including any X or Z fillers
    that encryption inserted. A wrong keyword still yields letters; only a
    missing keyword or an odd-length ciphertext raises ValueError.
    """
    letters = _letters(ciphertext)
    if not letters or len(letters) % 2 != 0:
        raise ValueError("Playfair ciphertext must be an even number of letters")
    square = build_square(keyword)
    return _transform_pairs(letters, square, decrypt=True)


# ===========================================================================
# 2. DATA ENCRYPTION STANDARD — DES (NIST FIPS 46-3)
# ===========================================================================

DES_IP = [
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7,
]

DES_IP_INV = [
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9, 49, 17, 57, 25,
]

DES_E = [
    32, 1, 2, 3, 4, 5,
    4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32, 1,
]

DES_P = [
    16, 7, 20, 21, 29, 12, 28, 17,
    1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9,
    19, 13, 30, 6, 22, 11, 4, 25,
]

DES_PC1 = [
    57, 49, 41, 33, 25, 17, 9,
    1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27,
    19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
    7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
]

DES_PC2 = [
    14, 17, 11, 24, 1, 5,
    3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8,
    16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32,
]

DES_SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

DES_SBOX = [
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

_DES_KEY_VERIFY_BLOCK = b"CINDEROK"
_HEX_CHARS = set("0123456789abcdefABCDEF")


def _permute_int(value: int, in_width: int, table: list[int]) -> int:
    """Permute an integer of `in_width` bits using a 1-indexed MSB-first FIPS table."""
    out = 0
    for pos in table:
        out = (out << 1) | ((value >> (in_width - pos)) & 1)
    return out


# Build fast byte-wise permutation tables directly from the FIPS 46-3 tables above.
_IP_TABLES = [
    [_permute_int(b << (56 - 8 * idx), 64, DES_IP) for b in range(256)]
    for idx in range(8)
]

_IP_INV_TABLES = [
    [_permute_int(b << (56 - 8 * idx), 64, DES_IP_INV) for b in range(256)]
    for idx in range(8)
]

_E_TABLES = [
    [_permute_int(b << (24 - 8 * idx), 32, DES_E) for b in range(256)]
    for idx in range(4)
]

_SP_TABLES = []
for _s_idx in range(8):
    _sp_box = []
    for _six in range(64):
        _row = ((_six >> 4) & 2) | (_six & 1)
        _col = (_six >> 1) & 0x0F
        _s_out = DES_SBOX[_s_idx][_row][_col]
        _sp_box.append(_permute_int(_s_out << (28 - 4 * _s_idx), 32, DES_P))
    _SP_TABLES.append(_sp_box)


def _constant_time_eq(a: str, b: str) -> bool:
    """Compare two ASCII strings without short-circuit timing leaks."""
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= ord(x) ^ ord(y)
    return diff == 0


def generate_des_key() -> str:
    """Generate a random 64-bit (8-byte) DES key encoded as 16 uppercase hex chars."""
    return os.urandom(8).hex().upper()


def parse_des_key(key: str | bytes) -> bytes:
    """
    Parse a 64-bit (8-byte) DES key from:
      - 8 raw bytes,
      - an 8-byte UTF-8 string (e.g. 'MONARCHY'), or
      - a 16-character hexadecimal string (e.g. '133457799BBCDFF1').
    """
    if isinstance(key, (bytes, bytearray)):
        if len(key) != 8:
            raise ValueError("DES key must be exactly 8 bytes (64 bits)")
        return bytes(key)

    if not isinstance(key, str) or not key:
        raise ValueError(
            "DES key is required (8 characters or 16 hexadecimal characters)"
        )

    stripped = key.strip()
    if len(stripped) == 16 and all(ch in _HEX_CHARS for ch in stripped):
        return bytes.fromhex(stripped)

    raw = key.encode("utf-8")
    if len(raw) == 8:
        return raw

    raw_stripped = stripped.encode("utf-8")
    if len(raw_stripped) == 8:
        return raw_stripped

    raise ValueError(
        "DES key must be exactly 8 characters (64 bits) or 16 hexadecimal characters"
    )


def _parse_iv(iv: str | bytes | None) -> bytes:
    """Parse an 8-byte IV from raw bytes or 16-char hex, or generate a fresh random IV."""
    if iv is None:
        return os.urandom(8)
    if isinstance(iv, (bytes, bytearray)):
        if len(iv) != 8:
            raise ValueError("DES IV must be exactly 8 bytes (64 bits)")
        return bytes(iv)
    if isinstance(iv, str):
        cleaned = iv.strip()
        if len(cleaned) == 16 and all(ch in _HEX_CHARS for ch in cleaned):
            return bytes.fromhex(cleaned)
    raise ValueError("DES IV must be 8 bytes or 16 hexadecimal characters")


def pkcs7_pad(data: bytes, block_size: int = 8) -> bytes:
    """Apply standard PKCS#7 padding to `block_size` bytes."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("Data to pad must be bytes")
    if block_size < 1 or block_size > 255:
        raise ValueError("Invalid block size")
    pad_len = block_size - (len(data) % block_size)
    return bytes(data) + bytes([pad_len] * pad_len)


def pkcs7_unpad(data: bytes, block_size: int = 8) -> bytes:
    """Validate and strip PKCS#7 padding in constant time across the pad bytes."""
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise ValueError("Cannot unpad empty data")
    if len(data) % block_size != 0:
        raise ValueError("Padded data length is not a multiple of block size")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise ValueError("Invalid PKCS#7 padding")
    bad = 0
    for byte_val in data[-pad_len:]:
        bad |= byte_val ^ pad_len
    if bad != 0:
        raise ValueError("Invalid PKCS#7 padding")
    return bytes(data[:-pad_len])


def des_key_schedule(key: str | bytes) -> list[int]:
    """Derive the 16 48-bit round subkeys K1..K16 from a 64-bit DES key."""
    key_bytes = parse_des_key(key)
    key_int = int.from_bytes(key_bytes, "big")
    pc1 = _permute_int(key_int, 64, DES_PC1)
    c = (pc1 >> 28) & 0x0FFFFFFF
    d = pc1 & 0x0FFFFFFF

    subkeys = []
    for shift in DES_SHIFTS:
        c = ((c << shift) | (c >> (28 - shift))) & 0x0FFFFFFF
        d = ((d << shift) | (d >> (28 - shift))) & 0x0FFFFFFF
        subkeys.append(_permute_int((c << 28) | d, 56, DES_PC2))
    return subkeys


def _des_crypt_int(block_int: int, subkeys: list[int]) -> int:
    """Run Initial Permutation, 16 Feistel rounds, 32-bit swap, and IP^-1 on a 64-bit int."""
    ip0, ip1, ip2, ip3, ip4, ip5, ip6, ip7 = _IP_TABLES
    ip = (
        ip0[(block_int >> 56) & 0xFF]
        | ip1[(block_int >> 48) & 0xFF]
        | ip2[(block_int >> 40) & 0xFF]
        | ip3[(block_int >> 32) & 0xFF]
        | ip4[(block_int >> 24) & 0xFF]
        | ip5[(block_int >> 16) & 0xFF]
        | ip6[(block_int >> 8) & 0xFF]
        | ip7[block_int & 0xFF]
    )

    left = (ip >> 32) & 0xFFFFFFFF
    right = ip & 0xFFFFFFFF

    e0, e1, e2, e3 = _E_TABLES
    sp0, sp1, sp2, sp3, sp4, sp5, sp6, sp7 = _SP_TABLES

    for sk in subkeys:
        expanded = (
            e0[(right >> 24) & 0xFF]
            | e1[(right >> 16) & 0xFF]
            | e2[(right >> 8) & 0xFF]
            | e3[right & 0xFF]
        )
        xored = expanded ^ sk
        f_out = (
            sp0[(xored >> 42) & 0x3F]
            | sp1[(xored >> 36) & 0x3F]
            | sp2[(xored >> 30) & 0x3F]
            | sp3[(xored >> 24) & 0x3F]
            | sp4[(xored >> 18) & 0x3F]
            | sp5[(xored >> 12) & 0x3F]
            | sp6[(xored >> 6) & 0x3F]
            | sp7[xored & 0x3F]
        )
        left, right = right, left ^ f_out

    preoutput = (right << 32) | left
    inv0, inv1, inv2, inv3, inv4, inv5, inv6, inv7 = _IP_INV_TABLES
    return (
        inv0[(preoutput >> 56) & 0xFF]
        | inv1[(preoutput >> 48) & 0xFF]
        | inv2[(preoutput >> 40) & 0xFF]
        | inv3[(preoutput >> 32) & 0xFF]
        | inv4[(preoutput >> 24) & 0xFF]
        | inv5[(preoutput >> 16) & 0xFF]
        | inv6[(preoutput >> 8) & 0xFF]
        | inv7[preoutput & 0xFF]
    )


def des_encrypt_block(block: bytes, key: str | bytes) -> bytes:
    """Encrypt a single 64-bit (8-byte) block with DES."""
    if not isinstance(block, (bytes, bytearray)) or len(block) != 8:
        raise ValueError("DES block must be exactly 8 bytes")
    subkeys = des_key_schedule(key)
    out_int = _des_crypt_int(int.from_bytes(block, "big"), subkeys)
    return out_int.to_bytes(8, "big")


def des_decrypt_block(block: bytes, key: str | bytes) -> bytes:
    """Decrypt a single 64-bit (8-byte) block with DES."""
    if not isinstance(block, (bytes, bytearray)) or len(block) != 8:
        raise ValueError("DES block must be exactly 8 bytes")
    subkeys = list(reversed(des_key_schedule(key)))
    out_int = _des_crypt_int(int.from_bytes(block, "big"), subkeys)
    return out_int.to_bytes(8, "big")


def des_encrypt(
    data: bytes | str, key: str | bytes, iv: str | bytes | None = None
) -> dict:
    """
    Encrypt arbitrary bytes or UTF-8 text using DES-CBC with PKCS#7 padding,
    implemented.

    Returns:
        {
            "ciphertext": bytes,
            "iv": str,          # 16-char lowercase hex
            "key_check": str,   # 16-char lowercase hex verification block
            "time_ms": float,
            "size_bytes": int
        }
    """
    if isinstance(data, str):
        raw = data.encode("utf-8")
    elif isinstance(data, (bytes, bytearray)):
        raw = bytes(data)
    else:
        raise ValueError("DES plaintext must be bytes or string")

    if len(raw) == 0:
        raise ValueError("DES payload cannot be empty")

    start = time.perf_counter()
    subkeys = des_key_schedule(key)
    iv_bytes = _parse_iv(iv)
    padded = pkcs7_pad(raw, 8)

    prev_int = int.from_bytes(iv_bytes, "big")
    out = bytearray(len(padded))
    mv = memoryview(padded)

    for offset in range(0, len(padded), 8):
        blk_int = int.from_bytes(mv[offset : offset + 8], "big") ^ prev_int
        enc_int = _des_crypt_int(blk_int, subkeys)
        out[offset : offset + 8] = enc_int.to_bytes(8, "big")
        prev_int = enc_int

    verify_int = _des_crypt_int(int.from_bytes(_DES_KEY_VERIFY_BLOCK, "big"), subkeys)
    ciphertext = bytes(out)
    return {
        "ciphertext": ciphertext,
        "iv": iv_bytes.hex(),
        "key_check": f"{verify_int:016x}",
        "time_ms": round((time.perf_counter() - start) * 1000, 3),
        "size_bytes": len(ciphertext),
    }


def des_decrypt(
    ciphertext: bytes,
    key: str | bytes,
    iv: str | bytes,
    key_check: str | None = None,
) -> bytes:
    """
    Decrypt DES-CBC ciphertext and remove PKCS#7 padding.
    Raises ValueError on malformed ciphertext, wrong key, or invalid padding.
    """
    if not isinstance(ciphertext, (bytes, bytearray)) or not ciphertext:
        raise ValueError("DES ciphertext cannot be empty")
    if len(ciphertext) % 8 != 0:
        raise ValueError("DES ciphertext length must be a multiple of 8 bytes")

    subkeys_fwd = des_key_schedule(key)
    iv_bytes = _parse_iv(iv)

    if key_check:
        expected = f"{_des_crypt_int(int.from_bytes(_DES_KEY_VERIFY_BLOCK, 'big'), subkeys_fwd):016x}"
        if not _constant_time_eq(expected, key_check.strip().lower()):
            raise ValueError("Invalid DES key")

    subkeys_rev = list(reversed(subkeys_fwd))
    prev_int = int.from_bytes(iv_bytes, "big")
    out = bytearray(len(ciphertext))
    mv = memoryview(ciphertext)

    for offset in range(0, len(ciphertext), 8):
        c_int = int.from_bytes(mv[offset : offset + 8], "big")
        p_int = _des_crypt_int(c_int, subkeys_rev) ^ prev_int
        out[offset : offset + 8] = p_int.to_bytes(8, "big")
        prev_int = c_int

    return pkcs7_unpad(bytes(out), 8)
