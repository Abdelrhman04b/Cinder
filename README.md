<div align="center">

# 🔥 CINDER

### *Burn-After-Reading Secret & File Sharing — Playfair & DES*

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-Web_Framework-000000?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![Crypto](https://img.shields.io/badge/Crypto-Playfair_5x5_%7C_DES--CBC_(From_Scratch)-FFD500?style=for-the-badge&logoColor=black)](#)
[![SQLite](https://img.shields.io/badge/Database-SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white)](https://www.sqlite.org/)

*Send encrypted secrets and files up to 16 MB that self-destruct once read or expired — powered purely by hand-written **Playfair** and **DES** algorithms with zero cryptographic libraries.*

</div>

---

## 🤔 What is Cinder?

**Cinder** is a self-hosted, burn-after-reading secret and file-sharing web application whose encryption and decryption engines (no `pycryptodome`, no `cryptography`, no external cipher libraries):

1. **Playfair Cipher (`PLAYFAIR`)** — Classical 5×5 keyword digraph matrix (`I`/`J` merged, `X`/`Z` double-letter & odd-length padding, modular row/column/rectangle transformations).
2. **Data Encryption Standard (`DES-CBC`)** — Full NIST FIPS 46-3 implementation from scratch: `PC-1` & `PC-2` 16-round key schedule, `IP` & `IP⁻¹` permutations, `E` expansion, 8 S-Boxes (`S1`–`S8`), `P`-Box permutation, 16 Feistel rounds, CBC block chaining with random 64-bit IVs, and constant-time `PKCS#7` padding/unpadding.

Once a drop reaches its configured read count (default: **1 read**) or its expiration timer elapses, Cinder permanently deletes both the encrypted `.enc` file on disk and its SQLite metadata row.

> **Interactive Algorithm Visualizer (`/visualizer`):** Inspect every live mathematical step of **Playfair** and **DES** in both Encryption and Decryption modes alongside interactive SVG flow and diffusion graphs.

---

## 🚀 How to Run

### 1. Install Dependencies

```bash
pip install -r requirements.txt
```

### 2. Start the Server

```bash
python app.py
```

Open `http://127.0.0.1:5000` in your browser.

### 3. Application Routes

| Route | Purpose |
| :--- | :--- |
| **`/`** — *Send Secret* | Encrypt text with **Playfair** or text/files (up to 16 MB) with **DES-CBC**, configure TTL & max reads, set an optional link password, and run a live **Playfair vs. DES** speed benchmark. |
| **`/keys`** — *Key & Square Lab* | Build and copy a **5×5 Playfair Square** from any keyword or generate a random **64-bit DES Key** (16 hex chars) with full binary byte inspection. |
| **`/drop/<drop_id>`** — *Receive Drop* | Enter the Playfair keyword or 64-bit DES key (plus optional link password) to decrypt and burn the secret. |
| **`/visualizer`** — *Algorithm Visualizer* | Step-by-step interactive traces and live SVG graphs for **Playfair** and **DES** (Encryption & Decryption). |

### 4. Run Tests

```bash
python -m unittest test_crypto.py test_integration.py -v
```

---

## 📁 Project Structure

```text
Cinder/
├── app.py                  # Flask server, page routes, & REST API endpoints
├── crypto_engine.py        # Playfair (5x5) & DES-CBC (FIPS 46-3) engine
├── crypto_visualizer.py    # step-by-step Playfair & DES trace engine
├── auth_hash.py            # Optional link-access password hashing (bcrypt)
├── database.py             # SQLite persistence, read counter, & expiration sweeper
├── test_crypto.py          # Unit tests, NIST FIPS 46-3 vectors, & no-crypto-lib AST check
├── test_integration.py     # End-to-end Flask API & frontend wiring integration tests
├── requirements.txt        # Python dependencies (flask, bcrypt)
├── templates/              # Jinja2 HTML views (base, index, keys, receive, visualizer)
├── static/                 # Neo-brutalist CSS, main.js, & visualizer.js
└── uploads/                # Temporary vault for encrypted <uuid>.enc files
```
