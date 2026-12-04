<div align="center">

# 🔥 CINDER

### *Burn-After-Reading Secret & File Sharing — Because Some Secrets Deserve a Viking Funeral*

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-Web_Framework-000000?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![PyCryptodome](https://img.shields.io/badge/Crypto-AES--256_%7C_DES_%7C_RSA--2048_%7C_Vernam-FFD500?style=for-the-badge&logoColor=black)](https://www.pycryptodome.org/)
[![bcrypt](https://img.shields.io/badge/Auth-bcrypt_Salted_Hashes-4CAF50?style=for-the-badge)](https://pypi.org/project/bcrypt/)
[![SQLite](https://img.shields.io/badge/Database-SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white)](https://www.sqlite.org/)

*Send encrypted secrets and files up to 16 MB that self-destruct once read or expired. Plus, watch cryptography happen live in an interactive Algorithm Visualizer.*

[Quick Start](#-how-to-download--run) •
[Real-World Uses](#-what-can-you-actually-use-this-for) •
[Architecture & Graphs](#-how-it-works-graphs--architecture) •
[Tech Stack](#-what-we-used-to-build-cinder) •
[Roadmap & Contributing](#-incoming-features--contributing)

</div>

---

## 🤔 What is Cinder?

Have you ever sent a production database password over Slack, immediately felt a cold sweat run down your spine, and whispered *"I'll delete that message later"* (spoiler: you never did)?

**Cinder** fixes that. It is a self-hosted, burn-after-reading secret and file-sharing web application powered by **Hybrid Cryptography** (`AES-256-CBC` / `DES-CBC` + `RSA-2048 OAEP`), a manual **Vernam One-Time Pad**, salted **`bcrypt`** password protection, custom expiration timers, and configurable read limits.

Once a secret hits its maximum read count (default: **1 read**) or its timer expires, Cinder permanently deletes both the encrypted `.enc` file on disk and its SQLite metadata row. No recycle bin. No "undo." Just digital ashes. 🔥

> **Bonus:** Cinder also ships with an interactive **Algorithm Visualizer** (`/visualizer`) featuring a split-screen layout and live transformation graphs so you can literally watch **DES**, **RSA**, and **SHA-256 / bcrypt** chew through your data step by step.

---

## 🚀 How to Download & Run

Setting up Cinder takes less time than arguing about whether tabs or spaces are better.

### Prerequisites
- **Python 3.10+**
- **Git** (or just download the ZIP if Git scares you — no judgment)

### 1. Clone the Repository

```bash
git clone https://github.com/AbdulrhmanBadwy/Cinder.git
cd Cinder
```

### 2. Create & Activate a Virtual Environment

Keeping your global Python environment clean is self-care.

```bash
python -m venv .venv
```

- **Windows (PowerShell):**
  ```powershell
  .venv\Scripts\Activate.ps1
  ```
- **Windows (Command Prompt):**
  ```cmd
  .venv\Scripts\activate.bat
  ```
- **macOS / Linux:**
  ```bash
  source .venv/bin/activate
  ```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Ignite Cinder 🔥

```bash
python app.py
```

Open your browser and head to:

```text
http://127.0.0.1:5000
```

### 5. Quick Tour of the Pages

| Route | What You Can Do There |
| :--- | :--- |
| **`/`** — *Send Secret* | Encrypt text or files (up to **16 MB**), choose `AES-256`, `DES`, or `Vernam`, set a custom expiration (minutes/hours/days up to 365 days), set max opens (`1–1000`), add an optional password, or run a live **AES vs. DES** benchmark. |
| **`/keys`** — *RSA Key Generator* | Generate a fresh **2048-bit RSA** public/private key pair in PEM format with one click. Share the public key; guard the private key with your life. |
| **`/drop/<drop_id>`** — *Receive Drop* | Enter the password (if locked) + private key (or Vernam hex key) to decrypt and download the secret before it self-destructs. |
| **`/visualizer`** — *Algorithm Visualizer* | Watch real, mathematically verified step-by-step traces and live transformation graphs for **DES**, **RSA**, and **SHA-256 / bcrypt** in forward & reverse modes. |

### 6. Run the Unit Tests & Benchmark Suite

Want proof that our math actually works (including Arabic & Unicode text, binary files, wrong-key rejection, and a 1 MB benchmark)?

```bash
python -m unittest test_crypto.py -v
```

---

## 🌍 What Can You Actually Use This For?

Okay, cool tech — but when do you actually pull Cinder out of your utility belt in the real world?

| Real-World Scenario | Why Cinder Beats Plain Chat / Email |
| :--- | :--- |
| 🔑 **Sharing `.env` Files, API Keys & DB Credentials** | Stop leaving `STRIPE_SECRET_KEY` sitting in Slack/Discord chat logs for the next 5 years. Send a 1-read AES-256 drop that expires in 15 minutes. |
| 📄 **Sending Sensitive HR, Legal, or Financial Docs** | Share tax forms, NDAs, contracts, or invoices (up to 16 MB) locked with both an RSA key and a `bcrypt`-hashed password. |
| 🚨 **Incident Response & DevOps Handoffs** | Hand off emergency SSH keys, recovery codes, or break-glass credentials to an on-call engineer with a strict read count (`max_reads = 1`). |
| 🕵️ **Journalism & Confidential Tips** | Exchange sensitive notes where leaving a persistent copy on a mail server is a terrible idea. |
| 🎓 **Learning & Teaching Cryptography** | Use the **Algorithm Visualizer** (`/visualizer`) and **AES vs. DES Benchmark** (`/api/benchmark`) in classrooms, workshops, or late-night rabbit holes to see how Feistel rounds, modular exponentiation, and hashing actually work. |
| 🍕 **Sharing the Office Wi-Fi Password Like a Spy** | Completely unnecessary? Yes. Does it make you feel like Ethan Hunt? *Absolutely.* |

> **Honest Security Note:** Cinder includes **DES** for educational comparison and benchmarking so you can see how legacy 64-bit block ciphers stack up against modern crypto. For real secrets, always pick **AES-256** (or **Vernam** for short text secrets when you can safely transmit the hex key out-of-band).

---

## 📊 How It Works (Graphs & Architecture)

Because a good diagram saves a thousand lines of squinting at source code.

### 1. System Architecture

```mermaid
flowchart LR
    subgraph Client ["🌐 Browser Frontend"]
        UI["Jinja2 Pages & Vanilla JS<br/>Send / Keys / Receive / Visualizer"]
    end

    subgraph Server ["⚙️ Flask Backend (app.py)"]
        API["REST API Routes<br/>/api/drop • /api/keys/generate<br/>/api/benchmark • /api/visualize"]
        CRYPTO["Crypto Engine<br/>(crypto_engine.py)<br/>AES-256 • DES • RSA-2048 • Vernam"]
        AUTH["Password Auth<br/>(auth_hash.py)<br/>bcrypt + Salt"]
        VIZ["Trace Engine<br/>(crypto_visualizer.py)<br/>DES • RSA • SHA-256"]
    end

    subgraph Storage ["💾 Local Vault"]
        DB[("SQLite (drops.db)<br/>Metadata, IV, Encrypted Key,<br/>bcrypt Hash, TTL, Read Counter")]
        FS[("Encrypted Disk Vault<br/>(uploads/&lt;uuid&gt;.enc)<br/>Ciphertext Blobs Only")]
    end

    UI <-->|"HTTP / JSON / Multipart"| API
    API --> CRYPTO
    API --> AUTH
    API --> VIZ
    API <--> DB
    API <--> FS
```

### 2. Hybrid Encryption & Burn-After-Reading Lifecycle

```mermaid
sequenceDiagram
    actor Sender
    participant Cinder as 🔥 Cinder Server
    participant Vault as 💾 SQLite + uploads/
    actor Receiver

    Note over Receiver: Step 0: Generates RSA-2048 pair on /keys<br/>and shares Public Key with Sender

    Sender->>Cinder: POST /api/drop (Secret + Public Key + TTL + Max Reads + Optional Password)
    Cinder->>Cinder: Generate random 256-bit AES session key & 128-bit IV
    Cinder->>Cinder: Encrypt payload with AES-256-CBC (PKCS#7 padded)
    Cinder->>Cinder: Wrap session key with Receiver's RSA Public Key (PKCS1_OAEP)
    Cinder->>Cinder: Hash optional password with bcrypt + salt
    Cinder->>Vault: Save ciphertext to uploads/<id>.enc & metadata to SQLite
    Cinder-->>Sender: Return shareable URL (/drop/<id>), timing & size stats

    Sender-->>Receiver: Sends link (out-of-band)

    Receiver->>Cinder: GET /api/drop/<id>/info
    Cinder->>Vault: Cleanup expired drops & fetch metadata
    Cinder-->>Receiver: Algo, file type, password required?, remaining reads

    Receiver->>Cinder: POST /api/drop/<id>/unlock (Private Key + Password)
    Cinder->>Cinder: Verify bcrypt password (wrong password? DO NOT burn!)
    Cinder->>Cinder: Unwrap session key via RSA-OAEP & decrypt payload
    Cinder->>Vault: Decrement remaining_reads
    alt remaining_reads == 0
        Cinder->>Vault: 🔥 INCINERATE! Delete .enc file & SQLite row
    end
    Cinder-->>Receiver: Deliver plaintext secret or decrypted file download
```

### 3. Which Cipher Should I Pick? (The Highly Scientific Flowchart)

```mermaid
flowchart TD
    Start["🔐 I have a secret to send!"] --> Type{"Is it a file or binary data?"}
    Type -->|"Yes (PDF, PNG, ZIP, etc.)"| RealSec{"Do you actually care about<br/>modern security?"}
    Type -->|"No, just short UTF-8 text"| TinFoil{"Are you wearing a tin-foil hat<br/>and love information-theoretic security?"}

    TinFoil -->|"Yes! Give me pure XOR math!"| Vernam["🧪 Vernam One-Time Pad<br/>(Perfect secrecy if key is truly one-time<br/>& shared over a separate channel)"]
    TinFoil -->|"No, I want RSA key-pair convenience"| RealSec

    RealSec -->|"Yes, obviously"| AES["🛡️ AES-256-CBC + RSA-2048 OAEP<br/>(Fast, battle-tested, recommended)"]
    RealSec -->|"No, I miss 1977 & want to benchmark"| DES["🏛️ DES-CBC + RSA-2048 OAEP<br/>(Educational / benchmark use only!)"]
```

---

## 🛠️ What We Used to Build Cinder

No bloated 400 MB `node_modules` folder here. Cinder is lean, mean, and built on rock-solid tools:

| Layer | Technology | Why We Used It |
| :--- | :--- | :--- |
| **Backend** | **Python 3** & **Flask** | Clean routing, multipart file handling, lightweight REST API, zero boilerplate. |
| **Symmetric & Asymmetric Crypto** | **PyCryptodome** (`AES`, `DES`, `RSA`, `PKCS1_OAEP`, `Padding`) | Real, standards-compliant AES-256-CBC, DES-CBC, and 2048-bit RSA-OAEP session key wrapping. |
| **One-Time Pad** | **Custom Vernam Engine** (`os.urandom` + bitwise XOR) | Hand-crafted UTF-8 One-Time Pad producing hex-encoded ciphertext and matching random key. |
| **Password Hashing** | **`bcrypt`** | Industry-standard salted, slow password hashing so weak passwords don't crumble instantly. |
| **Database & Storage** | **SQLite** (`drops.db`) + Local Encrypted Blob Store (`uploads/`) | Zero-config persistence with automatic schema migration, UTC expiration sweeps, and atomic read decrements. |
| **Algorithm Visualizer** | **Custom Python Trace Engine** (`crypto_visualizer.py`) + **Canvas/SVG JS** (`visualizer.js`) | Implements NIST FIPS 46-3 DES tables, RSA math, and SHA-256/bcrypt traces with live split-screen graphs. |
| **Frontend UI** | **HTML5 (Jinja2)**, **Vanilla JS**, **Bootstrap 5.3**, **Bootstrap Icons**, **Neo-Brutalist CSS** | Crisp high-contrast neo-brutalist aesthetic using `Space Grotesk` & `Space Mono` — fast and dependency-light. |

### 📁 Project Structure

```text
Cinder/
├── app.py                  # Flask server, page routes, & REST API endpoints
├── crypto_engine.py        # RSA-2048, AES-256-CBC, DES-CBC, & Vernam cipher engine
├── crypto_visualizer.py    # Step-by-step DES, RSA, & SHA-256/bcrypt trace engine
├── auth_hash.py            # Salted bcrypt password hashing & verification
├── database.py             # SQLite persistence, read counter, & expiration sweeper
├── test_crypto.py          # Unit test suite & 1 MB AES vs. DES benchmark
├── requirements.txt        # Python dependencies (flask, pycryptodome, bcrypt)
├── templates/              # Jinja2 HTML views (base, index, keys, receive, visualizer)
├── static/                 # Neo-brutalist CSS, main.js, & visualizer.js
└── uploads/                # Temporary vault for encrypted <uuid>.enc files
```

### 👥 Team Ownership

| Team Member | Area | Owned Files |
| :--- | :--- | :--- |
| **Person 1 (Crypto)** | Cryptography Engine & Tests | `crypto_engine.py`, `test_crypto.py` |
| **Person 2 (Backend)** | Backend, Hashing & Database | `auth_hash.py`, `database.py`, `app.py` |
| **Person 3 (Frontend)** | Frontend & UX | `templates/`, `static/` |

---

## 🗺️ Incoming Features & Contributing

Cinder is already burning secrets like a champ, but we have big plans. If you want to jump in, sharpen your skills, or pad your GitHub contribution graph with something genuinely cool, grab an item from the roadmap below!

### 🔮 Roadmap / Incoming Features

- [ ] **🔐 True Client-Side Zero-Knowledge Encryption (WebCrypto API)** — Encrypt and decrypt directly in the browser so the server *never* even touches plaintext or private keys.
- [ ] **🛡️ Authenticated Encryption (`AES-256-GCM`)** — Upgrade from CBC to GCM mode to guarantee both confidentiality and tamper-proof integrity out of the box.
- [ ] **🐳 Docker & `docker-compose` Support** — Spin up Cinder anywhere with a single `docker compose up` command.
- [ ] **⏱️ Background Expiration Daemon** — Periodic background sweeper (e.g., APScheduler / cron) to incinerate expired drops automatically even when nobody hits an endpoint.
- [ ] **📱 QR Code Generator** — Instant QR codes for drop links and Vernam keys for painless phone-to-laptop secret sharing.
- [ ] **🚦 Rate Limiting & Brute-Force Protection** — Lock or burn drops after *N* failed password/key attempts to stop guessing attacks.
- [ ] **📈 More Visualizer Algorithms** — Add **AES-256** (SubBytes, ShiftRows, MixColumns, AddRoundKey) and **Elliptic Curve Cryptography (ECC)** to `/visualizer`.
- [ ] **📦 Chunked Streaming Uploads** — Lift the 16 MB cap for larger encrypted file transfers without blowing up RAM.
- [ ] **💻 Cinder CLI** — A terminal client (`cinder send secret.txt --reads 1 --ttl 10m`) for developers who refuse to touch a mouse.
- [ ] **🌙 Dark Mode Toggle** — Because staring at a bright screen at 2:00 AM while encrypting secrets is a crime against eyeballs.

### 🤝 How to Contribute

Contributions of all sizes are welcome — bug fixes, new ciphers, UI polish, docs, or even better jokes.

1. **Fork** the repository.
2. **Create a feature branch:**
   ```bash
   git checkout -b feat/your-awesome-feature
   ```
3. **Make your changes** and keep the code clean.
4. **Run the tests** to make sure nothing caught fire unintentionally:
   ```bash
   python -m unittest test_crypto.py -v
   ```
5. **Commit & push** your branch:
   ```bash
   git commit -m "feat: add something ridiculously cool"
   git push origin feat/your-awesome-feature
   ```
6. **Open a Pull Request** describing what you built and why!

---

<div align="center">

**Built with ☕, math, and a healthy paranoia about leaving passwords in chat history.**

*This README will NOT self-destruct in 5 seconds. You're welcome.*

</div>
