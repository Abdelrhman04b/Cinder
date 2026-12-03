# Cinder

Cinder is a burn-after-reading secret and file sharing tool.

## Setup

Create and activate a virtual environment, then install the dependencies:

```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
source .venv/bin/activate
pip install -r requirements.txt
```

Run the app with:

```bash
python app.py
```

## File ownership

| Team member | Area | Owned files |
|---|---|---|
| Person 1 (Crypto) | Crypto Engine | `crypto_engine.py`, `test_crypto.py` |
| Person 2 (Backend) | Backend & DB | `auth_hash.py`, `database.py`, `app.py` |
| Person 3 (Frontend) | Frontend | `templates/`, `static/` |
