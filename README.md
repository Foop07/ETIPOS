# ETIPOS Prototype

**ETIPOS Secure Local & Distance Relay** — a prototype for secure local and remote file/data relay with TLS, YARA-based analysis, vault storage, and P2P/tunnel support.

## Project Structure

- `run.py` — Main launcher (auto-builds TypeScript assets, initializes certificates, starts the server and optional tunnel).
- `backend.py` — Core backend server.
- `analyzer.py` / `yara_rules/` — File/payload analysis using YARA rules.
- `vault_manager.py` / `vault/` — Secure vault management.
- `cert_manager.py` — TLS certificate generation (`cert.pem`, `key.pem`).
- `email_service.py` — Email notification/service helpers.
- `p2p-relay/` — P2P relay components.
- `src/` & `static/` — TypeScript frontend sources compiled to `static/`.
- `start.bat` / `start.sh` — Convenience launch scripts.

## Prerequisites

- Python 3.x
- Node.js & npm (for compiling TypeScript assets in `src/`)
- Optional: `cloudflared` (for distance/tunnel relay)

## Getting Started

1. **Install dependencies**

   Install TypeScript dependencies:
   ```bash
   npm install
   ```

2. **Configure environment**

   Copy `.env.example` to `.env` and adjust settings as needed.

3. **Run the application**

   On Windows:
   ```cmd
   start.bat
   ```
   Or directly with Python:
   ```bash
   python run.py
   ```

## Scripts

- `npm run build` — Compile TypeScript sources (`tsc`).
- `npm run watch` — Watch and recompile TypeScript sources (`tsc --watch`).
