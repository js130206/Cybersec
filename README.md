# SignalPath | Attack-Path Simulator

An interactive Attack-Path Simulator MVP built with Python and Streamlit. It parses `docker-compose.yml` files, maps breach paths visually using Streamlit's built-in Graphviz renderer, explains security risks in plain English, and lets you toggle fixes live to generate a patched YAML configuration.

## Quick Start

1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

2. Run the app:
   ```bash
   streamlit run app.py
   ```

## What It Detects

- **Direct Internet Exposure on Sensitive Ports** (`5432`, `3306`, `27017`, `6379`, `1433`)
- **Docker Socket Mounts** (`/var/run/docker.sock` host takeover risk)
- **Privileged Container Mode** (`privileged: true`)
- **Hardcoded Secrets** (`PASSWORD`, `SECRET`, `KEY`, `TOKEN` values not referencing `${ENV_VAR}`)

## Files Included

- `app.py` — Main Streamlit application
- `requirements.txt` — Python dependencies (`streamlit`, `pyyaml`)
- `docker-compose.demo.yml` — Sample vulnerable stack for testing file upload mode
- `.gitignore` — Standard Python and Streamlit ignore rules

## 60-Second Demo Script

1. **Spot (15s):** Open the app with the vulnerable demo stack loaded. Point to the red **ATTACK PATH** arrows from the Public Internet straight into `customer_db`, `redis_cache`, and `backend_api`.
2. **Understand (20s):** Walk through the plain-English risk breakdown on the right—showing why mounting `docker.sock` risks host takeover and why exposing port `5432` leaves the database open to the internet.
3. **Respond (25s):** Toggle each fix checkbox in the left sidebar. Watch the red nodes turn **green** live and the Security Posture Score jump to `100/100`, then click **Download Patched docker-compose.yml** to export the hardened configuration.
