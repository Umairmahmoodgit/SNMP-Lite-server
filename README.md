# SNMP Lite Server

A lightweight, vendor-agnostic SNMP monitoring, trap receiver, and operations web platform built on the Python 3.8+ standard library (`trap_server.py` + `trap_page.html`). No external Python packages, `net-snmp`, or `pysnmp` required.

## Highlights

- **Unified HTTPS Web UI** (`https://<server>:8081/`) with 4 themes (Midnight Slate, Nordic Frost, Emerald Ops, Daylight Clean), animated telemetry graphics, and an illustrated **How-To Guide** tab.
- **Configurable Login & Account Page**: Protect the UI with any username and PBKDF2-SHA256 hashed password created directly in the **Account** tab (or via `UI_USERNAME` / `UI_PASSWORD` in `snmp.env`).
- **3-Step Setup Wizard**:
  1. **Vendor MIBs**: Upload `.mib` / `.my` / `.txt` / `.zip` files and activate a vendor so only that vendor's OIDs, traps, and enterprise subtrees are used.
  2. **Global vs. Per-Device SNMP**: Set global SNMPv2c/v3 defaults and polling intervals, or override per device.
  3. **Add & Troubleshoot Device**: Run step-by-step diagnostics (ICMP reachability, UDP/SNMP port check, SNMPv2c/v3 authentication, active vendor MIB match) before saving and polling.
- **Central Dashboards**:
  - **Infra Dashboard**: Managed device health, polling status, interface up/down counts, and 24h trap totals.
  - **Operational Issues**: Unreachable devices, admin-up/oper-down interfaces, flapping interfaces, peer/link trap alerts, and SNMPv3 auth/engine errors.
- **SNMPv1 / v2c / v3 Trap Receiver & Background Poller**: Listens on UDP `162` (or `1162`), polls devices on their configured intervals, stores state in SQLite (`traps.db`), decodes active vendor MIBs, and tracks SNMPv3 Engine IDs.

---

## Screenshots

### Infra Dashboard
![Infra Dashboard](docs/screenshots/infra-dashboard.png)

### Per-Device Telemetry Graphs (CPU, Active Memory, Rx/Tx Traffic, Interfaces)
![Per-Device Graphs](docs/screenshots/device-graphs.png)

### Operational Issues
![Operational Issues](docs/screenshots/operational-issues.png)

### 3-Step Setup Wizard
![Setup Wizard](docs/screenshots/setup-wizard.png)

### Illustrated How-To Guide
![How-To Guide](docs/screenshots/howto-guide.png)

---

## Installation

**Requirements:** Python **3.8+** (no external packages or `pip install` required).

```sh
git clone https://github.com/Umairmahmoodgit/SNMP-Lite-server.git
cd SNMP-Lite-server
./install.sh
```

`install.sh` automatically:
- Verifies Python **3.8+**
- Finds an available Web UI TCP port (starting at `8081`) and UDP trap port (`162` if root, `1162`+ otherwise)
- Creates `snmp.env` (`chmod 600`) and generates a self-signed TLS certificate (`cert.pem` / `key.pem`) when `openssl` is available
- Starts `trap_server.py` and opens the **Setup Wizard** (`/#wizard`) in your browser

*(Optional)* Verify everything works locally with the built-in test suite:

```sh
python3 -m unittest discover -v
```

---

## Quick Start

```sh
python3 trap_server.py --http-host 0.0.0.0 --http-port 8081 \
  --tls-cert cert.pem --tls-key key.pem \
  --trap-port 1162 --community <trap-community>
```

### Key CLI Options

| Option | Default | Purpose |
|---|---|---|
| `--http-host` / `--http-port` | `127.0.0.1` / `8081` | Web UI bind address and port |
| `--tls-cert` / `--tls-key` | disabled | PEM certificate & key to enable HTTPS |
| `--auth-user` / `--auth-password` | `Admin` / unset | Optional login credentials (also reads `UI_USERNAME` / `UI_PASSWORD`) |
| `--trap-host` / `--trap-port` | `0.0.0.0` / `1162` | UDP bind address and port for incoming traps |
| `--community` | `public` | Expected SNMPv1/v2c trap community |
| `--device-community` | `public` | Fallback SNMPv2c read community |
| `--device-port` / `--snmp-timeout` | `161` / `2.0` | Default SNMP polling port and timeout (seconds) |
| `--db` | `traps.db` | SQLite database path |
| `--mib-dir` | `VendorMIB/` | Directory of vendor `.mib`/`.my`/`.txt` or `.zip` files |
| `--v3-users` | `trap_v3_users.json` | JSON list of SNMPv3 trap users |

---

## Vendor MIBs (`mib.py`)

Upload vendor MIBs in **Setup Wizard → Step 1: Vendor MIBs** (or place `.mib`/`.my`/`.txt`/`.zip` files in `VendorMIB/`). Once you activate a vendor MIB, `trap_server.py` isolates `MIBS` to that vendor so:

- Traps and varbinds resolve to vendor MIB names, enum labels, and scaled values.
- `sysObjectID` resolves to the vendor model name.
- **Device Inspector → Vendor MIB** walks the active vendor's enterprise OID prefix(es).
- **MIB Guide** lists every object and notification from the active vendor MIBs.

---

## SNMPv3 Traps and Engine IDs

SNMPv3 traps are authenticated against `trap_v3_users.json` (`--v3-users`). Start from the example:

```sh
cp trap_v3_users.example.json trap_v3_users.json
```

Each user entry supports `level` (`noAuthNoPriv`, `authNoPriv`, `authPriv`), `SHA` or `MD5` auth, `AES` privacy, and optional `engine_ids` filtering (leave `[]` to accept any sender engine). Passwords can be referenced via `auth_password_env` / `priv_password_env` in `snmp.env`.

Every SNMPv3 Engine ID seen (from polling discovery or incoming traps, accepted or rejected) is recorded per device and displayed in **Device Inspector → SNMPv3 Engine IDs**.

---

## Running on Linux (`systemd`)

The `deploy/` folder includes systemd units and an environment template:

1. Create and lock down `snmp.env`:
   ```sh
   cp deploy/snmp.env.example snmp.env
   chmod 600 snmp.env
   ```
2. Generate a self-signed TLS certificate for HTTPS:
   ```sh
   openssl req -x509 -newkey rsa:2048 -nodes \
     -keyout key.pem -out cert.pem \
     -days 825 -subj "/CN=snmp-lite" -addext "subjectAltName=IP:<server-ip>"
   chmod 600 key.pem
   ```
3. Install and start `snmp-trap.service`:
   ```sh
   sudo cp deploy/snmp-trap.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now snmp-trap
   ```
4. If `ufw` is active, allow HTTPS (`8081/tcp`) and SNMP traps (`162/udp` or `1162/udp`):
   ```sh
   sudo ufw allow 8081/tcp
   sudo ufw allow from <device-subnet> to any port 162 proto udp
   ```

---

## Project Layout

| File | Purpose |
|---|---|
| `trap_server.py` | Unified HTTPS web server, Auth/Account APIs, Setup Wizard APIs, background poller, and SNMP trap receiver |
| `trap_page.html` | Single-file web UI (Themes, Login, Infra, Operational, Traps, Device Inspector, Setup Wizard, MIB Guide, How-To Guide, Account) |
| `mib.py` | Vendor-aware SMIv2 MIB parser (`.mib`/`.my`/`.txt`/`.zip`) |
| `snmp_client.py` / `snmp_v2c.py` / `snmp_v3.py` | Stdlib-only SNMPv2c & SNMPv3 (USM SHA/MD5/AES) protocol implementation |
| `nms_poller.py` / `prisma_snmp_agent.py` | Optional standalone CLI utilities (`nms_config.example.json`, `prisma_client.py`) |
| `test_*.py` | Unit test suite (`python3 -m unittest discover -v`) |
