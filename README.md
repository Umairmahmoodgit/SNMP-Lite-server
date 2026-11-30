# SNMP Lite Server

A lightweight, Python standard-library-only SNMP monitoring, trap receiver, and operations web platform (`trap_server.py` + `trap_page.html`). No external Python packages, `net-snmp`, or `pysnmp` required.

## Highlights

- **Unified Operations Web UI** (`https://<server>:8081/`) with 4 themes (Midnight Slate, Nordic Frost, Emerald Ops, Daylight Clean) and an illustrated **How-To Guide** tab.
- **Configurable Login & Account Page**: Protect the UI with a custom username (default `Admin`) and PBKDF2-hashed password stored in SQLite (or via `UI_USERNAME` / `UI_PASSWORD` in `snmp.env`).
- **3-Step Setup Wizard**:
  1. **Vendor MIBs**: Upload `.mib` / `.my` / `.txt` / `.zip` files and isolate the active vendor.
  2. **Global vs. Per-Device SNMP**: Set global SNMPv2c/v3 defaults and polling intervals, or override per device.
  3. **Add & Troubleshoot Device**: Run step-by-step diagnostics (ICMP reachability, UDP/SNMP port, SNMP auth, active vendor MIB match) before saving and polling.
- **Central Dashboards**:
  - **Infra Dashboard**: Managed device health, polling status, interface up/down counts, and 24h trap totals.
  - **Operational Issues**: Unreachable devices, admin-up/oper-down interfaces, flapping interfaces, peer/link trap alerts, and SNMPv3 auth/engine errors.
- **SNMPv1 / v2c / v3 Trap Receiver**: Listens on UDP `162` (or `1162`), stores traps in SQLite (`traps.db`), decodes vendor MIBs, and tracks SNMPv3 Engine IDs.

---

# Standalone Utilities

The repository also includes standalone scripts from earlier iterations:

## Prisma SD-WAN SNMP agent (`prisma_snmp_agent.py`)

An SNMPv2c agent that exposes the elements and alarms of a Prisma SD-WAN
tenant as SNMP OIDs. It polls the Prisma SD-WAN REST API in the background
and answers SNMP GET / GETNEXT / GETBULK from memory.

Standard library only (Python 3.8+). No net-snmp or pysnmp install needed.

## Files

| File | Purpose |
|---|---|
| `prisma_client.py` | Prisma SD-WAN API client: login, token refresh, elements, alarms. All endpoint paths and field names live here. |
| `snmp_v2c.py` | Minimal SNMPv2c BER encoder/decoder and responder. |
| `prisma_snmp_agent.py` | Entry point: builds the OID table from API data and serves it. |
| `test_prisma_snmp_agent.py` | Unit tests (`python3 -m unittest`). |

## Configuration

Set these environment variables:

| Variable | Required | Meaning |
|---|---|---|
| `PRISMA_API_BASE` | yes | e.g. `https://api.<region>.cloudgenix.com:443` (the region hosting your tenant) |
| `PRISMA_AUTH_TOKEN` | one of these | Static auth token: System > Access Management > Site Access > Auth Tokens |
| `PRISMA_EMAIL` + `PRISMA_PASSWORD` | one of these | Logs in and re-logs in when the token expires |
| `PRISMA_SNMP_COMMUNITY` | yes | SNMPv2c read community string |
| `PRISMA_SNMP_BIND` | no | Default `0.0.0.0` |
| `PRISMA_SNMP_PORT` | no | Default `161` (needs root). Use `1161` to run unprivileged. |
| `PRISMA_CACHE_TTL` | no | Seconds between API refreshes. Default `60`. |
| `PRISMA_LOOKBACK_HOURS` | no | How far back alarms are fetched. Default `24`. |
| `PRISMA_LOG_LEVEL` | no | Default `INFO` |

Example:

```sh
export PRISMA_API_BASE=https://api.<region>.cloudgenix.com:443
export PRISMA_AUTH_TOKEN=...          # or PRISMA_EMAIL / PRISMA_PASSWORD
export PRISMA_SNMP_COMMUNITY=change-me
export PRISMA_SNMP_PORT=1161
python3 prisma_snmp_agent.py
```

Query it from another terminal:

```sh
snmpwalk -v2c -c change-me localhost:1161 .1.3.6.1.4.1.99999
```

## OID layout

`BASE_OID` in `prisma_snmp_agent.py` is `1.3.6.1.4.1.99999`. Replace `99999`
with your own IANA private enterprise number (PEN) before using this outside a
lab.

| OID (relative to base) | Meaning |
|---|---|
| `1.1.0` | Element count |
| `1.2.0` | Alarm count (all severities, lookback window) |
| `1.3.0` / `1.4.0` / `1.5.0` | Critical / major / minor alarm counts |
| `1.6.0` | API status: `1` last refresh ok, `0` failed (last good data is served) |
| `2.1.1.1.<row>` | Element index |
| `2.1.1.2.<row>` | Element name |
| `2.1.1.3.<row>` | Element model |
| `2.1.1.4.<row>` | Element serial |
| `2.1.1.5.<row>` | Element state: `1` up, `2` down |
| `3.1.1.1.<row>` | Alarm index |
| `3.1.1.2.<row>` | Alarm id |
| `3.1.1.3.<row>` | Alarm severity level: `1` minor, `2` major, `3` critical |
| `3.1.1.4.<row>` | Alarm severity name |
| `3.1.1.5.<row>` | Alarm event code |
| `3.1.1.6.<row>` | Alarm message |
| `3.1.1.7.<row>` | Alarm timestamp (epoch seconds) |
| `3.1.1.8.<row>` | Element the alarm belongs to |

Alarm rows are sorted newest first and capped at 100.

## Before you rely on this: verify the API paths

I could not confirm the Prisma SD-WAN alarm and element endpoints from the
public docs, which render client-side. The login path (`POST /v2.0/api/login`)
and the `x-auth-token` header are documented. The rest is my best reading of
the CloudGenix v2.0 API, so check these against your tenant first:

- `ELEMENTS_PATH` in `prisma_client.py` (`GET /v2.0/api/elements`)
- `EVENTS_QUERY_PATH` in `prisma_client.py` (`POST /v2.0/api/events/query`)
- The request body (`start_time`, `end_time` as epoch seconds, `limit`)
- The field names in `normalize_element` and `normalize_alarm`

A quick check: run the API calls with `curl` and compare the JSON with what
the normalize functions expect. Fix the constants or the field lists there.
Nothing else needs to change.

## Running it on a home network

- snmpd is not used, so there is no `pass_persist` or snmpd config to manage.
  The agent is the SNMP responder itself.
- SNMPv2c sends the community string in clear text. Keep the agent on your LAN
  and do not forward UDP 161/1161 to the internet.
- Run it under `systemd` (see "Running on this Linux server" below) so it
  restarts on boot. Keep the env file readable only by its owner (`chmod 600`).

## Limitations

- SNMPv2c only. No SNMPv3, no SET, no traps or informs. Alarms are pulled on
  each refresh, not pushed.
- Table row indexes can shift between refreshes when alarms or elements come
  and go. Read the alarm id (`3.1.1.2`) rather than assuming a row stays put.
- `PRISMA_LOOKBACK_HOURS` controls the alarm window. Alarms older than that
  disappear from the agent even if the device still shows them.

---

# NMS SNMP poller

`nms_poller.py` is the manager side. It polls SNMP devices on a schedule
(GET for scalars, GETBULK for table walks), stores the results in SQLite, and
serves them over a small JSON API. It uses the same stdlib-only SNMPv2c code as
the agent.

## Files

| File | Purpose |
|---|---|
| `snmp_client.py` | SNMPv2c client: `get()` and `walk()` with timeouts and retries |
| `nms_poller.py` | Scheduler, SQLite store, JSON HTTP API |
| `nms_config.example.json` | Example config: targets, intervals, OIDs to poll |
| `test_nms.py` | Tests. The fake device is the real `SnmpV2cAgent` on a local UDP port. |

## Run

```sh
cp nms_config.example.json nms_config.json   # edit targets
export HOME_ION_COMMUNITY=...                # read-only community of the device
python3 nms_poller.py nms_config.json
```

API (default `http://127.0.0.1:8090`):

| Path | Returns |
|---|---|
| `/api/targets` | Last poll time, ok/failed and error text per target |
| `/api/targets/<name>/latest` | Most recent value of every polled OID |
| `/api/samples?target=<name>&oid=<oid>&limit=100` | History for one OID, newest first |

## Config notes

- Each target has its own interval, timeout and retry count. Each runs on its
  own thread, so one slow device doesn't hold up the others.
- `poll` items are either scalars (`"oid"`) or tables (`"oid"` plus
  `"walk": true`). A walk returns every OID under that prefix.
- Community strings come from an env var (`community_env`) or the config file.
  Keep the config out of version control if it contains community strings.
- The device must have SNMP enabled and reachable from this host. Check that
  the device's SNMP settings (community, version, and any ACL) allow this host.
  Prisma SD-WAN's SNMP configuration isn't covered here; verify it on the device
  or in the controller.

## Limitations

- SNMPv2c only. No SNMPv3 yet.
- No alarm rules or notifications yet. The poller stores data. Thresholds and
  alerting would be a separate step on top of `/api/targets`.
- Samples accumulate in SQLite without retention. Prune old rows if the
  database grows too large.

---

# Trap receiver and unified NMS server (`trap_server.py`)

`trap_server.py` runs the unified web UI, background device poller, and SNMP trap receiver in one process:

- Listens for SNMP traps (v1, v2c and v3) on UDP `162` (`1162` unprivileged) and stores them in SQLite (`traps.db`).
- Polls enabled devices on their configured interval and tracks interface up/down and flapping state.
- Serves the HTTPS web UI (default `https://0.0.0.0:8081/` with `--tls-cert` / `--tls-key`).

Standard library only. `snmp_client.py` and `snmp_v2c.py` are shared with the
poller above.

```sh
python3 trap_server.py --community <trap-community> --device-community <read-community>
```

Options: `--trap-port` (default 1162), `--http-port` (8081), `--http-host`
(127.0.0.1), `--tls-cert` / `--tls-key` (PEM files to enable HTTPS),
`--auth-user` / `--auth-password` (optional HTTP Basic Auth; also read from
`UI_USERNAME` / `UI_PASSWORD`), `--db` (traps.db), `--device-port` (161),
`--snmp-timeout` (2), `--mib-dir` (`VendorMIB/` next to the script).

## SNMPv3 traps and engine IDs

SNMPv3 traps are accepted from the users in `trap_v3_users.json` (option
`--v3-users`). Start from the example and keep the passwords in `snmp.env`:

```sh
cp trap_v3_users.example.json trap_v3_users.json
# add TRAP_V3_AUTH_PASSWORD and TRAP_V3_PRIV_PASSWORD to snmp.env
```

Each user has a `level` (`noAuthNoPriv`, `authNoPriv`, `authPriv`), SHA or MD5
authentication and AES privacy. `engine_ids` (hex, e.g. `"0x8000C3C203..."`)
limits a user to those sender engines. Leave it empty to accept any engine:
the key is still localized to the engine ID in each trap, so the digest proves
the sender knows the password. Old boots/time values from an engine are
rejected as replays (RFC 3414 time window). Informs are not answered.

Every engine ID the server sees is recorded per device:

- **Polling**: at Connect, the agent's engine. Over SNMPv3 this is the engine
  learned by discovery; over v2c it is `snmpEngineID`, if the agent exposes it.
- **Traps**: the engine in each SNMPv3 trap, which for a trap is the sender's.
  It is recorded even when the trap is rejected, with the reason named after
  the usmStats counter (`unknownUserName`, `wrongDigest`, `notInTimeWindow`...).

The "SNMP engine IDs" panel lists them, decodes each one (enterprise number,
format, and the MAC, IP or text inside), and warns when a device's trap engine
ID differs from the one polling sees. An NMS needs its trap user configured for
the trap engine ID. `/api/engines?ip=<ip>` returns the same list as JSON.

## Vendor MIBs

At startup `trap_server.py` loads every `.mib`/`.my`/`.txt` file, and every
`.zip` of them, from `--mib-dir`. `VendorMIB/` holds the Prisma SD-WAN MIBs
(`CGX-EVENTS`, `CGX-STATUS`, `CGX-ENV`, `CGX-MODELS`, `CLOUDGENIX-SMI`).
`mib.py` resolves their definitions, so:

- Traps show their MIB name, e.g. `cgxVpnLinkDown` for `1.3.6.1.4.1.50114.10.1.0.2`.
- Trap details and CloudGenix polls show object names, with the table index
  in brackets (`cgxEnvFanStatus[2]`). Enums are shown as labels and
  milli-unit values (temperatures, volts) are scaled.
- `sysObjectID` shows the ION model, e.g. `ion3000 (1.3.6.1.4.1.50114.11.1.10.3000)`.
- The OID guide in the UI lists every vendor object and trap with its MIB
  description (`/api/mib`).

`mib.py` is a small reader for these files, not a full SMI compiler. Restart
the service after adding MIB files.

Port 162, the standard trap port, needs root. The service file uses 1162.
Point each device's trap destination at `<this-server-ip>:1162`. If devices
insist on 162, redirect it with `iptables`/`nftables` rather than running the
listener as root.

# Running on this Linux server

The `deploy/` folder has systemd units for the poller and the trap receiver.
They run as user `umair` from `/home/umair/SNMP`.

1. Create the env file and lock it down:
   ```sh
   cp deploy/snmp.env.example snmp.env
   chmod 600 snmp.env
   # edit snmp.env: set the three community strings
   ```
2. Create the poller config and set the device IP and polled OIDs:
   ```sh
   cp nms_config.example.json nms_config.json
   ```
   The example points at `192.168.1.1`, which is a placeholder.
3. Install and start the services:
   ```sh
   sudo cp deploy/snmp-poller.service deploy/snmp-trap.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now snmp-poller snmp-trap
   ```
4. Check them:
   ```sh
   systemctl status snmp-poller snmp-trap
   journalctl -u snmp-trap -f
   curl http://127.0.0.1:8090/api/targets
   ```
5. If `ufw` is on, allow trap traffic from your devices only:
   ```sh
   sudo ufw allow from <device-subnet> to any port 1162 proto udp
   ```

The poller's API is on `127.0.0.1:8090`. The trap UI service binds to
`0.0.0.0:8081` over HTTPS using `/home/umair/SNMP/cert.pem` and `key.pem`:

```sh
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout /home/umair/SNMP/key.pem -out /home/umair/SNMP/cert.pem \
  -days 825 -subj "/CN=snmp-nms" -addext "subjectAltName=IP:10.10.210.20"
chmod 600 /home/umair/SNMP/key.pem
sudo ufw allow 8081/tcp
```

Optionally set `UI_USERNAME` and `UI_PASSWORD` in `snmp.env` to require a
browser login before opening `https://<server>:8081/`.

Test the trap receiver without a device, from this server:

```sh
snmptrap -v2c -c <trap-community> 127.0.0.1:1162 '' 1.3.6.1.4.1.8072.2.3.0.1
```

(`snmptrap` comes from the `snmp` package, so it is only available if
`net-snmp` is installed.)
