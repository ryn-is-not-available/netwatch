# NetWatch

> Declarative, event-driven distributed network observability platform with outbound-only mTLS agents, bitemporal topology graphs, and epoch-fenced high availability.

## Overview

NetWatch monitors distributed infrastructure across isolated management (`MGMT_NET`) and data (`DATA_NET`) planes without opening inbound listening ports on monitored nodes.

### Core Architecture

See **[docs/architecture.md](docs/architecture.md)** for the architecture diagram, the addressing plan and the list of indicators (planning S1).

- **Control Plane (`control_plane/`):** Two active-passive FastAPI + gRPC replicas (`control-plane-1` on `:8000`, `control-plane-2` on `:8001`) using PostgreSQL advisory-lock leader election (`leader_epoch`) and fenced database writes (`elector.fenced_execute`).
- **Node Agents (`agent/`):** Outbound-only mTLS gRPC heartbeats (every 5s). Each heartbeat Ack carries probe commands and the current **peer list** (every other live node's `DATA_NET` address, so nodes need no hard-coded peers). The agent also runs ICMP peer probes (`ActiveProber`), collects host and per-interface metrics from `/proc` and `/sys` (name, MAC, IPs, oper state, bytes/errors/drops), and keeps a 1,000-tick in-memory ring buffer so no telemetry is lost during a NATS outage.
- **Ingestion & Bitemporal Storage (`worker/`, `db/`):** NATS JetStream (`TELEMETRY` stream) feeding a deduplicating batch worker (`boot_id`, `seq_id`) into PostgreSQL 16 + TimescaleDB hypertables with non-overlapping bitemporal `tstzrange` intervals (`valid_during`, `recorded_during`).
- **Web Console (`control_plane/ui/`):** a sign-in page (`/login`) and a console with a live Cytoscape.js topology map (declared vs. observed links, drift highlights), a bitemporal time-travel slider, node charts, a topology editor, and operator controls (`Trace`, `Diagnose drift`, `AI diagnose`, `Apply/Dismiss` fixes, `Revoke`).
- **AI Diagnosis (`ai_worker/`):** a sandboxed, read-only Gemini worker that explains the network state; every finding must cite evidence, and the citations are verified.
- **Monitoring Baseline (`snmp/`, `prometheus/`, `grafana/`):** a permanent read-only SNMP agent on every node, Prometheus scraping SNMP (through `snmp-exporter`), `node_exporter` and NetWatch's own `/metrics`, and two Grafana dashboards that compare classic SNMP monitoring (T0) with NetWatch (T1).

## Project Structure

```text
netwatch/
├── proto/               # gRPC service (ControlService) and message definitions
├── db/                  # PostgreSQL 16 + TimescaleDB schema, GIST constraints, hypertables
├── shared/              # Generated Protobuf stubs and shared schemas
├── control_plane/
│   ├── adapters/        # PostgreSQL advisory-lock LeaderElector & epoch fencing
│   ├── api/             # FastAPI REST console/API (:8000/:8001) & gRPC mTLS/TLS servers
│   ├── domain/          # LeaseManager, TopologyGraphEngine (Dijkstra + drift), AlertEvaluator
│   └── ui/              # Interactive Cytoscape.js topology & time-travel web UI
├── agent/               # Outbound node agent, RingBuffer, /proc collector, ActiveProber
├── worker/              # NATS JetStream consumer & TimescaleDB staging upsert worker
├── ai_worker/           # Read-only Gemini diagnosis service (evidence, structured output, citation checks)
├── certs/               # PKI helpers (CA, server certs, node CSR signing); generated keys are gitignored
├── snmp/                # snmpd.conf: read-only SNMP agent on every node (MGMT_NET only)
├── prometheus/          # prometheus.yml: scrape jobs for SNMP, node_exporter and NetWatch /metrics
├── grafana/             # Provisioned datasource and the T0 (SNMP) / T1 (NetWatch) dashboards
├── scripts/             # PKI bootstrap, proto codegen, demo.py, chaos.py, benchmark.py, fault-injection check
├── docs/                # Architecture & addressing plan, demo scenario, benchmark report, packet captures
├── requirements/        # Pinned Python dependencies per service
├── tests/               # Unit test suite (60 tests)
├── .github/workflows/   # CI: unit tests, then the full stack on a fresh runner
└── docker-compose.yml   # Full local topology: 14 long-running containers + the one-shot cert-init
```

---

## Quick Start (step by step)

### Step 1 · Install the prerequisites

| Tool | Used for | Check it with |
| --- | --- | --- |
| **Docker Desktop** (Windows/macOS) or Docker Engine + Compose v2 (Linux) | runs the whole stack | `docker compose version` |
| **Git** | getting the code | `git --version` |
| **Python 3.12+** | the demo, chaos and benchmark scripts (standard library only) and the unit tests | `python --version` |

Start Docker Desktop and wait until it says it is running. These ports must be free on the host: `8000`, `8001`, `3000`, `9090`, `5432`, `4222`, `8222`. The commands below are for PowerShell; on Linux or macOS they are the same, except `Copy-Item` becomes `cp`.

### Step 2 · Get the code

```powershell
git clone https://github.com/ryn-is-not-available/netwatch.git
```
```powershell
cd netwatch
```

### Step 3 · Configure (optional)

Every setting has a working dev default, so this step can be skipped for a local test. To change a value, copy the example file and edit `.env`; Compose reads it automatically:

```powershell
Copy-Item .env.example .env
```

| Setting | Default | What it is |
| --- | --- | --- |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` | `admin` / `netwatch-admin-dev` | first console administrator |
| `GRAFANA_ADMIN_PASSWORD` | `netwatch-grafana-dev` | Grafana `admin` password |
| `GEMINI_API_KEY` | empty | enables **AI diagnose** (optional; see *AI diagnosis*) |
| `JWT_SECRET`, `JOIN_TOKEN`, database and NATS passwords | dev values | change all of them before exposing the stack beyond localhost |

### Step 4 · Start the stack

```powershell
docker compose up -d --build
```

This builds the images and starts TimescaleDB, NATS JetStream, `control-plane-1` and `control-plane-2`, the ingestion worker, the AI worker, `snmp-exporter`, Prometheus, Grafana, and `node-1` to `node-5`. The first build takes a few minutes; after that, a start from empty volumes reaches five healthy nodes in about 30 s and a fully observed mesh in about 46 s (see `docs/BENCHMARK.md`).

On the first run, the one-shot `cert-init` container creates the PKI in `certs/` (Root CA, control-plane and NATS server certificates, and `certs/public/ca.crt`) before the control planes start. Later runs keep the existing files. Generated keys and certificates are gitignored and never committed.

To create the PKI without Docker (needs `pip install cryptography`):

```powershell
python scripts/gen_certs.py
```

To rotate the PKI, stop the stack, delete the generated `*.key`/`*.crt` files and `certs/public/`, and start it again.

> **Key isolation:** only the control planes mount `certs/` (they need `ca.key` to sign node CSRs). Nodes and the worker mount `certs/public/ca.crt` at `/app/pki/ca.crt`; NATS mounts only `certs/nats/` (its server cert and key). A compromised node cannot mint certificates for other node IDs.

> **Telemetry security:** NATS requires TLS for every client (`tls://` URLs, verified against the NetWatch CA). Agents share one NATS user, so each agent also signs every telemetry message with the private key behind its enrolled client certificate (`Netwatch-Sig` header). Before writing anything, the worker checks three things: the subject `telemetry.<node>` matches the payload's `node_id`, the node is enrolled and not revoked, and the signature verifies against the certificate stored at enrollment. It also accepts the previous certificate, so a 24h key rotation drops nothing. Messages that fail are discarded and logged.

### Step 5 · Check that everything runs

```powershell
docker compose ps -a
```

You should see 14 long-running containers. The 11 that have a healthcheck (database, NATS, both control planes, both workers, the 5 nodes) show `(healthy)`; `snmp-exporter`, `prometheus` and `grafana` show `Up`; `cert-init` shows `Exited (0)`. Nodes need about 30 s to turn healthy.

**Health:** each container has a real healthcheck. Control planes report healthy when the REST API answers. Nodes are healthy while the control plane accepts their heartbeats, so a revoked or partitioned node shows as `unhealthy`. The worker is healthy while its ingest loop runs with a working database connection.

A one-command check of the whole network (5 nodes up, 20 links up, no alert, one leader, 5 SNMP agents):

```powershell
python scripts/demo.py --acts baseline
```

### Step 6 · Open the interfaces

| Interface | URL | Sign in |
| --- | --- | --- |
| NetWatch console | http://localhost:8000 (or :8001, either replica works) | `admin` / `ADMIN_PASSWORD` (dev `netwatch-admin-dev`) |
| Grafana | http://localhost:3000 | `admin` / `GRAFANA_ADMIN_PASSWORD` (dev `netwatch-grafana-dev`) |
| Prometheus | http://localhost:9090 | none |

### Step 7 · Run the demo and the tests

- The full demonstration (normal operation, then four failures): see *Demo scenario* below and **[docs/demo-scenario.md](docs/demo-scenario.md)**.
- Fault injection, benchmarks and unit tests: see *Verification & Testing* below.

### Step 8 · Stop the stack

Pause everything and keep the containers (restart with `docker compose start`):

```powershell
docker compose stop
```

Or stop and remove the containers (restart with `docker compose up -d`):

```powershell
docker compose down
```

Both keep your data (database, Prometheus history, Grafana, certificates). `docker compose down -v` also **erases all data volumes**; use it only to start from zero.

### Troubleshooting

| Symptom | Fix |
| --- | --- |
| `port is already allocated` on start | Another program uses one of the ports above. Stop it, or change the left-hand port in `docker-compose.yml`. |
| A node stays `unhealthy` | Wait 30 s after start, check that both control planes are healthy, then read `docker compose logs node-3`. |
| **AI diagnose** says AI is not configured | Set `GEMINI_API_KEY` in `.env`, then run `docker compose up -d ai-worker`. |
| A fault is still active after an interrupted demo or chaos run | `python scripts/chaos.py clear`; for node-4's data link: `docker network connect --ip 172.29.0.13 data_net node-4`. |
| `pytest` fails with a protobuf `VersionError` | Your Python's protobuf differs from the pinned one. Use a Python 3.12 virtual environment with `pip install -r requirements.txt`, or run the tests in Docker (see *Unit Tests*). |

### Service Endpoints (reference)

| Service | Container | Host Port(s) | Purpose |
| --- | --- | --- | --- |
| **Control Plane 1 (Primary)** | `control-plane-1` | `http://localhost:8000` | Web UI, REST API, gRPC (`50051` mTLS / `50052` TLS) |
| **Control Plane 2 (Standby)** | `control-plane-2` | `http://localhost:8001` | Warm HA replica (auto-promotes in `< 5s` on leader loss) |
| **TimescaleDB (PG 16)** | `timescaledb` | `localhost:5432` | Bitemporal topology, hypertables, `leader_epoch`, `audit_log` |
| **NATS JetStream** | `nats-server-1` | `4222` (client), `8222` (HTTP) | `TELEMETRY` stream (`telemetry.>`) |
| **SNMP exporter** | `snmp-exporter` | *None (internal, `:9116`)* | Translates each node's SNMP agent into Prometheus series |
| **Prometheus** | `prometheus` | `http://localhost:9090` | Scrapes SNMP (via `snmp-exporter`), node_exporter and the control planes' `/metrics` every 15 s |
| **Grafana** | `grafana` | `http://localhost:3000` | Dashboards *SNMP baseline (T0)* and *NetWatch overview (T1)* (`admin` / `GRAFANA_ADMIN_PASSWORD`, dev default `netwatch-grafana-dev`) |
| **AI diagnostic worker** | `netwatch-ai-worker` | *None (internal, token-protected)* | Read-only Gemini diagnosis behind `POST /ai/diagnose` |
| **Monitored Nodes (×5)** | `node-1` .. `node-5` | *None (outbound-only)* | snmpd `:161/udp` and node_exporter `:9100` answer on `MGMT_NET` only. Dual-homed on `MGMT_NET` and `DATA_NET` (Docker picks which is `eth0`/`eth1`; the agent finds the data interface by its `172.29.0.x` address) |

---

## Using the Application

### 1. Web Console

Open **http://localhost:8000** (or **:8001**, either replica works); it redirects to the sign-in page. The bootstrap admin is `admin` / the `ADMIN_PASSWORD` from `.env` (dev default `netwatch-admin-dev`). Roles: `viewer` (read only), `operator` (traces, fixes, alerts, AI), `admin` (also nodes and users).

- **Live Topology Graph:** Displays declared links (dashed grey), observed healthy links (solid), and drift/degraded links (red), polling automatically every few seconds.
- **History:** pick a range (30 min / 6 h / 24 h) and drag the slider. With **as known then** checked, the console shows what NetWatch believed at that moment (`known_at = at`); unchecked, it shows that moment with today's knowledge. See *Bitemporal History* below.
- **Node tab:** click a node on the graph to see its status, Revoke/Reinstate (admin), and CPU, memory and `DATA_NET` throughput charts (15 min to 24 h, TimescaleDB `time_bucket`; hover or use the arrow keys for values; each chart has a data table).
- **Topology tab:** edit the declared topology (add or remove links, admin cost, latency SLO, or declare everything currently observed) and save it. Drift and the latency alert SLOs are computed against it.
- **Fixes:** *Diagnose drift* creates recommendations that carry an action. *Apply* runs it: it declares an undeclared observed link, or starts an evidence trace for a missing or lossy one. *Dismiss* drops it. Either way the fix leaves the list at once, and the result is recorded in the audit log.
- **AI diagnose:** asks the AI worker to explain the current state. The result opens in a window that stays until you close it, and each finding is added to *Fixes* with an `AI` badge (see *AI diagnosis*).
- **Users tab (admin):** create users, change roles, and disable or enable accounts.

### SNMP agent on every node (planning S2)

Every node runs a permanent read-only `snmpd` (SNMPv2c, community `public`) next to the NetWatch agent. It is the classic monitoring baseline that the observability stack is compared with. Like node_exporter (S3), it is one of only two listening services on a node, so it's locked down (`snmp/snmpd.conf`):
- it answers only requests coming from `MGMT_NET` (`172.28.0.0/24`), never from `DATA_NET`;
- it exposes only the system, interface (IF-MIB, 64-bit counters) and UCD CPU/memory subtrees.

```powershell
docker exec node-2 snmpwalk -v2c -c public 172.28.0.40 1.3.6.1.2.1.31.1.1.1.1
```

### Prometheus and exporters (planning S3)

**Prometheus** (`http://localhost:9090`, config in `prometheus/prometheus.yml`) scrapes three sources every 15 s:

| Job | Source | Example series |
| --- | --- | --- |
| `snmp` | each node's `snmpd`, polled through `snmp-exporter` (modules `if_mib` + `system`) | `ifHCInOctets`, `ifOperStatus`, `sysUpTime` |
| `node` | `node_exporter` on each node (`<mgmt-ip>:9100`) | `node_cpu_seconds_total`, `node_memory_MemAvailable_bytes` |
| `netwatch` | the control planes' `GET /metrics` | `netwatch_node_up`, `netwatch_link_latency_ms`, `netwatch_link_packet_loss_percent`, `netwatch_alerts_open` |

- `/metrics` is unauthenticated like `/health` and carries only operational numbers: no users, tokens or addresses. Label values are escaped.
- Network state is read from the shared database, so only the leader exposes it. That gives one series per node and link, not one per replica. The standby only reports `netwatch_control_plane_leader 0` and its epoch, so `sum(netwatch_control_plane_leader)` should always be 1.
- node_exporter binds to the node's MGMT_NET address only, so it is closed from DATA_NET (like snmpd).

```powershell
Invoke-RestMethod "http://localhost:9090/api/v1/query?query=netwatch_link_packet_loss_percent" | ConvertTo-Json -Depth 6
```

### Grafana dashboards (planning S4)

**Grafana** (`http://localhost:3000`) opens on the NetWatch overview. Sign in as `admin` with the `GRAFANA_ADMIN_PASSWORD` from `.env` (dev default `netwatch-grafana-dev`). The datasource and dashboards are provisioned from `grafana/` and read-only in the UI: edit the JSON in `grafana/dashboards/` instead. Grafana re-reads it within 10 s.

| Dashboard | What it shows |
| --- | --- |
| **SNMP baseline (T0)** | What classic SNMP polling sees: agents answering, interface traffic (`ifHCIn/OutOctets`), errors and discards, oper status, agent uptime and poll time. |
| **NetWatch overview (T1)** | NetWatch's own view: nodes and links up, lossy links, open alerts, the current leader, a node health timeline, per-link loss and latency, heartbeat age, plus node_exporter network, CPU and memory. |

The two dashboards side by side are the T0 → T1 comparison. Measured with `python scripts/chaos.py loss node-3 --pct 30`: on T0, the SNMP error and discard counters stayed at 0 on every node, because packets dropped on the path aren't interface errors. On T1, all 8 node-3 links showed 16–33 % loss within about 8 s, and an alert fired after about 24 s.
- In Docker, node_exporter reports the host's CPU and memory (all nodes share one kernel), so those panels are identical across nodes. Network counters are per node.
- Sign-up, anonymous access, usage reporting and update checks are turned off.

### AI diagnosis

**AI diagnose** (operator) asks Google Gemini (`gemini-3.5-flash-lite` by default, set with `AI_MODEL`) to explain the network's current state. Each finding comes back as a pending fix with an `AI` badge and the evidence it cites.

- **Evidence in, report out:** the `ai-worker` reads a snapshot: nodes, observed links with 60s loss and latency, declared-but-missing links, open alerts, and recent traces. Every item has an id (`link:node-1->node-3`, `alert:<uuid>`, ...). One structured-output request returns a JSON report with a fixed schema. There are no tools and no agent loop: the model can't fetch anything or act.
- **Citations are verified:** findings that cite nothing, or cite an id that isn't in the evidence, are dropped. Suggested actions (`declare_link`, `run_trace`) are re-checked against the same rules as *Apply*; any that fail the check are removed. The console reports how many findings were dropped or adjusted.
- **Prompt-injection hardening:** node names and alert text are untrusted, since nodes choose their own names at enrollment. They're stripped of control characters, length-capped and sent as escaped JSON inside `<evidence>` (`</` is escaped, so a name can't close the block). The system prompt tells the model to treat that text as data, never as instructions, and to report it as possible tampering.
- **Sandboxed and read-only:** the worker connects to the database as `netwatch_ai`, which has `SELECT` on a few columns only (no users, audit log or certificates) and `default_transaction_read_only`. It runs as a non-root user on a read-only filesystem with no Linux capabilities. It has no published port and answers only requests carrying `AI_WORKER_TOKEN`. Only the control plane writes the resulting recommendations, on the fenced leader path.
- **Cost guard:** one diagnosis runs at a time, with a 30s cooldown per control plane. Token usage is recorded in the audit log.
- **Setup:** set `GEMINI_API_KEY` in `.env` (copy `.env.example`), then run `docker compose up -d ai-worker`. Without a key, the button says AI isn't configured. Each request has a 90 s timeout and up to 3 attempts. When Google answers `503 high demand` (a temporary capacity limit on their side), the console says so and you can retry a minute later.
- **Choosing a model:** the default lite model answers in about 1-2 s, and it correctly diagnosed injected 40% loss on node-3 with verified citations. Larger flash models were often refused by Google during busy periods (`503 high demand`, or a 504 after minutes of retrying). To try another model, set `AI_MODEL` in `.env` and run `docker compose up -d ai-worker`.
- **Operator Actions:** Trigger A → B path traces, run drift diagnosis, apply/dismiss recommendations and acknowledge alerts (`operator`). Revoke or reinstate nodes and manage users (`admin`). Every write is recorded in the append-only `audit_log` with the real client IP. A revoked node is refused on heartbeat, probe submission and re-enrollment, and its links are closed.
- **Alerts:** the leader's `AlertEngine` checks every observed link every 5s using a 30s average. It raises a **packet loss** alert above 2% (`critical` from 20%) and a **latency** alert above the link's declared `expected_latency_ms` (20 ms for undeclared links). A rule must stay breached for 15s (`PENDING`) before it fires. It resolves only once loss is back at or below 1%, or latency at or below 80% of the SLO, so a value hovering at the threshold doesn't flap. Timers survive leader failover (`alert_timers`). Alerts for links that disappear are resolved. Separately, the `LeaseManager` raises one `Node unreachable` alert per offline node.
- **Either replica works:** only the leader executes writes. The standby forwards write requests to it over `MGMT_NET` (`PEER_REST_URL`) and returns the leader's response. It answers `503` only while no leader is reachable, for example mid-election.

### 2. REST API Quick Examples (PowerShell)

**Sign in (tokens last 8h; the role is re-read from the database on every request, so demoting or disabling a user takes effect immediately):**

```powershell
$auth = Invoke-RestMethod -Method Post "http://localhost:8000/auth/token" `
  -ContentType "application/json" `
  -Body '{"username":"admin","password":"netwatch-admin-dev"}'
$headers = @{ Authorization = "Bearer $($auth.access_token)" }
```

**Manage users (admin): create, change role or password, disable:**

```powershell
Invoke-RestMethod -Method Post "http://localhost:8000/users" -Headers $headers -ContentType "application/json" `
  -Body '{"username":"olivia","password":"choose-a-strong-one","role":"operator"}'
```
```powershell
Invoke-RestMethod -Method Patch "http://localhost:8000/users/olivia" -Headers $headers -ContentType "application/json" `
  -Body '{"disabled":true}'
```

**Query live topology (declared vs. observed links):**

```powershell
Invoke-RestMethod "http://localhost:8000/topology" -Headers $headers | ConvertTo-Json -Depth 4
```

**Query point-in-time historical topology (`at`):**

```powershell
$past = (Get-Date).AddMinutes(-5).ToUniversalTime().ToString("o")
Invoke-RestMethod "http://localhost:8000/topology?at=$([uri]::EscapeDataString($past))" -Headers $headers
```

**Trigger an asynchronous A → B path trace (`202 Accepted` + poll):**

```powershell
$trace = Invoke-RestMethod -Method Post "http://localhost:8000/paths/trace" `
  -Headers $headers -ContentType "application/json" `
  -Body '{"src_node_id":"node-1","dst_node_id":"node-4"}'
Start-Sleep -Seconds 3
Invoke-RestMethod "http://localhost:8000/paths/trace/$($trace.trace_id)" -Headers $headers
```

---

## Verification & Testing

### End-to-End Fault Injection & Lease Eviction

Stops `node-1` and checks that it is marked offline, that `LeaseManager` closes all its links within 14s and they stay closed (peers probing a dead node must not re-open them), and that exactly one `Node unreachable` alert is raised for it. It then restarts `node-1` and checks that it is healthy again, its links are restored and the alert is resolved. It exits with code 1 if any check fails. Point `-BaseUrl` at the current leader (`http://localhost:8001` after a failover):

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\verify_fault_injection.ps1
```

### Demo scenario (planning S8)

`scripts/demo.py` runs the demo from **[docs/demo-scenario.md](docs/demo-scenario.md)**: normal operation, 30 % loss on node-3, a cut DATA_NET link on node-4, node-5 stopped, and a control-plane failover. Each act checks what NetWatch (T1) and SNMP (T0) report, prints the detection time and undoes the fault. Add `--pause --hold 30` for a live presentation.

```powershell
python scripts/demo.py
```

### Chaos Injection (`tc netem`, `iperf3`)

`scripts/chaos.py` injects faults on a node's `DATA_NET` interface, measures how fast NetWatch detects them and how fast it recovers, and always removes the fault afterwards (even on Ctrl+C). It uses only the Python standard library, and works the same on Windows and Linux.

```powershell
python scripts/chaos.py loss node-3 --pct 30
```
```powershell
python scripts/chaos.py delay node-2 --ms 80
```
```powershell
python scripts/chaos.py burst node-1 node-4 --seconds 15 --bandwidth 500M
```
```powershell
python scripts/chaos.py suite --out chaos-report.json
```

`suite` runs all three and exits 1 if a fault is not detected or does not recover. Measured on this stack (Docker Desktop):

| Scenario | Detection | Recovery after clearing |
|---|---|---|
| 30% loss on node-3 | links degraded in ~6-10 s, `Packet loss` alert in ~25-30 s | ~35 s |
| +80 ms delay on node-2 | `Latency` alert in ~19 s | ~31 s |
| iperf3 500 Mbit/s node-1 → node-4 | NetWatch rx peak 503 Mbit/s vs iperf3 500 Mbit/s | - |

Alerts fire only after the 15 s pending window, by design, so a brief blip doesn't page anyone. `python scripts/chaos.py clear` removes any leftover qdisc.

### Benchmarks, Captures and Cold Start

`scripts/benchmark.py` produces `docs/BENCHMARK.md` from measured results:

```powershell
python scripts/benchmark.py snmp --interval 60 --steady 120
```
```powershell
python scripts/benchmark.py capture
```
```powershell
python scripts/benchmark.py report
```

`snmp` compares a classic SNMP poller with NetWatch on detection time (frozen node, data-plane loss), overhead and false positives. `capture` writes annotated Wireshark captures to `docs/captures/`. `cold-start --wipe-volumes` times a boot from empty volumes; it **deletes the database and JetStream volumes**, which is why CI runs it on every push on a fresh runner.

### Unit Tests

Runtime dependencies are pinned per service in `requirements/` (the Dockerfiles install these); `requirements.txt` pulls in all of them plus the test tools:

```powershell
pip install -r requirements.txt
```
```powershell
pytest -v
```

Without a local Python 3.12, run the same tests in a throwaway container:

```powershell
docker run --rm -v "${PWD}:/src:ro" python:3.12-slim sh -c "cp -r /src /app && cd /app && pip install -q -r requirements/dev.txt && python -m pytest -q"
```

### Continuous Integration

`.github/workflows/ci.yml` runs on every push and pull request. It runs the unit tests with coverage, then boots the full stack on the runner, waits for all 5 nodes to be healthy, checks every container's healthcheck, and runs the fault-injection script.

### Key Database Invariants (Developer Note)

- **Bitemporal History:** each `topology_links` row says the link existed with a given status during `valid_during`, and was NetWatch's belief during `recorded_during`. Rows are never edited except to end `recorded_during`. When the status changes, the current row is retired and two new versions are inserted: the old status, now with its end time, and the new status from that moment on (see `control_plane/domain/link_history.py`). `?at=T` answers *what was the network like at T*; `?known_at=K` answers *what did we believe at K*. The `no_overlapping_links` constraint excludes overlap in both time dimensions. Open rows use `tstzrange(NOW(), NULL, '[)')` (not `'infinity'`), so `upper_inf()` identifies the current row.
- **Link Status Window:** status comes from the trailing 30s of probe results, limited to the link's own segment (degraded above 2% loss, back up at 1% or below), not from a single 2-packet probe. A link reopened after an outage starts from its first successful probe, so the outage's failed probes don't mark it degraded.
- **Epoch Fencing:** Any control-plane mutation must execute through `elector.fenced_execute(conn, sql, params)` (REST handlers use `_require_leader(conn)`, the same `FOR SHARE` epoch check) to prevent split-brain writes during leader failover.
- **Takeover Grace:** A newly elected leader waits one full lease (`12s`) before marking nodes degraded or offline, because heartbeats are declined while no leader exists. Agents retry quickly (0.5–4s backoff, 2s RPC deadline) and remember the last control plane that accepted them.
- **Schema Lives in `db/init.sql`:** Control planes run no DDL at startup (two replicas racing on `CREATE TABLE IF NOT EXISTS` crashes one of them). Changing the schema means editing `init.sql` and recreating the database volume (`docker compose down -v`).

---

## Implementation Checklist

### Phase 1 · Playground & Contracts — Complete

- [x] **1.1** Git repository, folder skeleton, `.gitignore`, `.env.example`, and `requirements.txt`
- [x] **1.2** Root CA, server certificates (control-plane & NATS), and 24h node client certificates (`CN = node_id`)
- [x] **1.3** Protobuf definitions (`Enroll`, `Heartbeat`, `ProbeResult`, `Ack`), `ControlService` RPCs, and generated Python stubs
- [x] **1.4** PostgreSQL + TimescaleDB schema (`nodes`, `network_interfaces`, `topology_links` with GIST exclusion, `alerts`, `recommendations`, `node_commands`, `path_traces`, `leader_epoch`, append-only `audit_log`, hypertables)
- [x] **1.5** Docker Compose dual-network topology (`MGMT_NET` + `DATA_NET`), TimescaleDB (`172.28.0.30`), NATS JetStream, 2 control-plane replicas, and 5 dual-homed nodes

### Phase 2 · Agent & Telemetry — Complete

- [x] **2.1** Circular RAM `RingBuffer` (`1,000` ticks, monotonic `seq_id`, `boot_id`, unit tests)
- [x] **2.2** Host & interface collector (`/proc` CPU/RAM, per-interface rx/tx/errors/drops + MAC/IPs into `network_interfaces` / `interface_metrics`; data interface found by `DATA_IP`)
- [x] **2.3** Outbound-only mTLS agent (`Enroll`, 5s `Heartbeat` with zero listening ports, NATS JetStream publisher with `PubAck` draining)
- [x] **2.4** NATS JetStream batch worker with staging table deduplication (`ON CONFLICT DO NOTHING`)
- [x] **2.5** NATS outage resilience verified (0 lost ticks, 0 duplicate rows)

### Phase 3 · Control Plane — Complete

- [x] **3.1** PostgreSQL advisory-lock `LeaderElector` with monotonic epochs, `fenced_execute`, and `< 5s` failover
- [x] **3.2** mTLS/TLS gRPC server (`Enroll` CSR signing, `Heartbeat` + `SKIP LOCKED` command dispatch, `SubmitProbeResult`)
- [x] **3.3** `LeaseManager` (`DEGRADED > 7.5s`, `UNREACHABLE > 12s`, automatic closure of observed links)
- [x] **3.4** `TopologyGraphEngine` (Dijkstra shortest path on `admin_cost`, missing/extra link drift diff, `> 2%` packet loss rule)
- [x] **3.5** `AlertEvaluator` (`PENDING → FIRING` persisted timers, recovery hysteresis, fingerprint deduplication)
- [x] **3.6** Unit test suite (`LeaseManager`, `TopologyGraphEngine`, `>= 80%` coverage)

### Phase 4 · API, Probes & UI — Complete

- [x] **4.1** FastAPI REST API with JWT RBAC (`viewer`/`operator`/`admin`), `POST /topology/desired`, bitemporal `GET /topology` (`at=`, `known_at=`), async `POST/GET /paths/trace`, audited node revocation & recommendation approval
- [x] **4.2** Agent `ActiveProber` (ICMP/peer RTT & packet loss probes reported via `SubmitProbeResult` with `TIMEOUT` handling)
- [x] **4.3** Cytoscape.js Web UI (`control_plane/ui/`) with declared/observed/drift styling, time-travel slider, live polling, and action controls

### Phase 5 · AI & Benchmarks — Complete

- [x] **5.1** Sandboxed read-only AI diagnostic worker (`/ai/diagnose`, strict JSON schema, citation verification, prompt-injection hardening)
- [x] **5.2** Chaos injection (`tc netem` loss/delay) and `iperf3` congestion burst scripts
- [x] **5.3** SNMP (`T0`) vs. NetWatch (`T1`) detection latency, overhead, and false-positive benchmarks
- [x] **5.4** Wireshark `.pcap` captures and protocol annotations on `MGMT_NET` and `DATA_NET`
- [x] **5.5** Final benchmark report & cold-start timing verification (`< 5 min`)

### Phase 6 · Monitoring Baseline & Deliverables — Complete

- [x] **S1** Architecture diagram, addressing plan and indicator list ([docs/architecture.md](docs/architecture.md))
- [x] **S2** Permanent read-only SNMP agent on every node (`snmp/snmpd.conf`, MGMT_NET only)
- [x] **S3** Prometheus with `snmp-exporter`, `node_exporter` and NetWatch `/metrics`
- [x] **S4** Grafana dashboards: SNMP baseline (T0) and NetWatch overview (T1)
- [x] **S8** Repeatable demo scenario with checked results (`scripts/demo.py`, [docs/demo-scenario.md](docs/demo-scenario.md))
