# Nabla

User Entity Behavior Analytics (UEBA) system built on [LettaLocal](https://github.com/qfunction-ai/letta-local), QFunction's maintained fork of the Letta V1 server (upstream project: [letta-ai/letta](https://github.com/letta-ai/letta)). Self-hosted, local inference via Ollama.

## Architecture

Two LLM agents plus deterministic pipeline stages, coordinated through shared memory blocks:

```
┌─────────────┐     ┌──────────────────┐     ┌─────────────────┐
│  Ingestion   │────▶│ Anomaly Detection │────▶│    Correlation   │
│  (function)  │     │   (function)      │     │   (function)    │
└─────────────┘     └──────────────────┘     └─────────────────┘
                                                      │
                                                      ▼
                                              ┌──────────────┐
                                              │  Supervisor   │
                                              │  (LLM review) │
                                              └──────────────┘
                                                      │
                                                      ▼
                                              ┌──────────────┐
                                              │ Incidents +   │
                                              │ Risk scores   │
                                              └──────────────┘
```

- **Ingestion** — deterministic Python function, no LLM. Fetches from SIEM (Splunk or SumoLogic), parses uploaded files, or ingests bulk JSONL datasets (`nabla ingest`)
- **Anomaly Detection** — deterministic Python function, 29 methods (20 base + 9 entity-specific) plus supplementary graph, temporal, and exfiltration modules
- **Threat Correlation** — deterministic Python function (`correlation.py`), replaces the LLM threat agent. 9.4x faster than the previous agent-based approach
- **Supervisor** — single LLM inference step. Reads blocks directly, no tools. Produces a per-incident structured report (`pipeline/structured_report.py`)
- **`nabla-reviewer`** — second agent, created at bootstrap alongside the supervisor. Reviews pipeline findings with a fresh context each time (messages reset before every review) (`agents/bootstrap.py`)
- **Incidents + Risk scores** — deterministic persistence: incident lifecycle with analyst dispositions, and per-entity risk scores with time decay (`incidents.py`, `risk.py`)

The deterministic stages write, and the agents read, **eight shared memory blocks** (`blocks.py`): `ingestion_status`, `anomaly_queue`, `threat_findings`, `graph_context`, `attack_mapping`, `lolbin_db`, `environment_context`, `system_phase`.

## Pipeline Steps

The pipeline runs the following steps per execution (`pipeline/orchestration.py`):

| Step | Stage | Description |
|------|-------|-------------|
| 1 | Ingestion | Fetch logs from SIEM, parse uploaded files, or absorb bulk datasets |
| 2 | Detection | Run 29 anomaly detection methods on full dataset |
| 2b | GCN-LOF | Graph Convolutional Network + Local Outlier Factor (method 12) |
| 2c | Provenance | Build provenance graph, Louvain community detection, flag anomalous communities |
| 2d | Temporal | Detect temporal attack chains (recon→exploit→persist→exfil) |
| 3 | Correlation | Deterministic cross-type correlation, severity assessment, timeline construction |
| 4 | Supervisor | Single LLM inference to review findings; per-incident structured reports |
| 4b | Persist incidents | Write incident lifecycle records |
| 4c | Risk scores | Compute per-entity risk scores with time decay |
| 5 | RL update | Retired adapter — logs `disabled` and returns (`pipeline/rl_update.py`) |

> **Note:** the GCN-LOF step (2b) requires scipy/scikit-learn. If those imports fail, the step is **silently skipped** — the pipeline runs with one fewer detector and no error. Verify with:
> `python -c "import scipy.sparse; from sklearn.neighbors import LocalOutlierFactor"`

## Detection Methods

Twenty-nine methods run on each pipeline execution — 20 base + 9 entity-specific — plus supplementary graph, temporal, and exfiltration (4 sub-detectors) modules; the risk scorer's bandit provides per-method risk weights across 27 method arms:

### Statistical & Rule-Based (1–6)

| # | Method | What it catches | Log type |
|---|---|---|---|
| 1 | Pre-flagged | Events explicitly marked as anomalous in source data | All |
| 2 | Z-score spike | Metrics > 2σ from baseline | All |
| 3 | Brute force | > 50% failed login attempts | Auth |
| 4 | Off-hours activity | Events between 22:00–06:00 UTC | Auth |
| 5 | Multiple source IPs | 3+ unique source IPs for the same user | Auth |
| 6 | Activity spike | > 3x mean event volume | All |

### Endpoint Behavior (7–11)

| # | Method | What it catches | Log type |
|---|---|---|---|
| 7 | LOLBIN abuse | Known-abusable binaries with suspicious command patterns | Endpoint |
| 8 | Suspicious parent-child | Office apps spawning shells/LOLBINs (e.g., winword→cmd) | Endpoint |
| 9 | Critical host escalation | sudo/runas/UAC bypass on domain controllers or critical servers | Endpoint |
| 10 | Unusual process per host | Processes on a host not seen in historical baseline | Endpoint |
| 11 | Rapid action sequence | Create→execute→delete on same user/host within a short window | Endpoint |

### Advanced Endpoint (12–20)

| # | Method | What it catches | Log type |
|---|---|---|---|
| 12 | GCN-LOF | Graph Convolutional Network + Local Outlier Factor hybrid | All |
| 13 | Known attack script | STIX-derived tool/malware name matching (1100+ names) | Endpoint |
| 14 | Renamed attack tool | Legitimate binary renamed to match known attack tool | Endpoint |
| 15 | Suspicious file path | Processes running from unusual locations (PerfLogs, Public, Temp) | Endpoint |
| 16 | Enumeration behavior | Process spawning many children, accessing sensitive paths, or running enum commands | Endpoint |
| 17 | Integrity anomaly | High-integrity process spawned by non-system parent | Endpoint |
| 18 | Registry abuse | Suspicious registry modifications (autorun, persistence, credential access) | Endpoint |
| 19 | Network anomaly | Unusual outbound connections, C2 framework indicators | Endpoint |
| 20 | EWMA/CUSUM drift | Exponential weighted moving average and cumulative sum control charts | All |

### Entity-Specific (21–29)

| # | Method | What it catches | Log type |
|---|---|---|---|
| 21 | Entity z-score | Per-entity metrics > 2σ from entity baseline | All |
| 22 | Entity auth failure | Per-entity auth failure ratio > entity baseline | Auth |
| 23 | Entity off-hours | Per-entity off-hours count > entity baseline | Auth |
| 24 | Entity new IP | IP not in entity's typical set | Auth |
| 25 | Entity activity spike | Per-entity event volume > 3x entity baseline | All |
| 26 | Entity new process | Process not in entity's historical set | Endpoint |
| 27 | Entity unusual process | Per-entity process anomaly score > threshold | Endpoint |
| 28 | Entity behavior composite | Combined anomaly score across entity dimensions | All |
| 29 | Entity host composite | Combined anomaly score across host dimensions | All |

### Graph & Relational (supplementary)

| Method | What it catches | Log type |
|---|---|---|
| Provenance community | Louvain community detection flags high-density anomalous clusters | Endpoint |
| Temporal chain | Multi-phase attack sequences (recon→exploit→persist→exfil) | All |
| Exfiltration | Volume spikes, DNS entropy, staging behavior, destination allowlist violations (`exfiltration.py`) | Network |

The LOLBIN database is populated from [LOLBAS](https://lolbas-project.github.io/) (Windows) and [GTFOBins](https://gtfobins.org/) (Unix) APIs at bootstrap, providing real MITRE ATT&CK technique IDs and detection rule references.

STIX-derived tool detection (`attack.py`) downloads the MITRE ATT&CK STIX bundle, extracts 1100+ tool/malware names, and uses word-boundary regex matching to detect known attack tools in process names and command lines.

Endpoint detection methods use SIEM-resilient field fallback — they check canonical field names first, then fall back to Sysmon field names (`Image`, `CommandLine`, `ParentImage`, `Computer`) (`pipeline/detection.py`).

## Entity Baselines

Per-entity behavioral profiles (`baselines.py`) track typical activity patterns across pipeline runs:

- **UserProfile** — typical IPs, typical hours, typical actions, auth failure and off-hours ratios, per-run event and network rates (EWMA)
- **HostProfile** — typical processes, parent processes, users, destinations, ports, registry keys, and per-run process/user/network/auth counts
- **IPProfile** — typical event rate, typical users, hosts, ports, and domains

New entities go through a warm-up period (default **3 profile updates** — one per pipeline run, or per ingest chunk) before entity-specific detection engages. During warm-up, detection falls back to batch-level statistics. Profiles persist to `/data/entity_profiles.json`.

## Baseline Learning Mode

Nabla operates in two phases (`system_state.py`):

- **Baseline** — signature-based detection only. 17 baseline-dependent methods (z-score, off-hours, activity spike, etc.) are suppressed to avoid false positives from incomplete baselines. Supervisor LLM is skipped when no findings exist.
- **Detection** — all methods active. Supervisor reviews findings and generates incident reports.

Transition from baseline → detection requires:

1. **21 days of ingested data span** (per-source watermarks track the span of actually ingested data; wall-clock time since first ingestion is the fallback when no span exists) (`system_state.py`)
2. ≥ 3 users with warm-up complete

Once in detection phase, the system never returns to baseline.

## False-Positive Reduction

Two mechanisms reduce noise from benign activity (`pipeline/detection.py`, `pipeline/env_context.py`):

- **New-account grace period** — recently created accounts are exempt from z-score and activity-spike detection; new accounts can be declared in the environment context
- **Environment context** — user-declared network ranges, service accounts, and benign patterns are injected into detection as context

## Explainability

Three-layer explainability for each finding:

1. **Evidence traces** — structured evidence extracted from anomaly fields (rule, threshold, actual value, margin)
2. **Rule counterfactuals** — removes one anomaly type at a time, re-runs severity assessment, reports impact
3. **Graph counterfactuals** — removes one edge at a time from provenance communities, re-runs Louvain, checks if community splits or density drops

Evidence is appended to the `threat_findings` block before supervisor review.

## Provenance Graph

The provenance analyzer (`provenance.py`) builds a directed graph from endpoint events:

- **Node types**: process, file, ip, user, host, registry, domain
- **Edge types**: parent_of, executed_on, created, read, wrote, connected_to, logged_in_as, queried
- **Benign pruning**: removes system processes (explorer, svchost, etc.) unless they have anomalous neighbors
- **Louvain community detection**: pure Python implementation, flags communities with anomaly density > 0.3 or type diversity ≥ 3 with density > 0.1

## Self-Tuning Thresholds

Self-tuning thresholds: label-driven calibration from analyst verdicts (the UI's RL State tab). Incident dispositions (true positive / false positive) write labeled examples; `nabla calibrate` retunes thresholds from those labels.

- **30 thresholds** are defined (`rl/calibration.py`); **10 are calibratable** — the ones fed by detectors that emit a raw score comparable to their threshold. The other 20 (tier-gate sensitivities, window sizes, GCN-LOF, provenance, temporal knobs) are fixed at their defaults.
- Calibration moves a threshold only under guardrails (`rl/calibration.py`): it picks the **lowest threshold meeting the precision target (0.5)**, holds when precision at the current threshold already meets the target, moves at most one step per run, and stays pinned below **30 analyst labels**. (The per-threshold `Calibratable` column in the table below shows which keys participate.)
- **Bandit** — a Thompson Sampling bandit provides per-method risk weights (27 method arms). It is read for risk weighting and currently holds neutral priors in production.
- The retired Q-learning adapter (reward signal, Q-table, `rl_thresholds` block) is documented history; the pipeline's step 5 logs `disabled` and returns. Thresholds now live in the calibration store, read by detection at run time.

<!-- BEGIN GENERATED: thresholds -->
| Threshold | Default | Range | Calibratable |
|---|---|---|---|
| `action_sequence_window_minutes` | 30 | 5–120 (step 5) | no |
| `brute_force_ratio` | 0.5 | 0.3–0.8 (step 0.1) | yes |
| `critical_host_sensitivity` | 0.7 | 0.3–1.0 (step 0.1) | no |
| `cusum_sensitivity` | 0.7 | 0.3–1.0 (step 0.1) | no |
| `entity_auth_failure_sigma` | 2.0 | 1.0–4.0 (step 0.25) | yes |
| `entity_behavior_composite_threshold` | 0.6 | 0.1–1.0 (step 0.1) | yes |
| `entity_event_count_sigma` | 2.0 | 1.0–4.0 (step 0.25) | yes |
| `entity_new_ip_threshold` | 2 | 1–5 (step 1) | yes |
| `entity_new_process_threshold` | 3 | 1–10 (step 1) | yes |
| `entity_new_user_threshold` | 1 | 1–5 (step 1) | no |
| `enumeration_sensitivity` | 0.7 | 0.3–1.0 (step 0.1) | no |
| `ewma_sensitivity` | 0.7 | 0.3–1.0 (step 0.1) | no |
| `gcn_lof_alpha` | 0.5 | 0.3–0.7 (step 0.1) | no |
| `gcn_lof_threshold` | 0.75 | 0.5–0.95 (step 0.05) | no |
| `integrity_anomaly_sensitivity` | 0.7 | 0.3–1.0 (step 0.1) | no |
| `lolbin_sensitivity` | 0.7 | 0.3–1.0 (step 0.1) | no |
| `multi_ip_count` | 3 | 2–6 (step 1) | yes |
| `network_anomaly_sensitivity` | 0.7 | 0.3–1.0 (step 0.1) | no |
| `off_hours_count` | 3 | 2–8 (step 1) | yes |
| `parent_child_sensitivity` | 0.7 | 0.3–1.0 (step 0.1) | no |
| `provenance_anomaly_density` | 0.3 | 0.1–0.5 (step 0.05) | no |
| `provenance_min_community_size` | 3 | 2–10 (step 1) | no |
| `registry_abuse_sensitivity` | 0.7 | 0.3–1.0 (step 0.1) | no |
| `risk_score_investigation_cutoff` | 50.0 | 20.0–80.0 (step 5.0) | no |
| `spike_multiplier` | 3.0 | 2.0–6.0 (step 0.5) | yes |
| `suspicious_path_sensitivity` | 0.7 | 0.3–1.0 (step 0.1) | no |
| `temporal_chain_window_minutes` | 30 | 5–120 (step 5) | no |
| `temporal_min_chain_length` | 3 | 2–6 (step 1) | no |
| `unusual_process_sensitivity` | 0.5 | 0.3–1.0 (step 0.1) | no |
| `z_score_sigma` | 2.0 | 2.0–4.0 (step 0.25) | yes |
<!-- END GENERATED: thresholds -->

## SIEM Connectors

### Splunk

Uses httpx directly (not splunk-sdk) to avoid heavy dependencies. Auth: bearer token (preferred) or username/password (session key). Supports SPL search strings per log type with optional `{watchlist_clause}` injection.

### SumoLogic

Uses the v2 Search Job API (available on all account tiers; v1 requires Enterprise). Auth: accessId + accessKey (HTTP Basic Auth). Flow:

1. `POST /v2/search/jobs` → get job ID
2. Poll `GET /v2/search/jobs/{id}` → wait for DONE GATHERING RESULTS
3. `GET /v2/search/jobs/{id}/messages` → page results
4. `DELETE /v2/search/jobs/{id}` → clean up

Includes Windows Security Event normalizer (maps 20 event IDs to canonical actions) and Linux Sysmon XML normalizer.

## Bulk Ingestion

For larger datasets — course labs, backfills, evaluation runs — `nabla ingest` loads JSONL log files in chunks with a **data-span clock**: ingested history counts as behavioral history, so a week of backfilled data legitimately builds a week of baselines.

```bash
# Ingest a JSONL file with the span clock (recommended for bulk data)
nabla ingest /path/to/dataset.jsonl --siem-data

# Freeze baselines during ingestion (attack replays, evaluation data)
nabla ingest /path/to/dataset.jsonl --siem-data --frozen-baseline

# Tune chunk size; verify against a scenario answer key
nabla ingest /path/to/dataset.jsonl --siem-data --chunk-size 15000 --verify scenario.json
```

The course materials for this project ship their own sample datasets; this repository carries no fixture data. Bulk ingestion skips the graph layers (provenance, temporal, GCN-LOF) unless enabled with `--graph` / `--gcn-lof` — they are off by default on this path (`cli.py`).

## File Upload

Upload log files for ad-hoc analysis without a SIEM:

```bash
# CSV with auto-detected columns
nabla run --source file --file logs.csv --log-type auth --format csv

# JSON with column mapping
nabla run --source file --file events.json --log-type endpoint --format json \
  --map user=UserName host=HostName process=ProcessName

# Sysmon XML
nabla run --source file --file sysmon.xml --log-type endpoint --format xml
```

Supported formats: CSV, JSON, JSONL, XML/Sysmon, syslog text. Column names are auto-detected with optional `--map` overrides. File-sourced logs are processed in-memory only — they do not update persistent ingestion state, keeping ad-hoc analysis separate from scheduled SIEM ingestion.

## Incidents

Each finding from a pipeline run becomes an incident with a lifecycle: `new` → `investigating` → `resolved` / `false_positive`. Incidents persist to `/data/incidents.json` and survive across pipeline runs. Deduplication prevents the same (entity, finding_type) from creating duplicate active incidents on repeated runs.

Analyst dispositions do double duty: they close the incident **and** label the underlying detections for threshold calibration (see Self-Tuning Thresholds above).

## Risk Scoring

Every entity accumulates a risk score from its anomalies (`risk.py`):

- **Time decay** — anomaly contributions decay with a configurable half-life (`risk_score_decay_half_life_hours`), so risk reflects recent behavior
- **Category partitioning** — insider-threat, account-compromise, data-exfiltration, and lateral-movement categories are scored separately, then combined (`risk.py`)
- **Investigation list** — entities at or above the cutoff (`risk_score_investigation_cutoff`) are the triage queue; `nabla risk` shows them ranked
- **Machine accounts are excluded** from behavioral baselines and risk scoring (`machine_accounts` / `human_accounts` classification) — service principals have no habits to deviate from; signature detections still score at full weight
- **Peer groups** — entities are clustered by behavioral similarity (`peer_groups.py`) and re-clustered periodically; peer-group deviation feeds entity risk
- **Quarantine** — data for a user under an open analyst hold stays out of that user's baseline until disposition or a time limit

## Time Handling

Nabla separates wall-clock time from **event time**. Baselines, decay, and phase transitions key off the span of actually ingested data (per-source watermarks), not the operator's clock — backfilling a month of history legitimately builds a month of baselines. The full specification, including late-data handling and future-stamp defense, lives in [`docs/CLOCK-SPEC.md`](docs/CLOCK-SPEC.md).

## Quick Start

### Prerequisites

- [Docker](https://docs.docker.com/get-docker/) and Docker Compose
- [Ollama](https://ollama.ai) running locally with models pulled:
  ```bash
  ollama pull gemma4:26b
  ollama pull embeddinggemma
  ```

  **Embedding model.** `embeddinggemma:latest` is the only published tag;
  `latest` is stable here — at pin time (2026-11-19) local and registry
  digests matched (`85462619ee72...`). Re-verify after pulling:

  ```bash
  ollama show embeddinggemma   # digest should start with 85462619ee72
  ```

  **Model pin.** The shipped default LLM is `gemma4:26b` (MoE, 25.2B total /
  3.8B active per token). Ollama tags are mutable — at pin time (2026-11-19)
  the registry manifest for `26b` was
  `001e5dafc3c77684c2307ebc6ab8e336e10c9b18eca52acf547d72fc83c3ca8c`.
  This tag requires **Ollama 0.34.1+** (renderer packaging): the pull is
  per-tensor sharded and the client picks a quantization per platform —
  macOS observed `48eb98ec778c` (nvfp4 renderer build). Verify after pulling:

  ```bash
  ollama show gemma4:26b    # architecture gemma4, parameters 26.2B
  ```

  The client-side ID varies by platform (the renderer selects the tensor
  build), so verify the architecture/parameter lines above; the registry
  manifest digest is the stable cross-platform identity. Hardware: 16 GB+
  VRAM recommended; on 8-12 GB cards Ollama (0.30+) automatically keeps the
  MoE expert weights in system RAM (leave `num_gpu` unset — any explicit value
  disables the expert-aware placement) at reduced generation speed, so 32 GB+
  system RAM is recommended in that case. On Ampere cards (RTX 30xx) expect
  the GGUF Q4_K_M path rather than nvfp4 (Blackwell-only format).

### Setup

```bash
# Clone
git clone https://github.com/qfunction-ai/nabla-release.git
cd nabla-release

# Configure environment
cp .env.example .env
# Edit .env — set POSTGRES_PASSWORD and NABLA_LETTA_API_KEY (generate with):
python3 -c "import secrets; print(secrets.token_urlsafe(24))"
openssl rand -base64 32   # NABLA_LETTA_API_KEY (LettaLocal server password)

# Start services
docker compose up -d

# Wait for Letta to be healthy
docker compose logs -f letta  # until "Uvicorn running"
```

### Bootstrap

```bash
# Create the two agents and shared blocks
docker compose exec nabla nabla bootstrap

# Verify
docker compose exec nabla nabla status
```

### First Run: Sign In

Open the UI (port 3000) and register the first user account. Set `NABLA_SETUP_TOKEN` in `.env` before first start; the registration form asks for it. All further API access uses the session you get at login.

### Run a Pipeline

```bash
# Single run with all log types
docker compose exec nabla nabla run

# Specific log type and count
docker compose exec nabla nabla run --log-type auth --log-count 100

# Upload a log file
docker compose exec nabla nabla run --source file --file logs.csv --log-type auth --format csv

# Bulk-ingest a JSONL dataset (see Bulk Ingestion above)
docker compose exec nabla nabla ingest /path/to/dataset.jsonl --siem-data
```

Scheduling is managed from the UI's Schedule tab. (The container-start scheduling flags only apply when the web server is off — see Configuration.)

### Chat with the Supervisor

```bash
docker compose exec nabla nabla chat
```

### Teardown

```bash
docker compose exec nabla nabla teardown
```

## CLI Reference

<!-- BEGIN GENERATED: cli -->
| Command | Description |
|---|---|
| `nabla bootstrap` | Create all Nabla agents and shared blocks |
| `nabla calibrate` | Run threshold calibration from current analyst dispositions |
| `nabla calibration-status` | Show threshold calibration state |
| `nabla chat` | Interactive chat with the Supervisor agent |
| `nabla check-ollama` | Check Ollama connectivity and recommend configuration |
| `nabla eval` | Run evaluation scenarios against Nabla agents |
| `nabla export` | Export all learned state to a single JSON file |
| `nabla history` | Show pipeline run history |
| `nabla import` | Import learned state from an export JSON file |
| `nabla incidents` | Manage threat incidents from pipeline runs |
| `nabla incidents list` | List threat incidents from pipeline runs |
| `nabla incidents show` | Show full details of a specific incident |
| `nabla incidents stats` | Show incident counts by status and severity |
| `nabla incidents update` | Update an incident's status or add operator notes |
| `nabla ingest` | Ingest a course dataset (baseline or attack phase) from JSONL files |
| `nabla phase` | Inspect or override the baseline/detection phase |
| `nabla reset` | Reset Nabla state for course cohorts / fresh baselines |
| `nabla risk` | Show top-risk entities by aggregate risk score |
| `nabla run` | Execute the full UEBA pipeline (ingest → detect → correlate → supervisor) |
| `nabla schedule` | Start or stop scheduled pipeline runs |
| `nabla status` | Check agent health and system state |
| `nabla teardown` | Delete all Nabla agents and shared blocks |
| `nabla watchlist` | Manage watchlists for targeted SIEM ingestion |
| `nabla watchlist add` | Add an entity to a watchlist group |
| `nabla watchlist list` | List all watchlist groups and their entities |
| `nabla watchlist remove` | Remove an entity from a watchlist group |
| `nabla web` | Start the Nabla web server (API + UI) |
<!-- END GENERATED: cli -->

### Run options

```
nabla run --log-type [auth|network|dns|endpoint|all] --log-count N
nabla run --source file --file PATH --format [csv|json|jsonl|xml|text] --log-type TYPE --map canonical=raw_col
nabla run --watchlist-group GROUP           # restrict ingestion to a watchlist
nabla ingest PATH --siem-data [--frozen-baseline] [--chunk-size N] [--verify scenario.json]
nabla schedule --interval MINUTES --log-type TYPE --log-count N --stop
```

### Watchlist commands

```
nabla watchlist list                    # Show all watchlist groups
nabla watchlist add GROUP ENTITY        # Add entity to a group
nabla watchlist remove GROUP ENTITY     # Remove entity from a group
```

### Incident commands

```
nabla incidents list [--severity sev] [--limit N]   # List incidents (filtered)
nabla incidents show ID                             # Show incident details
nabla incidents update ID [--status STATUS] [--notes NOTES]  # Update incident
nabla incidents stats                               # Show incident statistics
```

## Configuration

All settings use the `NABLA_` env prefix and live in `.env` (see `.env.example`).

<!-- BEGIN GENERATED: config -->
### Letta connection & agents

| Variable | Default | Description |
|---|---|---|
| `NABLA_LETTA_BASE_URL` | `http://localhost:8284` | Letta server URL |
| `NABLA_LETTA_API_KEY` | _(empty)_ | LettaLocal API key — must equal the Letta server password |
| `NABLA_LETTA_COMPACTION_MODEL` | _(empty)_ | Override the agents' compaction model (empty = Letta default) |
| `NABLA_SUPERVISOR_CONTEXT_WINDOW` | `65536` | Context window for the supervisor agent |
| `NABLA_REVIEW_CONTEXT_WINDOW` | `65536` | Context window for the nabla-reviewer agent |

### LLM / Ollama

| Variable | Default | Description |
|---|---|---|
| `NABLA_LLM_MODEL` | `ollama/gemma4:26b` | LLM model handle |
| `NABLA_EMBEDDING_MODEL` | `embeddinggemma:latest` | Embedding model (no `ollama/` prefix) |
| `NABLA_EMBEDDING_ENDPOINT` | `http://host.docker.internal:11434/v1` | Embedding endpoint (from the Letta container) |
| `NABLA_OLLAMA_KEEP_ALIVE` | `24h` | Ollama model keep-alive |
| `NABLA_OLLAMA_FLASH_ATTENTION` | `true` | Ollama flash attention |
| `NABLA_OLLAMA_MAX_LOADED_MODELS` | `2` | Ollama max loaded models |

### Security & auth

| Variable | Default | Description |
|---|---|---|
| `NABLA_SETUP_TOKEN` | _(empty)_ | Token required to register the first user |
| `NABLA_DEV_MODE` | `false` | Development-mode relaxations |
| `NABLA_JWT_EXPIRE_MINUTES` | `10080` | Session cookie lifetime (minutes) |

### Web server

| Variable | Default | Description |
|---|---|---|
| `NABLA_WEB_HOST` | `0.0.0.0` | Web server bind host |
| `NABLA_WEB_PORT` | `8000` | Web server bind port |
| `NABLA_FORWARDED_ALLOW_IPS` | `172.28.0.2` | Trusted proxy IPs for X-Forwarded-For (the frontend container's fixed address) |

### Data & storage

| Variable | Default | Description |
|---|---|---|
| `NABLA_DATA_DIR` | `/data` | Persistent state directory |
| `NABLA_WATCHLIST_PATH` | _(empty)_ | Override path for the watchlist store |
| `NABLA_ENV_CONTEXT_PATH` | _(empty)_ | Override path for the environment-context document |
| `NABLA_INGESTION_STATE_PATH` | _(empty)_ | Override path for incremental ingestion state |
| `NABLA_ATTACK_BUNDLE_LOCAL_PATH` | _(empty)_ | Local MITRE ATT&CK STIX bundle (skips download) |
| `NABLA_MAX_FILE_ENTRIES` | `100000` | Maximum entries when parsing uploaded files |
| `NABLA_PASSAGE_LIMIT` | `50` | Letta passage-list page size |
| `NABLA_AGENT_LIST_LIMIT` | `100` | Letta agent-list page size |

### Detection & baselines

| Variable | Default | Description |
|---|---|---|
| `NABLA_ENTITY_WARMUP_OBSERVATIONS` | `3` | Minimum pipeline runs before entity-specific baselines engage |
| `NABLA_NEW_ACCOUNT_GRACE_DAYS` | `30` | Days new accounts are exempt from z-score and activity-spike detection |
| `NABLA_TIMEZONE` | `UTC` | IANA timezone for site-local off-hours interpretation (default UTC) |
| `NABLA_OPERATOR` | _(empty)_ | Operator name recorded in run history |
| `NABLA_SANCTIONED_SERVICES` | _(empty)_ | Domains excluded from exfiltration destination detection |
| `NABLA_MACHINE_ACCOUNTS` | _(empty)_ | Explicit machine-account names (excluded from behavioral baselines and risk) |
| `NABLA_HUMAN_ACCOUNTS` | _(empty)_ | Explicit human-account names (overrides classification) |

### Risk & peer groups

| Variable | Default | Description |
|---|---|---|
| `NABLA_RISK_SCORE_DECAY_HALF_LIFE_HOURS` | `24.0` | Half-life for risk-score time decay |
| `NABLA_RISK_SCORE_MAX_ANOMALIES` | `20` | Maximum anomalies contributing to one entity's risk score |
| `NABLA_RISK_SCORE_INVESTIGATION_CUTOFF` | `50.0` | Risk score at/above which an entity lands on the investigation list |
| `NABLA_PEER_GROUP_RECOMPUTE_INTERVAL` | `10` | Pipeline runs between peer-group re-clustering |

### Exfiltration

| Variable | Default | Description |
|---|---|---|
| `NABLA_EXFIL_VOLUME_SIGMA` | `3.0` | Sigma threshold for volume-based exfiltration detection |
| `NABLA_EXFIL_DNS_ENTROPY_THRESHOLD` | `3.5` | Entropy threshold for DNS-tunneling detection |
| `NABLA_EXFIL_STAGING_WINDOW_MINUTES` | `30` | Staging-detection correlation window (minutes) |

### Download integrity

| Variable | Default | Description |
|---|---|---|
| `NABLA_LOLBAS_SHA256` | _(empty)_ | Pinned SHA-256 for the LOLBAS download (empty = warn only) |
| `NABLA_GTFOBINS_SHA256` | _(empty)_ | Pinned SHA-256 for the GTFOBins download (empty = warn only) |

### Ingestion source

| Variable | Default | Description |
|---|---|---|
| `NABLA_INGESTION_SOURCE` | `auto` | SIEM source for scheduled runs (auto | splunk | sumologic | synthetic) |

### Splunk connector

| Variable | Default | Description |
|---|---|---|
| `NABLA_SPLUNK_HOST` | _(empty)_ | Splunk URL (e.g. `https://splunk.example.com:8089`) |
| `NABLA_SPLUNK_TOKEN` | _(empty)_ | Bearer token (preferred auth) |
| `NABLA_SPLUNK_USERNAME` | _(empty)_ | Username for session-key auth fallback |
| `NABLA_SPLUNK_PASSWORD` | _(empty)_ | Password for username auth |
| `NABLA_SPLUNK_CREDENTIALS_PATH` | _(empty)_ | File holding Splunk credentials (TOCTOU-safe read) |
| `NABLA_SPLUNK_VERIFY_SSL` | `true` | TLS verification |
| `NABLA_SPLUNK_VALIDATE_URL` | `true` | SSRF validation on the host URL |
| `NABLA_SPLUNK_AUTH_QUERY` | _(empty)_ | SPL query override for authentication logs |
| `NABLA_SPLUNK_NETWORK_QUERY` | _(empty)_ | SPL query override for network logs |
| `NABLA_SPLUNK_DNS_QUERY` | _(empty)_ | SPL query override for DNS logs |
| `NABLA_SPLUNK_ENDPOINT_QUERY` | _(empty)_ | SPL query override for endpoint logs |
| `NABLA_SPLUNK_QUERIES_PATH` | _(empty)_ | File holding per-log-type SPL queries |
| `NABLA_SPLUNK_MAX_RESULTS` | `10000` | Max results per search |

### SumoLogic connector

| Variable | Default | Description |
|---|---|---|
| `NABLA_SUMOLOGIC_HOST` | _(empty)_ | SumoLogic API URL (e.g. `https://api.sumologic.com/api`) |
| `NABLA_SUMOLOGIC_ACCESS_ID` | _(empty)_ | Access ID for Basic Auth |
| `NABLA_SUMOLOGIC_ACCESS_KEY` | _(empty)_ | Access Key for Basic Auth |
| `NABLA_SUMOLOGIC_CREDENTIALS_PATH` | _(empty)_ | File holding SumoLogic credentials (TOCTOU-safe read) |
| `NABLA_SUMOLOGIC_VERIFY_SSL` | `true` | TLS verification |
| `NABLA_SUMOLOGIC_VALIDATE_URL` | `true` | SSRF validation on the host URL |
| `NABLA_SUMOLOGIC_AUTH_QUERY` | _(empty)_ | Search query override for authentication logs |
| `NABLA_SUMOLOGIC_NETWORK_QUERY` | _(empty)_ | Search query override for network logs |
| `NABLA_SUMOLOGIC_DNS_QUERY` | _(empty)_ | Search query override for DNS logs |
| `NABLA_SUMOLOGIC_ENDPOINT_QUERY` | _(empty)_ | Search query override for endpoint logs |
| `NABLA_SUMOLOGIC_QUERIES_PATH` | _(empty)_ | File holding per-log-type search queries |
| `NABLA_SUMOLOGIC_MAX_RESULTS` | `10000` | Max results per search |
| `NABLA_SUMOLOGIC_POLL_INTERVAL` | `5.0` | Seconds between search-job status polls |
| `NABLA_SUMOLOGIC_POLL_TIMEOUT` | `300.0` | Max seconds to wait for job completion |

### Container-start flags (raw environment, not Settings)

These are read by the container start command, not by the Python settings object. The schedule flags only take effect when the web server is off; with the web server on (the compose default), scheduling is managed from the UI.

| Variable | Purpose |
|---|---|
| `NABLA_WEB_ENABLED` | Start the web server on container start (compose defaults to `1`) |
| `NABLA_SCHEDULE_ENABLED` | Container-start scheduling — used only when `NABLA_WEB_ENABLED` is not `1`; with the web server on, schedule from the UI |
| `NABLA_SCHEDULE_INTERVAL_MINUTES` | Minutes between container-start scheduled runs |
| `NABLA_SCHEDULE_LOG_TYPES` | Log types for container-start scheduled runs |
| `NABLA_SCHEDULE_LOG_COUNT` | Log count for container-start scheduled runs |

Omitted by design: `NABLA_TOOL_LETTA_URL` and `NABLA_BASELINE_DAYS` have no consumer in the current code.
<!-- END GENERATED: config -->

### vLLM upgrade path

For production-scale deployments, Nabla can run its LLM through vLLM instead of
Ollama — a config change only, on existing settings: set `NABLA_LLM_MODEL` to a
`vllm/...` provider-prefixed handle and point `NABLA_EMBEDDING_ENDPOINT` at the
vLLM OpenAI-compatible endpoint. Bootstrap strips the `ollama/` prefix only
when present, so no Ollama-specific assumptions break. This path is exercised
by configuration only — it is not part of the course-tested surface.

## Web UI

React 19 + TypeScript + Vite frontend served by nginx. Dark navy theme (`#0a0e17`), IBM Plex Mono for display type, Source Sans 3 for body text. Color as signal: red (critical), amber (high), green (resolved).

### Pages

| Page | Description |
|---|---|
| **Dashboard** | System health, entity counts, incident summary, recent pipeline runs |
| **Entities** | Entity list + detail: per-type EWMA baseline rows, typical IPs/hours, attribution, risk score, peer group |
| **Pipeline** | Trigger runs, real-time SSE streaming, run history with per-run detail |
| **Incidents** | Incident list + detail with the structured supervisor report, status updates, notes, dispositions |
| **Chat** | SSE streaming conversation with the supervisor agent (per-user transcript) |
| **Config** | Six tabs: Schedule, Connectors, Environment, RL State, System, Export/Import |
| **Help** | In-app usage reference |
| **Methods** | The detection-method reference, generated from the backend's own tables |
| **Login** | First-user registration and sign-in |

### Authentication

User accounts with httpOnly JWT session cookies (`api/auth.py`: register, login, logout, me; passwords hashed with bcrypt in `users.py`). `NABLA_SETUP_TOKEN` is required to register the **first** user; the registration form asks for it. The token is compared timing-safe (`auth.py`, `hmac.compare_digest`).

## Docker Services

| Service | Image | Port | Purpose |
|---|---|---|---|
| `letta` | `ghcr.io/qfunction-ai/letta-local:0.16.38` | `127.0.0.1:8284` | Agent runtime (QFunction fork — secure mode with required server password, Ollama reasoning-model detection, local-model hardening) |
| `postgres` | `pgvector/pgvector:pg16` | `127.0.0.1:5433` | Agent memory + metadata |
| `nabla` | Built from `Dockerfile` | `127.0.0.1:8002` | CLI + API server |
| `frontend` | Built from `frontend/Dockerfile` | `127.0.0.1:3000` | Web UI (nginx reverse proxy) |

All ports bound to localhost only. Named volumes for `postgres_data`, `letta_data`, and `nabla_data`.

## Testing

```bash
# Backend suite (includes API and security tests)
python -m pytest tests/

# Frontend suite
cd frontend && npx vitest run

# Integration tests (requires running Letta + Postgres)
NABLA_INTEGRATION=1 python -m pytest tests/ -k "integration"

# Security tests
python -m pytest tests/test_security_hardening.py tests/test_ssrf.py -v
```

Coverage spans attack mapping, baselines, blocks, config, connectors, correlation, detection (all 29 methods + entity-specific), endpoint detection, explainability, export/import, GCN-LOF, graph context, history, incidents, ingestion, ingestion state, logging, lolbin database, parsers (5 formats), persistence, pipeline, provenance, RL (calibration, bandit), scheduler, security (XXE, SSRF, path traversal, watchlist, log redaction, file permissions, CLI locks, DNS rebinding, redirect validation, checksum pinning), splunk connector, sumologic connector, system state, temporal, prompt-injection resistance, and tool validation. API tests cover auth, dashboard, entities, incidents, pipeline, config, system, upload, chat, timeline, and security hardening.

## Project Structure

```
nabla/
├── agents/           # Agent creation and lifecycle
├── api/              # FastAPI web server routes
├── connectors/       # SIEM connectors for real log ingestion
├── parsers/          # Log file parsers for ad-hoc upload
├── pipeline/         # Pipeline orchestration and step implementations
├── rl/               # Label-driven calibration + risk-weight bandit
├── evals/            # Supervisor evaluation scenarios
├── tools/            # Legacy tool registry (teardown cleanup)
```

Per-module detail (generated from the package):

<!-- BEGIN GENERATED: modules -->
```
nabla/agents/
│   ├── bootstrap.py       # Bootstrap/teardown orchestration (two agents + shared blocks)
│   ├── env.py             # Agent environment variables + compaction model wiring
│   ├── registry.py        # Agent discovery by name prefix
│   ├── supervisor.py      # Supervisor agent definition (zero tools)
│
nabla/api/
│   ├── auth.py            # Register / login / logout / me (JWT session cookies)
│   ├── chat.py            # SSE streaming chat with the supervisor
│   ├── config.py          # Schedule, connectors, environment, RL state, watchlists, export/import routes
│   ├── dashboard.py       # System health, stats, recent runs
│   ├── entities.py        # Entity profiles, detail, attribution
│   ├── incidents.py       # Incident CRUD, dispositions, labels
│   ├── pipeline.py        # Pipeline trigger + SSE streaming
│   ├── system.py          # Bootstrap, teardown, export, import routes
│   ├── timeline.py        # Chronological event views for investigation
│   ├── upload.py          # Log file upload (chunked, size-limited)
│
nabla/connectors/
│   ├── base.py            # Shared SSRF utilities, canonical schema, credential loading
│   ├── splunk.py          # Splunk SPL connector (auth, network, DNS, endpoint)
│   ├── sumologic.py       # SumoLogic v2 Search Job API connector
│   ├── synthetic.py       # Synthetic log connector (wraps the synthetic generator)
│
nabla/evals/
│   ├── framework.py       # Lightweight evaluation framework for non-deterministic AI systems
│   ├── supervisor_evals.py # Supervisor injection-resistance eval scenarios
│
nabla/parsers/
│   ├── csv_parser.py      # CSV format parser
│   ├── field_map.py       # Auto-detect column names + --map overrides
│   ├── json_parser.py     # JSON/JSONL format parser
│   ├── text_parser.py     # Syslog text format parser
│   ├── xml_parser.py      # XML/Sysmon format parser (defusedxml)
│
nabla/pipeline/
│   ├── clock_ingestion.py # Event-time ingestion rules (CLOCK-SPEC rules 0-5)
│   ├── clock_migration.py # State migration for the clock-spec rollout
│   ├── correlation.py     # Deterministic cross-type correlation + severity
│   ├── detection.py       # 29 anomaly detection methods + supplementary modules
│   ├── env_context.py     # Environment context loading, auto-detection, block formatting
│   ├── helpers.py         # Log-type resolution, message extraction, source resolution
│   ├── ingestion.py       # SIEM fetch / file parse / chunked absorption
│   ├── orchestration.py   # Step sequencing (ingest → detect → correlate → review → persist)
│   ├── rl_update.py       # Retired RL adapter (logs 'disabled', kept as history)
│   ├── run_guard.py       # Cross-process lock preventing concurrent runs
│   ├── status.py          # System status read from the supervisor agent
│   ├── structured_report.py # Per-incident structured JSON supervisor reports
│   ├── supervisor.py      # Supervisor agent review call
│   ├── watermark.py       # Per-source watermark engine (CLOCK-SPEC rule 6)
│
nabla/rl/
│   ├── bandit.py          # Thompson Sampling bandit (risk weighting; neutral priors in production)
│   ├── calibration.py     # Label-driven threshold calibration (precision-targeted)
│
nabla/tools/
│   ├── register.py        # Legacy tool name registry for teardown cleanup
│   ├── sumologic.py       # Legacy SumoLogic tool module (not registered with any agent)
│
├── attack.py          # MITRE ATT&CK mapping (STIX bundle → tool index + block text)
├── auth.py            # API authentication (setup token, timing-safe comparison)
├── baselines.py       # Per-entity behavioral profiles (UserProfile, HostProfile, IPProfile)
├── blocks.py          # Shared memory block management (8 blocks)
├── chat_history.py    # Per-user chat transcript store
├── cli.py             # Typer CLI
├── client.py          # Letta client factory
├── config.py          # Pydantic settings (NABLA_ prefix)
├── correlation.py     # Deterministic threat correlation
├── degradations.py    # Non-fatal degradation reporting from inside a run
├── detection.py       # Detection method implementations (29 numbered methods)
├── exfiltration.py    # Exfiltration module (volume, DNS entropy, staging, destination)
├── explain.py         # Three-layer explainability (evidence, rule and graph counterfactuals)
├── export.py          # State export/import (11 state files, merge mode, path validation)
├── gcn_lof.py         # GCN-LOF hybrid detector (method 12)
├── history.py         # Pipeline run history persistence
├── incidents.py       # Incident lifecycle management
├── ingest.py          # Bulk ingestion as a Python function (--siem-data span clock)
├── ingestion_state.py # Incremental ingestion state tracking
├── log.py             # Structured logging + credential redaction filter
├── lolbin_db.py       # LOLBIN database (LOLBAS + GTFOBins APIs → block text, SHA-256 pinning)
├── peer_groups.py     # Peer group analysis (behavioral clustering)
├── persistence.py     # Atomic JSON file writes (0600 permissions)
├── provenance.py      # Provenance graph + Louvain community detection
├── rate_limit.py      # SlowAPI rate limiter configuration
├── risk.py            # Entity risk scoring (time decay, category partitioning)
├── safe_error.py      # Error message sanitization for API responses
├── scheduler.py       # In-memory scheduler (managed from the UI)
├── server.py          # FastAPI application (CORS, security headers, rate limiting)
├── ssrf.py            # SSRF URL validation (peer IP + redirect + DNS rebinding checks)
├── system_state.py    # Baseline/detection phase tracking + transition logic
├── temporal.py        # Temporal attack chain detection
├── users.py           # User accounts (file store, bcrypt hashes)
├── utils.py           # Shared utilities (is_routable_ip, is_off_hours)
└── watchlist.py       # Watchlist management for targeted SIEM ingestion
```
<!-- END GENERATED: modules -->

```
frontend/
├── src/
│   ├── pages/         # React pages (Dashboard, Entities, Pipeline, Incidents, Chat, Config, Help, Methods, Login)
│   ├── hooks/         # useAuth() hook
│   ├── lib/           # apiFetch(), API_URL, detection-method metadata
│   └── components/    # Layout, Timeline, shared cards
├── nginx.conf         # Reverse proxy (/api/ → nabla:8000, SSE support)
├── Dockerfile         # Multi-stage build (node:20-alpine → nginx:alpine)
└── tsconfig.json      # TypeScript config
```

## Security Notes

- Containers run as non-root: backend `appuser` uid 1000, frontend `nginx` (`Dockerfile`, `frontend/Dockerfile`)
- PostgreSQL and Letta bound to `127.0.0.1` only (`docker-compose.yml`)
- LettaLocal runs in secure mode: required server password, health endpoints exempt (`docker-compose.yml`, `LETTA_SERVER_SECURE=true`)
- No hardcoded credentials — all secrets via `.env`; `.env` excluded from git via `.gitignore`
- Atomic file writes with 0600 permissions prevent corrupted state on crash (`persistence.py`)
- Network isolation: nabla container can reach letta but not postgres directly (`docker-compose.yml`)
- XXE protection: `defusedxml.ElementTree` replaces `xml.etree.ElementTree` (`parsers/xml_parser.py`)
- SSRF protection: peer IP validation, per-hop redirect validation, DNS rebinding double-check (`ssrf.py`, `connectors/base.py`)
- Both SIEM connectors disable automatic redirects and validate every hop (`connectors/splunk.py`, `connectors/sumologic.py`)
- Path traversal protection: file parsing, export/import, and upload paths restricted to allowed directories (`export.py`, `api/upload.py`)
- Upload filename sanitization strips `../`, `\`, absolute paths, special chars (`api/upload.py`)
- Upload size limit: 100MB per file, read in 1MB chunks (`api/upload.py`)
- Cross-process run lock prevents concurrent pipeline runs (`pipeline/run_guard.py`)
- Credential redaction in logs: Bearer tokens, passwords in URLs, API keys (`log.py`)
- STIX bundle integrity: redirect domain pinning, SHA-256 hash verification (`attack.py`)
- LOLBIN download integrity: SHA-256 checksum pinning via env vars (`lolbin_db.py`)
- SIEM credential files read TOCTOU-safe via `os.open()` + `os.fstat()` (`connectors/base.py`)
- Timing-safe comparison (`hmac.compare_digest`) for the setup token (`auth.py`)
- First-user registration serialized by a file lock (`users.py`)
- User passwords hashed with bcrypt (`users.py`)
- Session cookies are httpOnly JWTs (`auth.py`)
- Private/non-routable IP filtering in multi-IP detection (`detection.py`, `utils.py`)
- Rate limiting: per-route limits via slowapi — pipeline 2/min, chat 10/min, upload 5/min, bootstrap 1/min, auth routes carry their own limits, default 30/min (`rate_limit.py`, `server.py`)
- Error message sanitization: internal errors logged server-side, generic messages returned to clients (`safe_error.py`)
- Security headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin` (`server.py`)
- CORS restricted to `GET`, `POST`, `PUT`, `DELETE` methods and `Authorization`, `Content-Type` headers (`server.py`)
- CSP headers via nginx for frontend assets (`frontend/nginx.conf`)
- Pipeline input validation: source, log_type, log_count validated via Pydantic field validators (`api/pipeline.py`)
- Schedule validation: interval 1–1440 minutes, log_count 1–100,000 (`api/config.py`)
- Incident status/severity: `Literal` type constraints on query params and update body (`api/incidents.py`)
- Chat SSE stream: thread-safe queue-based iteration (`api/chat.py`)
- Dashboard health checks: async with `asyncio.gather()` (`api/dashboard.py`)

## Known Letta Workarounds

- `GLOBAL_MAX_CONTEXT_WINDOW_LIMIT=32768` — the fork's clamp applies only to agents created without an explicit context window; Nabla's agents set their own (65,536), so the clamp protects default-created agents without limiting Nabla's ([upstream #3279](https://github.com/letta-ai/letta/issues/3279); see `.env.example`)
- Compaction model override via REST API — `PATCH /v1/agents/{id}` for `compaction_settings.model` ([upstream #3270](https://github.com/letta-ai/letta/issues/3270))
- `embedding_model` must NOT have `ollama/` prefix — Ollama expects bare model name
- `pgvector` extension required — use `pgvector/pgvector:pg16`, not plain `postgres:16`

## License

Apache 2.0 — see [`LICENSE`](LICENSE). Contributions are covered by the contributor agreement in [`CLA.md`](CLA.md).
