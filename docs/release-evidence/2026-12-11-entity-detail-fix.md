# Release evidence: entity-detail white-screen fix (post-course, 2026-12-11/12)

- **Source:** dev `main`, delta `4610766..ffa16af` (product paths only)
- **Basis:** plan `2026-12-11-entity-detail-recencyset-crash.md` v3 (accepted;
  W1-W3 folded), implementation review APPROVED with I1-I4 (done, `ffa16af`)
- **Scope:** frontend fix (12 files) — no backend/API changes (Option A)

## What ships

- Fix: user entity detail renders the RecencySet wire shape (`typical_ips`
  / `typical_hours` as `{members, last_seen}` objects) — the white-screen
  (`typical_ips.map is not a function`, live-confirmed on this product's
  own baseline state) is fixed for every user entity in every state.
- Per-type EWMA card (user/host/IP field lists from
  `frontend/src/lib/ewmaFields.json`; the backend contract test pins that
  file against each profile class's `_EWMA_FIELDS`).
- Loud `UNEXPECTED DATA SHAPE` guards (IPs, per-EWMA-row) + React error
  boundary with planted-throw canary.
- New fixtures (real payload shapes, synthetic identifiers) + witness tests
  + contract test; two pre-existing test repairs (time-rotted S6 fixtures,
  starlette `_IncludedRouter` routes test).

## Gate table (this sync)

| Gate | Result |
|---|---|
| Frontend suite | 103/103 (17 files) |
| Frontend build (`tsc -b` + vite) | clean |
| Backend suite (Python 3.11.18, fresh env) | 2026 passed / 0 failed / 21 skipped |
| Coverage | 84.21% (floor 75%) |
| Ruff (CI scope F821,F841,F811) | clean |
| Generated types | no drift (contentMediaType artifact from newer pydantic reverted; no API change) |
| Delta byte-identity | all 12 files identical to dev `ffa16af` (cmp) |
| Identity sweep (delta) | clean: no qfunction/smithsec/EC2AMAZ/ec2.internal/172.31/rsmith/Ryans-; zero new `helpdeskone` occurrences (accepted per Ryan 2026-12-11, 11 pre-existing files) |
| Secret scan (delta) | clean |
| Fixture safety walk | 0 findings; both canaries fail as required (`course-assets/check_fixture_safety.py`, dev tree) |

## Verification trail (pre-push, per plan Phase 5)

Steps 2-6 run on the rig BEFORE this commit is pushed: rebuild both
images, served-bundle check (`UNEXPECTED DATA SHAPE` present in served JS),
course-state survival (n=168), live re-verify (user/host/IP + human user),
filmed-clip re-checks (clips 1-3). This file records the commit that those
steps verify; the push happens only after they pass.

## Phase-5 verification results (rig, 2026-12-12) — PASSED

Executed on the Windows recording rig against the rebuilt release stack,
branch `phase5-staging` at `59f4076`:

| Step | Result |
|---|---|
| Rebuild both images | nabla cached (no backend change — expected), frontend rebuilt fresh (`index-CxOu9fAK.js`, 420.8 kB); only the frontend container recreated — state volumes untouched |
| Served-bundle check | fix string present in served JS (`grep -rl 'UNEXPECTED DATA SHAPE' /usr/share/nginx/html/assets/`) |
| State survival | helpdeskone baseline **12.543/168** — contract-exact; `/data` volumes persisted through the rebuild |
| Live per-type re-verify | user: typical_ips=**object** (1 member); host: absent; ip: absent — shapes correct on the rebuilt stack |
| Filmed-clip states (clips 1-3) | 14 runs, 0 incidents, 11 users / 3 hosts / 14 IPs — baseline-only state intact |
| UI click-through (human-verified, Ryan) | users, hosts, and IPs all render entity detail — no blank screen |

Environment note (per implementation review): the final full backend suite
(2026/0/21, coverage 84.21%) ran on a fresh Python 3.11.18 venv on the dev
Mac, pip-installed per CI's path (`pip install -e ".[dev]"`). The three
pre-existing failures that run surfaced were verified real at the pre-work
commit and repaired (`cf71fdb`).

**PUSH: main fast-forwarded to this branch after the gates above passed
(Ryan's decision 3, pre-approved).**
