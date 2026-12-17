# Changelog

All notable changes to Log Threat Detector. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.4.2] - 2026-12-17

### Changed
- Requirements tab: the functional requirements list shows only the ones
  proven on screen, by default. The "Shown only" button switches to the full
  list of 15.

### Removed
- The "Suggested demo order" box on the Requirements tab.

## [1.4.1] - 2026-12-04

### Added
- `python3 main.py --dashboard` (or `make dashboard`) on its own starts an
  empty dashboard, ready for log uploads and the attack simulator.

## [1.4.0] - 2026-12-04

### Added
- **Rebuilt dashboard for live demos:** attack simulator with five scenarios that
  run the real parsers and detectors line by line; live log stream with the
  triggering lines highlighted; alert detail panel with evidence, MITRE ATT&CK
  techniques and line-to-alert time; attacker table with risk score and attack
  chain; activity and severity charts; log file upload; detection rules read
  from `config.py`; presentation mode.
- **Requirements tab:** functional requirements turn green as the demo shows
  them; non-functional requirements show measured values (latency, throughput,
  unit tests run from the page, escaping of attacker-written text).
- The dashboard correlates alerts as they arrive, so `--watch` and the
  simulator escalate multi-vector attacks to CRITICAL live.
- `DASHBOARD_CONTROLS=off` hides the buttons that change state on public deployments.
- `make demo`. 17 new tests (dashboard, simulator, correlation).

### Fixed
- The correlation engine checked its rules in list order, so an IP that
  triggered brute force, a port scan and an attack tool was reported as
  `COORDINATED_ATTACK`; `FULL_COMPROMISE_ATTEMPT` could never fire. The most
  specific rule now wins.

### Changed
- The dashboard no longer needs internet: charts are drawn without libraries,
  and the page falls back to polling when the Socket.IO script can't load.

## [1.3.0] - 2026-11-08

### Added
- **Analysis API** (`analysis_api.py`): `POST /api/analyze` takes one or more
  log files as text, detects whether each is an SSH, web server or firewall
  log, runs every detection and the correlation engine across all of them,
  and returns the alerts in the format `--forward` sends to SOAR-Lite.
  SOAR-Lite's "Analyze logs" page uses it. 5 MB per request.

## [1.2.0] - 2026-11-08

### Added
- `--forward URL` sends alerts to [SOAR-Lite](https://github.com/AhmedDAH1/soar-lite)
  as incidents, in batch and `--watch` mode, signed with HMAC-SHA256
  (`SOAR_WEBHOOK_SECRET`). Respects `--severity`; if SOAR-Lite is down,
  detection carries on.
- NetScan's User-Agent is on the suspicious User-Agent list.

### Fixed
- **Brute force against non-existent usernames went undetected.** sshd logs
  those attempts as `Failed password for invalid user <name>`, which the SSH
  parser skipped. That is how most brute-force attacks look, since they guess
  usernames.

### Security
- The dashboard escapes alert text before displaying it. Log lines are written
  by attackers (an SSH username, a User-Agent), so unescaped text could run
  script in the analyst's browser.
- Usernames from failed logins are reduced to printable characters, so they
  can't carry terminal escape codes into the CLI output.
- The dashboard's WebSocket accepts connections from its own page only, not
  from any website (`cors_allowed_origins="*"` was removed).
