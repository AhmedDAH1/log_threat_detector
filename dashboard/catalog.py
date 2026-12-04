# dashboard/catalog.py
# What the dashboard knows ABOUT alerts and requirements, kept apart from the
# server code so the wording can be edited to match the project report.
#
#   ALERT_INFO    — MITRE ATT&CK technique and a plain-English label per alert type
#   FUNCTIONAL    — functional requirements and how the dashboard shows each one
#   NON_FUNCTIONAL — non-functional requirements with measurable targets
#
# Requirement IDs here should match the IDs in the SRS / Overleaf report.

ALERT_INFO = {
    "BRUTE_FORCE": {
        "label": "SSH brute force",
        "mitre": [("T1110", "Brute Force", "Credential Access")],
        "frs": ["FR-02"],
    },
    "PORT_SCAN": {
        "label": "Port scan",
        "mitre": [("T1595", "Active Scanning", "Reconnaissance")],
        "frs": ["FR-03"],
    },
    "SUSPICIOUS_USER_AGENT": {
        "label": "Attack tool in User-Agent",
        "mitre": [("T1595.002", "Vulnerability Scanning", "Reconnaissance")],
        "frs": ["FR-04"],
    },
    "ANOMALY_HIGH_REQUEST_RATE": {
        "label": "Request flood",
        "mitre": [("T1499", "Endpoint Denial of Service", "Impact")],
        "frs": ["FR-05"],
    },
    "RECONNAISSANCE": {
        "label": "Correlated: reconnaissance",
        "mitre": [("T1595", "Active Scanning", "Reconnaissance"),
                  ("T1595.002", "Vulnerability Scanning", "Reconnaissance")],
        "frs": ["FR-06"],
    },
    "TARGETED_ATTACK": {
        "label": "Correlated: targeted attack",
        "mitre": [("T1595.002", "Vulnerability Scanning", "Reconnaissance"),
                  ("T1110", "Brute Force", "Credential Access")],
        "frs": ["FR-06"],
    },
    "COORDINATED_ATTACK": {
        "label": "Correlated: coordinated attack",
        "mitre": [("T1595", "Active Scanning", "Reconnaissance"),
                  ("T1110", "Brute Force", "Credential Access")],
        "frs": ["FR-06"],
    },
    "FULL_COMPROMISE_ATTEMPT": {
        "label": "Correlated: full compromise attempt",
        "mitre": [("T1595", "Active Scanning", "Reconnaissance"),
                  ("T1595.002", "Vulnerability Scanning", "Reconnaissance"),
                  ("T1110", "Brute Force", "Credential Access")],
        "frs": ["FR-06"],
    },
}

# The order attack stages are drawn in on the "attack chain" panel.
TACTICS = ["Reconnaissance", "Credential Access", "Impact"]

SEVERITY_WEIGHT = {"LOW": 1, "MEDIUM": 3, "HIGH": 6, "CRITICAL": 10}


# "shown_by" says what proves the requirement during a demo:
#   alert:<TYPE>[,<TYPE>]  — an alert of that type appeared this session
#   correlated             — any correlated (CRITICAL) alert appeared
#   lines                  — log lines were parsed this session
#   live                   — an alert was raised live (simulator or --watch)
#   dashboard              — the page itself
#   filter                 — the severity filter was used in the browser
#   intel                  — an AbuseIPDB key is configured
#   cli                    — shown from the terminal; "how" is the command
FUNCTIONAL = [
    ("FR-01", "Parse SSH, Apache and UFW/iptables firewall logs", "lines",
     "Run any scenario or upload a log file"),
    ("FR-02", "Detect SSH brute force (5 failures in 60 s, including non-existent usernames)",
     "alert:BRUTE_FORCE", "Scenario: SSH password attack"),
    ("FR-03", "Detect port scans (10 unique ports in 10 s)", "alert:PORT_SCAN",
     "Scenario: Port scan"),
    ("FR-04", "Detect attack tools in web User-Agents (sqlmap, nikto, ...)",
     "alert:SUSPICIOUS_USER_AGENT", "Scenario: Web vulnerability scanner"),
    ("FR-05", "Detect abnormal request rates (100 requests per minute)",
     "alert:ANOMALY_HIGH_REQUEST_RATE", "Scenario: HTTP flood"),
    ("FR-06", "Correlate alerts from one IP across log sources into a CRITICAL alert",
     "correlated", "Scenario: Full attack chain"),
    ("FR-07", "Enrich attacker IPs with AbuseIPDB threat intelligence", "intel",
     "Set ABUSEIPDB_API_KEY before starting"),
    ("FR-08", "Filter alerts by minimum severity", "filter",
     "Click a severity filter above the alert feed"),
    ("FR-09", "Export alerts as a JSON report", "cli",
     "python3 main.py --all --report"),
    ("FR-10", "Monitor a log file in real time", "live",
     "Any scenario (or python3 main.py --watch logs/ssh.log --dashboard)"),
    ("FR-11", "Email HIGH and CRITICAL alerts in watch mode", "cli",
     "Set SMTP_* variables, enable email in config.py, run --watch"),
    ("FR-12", "Store alerts in SQLite with de-duplication and show history", "cli",
     "python3 main.py --history"),
    ("FR-13", "Show alerts on a live web dashboard", "dashboard",
     "This page"),
    ("FR-14", "Forward signed (HMAC-SHA256) alerts to SOAR-Lite", "cli",
     "python3 main.py --all --forward http://localhost:8000"),
    ("FR-15", "Analyse uploaded log files through an HTTP API", "cli",
     "python3 analysis_api.py, then POST /api/analyze"),
]

# metric: which measured value is compared with the target
#   latency_ms   — slowest line-to-alert time this session (lower is better)
#   throughput   — slowest analysis speed in lines per second (higher is better)
#   tests        — unit tests passing
#   no_intel_key — detection keeps working without a threat-intel key
#   escaping     — attacker-controlled text is shown as text, not run as HTML
#   localhost    — dashboard listens on the loopback interface by default
#   none         — not measured by the dashboard; shown by "how"
NON_FUNCTIONAL = [
    ("NFR-01", "Performance", "A new log line raises its alert quickly",
     "≤ 1000 ms", "latency_ms", 1000),
    ("NFR-02", "Performance", "Uploaded logs are analysed at a useful speed",
     "≥ 1000 lines/s", "throughput", 1000),
    ("NFR-03", "Reliability", "Detection keeps working when threat intelligence is unavailable",
     "No key → no errors", "no_intel_key", None),
    ("NFR-04", "Maintainability", "Every unit test passes",
     "100% passing", "tests", None),
    ("NFR-05", "Security", "Text written by attackers (usernames, User-Agents) is never run as code",
     "Escaped in the UI", "escaping", None),
    ("NFR-06", "Security", "Secrets come from environment variables, never from the code",
     ".env / env vars", "none", None),
    ("NFR-07", "Usability", "The whole demo starts with one command",
     "docker compose up", "none", None),
]
