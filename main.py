# main.py
# CLI entry point for log-threat-detector.
# Usage: python3 main.py --help

import argparse
import os
import sys
from colorama import Fore, Style, init
from detection.correlation import correlate_alerts

from parser.ssh_parser import parse_ssh_log
from parser.apache_parser import parse_apache_log
from parser.syslog_parser import parse_syslog

from detection.brute_force import detect_brute_force
from detection.user_agent import detect_suspicious_user_agents
from detection.anomaly import detect_anomalies
from detection.port_scan import detect_port_scan
from detection.watch_mode import watch

from output.alert_output import print_alerts, print_summary
from output.json_report import generate_report

# NEW: Database imports
from output.db import init_db, save_alert, show_history

from config import CONFIG

init(autoreset=True)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-threat-detector",
        description="SIEM-style log parser and threat detector.",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python3 main.py --all\n"
            "  python3 main.py --all --severity HIGH\n"
            "  python3 main.py --ssh logs/ssh.log --brute-force\n"
            "  python3 main.py --apache logs/apache.log --user-agent --anomaly\n"
            "  python3 main.py --syslog logs/syslog.log --port-scan --report out.json\n"
            "  python3 main.py --watch logs/ssh.log\n"
            "  python3 main.py --all --forward http://localhost:8000\n"
            "  python3 main.py --demo\n"
            "  python3 main.py --dashboard\n"
            "  python3 main.py --history\n"
        )
    )

    # Log file inputs
    inputs = parser.add_argument_group("Log file inputs")
    inputs.add_argument("--ssh", metavar="FILE", help="Path to SSH log file")
    inputs.add_argument("--apache", metavar="FILE", help="Path to Apache log file")
    inputs.add_argument("--syslog", metavar="FILE", help="Path to syslog file")

    # Detection modules
    detections = parser.add_argument_group("Detection modules")
    detections.add_argument("--brute-force", action="store_true", help="Detect brute force login attempts")
    detections.add_argument("--user-agent", action="store_true", help="Detect suspicious user agents")
    detections.add_argument("--anomaly", action="store_true", help="Detect high request rate anomalies")
    detections.add_argument("--port-scan", action="store_true", help="Detect port scan attempts")
    detections.add_argument("--all", action="store_true", help="Run all detections on all default log files")

    # Live monitoring
    watch_group = parser.add_argument_group("Live monitoring")
    watch_group.add_argument(
        "--watch",
        metavar="FILE",
        help="Tail a log file in real time and detect threats as they appear"
    )

    watch_group.add_argument(
        "--dashboard",
        action="store_true",
        help="Launch web dashboard at http://localhost:5000\n(on its own: starts empty, ready for log uploads)"
    )

    watch_group.add_argument(
        "--demo",
        action="store_true",
        help="Demo mode: run all detections on sample logs, then keep dashboard running"
    )

    # NEW: History
    parser.add_argument(
        "--history",
        action="store_true",
        help="Show alert history from database"
    )

    # Output options
    outputs = parser.add_argument_group("Output options")
    outputs.add_argument(
        "--severity",
        metavar="LEVEL",
        default="LOW",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        help="Minimum severity to display"
    )

    outputs.add_argument(
        "--report",
        metavar="FILE",
        nargs="?",
        const=CONFIG["output"]["report_path"],
        help=f"Save JSON report (default path: {CONFIG['output']['report_path']})"
    )

    outputs.add_argument(
        "--forward",
        metavar="URL",
        help=(
            "Send alerts to SOAR-Lite at URL (e.g. http://localhost:8000).\n"
            "Needs SOAR_WEBHOOK_SECRET set to SOAR-Lite's WEBHOOK_SECRET.\n"
            "Only alerts at or above --severity are sent."
        )
    )

    return parser


SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def make_forwarder(url):
    """A SoarForwarder for --forward, or exit with a clear message."""
    from output.soar_forwarder import SoarForwarder
    try:
        return SoarForwarder(url, os.environ.get("SOAR_WEBHOOK_SECRET", ""))
    except ValueError as e:
        sys.exit(f"--forward: {e}")


def measure_sample_logs(args, note_batch) -> None:
    """
    Time parsing + detection for each demo log (without printing or threat-intel
    lookups, which depend on the network) and give the dashboard the lines and
    speed, so it can show them and check the throughput requirement.
    """
    import time
    jobs = [
        ("ssh", args.ssh, parse_ssh_log, [detect_brute_force]),
        ("apache", args.apache, parse_apache_log, [detect_suspicious_user_agents, detect_anomalies]),
        ("syslog", args.syslog, parse_syslog, [detect_port_scan]),
    ]
    for source, path, parse, detectors in jobs:
        if not path or not os.path.exists(path):
            continue
        started = time.perf_counter()
        entries = parse(path)
        for detect in detectors:
            detect(entries)
        seconds = time.perf_counter() - started
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = [line.rstrip("\n") for line in f if line.strip()]
        note_batch(source, len(lines), seconds, lines)


def run(args: argparse.Namespace) -> None:

    forwarder = make_forwarder(args.forward) if args.forward else None

    # Initialize database
    init_db()

    # Show history
    if args.history:
        show_history()
        return

    if args.watch:
        if args.dashboard:
            from dashboard.server import start_dashboard
            from detection.watch_mode import enable_dashboard
            start_dashboard()
            enable_dashboard()
        watch(args.watch, forwarder=forwarder, min_severity=args.severity)
        return

    # --dashboard on its own: start empty, ready for log uploads and the simulator
    if args.dashboard and not (args.demo or args.all or args.ssh or args.apache or args.syslog):
        import threading
        from dashboard.server import start_dashboard
        start_dashboard()
        print("\n✅ Empty dashboard running — upload a log file or run a scenario. Press Ctrl+C to stop.")
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            print("\n  Dashboard stopped.")
        return

    all_alerts = []

    # --demo flag: behaves like --all, then keeps dashboard alive
    if args.demo:
        args.all = True
        args.dashboard = True

    # --all flag
    if args.all:
        args.ssh = args.ssh or CONFIG["log_paths"]["ssh"]
        args.apache = args.apache or CONFIG["log_paths"]["apache"]
        args.syslog = args.syslog or CONFIG["log_paths"]["syslog"]
        args.brute_force = True
        args.user_agent = True
        args.anomaly = True
        args.port_scan = True
        args.report = args.report or CONFIG["output"]["report_path"]

    print(Style.BRIGHT + "\n🔍 Log Threat Detector — Starting Analysis\n")

    # SSH detections
    if args.ssh:
        try:
            ssh_entries = parse_ssh_log(args.ssh)
            print(f"── SSH: {args.ssh} ({len(ssh_entries)} entries) ───────────────")
            if args.brute_force:
                alerts = detect_brute_force(ssh_entries)
                print_alerts(alerts, min_severity=args.severity)
                all_alerts.extend(alerts)

        except FileNotFoundError:
            print(Fore.RED + f"  [ERROR] SSH log not found: {args.ssh}")

    # Apache detections
    if args.apache:
        try:
            apache_entries = parse_apache_log(args.apache)
            print(f"── Apache: {args.apache} ({len(apache_entries)} entries) ──────────────")

            if args.user_agent:
                alerts = detect_suspicious_user_agents(apache_entries)
                print_alerts(alerts, min_severity=args.severity)
                all_alerts.extend(alerts)

            if args.anomaly:
                alerts = detect_anomalies(apache_entries)
                print_alerts(alerts, min_severity=args.severity)
                all_alerts.extend(alerts)

        except FileNotFoundError:
            print(Fore.RED + f"  [ERROR] Apache log not found: {args.apache}")

    # Syslog detections
    if args.syslog:
        try:
            syslog_entries = parse_syslog(args.syslog)
            print(f"── Syslog: {args.syslog} ({len(syslog_entries)} entries) ──────────────")

            if args.port_scan:
                alerts = detect_port_scan(syslog_entries)
                print_alerts(alerts, min_severity=args.severity)
                all_alerts.extend(alerts)

        except FileNotFoundError:
            print(Fore.RED + f"  [ERROR] Syslog not found: {args.syslog}")

    if not all_alerts and not any([args.ssh, args.apache, args.syslog]):
        print(Fore.YELLOW + "  No log files specified. Use --help to see usage.")
        sys.exit(0)

    # Correlation engine
    if all_alerts:
        print("── Correlation Engine ────────────────────")
        correlated = correlate_alerts(all_alerts)

        if correlated:
            print_alerts(correlated, min_severity=args.severity)
            all_alerts.extend(correlated)
        else:
            print(Fore.GREEN + "  No correlated attack patterns detected.\n")

    # Save alerts to database
    for alert in all_alerts:
        save_alert(alert)

    print_summary(all_alerts, min_severity=args.severity)

    if args.report:
        generate_report(all_alerts, args.report)

    if forwarder:
        minimum = SEVERITY_ORDER.index(args.severity)
        to_send = [a for a in all_alerts if SEVERITY_ORDER.index(a.severity) >= minimum]
        print(f"── Forwarding {len(to_send)} alert(s) to SOAR-Lite ───────────")
        sent = forwarder.send_all(to_send)
        print(f"  {sent}/{len(to_send)} accepted\n")

    # If --demo, push alerts to the dashboard and keep it alive
    if args.demo:
        from dashboard.server import start_dashboard, push_alert, note_batch
        measure_sample_logs(args, note_batch)
        for alert in all_alerts:
            push_alert(alert, origin="sample")
        print(f"\n✅ Demo data loaded ({len(all_alerts)} alerts). Dashboard running — press Ctrl+C to stop.")
        start_dashboard()
        # Block forever so the container doesn't exit
        import threading
        threading.Event().wait()


if __name__ == "__main__":
    arg_parser = build_parser()
    args = arg_parser.parse_args()
    run(args)