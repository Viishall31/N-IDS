"""
ids_engine.py — IDS Flask Backend
Intrusion Detection System · NMIMS CS Project
Serves the dashboard and exposes REST + SSE endpoints.
"""

import time
import threading
import argparse
from flask import Flask, render_template, jsonify, Response, request
from detection import DetectionEngine
from simulator import AttackSimulator
from logger import IDSLogger

# ─── Flask App ───────────────────────────────────────────────────────────────
app = Flask(__name__)

# ─── Shared state ────────────────────────────────────────────────────────────
engine   = DetectionEngine()
logger   = IDSLogger()
sim      = AttackSimulator(engine, logger)

# ─── Routes ──────────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return render_template("dashboard.html")


@app.route("/api/stats")
def api_stats():
    """Return current live statistics as JSON."""
    return jsonify(engine.get_stats())


@app.route("/api/alerts")
def api_alerts():
    """Return latest alerts."""
    limit = int(request.args.get("limit", 50))
    return jsonify(engine.get_alerts(limit))


@app.route("/api/packets")
def api_packets():
    """Return latest packets."""
    limit = int(request.args.get("limit", 40))
    return jsonify(engine.get_packets(limit))


@app.route("/api/attack/<attack_type>", methods=["POST"])
def api_attack(attack_type):
    """Trigger an attack simulation."""
    valid = {"portscan", "bruteforce", "packetflood", "all"}
    if attack_type not in valid:
        return jsonify({"error": "Unknown attack type"}), 400

    if attack_type == "all":
        sim.run_port_scan()
        threading.Timer(0.2, sim.run_brute_force).start()
        threading.Timer(0.4, sim.run_packet_flood).start()
        logger.log(f"[attack.py] ALL ATTACKS initiated", "warn")
    elif attack_type == "portscan":
        threading.Thread(target=sim.run_port_scan, daemon=True).start()
    elif attack_type == "bruteforce":
        threading.Thread(target=sim.run_brute_force, daemon=True).start()
    elif attack_type == "packetflood":
        threading.Thread(target=sim.run_packet_flood, daemon=True).start()

    return jsonify({"status": "started", "type": attack_type})


@app.route("/api/control/<action>", methods=["POST"])
def api_control(action):
    """Start / stop / clear the IDS engine."""
    if action == "start":
        engine.start()
        sim.start_background()
        logger.log("[IDS] Engine started — simulation mode active", "success")
        logger.log("[IDS] Monitoring: FLOOD / PORT_SCAN / ICMP_FLOOD / BRUTE_FORCE", "info")
    elif action == "stop":
        engine.stop()
        sim.stop_background()
        logger.log("[IDS] System stopped.", "warn")
    elif action == "clear":
        engine.clear()
        logger.log("[IDS] Data cleared.", "dim")
    else:
        return jsonify({"error": "Unknown action"}), 400
    return jsonify({"status": action})


@app.route("/api/stream")
def api_stream():
    """
    Server-Sent Events stream — pushes logs, alerts, and stats
    to the browser in real time without polling.
    """
    def generate():
        last_log_idx   = 0
        last_alert_idx = 0
        last_pkt_idx   = 0
        while True:
            try:
                # --- Log lines ---
                logs = logger.get_lines()
                for line in logs[last_log_idx:]:
                    yield f"event: log\ndata: {line}\n\n"
                last_log_idx = len(logs)

                # --- New alerts ---
                alerts = engine.get_alerts(200)
                for a in reversed(alerts[last_alert_idx:]):
                    import json
                    yield f"event: alert\ndata: {json.dumps(a)}\n\n"
                last_alert_idx = len(alerts)

                # --- New packets ---
                pkts = engine.get_packets(200)
                for p in reversed(pkts[last_pkt_idx:]):
                    import json
                    yield f"event: packet\ndata: {json.dumps(p)}\n\n"
                last_pkt_idx = len(pkts)

                # --- Stats heartbeat every second ---
                import json
                yield f"event: stats\ndata: {json.dumps(engine.get_stats())}\n\n"

                time.sleep(0.5)
            except GeneratorExit:
                break

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ─── CLI entry-point ─────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description="IDS Engine")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", default=5050, type=int)
    parser.add_argument("--mode", default="simulation",
                        choices=["simulation"],
                        help="Only simulation mode is supported in this demo.")
    args = parser.parse_args()

    print(f"\n  🛡  IDS — Intrusion Detection System")
    print(f"  {'─'*40}")
    print(f"  Mode   : {args.mode}")
    print(f"  Dashboard → http://localhost:{args.port}")
    print(f"  {'─'*40}\n")

    logger.log("[IDS] Initializing detection engine...", "info")
    logger.log(f"[IDS] Flask dashboard → http://localhost:{args.port}", "success")
    logger.log("[IDS] Scapy packet capture: READY", "info")
    logger.log("[IDS] Rules loaded: FLOOD(20pkt/60s) PORT_SCAN(10ports) ICMP_FLOOD(15/60s)", "dim")
    logger.log("[IDS] System ONLINE — awaiting traffic", "success")

    # Auto-start engine
    engine.start()
    sim.start_background()

    app.run(host=args.host, port=args.port, debug=False, threaded=True)


if __name__ == "__main__":
    main()
