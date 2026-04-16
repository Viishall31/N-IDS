"""
detection.py — IDS Detection Engine
Tracks packets, applies rules, fires alerts.
"""

import time
import threading
from collections import defaultdict
from datetime import datetime

# ─── Thresholds ──────────────────────────────────────────────────────────────
PKT_THRESHOLD      = 20   # packets/60 s → FLOOD
PORT_SCAN_THRESHOLD = 10  # unique ports → PORT_SCAN
ICMP_THRESHOLD     = 15   # ICMP packets → ICMP_FLOOD
BRUTE_FORCE_THRESHOLD = 20 # failed SSH attempts → BRUTE_FORCE
TIME_WINDOW        = 60   # seconds

# ─── Severity map ────────────────────────────────────────────────────────────
SEVERITY = {
    "PORT_SCAN":   "HIGH",
    "FLOOD":       "CRITICAL",
    "ICMP_FLOOD":  "MEDIUM",
    "SYN_FLOOD":   "CRITICAL",
    "BRUTE_FORCE": "HIGH",
    "SUSPICIOUS_IP": "LOW",
}


class IPRecord:
    """Per-source-IP state tracked by the engine."""
    def __init__(self):
        self.pkts      = 0
        self.ports     = set()
        self.icmp      = 0
        self.ssh_fails = 0
        self.first_seen = time.time()
        # Track which alerts already fired so we don't duplicate
        self.fired = set()


class DetectionEngine:
    """
    Core IDS engine. Thread-safe storage for packets, alerts, and IP records.
    Exposes run_detection() which is called for every simulated packet.
    """

    def __init__(self):
        self._lock     = threading.Lock()
        self._running  = False

        # Ring buffers
        self._packets  = []   # newest first
        self._alerts   = []   # newest first
        self._ip_map   = defaultdict(IPRecord)

        # Counters
        self.total_packets = 0
        self.total_alerts  = 0
        self.port_scans    = 0
        self.unique_ips    = set()
        self.sev_counts    = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}

        # Traffic history (last 30 seconds)
        self.traffic_history = [0] * 30
        self._pkt_this_sec   = 0
        self._history_timer  = None

    # ── Lifecycle ─────────────────────────────────────────────────────────────
    def start(self):
        with self._lock:
            self._running = True
        self._schedule_history_tick()

    def stop(self):
        with self._lock:
            self._running = False
        if self._history_timer:
            self._history_timer.cancel()

    def clear(self):
        with self._lock:
            self._packets.clear()
            self._alerts.clear()
            self._ip_map.clear()
            self.total_packets = 0
            self.total_alerts  = 0
            self.port_scans    = 0
            self.unique_ips.clear()
            self.sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
            self.traffic_history = [0] * 30
            self._pkt_this_sec   = 0

    @property
    def is_running(self):
        return self._running

    # ── Traffic history tick ──────────────────────────────────────────────────
    def _schedule_history_tick(self):
        if not self._running:
            return
        self._history_timer = threading.Timer(1.0, self._tick_history)
        self._history_timer.daemon = True
        self._history_timer.start()

    def _tick_history(self):
        with self._lock:
            self.traffic_history.pop(0)
            self.traffic_history.append(self._pkt_this_sec)
            self._pkt_this_sec = 0
        self._schedule_history_tick()

    # ── Packet ingestion ──────────────────────────────────────────────────────
    def ingest_packet(self, src, dst, proto, sport, dport, flags, size):
        """
        Record a packet and run detection rules against it.
        Returns a list of new Alert dicts (may be empty).
        """
        now = datetime.now().strftime("%H:%M:%S")
        pkt = {
            "time":  now,
            "src":   src,
            "dst":   dst,
            "proto": proto,
            "sport": sport,
            "dport": dport,
            "flags": flags,
            "size":  size,
        }

        new_alerts = []

        with self._lock:
            if not self._running:
                return []

            # Store packet
            self._packets.insert(0, pkt)
            if len(self._packets) > 500:
                self._packets.pop()

            self.total_packets += 1
            self._pkt_this_sec += 1
            self.unique_ips.add(src)

            # Update IP record
            rec = self._ip_map[src]
            rec.pkts += 1
            if proto in ("TCP", "UDP"):
                rec.ports.add(dport)
            if proto == "ICMP":
                rec.icmp += 1

            # ── Detection rules ───────────────────────────────────────────
            # Rule 1: Packet flood
            if rec.pkts == PKT_THRESHOLD and "FLOOD" not in rec.fired:
                rec.fired.add("FLOOD")
                alert = self._make_alert(
                    "FLOOD", src,
                    f"Excessive traffic: {rec.pkts} packets in {TIME_WINDOW}s"
                )
                new_alerts.append(alert)

            # Rule 2: Port scan
            if len(rec.ports) == PORT_SCAN_THRESHOLD and "PORT_SCAN" not in rec.fired:
                rec.fired.add("PORT_SCAN")
                port_list = ",".join(str(p) for p in list(rec.ports)[:5])
                alert = self._make_alert(
                    "PORT_SCAN", src,
                    f"Port scan: {len(rec.ports)} unique ports probed ({port_list}...)"
                )
                new_alerts.append(alert)
                self.port_scans += 1

            # Rule 3: ICMP flood
            if rec.icmp == ICMP_THRESHOLD and "ICMP_FLOOD" not in rec.fired:
                rec.fired.add("ICMP_FLOOD")
                alert = self._make_alert(
                    "ICMP_FLOOD", src,
                    f"ICMP flood: {rec.icmp} pings in {TIME_WINDOW}s"
                )
                new_alerts.append(alert)

        return new_alerts

    def fire_alert(self, alert_type, src_ip, detail):
        """Directly fire a pre-built alert (used by simulators)."""
        with self._lock:
            alert = self._make_alert(alert_type, src_ip, detail)
        return alert

    def _make_alert(self, alert_type, src_ip, detail):
        """Internal: build and store an alert dict."""
        sev = SEVERITY.get(alert_type, "LOW")
        alert = {
            "time":   datetime.now().strftime("%H:%M:%S"),
            "type":   alert_type,
            "src_ip": src_ip,
            "detail": detail,
            "sev":    sev,
        }
        self._alerts.insert(0, alert)
        if len(self._alerts) > 200:
            self._alerts.pop()
        self.total_alerts += 1
        self.sev_counts[sev] = self.sev_counts.get(sev, 0) + 1
        return alert

    # ── Getters ───────────────────────────────────────────────────────────────
    def get_stats(self):
        with self._lock:
            top_ips = sorted(
                [
                    {"ip": ip, "pkts": rec.pkts, "ports": len(rec.ports)}
                    for ip, rec in self._ip_map.items()
                ],
                key=lambda x: -x["pkts"],
            )[:8]

            return {
                "running":         self._running,
                "total_packets":   self.total_packets,
                "total_alerts":    self.total_alerts,
                "unique_ips":      len(self.unique_ips),
                "port_scans":      self.port_scans,
                "sev_counts":      dict(self.sev_counts),
                "traffic_history": list(self.traffic_history),
                "top_ips":         top_ips,
            }

    def get_alerts(self, limit=50):
        with self._lock:
            return list(self._alerts[:limit])

    def get_packets(self, limit=40):
        with self._lock:
            return list(self._packets[:limit])
