"""
simulator.py — Attack Simulator
Generates simulated Port Scan, Brute Force, and Packet Flood traffic
and feeds it into the DetectionEngine.
"""

import time
import random
import threading

# ─── Config ──────────────────────────────────────────────────────────────────
TARGET_IP   = "192.168.1.1"
FAKE_IPS    = [
    "192.168.1.10", "192.168.1.25", "10.0.0.5",
    "172.16.0.100", "192.168.0.254", "45.33.32.156",
    "8.8.8.8",      "1.1.1.1",       "203.0.113.42",
    "10.10.1.50",   "172.20.0.1",
]
COMMON_PORTS = [21,22,23,25,53,80,110,135,139,143,443,445,3306,8080,8443,3389]

SCAN_PORTS = [21,22,23,25,53,80,110,135,139,143,443,445,8080,3389,3306]
OPEN_PORTS = {22, 80, 443, 3306}

PASSWORDS  = [
    "admin","password","123456","letmein","qwerty",
    "monkey","shadow","sunshine","princess","welcome",
]


class AttackSimulator:
    """
    Wraps the DetectionEngine and IDSLogger to produce
    realistic simulated attack traffic.
    """

    def __init__(self, engine, logger):
        self._engine  = engine
        self._logger  = logger
        self._bg_timer = None
        self._running  = False

    # ── Background noise ──────────────────────────────────────────────────────
    def start_background(self):
        self._running = True
        self._schedule_bg()

    def stop_background(self):
        self._running = False
        if self._bg_timer:
            self._bg_timer.cancel()

    def _schedule_bg(self):
        if not self._running:
            return
        delay = 0.5 + random.random() * 0.3
        self._bg_timer = threading.Timer(delay, self._bg_tick)
        self._bg_timer.daemon = True
        self._bg_timer.start()

    def _bg_tick(self):
        """Generate a single background packet."""
        src   = random.choice(FAKE_IPS)
        dst   = random.choice([TARGET_IP, "192.168.1.2", "10.0.0.1"])
        proto = random.choice(["TCP", "UDP", "ICMP"])
        dport = random.choice(COMMON_PORTS)
        sport = random.randint(1024, 65535)
        flags = random.choice(["S","SA","A","F","PA"]) if proto == "TCP" else "-"
        size  = random.randint(64, 1500)
        self._engine.ingest_packet(src, dst, proto, sport, dport, flags, size)

        # Rare background alert
        if random.random() < 0.005:
            self._engine.fire_alert("SUSPICIOUS_IP", src,
                                    "Suspicious activity pattern detected")
        self._schedule_bg()

    # ── Port Scan ─────────────────────────────────────────────────────────────
    def run_port_scan(self):
        """Simulate scanning 15 ports from a single attacker IP."""
        src = "192.168.1.10"
        self._logger.log(f"[attack.py] Starting Port Scan from {src}...", "warn")

        for port in SCAN_PORTS:
            if not self._running and not self._engine.is_running:
                break
            sport = random.randint(1024, 65535)
            self._engine.ingest_packet(src, TARGET_IP, "TCP", sport, port, "S", 60)
            status = "[OPEN]" if port in OPEN_PORTS else "[CLOSED]"
            self._logger.log(f"[attack.py] [SCAN] Port {port} → {status}", "info" if port in OPEN_PORTS else "dim")
            time.sleep(0.2)

        self._logger.log(f"[attack.py] Port scan complete: {len(SCAN_PORTS)} ports probed", "dim")

    # ── Brute Force ───────────────────────────────────────────────────────────
    def run_brute_force(self):
        """Simulate 50 SSH login attempts from a single attacker IP."""
        src = "45.33.32.156"
        self._logger.log(f"[attack.py] Starting Brute Force from {src}...", "warn")
        self._logger.log(f"[attack.py] Target: SSH port 22 / admin account", "dim")

        for attempt in range(50):
            if not self._running and not self._engine.is_running:
                break
            passwd = PASSWORDS[attempt] if attempt < len(PASSWORDS) else f"password{attempt}"
            sport  = random.randint(1024, 65535)
            self._engine.ingest_packet(src, TARGET_IP, "TCP", sport, 22, "PA",
                                       120 + random.randint(0, 50))
            if attempt % 5 == 0:
                self._logger.log(
                    f"[attack.py] Attempt {attempt+1}/50: admin / {passwd}", "dim"
                )

            # After 20 failed attempts → brute force alert
            if attempt == 20:
                self._engine.fire_alert(
                    "BRUTE_FORCE", src,
                    "SSH brute force: 20+ failed auth attempts on port 22"
                )
                self._logger.log(f"[ALERT] [BRUTE_FORCE] {src} → SSH brute force detected", "error")

            time.sleep(0.1)

        self._logger.log(f"[attack.py] Brute force complete: 50 attempts", "dim")

    # ── Packet Flood ──────────────────────────────────────────────────────────
    def run_packet_flood(self):
        """Simulate a DDoS-style packet flood from a single attacker IP."""
        src = "203.0.113.42"
        self._logger.log(f"[attack.py] Starting Packet Flood (DDoS) from {src}...", "warn")

        sent = 0
        target_ports = [80, 443, 8080]

        while sent < 120:
            if not self._running and not self._engine.is_running:
                break
            burst = random.randint(2, 5)
            for _ in range(burst):
                if sent >= 120:
                    break
                proto = random.choice(["TCP", "TCP", "UDP", "ICMP"])
                dport = random.choice(target_ports)
                sport = random.randint(1024, 65535)
                flags = "S" if proto == "TCP" else "-"
                size  = random.randint(64, 1500)
                self._engine.ingest_packet(src, TARGET_IP, proto, sport, dport, flags, size)
                sent += 1

            if sent % 20 == 0 and sent > 0:
                self._logger.log(f"[attack.py] Packet Sent: {sent} / 120", "dim")
            time.sleep(0.08)

        self._logger.log(f"[attack.py] Flood attack complete: {sent} packets sent", "dim")
