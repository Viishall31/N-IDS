# 🛡 IDS — Intrusion Detection System
**NMIMS University Indore · B.Tech CS · Sem IV · D097**

A Python-based Intrusion Detection System that simulates and detects three common network attacks:
- **Port Scan** — reconnaissance attack probing multiple ports
- **Brute Force** — SSH login credential stuffing (50 attempts)
- **Packet Flood** — DDoS-style burst traffic simulation

---

## 📁 Project Structure

```
ids_project/
├── ids_engine.py        ← Main entry point (Flask server + CLI)
├── detection.py         ← Detection rules engine (thread-safe state)
├── simulator.py         ← Attack simulators (Port Scan / Brute / Flood)
├── logger.py            ← In-memory logger → SSE stream
├── requirements.txt     ← Python dependencies
└── templates/
    └── dashboard.html   ← Full cyber UI dashboard
```

---

## ⚙️ Setup & Run

### 1. Install dependencies
```bash
pip install flask
# OR
pip install -r requirements.txt
```

### 2. Start the IDS
```bash
python ids_engine.py
```

### 3. Open the Dashboard
Visit: **http://localhost:5050**

---

## 🎯 How It Works

### Detection Rules (`detection.py`)
| Rule         | Trigger                              | Severity |
|--------------|--------------------------------------|----------|
| FLOOD        | ≥ 20 packets from same IP in 60s    | CRITICAL |
| PORT_SCAN    | ≥ 10 unique ports from same IP      | HIGH     |
| BRUTE_FORCE  | ≥ 20 SSH login attempts             | HIGH     |
| ICMP_FLOOD   | ≥ 15 ICMP pings from same IP       | MEDIUM   |
| SUSPICIOUS_IP| Random low-level anomaly           | LOW      |

### Architecture
```
Browser (dashboard.html)
     ↕  SSE stream (real-time push)
     ↕  REST API (attack triggers)
Flask (ids_engine.py)
     ↓
DetectionEngine (detection.py)   ← rules, state, ring buffers
     ↓
AttackSimulator (simulator.py)   ← generates attack traffic
     ↓
IDSLogger (logger.py)            ← terminal log stream
```

### API Endpoints
| Method | Path                     | Description                        |
|--------|--------------------------|------------------------------------|
| GET    | `/`                      | Dashboard UI                       |
| GET    | `/api/stats`             | Live statistics JSON               |
| GET    | `/api/alerts?limit=50`   | Recent alerts JSON                 |
| GET    | `/api/packets?limit=40`  | Recent packets JSON                |
| POST   | `/api/attack/portscan`   | Trigger port scan simulation       |
| POST   | `/api/attack/bruteforce` | Trigger brute force simulation     |
| POST   | `/api/attack/packetflood`| Trigger packet flood simulation    |
| POST   | `/api/attack/all`        | Trigger all three attacks          |
| POST   | `/api/control/start`     | Start IDS engine                   |
| POST   | `/api/control/stop`      | Stop IDS engine                    |
| POST   | `/api/control/clear`     | Clear all data                     |
| GET    | `/api/stream`            | SSE event stream (logs/alerts/pkts)|

---

## 🔧 Customizing Thresholds

Edit `detection.py`:
```python
PKT_THRESHOLD       = 20   # packets before FLOOD alert
PORT_SCAN_THRESHOLD = 10   # unique ports before PORT_SCAN alert
ICMP_THRESHOLD      = 15   # ICMP packets before ICMP_FLOOD alert
BRUTE_FORCE_THRESHOLD = 20 # SSH attempts before BRUTE_FORCE alert
TIME_WINDOW         = 60   # seconds for time window
```

---

## 📝 Notes
- This is a **simulation-only** IDS — no real packet capture is used.
- For real packet capture, integrate **Scapy** and replace `simulator.py`'s
  `ingest_packet()` calls with live captured packets.
- The SSE stream pushes updates every 500ms without browser polling.
