import os
import logging
import psutil
from flask import Flask, jsonify, render_template, send_file
import datetime
import threading
import time
import platform

# Layer 2 & 4 Integrations
from scapy_engine import FlowTracker, start_sniffing
from ids_engine import IDSEngine
from threat_engine import CentralThreatEngine
import models

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler("app.log", encoding="utf-8")
    ]
)

# Silence Werkzeug HTTP access logs
logging.getLogger('werkzeug').setLevel(logging.ERROR)

app = Flask(__name__, static_url_path='/static', static_folder='static')

# Initialize Database
models.init_db()

# Initialize Layers 2 & 4 & Threat Engine
tracker = FlowTracker()
ids_engine = IDSEngine()
threat_engine = CentralThreatEngine()

# Start background scapy sniffer
sniff_thread = start_sniffing(tracker)

def ml_evaluation_loop():
    """Background loop: runs ML inference + threat evaluation every 2 seconds."""
    while True:
        # ── Block 1: Threat detection (must not crash) ────────────────────
        try:
            active_flows = tracker.get_active_flows()
            ids_engine.evaluate_flows(active_flows)
            ml_alerts = ids_engine.get_alerts()
            threat_engine.evaluate(active_flows, ml_alerts)
        except Exception as e:
            logging.error(f"Threat evaluation error: {e}")

        # ── Block 2: DB logging (isolated so errors here don't stop detection) ─
        try:
            sys_data = get_device_metrics()
            models.insert_row(
                cpu=sys_data['cpu']['usage'],
                ram=sys_data['memory']['percent'],
                disk=sys_data['disk']['percent'],
                gpu_temp=sys_data['temperature'],
                net_sent=sys_data['network']['bytes_sent'],
                net_recv=sys_data['network']['bytes_recv'],
                packets_sent=sys_data['network']['packets_sent'],
                packets_recv=sys_data['network']['packets_recv']
            )
        except Exception as e:
            logging.error(f"DB logging error: {e}")

        time.sleep(2)

# Start evaluation thread
eval_thread = threading.Thread(target=ml_evaluation_loop, daemon=True)
eval_thread.start()

def get_device_metrics():
    # PSUTIL ONLY (Layer 1)
    net_io = psutil.net_io_counters()
    cpu_percent = psutil.cpu_percent(interval=0.1)
    cpu_freq = psutil.cpu_freq().current if psutil.cpu_freq() else 0
    cpu_cores = psutil.cpu_count(logical=False)
    memory = psutil.virtual_memory()
    swap = psutil.swap_memory()
    disk = psutil.disk_usage('/')

    return {
        "timestamp": datetime.datetime.now(),
        "system_info": {
            "os": f"{platform.system()} {platform.release()}",
            "hostname": platform.node(),
            "processor": platform.processor() or "Unknown"
        },
        "cpu": {
            "usage": cpu_percent,
            "frequency": cpu_freq,
            "cores": cpu_cores
        },
        "memory": {
            "total": memory.total,
            "used": memory.used,
            "percent": memory.percent
        },
        "swap": {
            "total": swap.total,
            "used": swap.used,
            "percent": swap.percent
        },
        "disk": {
            "total": disk.total,
            "used": disk.used,
            "free": disk.free,
            "percent": disk.percent
        },
        "network": {
            "bytes_sent": net_io.bytes_sent,
            "bytes_recv": net_io.bytes_recv,
            "packets_sent": net_io.packets_sent,
            "packets_recv": net_io.packets_recv
        },
        "temperature": round(40 + (cpu_percent * 0.4), 1),
        "status": "connected"
    }

# ── Alert Thresholds (adjust as needed) ──
# THRESHOLD_TEMP   = 30.0   # °C
# THRESHOLD_CPU    = 10     # %
# THRESHOLD_MEMORY = 10     # %
# THRESHOLD_DISK   = 10     # %
THRESHOLD_TEMP   = 70.0
THRESHOLD_CPU    = 80
THRESHOLD_MEMORY = 80
THRESHOLD_DISK   = 80

def check_alerts(data):
    alerts = []
    if data["temperature"] > THRESHOLD_TEMP:
        alerts.append(f"High Temperature! ({data['temperature']}°C > {THRESHOLD_TEMP}°C)")
    if data["cpu"]["usage"] > THRESHOLD_CPU:
        alerts.append(f"High CPU Usage! ({data['cpu']['usage']}% > {THRESHOLD_CPU}%)")
    if data["memory"]["percent"] > THRESHOLD_MEMORY:
        alerts.append(f"High Memory Usage! ({data['memory']['percent']}% > {THRESHOLD_MEMORY}%)")
    if data["disk"]["percent"] > THRESHOLD_DISK:
        alerts.append(f"High Disk Usage! ({data['disk']['percent']}% > {THRESHOLD_DISK}%)")
    return alerts

@app.route("/")
def dashboard():
    return render_template("dashboard.html")

@app.route("/api/data")
def api_data():
    try:
        data = get_device_metrics()
        alerts = check_alerts(data)

        result = {
            "timestamp": data["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
            "system_info": data["system_info"],
            "cpu": {
                "usage": data["cpu"]["usage"],
                "frequency": round(data["cpu"]["frequency"], 2),
                "cores": data["cpu"]["cores"]
            },
            "memory": {
                "total": round(data["memory"]["total"] / (1024**3), 2),
                "used": round(data["memory"]["used"] / (1024**3), 2),
                "percent": data["memory"]["percent"]
            },
            "swap": {
                "total": round(data["swap"]["total"] / (1024**3), 2),
                "used": round(data["swap"]["used"] / (1024**3), 2),
                "percent": data["swap"]["percent"]
            },
            "disk": {
                "total": round(data["disk"]["total"] / (1024**3), 2),
                "used": round(data["disk"]["used"] / (1024**3), 2),
                "free": round(data["disk"]["free"] / (1024**3), 2),
                "percent": data["disk"]["percent"]
            },
            "network": data["network"],
            "temperature": data["temperature"],
            "status": data["status"],
            "alerts": alerts
        }
        return jsonify(result)
    except Exception as e:
        logging.error(f"Error serving API: {e}")
        return jsonify({"error": str(e)}), 500

@app.route("/api/alerts")
def api_alerts():
    try:
        # Layer 5 polling Threat Engine for rich hybrid alerts
        alerts = threat_engine.get_alerts()
        for alert in alerts:
            models.log_attack(
                attack_type=alert["type"],
                severity=alert["severity"],
                source_ip=alert["source_ip"],
                destination_ip=alert["destination_ip"],
                packets=alert["packets"],
                bytes=alert["bytes"],
                confidence=alert.get("confidence", 0.0)
            )
        return jsonify({"alerts": alerts})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/threat")
def api_threat():
    try:
        return jsonify(threat_engine.current_threat)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/history")
def api_history():
    try:
        return jsonify(models.get_recent_attacks(limit=50))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/export")
def api_export():
    try:
        buf = models.export_excel_report()
        return send_file(
            buf,
            mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            as_attachment=True,
            download_name="EdgeMon_Report.xlsx"
        )
    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == "__main__":
    import socket
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
    except Exception:
        ip = "127.0.0.1"
        
    print(" * Running on all addresses (0.0.0.0)")
    print(" * Running on http://127.0.0.1:5000")
    print(f" * Running on http://{ip}:5000")
    
    app.run(host="0.0.0.0", port=5000, debug=False)
