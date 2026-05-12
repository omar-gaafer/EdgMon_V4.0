# monitor.py  – collects metrics and stores each snapshot in SQLite
import psutil
import time
import logging
import platform
import GPUtil
import subprocess
from datetime import datetime
from typing import Dict, List, Any

# ────────── DB helpers ─────────────────────────────────────────
from models import init_db, insert_row          # NEW
init_db()                                       # ensure table exists
# ───────────────────────────────────────────────────────────────

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    handlers=[logging.FileHandler("monitor.log"), logging.StreamHandler()],
)

# Configuration thresholds
THRESHOLD_TEMP   = 70.0  # °C 
THRESHOLD_CPU    = 80
THRESHOLD_MEMORY = 80
THRESHOLD_DISK   = 80
CHECK_INTERVAL   = 5     # seconds


class SystemMonitor:
    def __init__(self):
        self.last_check         = datetime.now()
        self.error_count        = 0
        self.system_info        = self._get_system_info()
        self.last_temperature   = 0
        self.temperature_history: List[float] = []

    # ---------- System-info helpers ----------------------------------------
    def _get_system_info(self) -> Dict[str, str]:
        return {
            "os":        platform.system(),
            "os_version": platform.version(),
            "processor":  platform.processor(),
            "hostname":   platform.node(),
        }

    # ---------- Temperature helpers (Windows / Linux) ----------------------
    def _get_windows_temperature(self) -> float:
        try:
            # GPU first
            try:
                gpus = GPUtil.getGPUs()
                if gpus:
                    return gpus[0].temperature
            except Exception as e:
                logging.warning(f"GPU temp failed: {e}")

            # PowerShell fallback
            ps_cmd = "(Get-CimInstance -Namespace root/cimv2 -Class Win32_PerfFormattedData_Counters_ThermalZoneInformation).Temperature"
            res = subprocess.run(["powershell", "-Command", ps_cmd], capture_output=True, text=True)
            if res.stdout.strip():
                return float(res.stdout.strip())

            # Last known or default
            return self.last_temperature or 35.0
        except Exception as e:
            logging.error(f"Win temp error: {e}")
            return self.last_temperature or 35.0

    def _get_linux_temperature(self) -> float:
        try:
            for path in [
                "/sys/class/thermal/thermal_zone0/temp",
                "/sys/class/hwmon/hwmon0/temp1_input",
                "/sys/class/hwmon/hwmon1/temp1_input",
            ]:
                try:
                    with open(path) as f:
                        t = float(f.read()) / 1000.0
                        if t > 0:
                            return t
                except FileNotFoundError:
                    continue
            return self.last_temperature
        except Exception as e:
            logging.error(f"Linux temp error: {e}")
            return self.last_temperature

    def _get_temperature(self) -> float:
        try:
            if platform.system() == "Windows":
                temp = self._get_windows_temperature()
            elif platform.system() == "Linux":
                temp = self._get_linux_temperature()
            else:
                # fallback to GPU temp if any
                try:
                    gpus = GPUtil.getGPUs()
                    temp = gpus[0].temperature if gpus else self.last_temperature
                except:
                    temp = self.last_temperature

            # rolling average of last 10 readings
            self.temperature_history.append(temp)
            if len(self.temperature_history) > 10:
                self.temperature_history.pop(0)
            avg = sum(self.temperature_history) / len(self.temperature_history)
            self.last_temperature = avg
            return avg
        except Exception as e:
            logging.error(f"Temp error: {e}")
            return self.last_temperature

    # ---------- Main metric collector --------------------------------------
    def get_system_metrics(self) -> Dict[str, Any]:
        try:
            # CPU
            cpu_percent = psutil.cpu_percent(interval=1)
            cpu_freq    = psutil.cpu_freq()
            cpu_cores   = psutil.cpu_count()

            # Memory
            memory = psutil.virtual_memory()
            swap   = psutil.swap_memory()

            # Disk
            disk    = psutil.disk_usage("/")
            disk_io = psutil.disk_io_counters()

            # Network
            net_io = psutil.net_io_counters()

            # Temperature
            temperature = self._get_temperature()

            # ---------- SAVE TO DATABASE -----------------------------------
            try:
                insert_row(
                    cpu_percent,        # cpu %
                    memory.percent,     # ram %
                    disk.percent,       # disk %
                    temperature,        # gpu_temp (using avg temp)
                    net_io.bytes_sent,  # network bytes sent
                    net_io.bytes_recv,  # network bytes recv
                    net_io.packets_sent,
                    net_io.packets_recv
                )
            except Exception as db_err:
                logging.error(f"DB insert failed: {db_err}")
            # --------------------------------------------------------------

            return {
                "timestamp": datetime.now(),
                "system_info": self.system_info,
                "cpu": {
                    "usage": cpu_percent,
                    "frequency": cpu_freq.current if cpu_freq else 0,
                    "cores": cpu_cores,
                },
                "memory": {
                    "total": memory.total,
                    "available": memory.available,
                    "used": memory.used,
                    "percent": memory.percent,
                },
                "swap": {"total": swap.total, "used": swap.used, "percent": swap.percent},
                "disk": {
                    "total": disk.total,
                    "used": disk.used,
                    "free": disk.free,
                    "percent": disk.percent,
                },
                "network": {
                    "bytes_sent": net_io.bytes_sent,
                    "bytes_recv": net_io.bytes_recv,
                    "packets_sent": net_io.packets_sent,
                    "packets_recv": net_io.packets_recv,
                },
                "temperature": temperature,
                "status": "connected",
            }

        except Exception as e:
            logging.error(f"Metric collection error: {e}")
            return self._get_fallback_metrics()

    # ---------- Fallback (zeros) -------------------------------------------
    def _get_fallback_metrics(self) -> Dict[str, Any]:
        return {
            "timestamp": datetime.now(),
            "system_info": self.system_info,
            "cpu": {"usage": 0, "frequency": 0, "cores": 0},
            "memory": {"total": 0, "available": 0, "used": 0, "percent": 0},
            "swap": {"total": 0, "used": 0, "percent": 0},
            "disk": {"total": 0, "used": 0, "free": 0, "percent": 0},
            "network": {
                "bytes_sent": 0,
                "bytes_recv": 0,
                "packets_sent": 0,
                "packets_recv": 0,
            },
            "temperature": self.last_temperature,
            "status": "disconnected",
        }


# ---------- Convenience helpers for other modules --------------------------
def get_device_metrics() -> Dict[str, Any]:
    mon = SystemMonitor()
    return mon.get_system_metrics()


# ---------- Stand-alone sampling loop -------------------------------------
if __name__ == "__main__":
    monitor = SystemMonitor()
    while True:
        monitor.get_system_metrics()
        time.sleep(CHECK_INTERVAL)

# ---------------- alert helper -----------------
THRESHOLD_TEMP   = 70.0
THRESHOLD_CPU    = 80
THRESHOLD_MEMORY = 80
THRESHOLD_DISK   = 80

def check_alerts(data):
    alerts = []
    if data["cpu"]["usage"] > THRESHOLD_CPU:
        alerts.append(f"⚠️ High CPU usage: {data['cpu']['usage']}%")
    if data["memory"]["percent"] > THRESHOLD_MEMORY:
        alerts.append(f"⚠️ High memory usage: {data['memory']['percent']}%")
    if data["disk"]["percent"] > THRESHOLD_DISK:
        alerts.append(f"⚠️ High disk usage: {data['disk']['percent']}%")
    if data["temperature"] > THRESHOLD_TEMP:
        alerts.append(f"⚠️ High temperature: {data['temperature']}°C")
   
    return alerts
