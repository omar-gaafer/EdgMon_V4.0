import time
import collections
import logging
import psutil
from datetime import datetime

class CentralThreatEngine:
    def __init__(self):
        self.packet_history = collections.deque(maxlen=10)
        self.byte_history = collections.deque(maxlen=10)
        
        self.last_time = time.time()
        self.last_packets = 0
        self.last_bytes = 0
        
        # Initialize baseline
        net_io = psutil.net_io_counters()
        self.last_packets = net_io.packets_sent + net_io.packets_recv
        self.last_bytes = net_io.bytes_sent + net_io.bytes_recv
        
        self.alerts = []
        self.current_threat = {
            "threat_level": "LOW",
            "attack_type": "NORMAL",
            "confidence": 0.0
        }
        
        self.last_alert_times = {}
        self.cooldown_seconds = 5
        self.anomaly_counter = 0
        self.recent_attacks_by_ip = collections.defaultdict(list)

    def extract_dominant_source(self, flows):
        """Extracts the most active source IP from Scapy flows."""
        if not flows:
            return "Multiple/Aggregated"
            
        src_counts = collections.defaultdict(int)
        for flow in flows:
            src_counts[flow.get('src_ip', 'Unknown')] += flow.get('fwd_pkts', 0)
            
        if not src_counts:
            return "Multiple/Aggregated"
            
        dominant_ip = max(src_counts, key=src_counts.get)
        return dominant_ip

    def get_port_scan_metrics(self, flows, dominant_ip):
        """Analyzes flows to determine if it's a port scan."""
        unique_dst_ports = set()
        flow_count = 0
        total_bytes = 0
        
        for flow in flows:
            if flow.get('src_ip') == dominant_ip:
                unique_dst_ports.add(flow.get('dst_port'))
                flow_count += 1
                total_bytes += flow.get('fwd_bytes', 0) + flow.get('bwd_bytes', 0)
                
        avg_bytes_per_flow = total_bytes / flow_count if flow_count > 0 else 0
        return len(unique_dst_ports), flow_count, avg_bytes_per_flow

    def evaluate(self, active_flows, ml_alerts):
        current_time = time.time()
        time_diff = current_time - self.last_time
        if time_diff < 0.5:
            return # Don't update too rapidly

        # Clean recent_attacks_by_ip
        for ip in list(self.recent_attacks_by_ip.keys()):
            self.recent_attacks_by_ip[ip] = [
                attack for attack in self.recent_attacks_by_ip[ip]
                if current_time - attack[0] < 60
            ]
            if not self.recent_attacks_by_ip[ip]:
                del self.recent_attacks_by_ip[ip]

        # 1. Global Rate Metrics
        net_io = psutil.net_io_counters()
        current_packets = net_io.packets_sent + net_io.packets_recv
        current_bytes = net_io.bytes_sent + net_io.bytes_recv
        
        pkts_sec = (current_packets - self.last_packets) / time_diff
        bytes_sec = (current_bytes - self.last_bytes) / time_diff
        
        self.last_packets = current_packets
        self.last_bytes = current_bytes
        self.last_time = current_time
        
        if pkts_sec < 0: pkts_sec = 0
        if bytes_sec < 0: bytes_sec = 0

        # Baseline
        avg_pkts = sum(self.packet_history) / len(self.packet_history) if self.packet_history else 0
        avg_bytes = sum(self.byte_history) / len(self.byte_history) if self.byte_history else 0
        
        self.packet_history.append(pkts_sec)
        self.byte_history.append(bytes_sec)

        # 2. Hardware Stress
        cpu_usage = psutil.cpu_percent(interval=None)

        # 3. Scoring System
        score = 0
        has_ml_alert = len(ml_alerts) > 0
        
        is_pkt_spike = (pkts_sec > avg_pkts * 3) and (pkts_sec > 20)
        is_byte_spike = (bytes_sec > avg_bytes * 3) and (bytes_sec > 3000)
        is_sudden_delta = (pkts_sec > 300) or (bytes_sec > 2000000)
        # is_pkt_spike = (pkts_sec > avg_pkts * 3) and (pkts_sec > 500)
        # is_byte_spike = (bytes_sec > avg_bytes * 3) and (bytes_sec > 100000)
        # is_sudden_delta = (pkts_sec > 2000) or (bytes_sec > 5000000)

        logging.debug(
            f"[ThreatEngine] pkts/s={pkts_sec:.1f} avg={avg_pkts:.1f} | "
            f"bytes/s={bytes_sec:.0f} avg={avg_bytes:.0f} | "
            f"pkt_spike={is_pkt_spike} byte_spike={is_byte_spike} "
            f"sudden={is_sudden_delta} score={score} anomaly_ctr={self.anomaly_counter}"
        )
        
        if has_ml_alert:
            score += 2
        if is_pkt_spike:
            score += 2
        if is_byte_spike:
            score += 2
        if is_sudden_delta:
            score += 1
        if cpu_usage > 90:
            score += 1

        # 4. Classification Logic
        dominant_ip = self.extract_dominant_source(active_flows)
        attack_type = "NORMAL"
        
        unique_ports, flow_count, avg_bytes_per_flow = self.get_port_scan_metrics(active_flows, dominant_ip)
        
        is_anomaly = False
        # DDoS: Scapy flow confirmation OR psutil-level volumetric spike
        # (Scapy cannot capture loopback traffic on Windows, so we allow psutil-only path)
        is_ddos_candidate = is_pkt_spike and is_byte_spike and (flow_count > 10 or pkts_sec > 100)
        if is_ddos_candidate:
            attack_type = "DDoS"
            is_anomaly = True
        elif is_pkt_spike and unique_ports > 10 and avg_bytes_per_flow < 200:
            attack_type = "PORT_SCAN"
            is_anomaly = True
        elif score >= 3:
            if is_pkt_spike and not is_byte_spike:
                attack_type = "PACKET_FLOOD"
            elif is_byte_spike and not is_pkt_spike:
                attack_type = "BANDWIDTH_SPIKE"
            elif is_pkt_spike and is_byte_spike:
                attack_type = "TRAFFIC_SPIKE"
            else:
                attack_type = "SUSPICIOUS_BEHAVIOR"
            is_anomaly = True

        if is_anomaly:
            self.anomaly_counter += 1
        else:
            self.anomaly_counter = max(0, self.anomaly_counter - 1)

        # Require anomaly_counter >= 2 for rule-based attacks (2 consecutive cycles ~4 sec)
        if attack_type in ["DDoS", "PORT_SCAN"] and self.anomaly_counter < 2:
             attack_type = "NORMAL"
            
        # Refinement: ML strengthens detection
        ml_dst_ip = "Multiple/Aggregated"
        if has_ml_alert:
            for alert in ml_alerts:
                ml_src = alert.get('source_ip')
                if ml_src and dominant_ip == "Multiple/Aggregated":
                    dominant_ip = ml_src
                ml_dst = alert.get('destination_ip')
                if ml_dst:
                    ml_dst_ip = ml_dst
            if attack_type == "NORMAL" or attack_type in ["PACKET_FLOOD", "BANDWIDTH_SPIKE", "TRAFFIC_SPIKE", "SUSPICIOUS_BEHAVIOR", "UNKNOWN"]:
                attack_type = "ML_DETECTED_THREAT"

        # 5. Final Threat Level & Confidence
        threat_level = "LOW"
        is_critical = False
        
        if score >= 6:
            is_critical = True
            
        if attack_type != "NORMAL" and dominant_ip != "Multiple/Aggregated":
            recent_attacks = self.recent_attacks_by_ip[dominant_ip]
            distinct_types = {t for _, t in recent_attacks if t != attack_type}
            if distinct_types:
                is_critical = True
                
            # Log this attack for future correlation
            if attack_type != "ML_DETECTED_THREAT" or has_ml_alert:
                self.recent_attacks_by_ip[dominant_ip].append((current_time, attack_type))

        if is_critical:
            threat_level = "CRITICAL"
        elif score >= 5 or (has_ml_alert and score >= 3):
            threat_level = "HIGH"
        elif score >= 3:
            threat_level = "MEDIUM"

        # ── Severity escalation for high-risk attack types ──────────────────
        # DDoS is inherently serious — never allow it to sit at MEDIUM or LOW
        if attack_type == "DDoS":
            if threat_level in ("LOW", "MEDIUM"):
                threat_level = "HIGH"
            # Escalate to CRITICAL on heavy volumetric floods
            if pkts_sec > 100 or is_sudden_delta:
                threat_level = "CRITICAL"
                is_critical = True

        # PORT_SCAN confirmed by rule should be at least MEDIUM
        if attack_type == "PORT_SCAN" and threat_level == "LOW":
            threat_level = "MEDIUM"

        # Refinement: Derive confidence
        confidence = 1.0 if is_critical else min(score / 6.0, 1.0)
        
        self.current_threat = {
            "threat_level": threat_level,
            "attack_type": attack_type,
            "confidence": round(confidence, 2)
        }

        # 6. Generate Alert if Threat is MEDIUM, HIGH, or CRITICAL
        if threat_level in ["MEDIUM", "HIGH", "CRITICAL"] and attack_type != "NORMAL":
            # Cooldown check
            alert_key = (attack_type, dominant_ip)
            time_since_last = current_time - self.last_alert_times.get(alert_key, 0)
            if time_since_last >= self.cooldown_seconds:
                self.last_alert_times[alert_key] = current_time
                
                alert_msg = f"Detected {attack_type} pattern from {dominant_ip}"
                if has_ml_alert:
                    alert_msg += " (Confirmed by ML Engine)"
                elif attack_type == "PORT_SCAN":
                    alert_msg += f". Scanned {unique_ports} ports."
                elif attack_type == "DDoS":
                    alert_msg += f". Massive spike: {int(pkts_sec)} pkts/sec."
                
                new_alert = {
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "type": attack_type,
                    "source_ip": dominant_ip,
                    "destination_ip": ml_dst_ip,
                    "severity": threat_level,
                    "confidence": round(confidence, 2),
                    "packets": int(pkts_sec),
                    "bytes": int(bytes_sec),
                    "message": alert_msg
                }
                self.alerts.append(new_alert)

    def get_alerts(self):
        current_alerts = self.alerts.copy()
        self.alerts.clear()
        return current_alerts
