import time
import threading
from scapy.all import sniff, IP, TCP, UDP

class FlowTracker:
    def __init__(self):
        self.flows = {}
        self.lock = threading.Lock()
        
    def generate_flow_key(self, pkt):
        if IP not in pkt:
            return None
            
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        protocol = pkt[IP].proto
        
        src_port, dst_port = 0, 0
        if TCP in pkt:
            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport
        elif UDP in pkt:
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport
        else:
            return None
            
        # Bidirectional key
        if src_ip < dst_ip:
            return f"{src_ip}:{src_port}-{dst_ip}:{dst_port}-{protocol}"
        else:
            return f"{dst_ip}:{dst_port}-{src_ip}:{src_port}-{protocol}"
            
    def process_packet(self, pkt):
        key = self.generate_flow_key(pkt)
        if not key:
            return
            
        with self.lock:
            if key not in self.flows:
                self.flows[key] = {
                    'start_time': time.time(),
                    'last_time': time.time(),
                    'fwd_pkts': 0,
                    'bwd_pkts': 0,
                    'fwd_bytes': 0,
                    'bwd_bytes': 0,
                    'src_ip': pkt[IP].src,
                    'dst_ip': pkt[IP].dst,
                    'src_port': pkt[TCP].sport if TCP in pkt else (pkt[UDP].sport if UDP in pkt else 0),
                    'dst_port': pkt[TCP].dport if TCP in pkt else (pkt[UDP].dport if UDP in pkt else 0),
                    'fwd_pkt_lengths': [],
                    'bwd_pkt_lengths': [],
                    'fwd_iats': [],
                    'bwd_iats': [],
                    'fwd_tcp_windows': [],
                    'bwd_tcp_windows': [],
                    'fwd_header_len': 0,
                    'bwd_header_len': 0,
                    'is_active': True
                }
                
            flow = self.flows[key]
            
            # Directionality check
            is_forward = (pkt[IP].src == flow['src_ip'])
            
            pkt_len = len(pkt)
            header_len = len(pkt[IP]) - pkt[IP].ihl * 4 if hasattr(pkt[IP], 'ihl') else 20
            if TCP in pkt:
                header_len += pkt[TCP].dataofs * 4
            elif UDP in pkt:
                header_len += 8
                
            current_time = time.time()
            iat = current_time - flow['last_time']
            flow['last_time'] = current_time
            flow['is_active'] = True
            
            if is_forward:
                flow['fwd_pkts'] += 1
                flow['fwd_bytes'] += pkt_len
                flow['fwd_pkt_lengths'].append(pkt_len)
                flow['fwd_iats'].append(iat)
                flow['fwd_header_len'] += header_len
                if TCP in pkt:
                    flow['fwd_tcp_windows'].append(pkt[TCP].window)
            else:
                flow['bwd_pkts'] += 1
                flow['bwd_bytes'] += pkt_len
                flow['bwd_pkt_lengths'].append(pkt_len)
                flow['bwd_iats'].append(iat)
                flow['bwd_header_len'] += header_len
                if TCP in pkt:
                    flow['bwd_tcp_windows'].append(pkt[TCP].window)
                    
    def get_active_flows(self):
        with self.lock:
            active = []
            for k, v in list(self.flows.items()):
                if time.time() - v['last_time'] > 15:
                    # Timeout old flows to save memory
                    del self.flows[k]
                elif v['is_active']:
                    active.append(v.copy())
                    v['is_active'] = False # Reset flag for next poll
            return active

def start_sniffing(tracker):
    def sniff_loop():
        print("Layer 2: Scapy Packet Capture Engine started.")
        # store=False is critical to avoid memory leak
        sniff(prn=tracker.process_packet, store=False)
        
    thread = threading.Thread(target=sniff_loop, daemon=True)
    thread.start()
    return thread
