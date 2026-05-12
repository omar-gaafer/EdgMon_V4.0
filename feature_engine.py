import numpy as np
import pandas as pd

def extract_features(flow, feature_list):
    """
    Layer 3: Feature Engineering Engine
    Computes exact CIC-IDS2017 features from a real Scapy Flow dictionary.
    Defaults uncomputable metrics safely to 0 to prevent synthetic data injection.
    """
    simulated = np.zeros((1, len(feature_list)))
    
    all_lengths = flow['fwd_pkt_lengths'] + flow['bwd_pkt_lengths']
    total_pkts = flow['fwd_pkts'] + flow['bwd_pkts']
    total_bytes = flow['fwd_bytes'] + flow['bwd_bytes']
    
    features = {
        'Destination Port': flow['dst_port'],
        'Min Packet Length': min(all_lengths) if all_lengths else 0,
        'Max Packet Length': max(all_lengths) if all_lengths else 0,
        'Packet Length Mean': np.mean(all_lengths) if all_lengths else 0,
        'Packet Length Std': np.std(all_lengths) if len(all_lengths) > 1 else 0,
        'Packet Length Variance': np.var(all_lengths) if len(all_lengths) > 1 else 0,
        'Average Packet Size': total_bytes / total_pkts if total_pkts > 0 else 0,
        
        'Total Length of Fwd Packets': flow['fwd_bytes'],
        'Subflow Fwd Bytes': flow['fwd_bytes'],
        
        'Init_Win_bytes_forward': flow['fwd_tcp_windows'][0] if flow['fwd_tcp_windows'] else 0,
        'Init_Win_bytes_backward': flow['bwd_tcp_windows'][0] if flow['bwd_tcp_windows'] else 0,
        
        'Fwd Packet Length Max': max(flow['fwd_pkt_lengths']) if flow['fwd_pkt_lengths'] else 0,
        'Fwd Packet Length Mean': np.mean(flow['fwd_pkt_lengths']) if flow['fwd_pkt_lengths'] else 0,
        
        'Bwd Packet Length Max': max(flow['bwd_pkt_lengths']) if flow['bwd_pkt_lengths'] else 0,
        'Bwd Packet Length Min': min(flow['bwd_pkt_lengths']) if flow['bwd_pkt_lengths'] else 0,
        'Bwd Packet Length Mean': np.mean(flow['bwd_pkt_lengths']) if flow['bwd_pkt_lengths'] else 0,
        'Bwd Packet Length Std': np.std(flow['bwd_pkt_lengths']) if len(flow['bwd_pkt_lengths']) > 1 else 0,
        'Avg Bwd Segment Size': np.mean(flow['bwd_pkt_lengths']) if flow['bwd_pkt_lengths'] else 0,
        
        'Fwd IAT Max': max(flow['fwd_iats']) * 1000000 if flow['fwd_iats'] else 0, # Convert to microseconds
        
        'Bwd Header Length': flow['bwd_header_len']
    }
    
    for feature, value in features.items():
        if feature in feature_list:
            simulated[0, feature_list.index(feature)] = value
            
    return pd.DataFrame(simulated, columns=feature_list)
