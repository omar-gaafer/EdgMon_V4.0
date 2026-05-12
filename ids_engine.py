import joblib
import logging
import threading
from feature_engine import extract_features

class IDSEngine:
    def __init__(self, model_path='model.pkl', features_path='model_features.pkl'):
        try:
            self.model = joblib.load(model_path)
            self.features_list = joblib.load(features_path)
            self.active = True
            logging.info("Layer 4: ML Prediction Engine initialized successfully.")
        except Exception as e:
            logging.error(f"Failed to load ML models: {e}")
            self.active = False
            
        self.alerts = []
        self.lock = threading.Lock()
        
    def evaluate_flows(self, flows):
        """
        Takes raw flows from Scapy (Layer 2), passes them through Feature Engineering (Layer 3),
        and runs ML Inference (Layer 4).
        """
        if not self.active or not flows:
            return
            
        for flow in flows:
            # We only evaluate flows that have gathered enough packets to be meaningful (e.g. at least 3)
            total_pkts = flow['fwd_pkts'] + flow['bwd_pkts']
            if total_pkts < 3:
                continue
                
            features_df = extract_features(flow, self.features_list)
            try:
                prediction = self.model.predict(features_df)[0]
                
                if prediction == 1:
                    alert_data = {
                        "source_ip": flow['src_ip'],
                        "source_port": flow['src_port'],
                        "destination_ip": flow['dst_ip'],
                        "destination_port": flow['dst_port']
                    }
                    with self.lock:
                        # Avoid duplicates
                        if alert_data not in self.alerts:
                            self.alerts.append(alert_data)
            except Exception as e:
                logging.error(f"ML Prediction Error: {e}")
                
    def get_alerts(self):
        """
        Layer 5 (Flask API) consumes this queue.
        """
        with self.lock:
            current_alerts = self.alerts.copy()
            self.alerts.clear()
            return current_alerts
