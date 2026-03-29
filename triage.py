import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
import yaml
import argparse
import ipaddress
import logging
from datetime import datetime
import os

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class AlertTriageSystem:
    def __init__(self, config_path):
        self.config = self._load_config(config_path)
        self.internal_nets = [
            ipaddress.ip_network(net) for net in self.config.get('network', {}).get('internal_ranges', [])
        ]
        
    def _load_config(self, filepath):
        try:
            with open(filepath, 'r') as file:
                return yaml.safe_load(file)
        except Exception as e:
            logger.error(f"Config yüklenemedi. Yol doğru mu kontrol edin: {filepath}")
            raise e
            
    def is_internal_ip(self, ip_str):
        try:
            ip = ipaddress.ip_address(ip_str)
            return any(ip in net for net in self.internal_nets)
        except ValueError:
            return False

    def is_business_hours(self, dt):
        try:
            time_obj = dt.time()
            start = datetime.strptime(self.config['business_hours']['start'], "%H:%M").time()
            end = datetime.strptime(self.config['business_hours']['end'], "%H:%M").time()
            return start <= time_obj <= end
        except Exception as e:
            logger.warning(f"Tarih/Saat ayrıştırma hatası: {dt} | Hata: {e}")
            return True

    def get_mitre_mapping(self, rule_name):
        mappings = self.config.get('mitre_mappings', {})
        matching_key = next((k for k in mappings.keys() if k.lower() == rule_name.lower()), None)
        return mappings.get(matching_key, "N/A")

    def rule_based_scoring(self, row):
        score = 0
        explanations = []

        username = str(row['username']).lower()
        if 'admin' in username or 'root' in username or username.startswith('svc'):
            score += self.config['scoring']['privileged_user_penalty']
            explanations.append("Privileged account involved")

        if username in self.config.get('vip_users', []):
            score += self.config['scoring']['vip_user_penalty']
            explanations.append("VIP user involved")

        try:
            event_count = int(row['event_count'])
            if event_count >= self.config['scoring']['high_event_count_threshold']:
                score += self.config['scoring']['high_event_count_penalty']
                explanations.append(f"High event count ({event_count})")
        except:
            pass

        rule_name = str(row['rule_name']).lower()
        if 'login' in rule_name or 'auth' in rule_name or 'brute' in rule_name:
            score += self.config['scoring']['auth_related_penalty']
            explanations.append("Authentication related event")

        try:
            dt = pd.to_datetime(row['timestamp'])
            if not self.is_business_hours(dt):
                score += self.config['scoring']['out_of_business_hours_penalty']
                explanations.append("Out of business hours activity")
        except Exception:
            pass

        src_ip = row['src_ip']
        if self.is_internal_ip(src_ip):
            score += self.config['scoring']['internal_ip_bonus']
            explanations.append("Source is an internal IP (-Risk)")

        score = max(0, min(100, score))
        
        return score, " | ".join(explanations) if explanations else "Normal behavior"

    def anomaly_detection(self, df):
        if df.empty or 'event_count' not in df.columns:
            return np.zeros(len(df))
            
        features = df[['event_count']].fillna(0).copy()
        
        clf = IsolationForest(contamination=0.1, random_state=42)
        try:
            clf.fit(features)
            isolation_scores = clf.decision_function(features)
            
            max_is = isolation_scores.max()
            min_is = isolation_scores.min()
            
            if max_is == min_is:
                 return np.zeros(len(df))
                 
            anomaly_scores = ((max_is - isolation_scores) / (max_is - min_is)) * 100
            return anomaly_scores.clip(0, 100)
        except Exception as e:
            logger.error(f"Anomaly detection (Makine Öğrenimi) başarısız oldu: {e}")
            return np.zeros(len(df))

    def classify_and_action(self, df):
        rule_results = df.apply(self.rule_based_scoring, axis=1)
        df['rule_score'] = [res[0] for res in rule_results]
        df['rule_explanation'] = [res[1] for res in rule_results]

        df['anomaly_score'] = self.anomaly_detection(df).round(2)

        w_rule = self.config['weights']['rule_score_weight']
        w_anom = self.config['weights']['anomaly_score_weight']
        df['risk_score'] = (df['rule_score'] * w_rule + df['anomaly_score'] * w_anom).round(2)

        conditions = [
            (df['risk_score'] >= self.config['thresholds']['high_priority_min']),
            (df['risk_score'] >= self.config['thresholds']['medium_priority_min'])
        ]
        priority_choices = ['HIGH', 'MEDIUM']
        df['priority'] = np.select(conditions, priority_choices, default='LOW')

        action_map = {'LOW': 'AUTO-CLOSE', 'MEDIUM': 'REVIEW', 'HIGH': 'ESCALATE'}
        df['action'] = df['priority'].map(action_map)

        df['mitre_tactic'] = df['rule_name'].apply(self.get_mitre_mapping)

        def generate_narrative(row):
            parts = []
            if row['rule_explanation'] and row['rule_explanation'] != "Normal behavior":
                parts.append(row['rule_explanation'])
            if row['anomaly_score'] > 75:
                parts.append("ML Anomaly: Extremely unusual event occurrence pattern")
            
            return " | ".join(parts) if parts else "No significant risk factors identified"

        df['explanation'] = df.apply(generate_narrative, axis=1)

        def create_summary(row):
            if row['priority'] == 'HIGH':
                return f"[INCIDENT] Rule: {row['rule_name']} | User: {row['username']} | Src: {row['src_ip']} | Risk: {row['risk_score']} | MITRE: {row['mitre_tactic']} | Hint: {row['explanation']}"
            return ""

        df['incident_summary'] = df.apply(create_summary, axis=1)

        return df

    def _parse_wazuh_format(self, df):
        wazuh_cols = ['rule.description', 'rule.level', 'data.srcip', '@timestamp']
        if any(col in df.columns for col in wazuh_cols):
            logger.info("Wazuh formatı tespit edildi. Veriler SOAR formatına çevriliyor...")
            mapping = {
                '@timestamp': 'timestamp',
                'rule.description': 'rule_name',
                'rule.level': 'severity',
                'data.srcip': 'src_ip',
                'data.dstip': 'dst_ip',
                'data.srcuser': 'username',
                'data.dstuser': 'username_dst',
                'full_log': 'message'
            }
            df = df.rename(columns=mapping)

            if 'username' not in df.columns and 'username_dst' in df.columns:
                df['username'] = df['username_dst']
            elif 'username' in df.columns and 'username_dst' in df.columns:
                df['username'] = df['username'].fillna(df['username_dst'])
                
            if 'username' not in df.columns:
                df['username'] = 'unknown_user'
            else:
                df['username'] = df['username'].fillna('unknown_user')

            if 'src_ip' not in df.columns:
                df['src_ip'] = '0.0.0.0'
            else:
                df['src_ip'] = df['src_ip'].fillna('0.0.0.0')

            if 'dst_ip' not in df.columns:
                df['dst_ip'] = '0.0.0.0'
            else:
                df['dst_ip'] = df['dst_ip'].fillna('0.0.0.0')
                
            if 'message' not in df.columns:
                df['message'] = 'No details'

            if 'event_count' not in df.columns:
                df['event_count'] = 1
                
        return df

    def run(self, input_csv, output_csv):
        logger.info(f"SIEM Alert verileri yükleniyor: {input_csv}")
        try:
            if not os.path.exists(input_csv):
                logger.error(f"Girdi dosyası bulunamadı: {input_csv}")
                return
            df = pd.read_csv(input_csv)
        except Exception as e:
            logger.error(f"CSV okunamadı: {e}")
            return

        df = self._parse_wazuh_format(df)

        required_cols = {'timestamp', 'rule_name', 'severity', 'src_ip', 'dst_ip', 'username', 'event_count', 'message'}
        if not required_cols.issubset(set(df.columns)):
            missing = required_cols - set(df.columns)
            logger.error(f"SIEM verisinde zorunlu kolonlar eksik: {missing}")
            return

        logger.info(f"{len(df)} alert işleme alınıyor, risk sınıflandırması yapılıyor...")
        triaged_df = self.classify_and_action(df)
        
        logger.info("False Positive optimizasyonu uygulanıyor (Alert Aggregation)...")
        duplicates = triaged_df.duplicated(subset=['src_ip', 'username', 'rule_name'], keep=False)
        triaged_df['is_repeated_alert'] = duplicates
        
        idx_fp = triaged_df[(triaged_df['is_repeated_alert']) & (triaged_df['priority'] == 'LOW')].index
        triaged_df.loc[idx_fp, 'action'] = 'AUTO-CLOSE (AGGREGATED: FP Reduction)'

        logger.info(f"Triaged veriler aktarılıyor: {output_csv}")
        try:
            triaged_df.to_csv(output_csv, index=False)
            logger.info("Triage süreci başarıyla tamamlandı.")
            
            counts = triaged_df['priority'].value_counts()
            logger.info(f"=== SOAR Özet İstatistik ===")
            logger.info(f"HIGH   (Olay-Escalate) : {counts.get('HIGH', 0)}")
            logger.info(f"MEDIUM (İnceleme Bekler): {counts.get('MEDIUM', 0)}")
            logger.info(f"LOW    (Otomatik Kapanma): {counts.get('LOW', 0)}")
            logger.info(f"============================")
        except Exception as e:
            logger.error(f"Çıktı CSV yüklenemedi: {e}")

def main():
    parser = argparse.ArgumentParser(description="SOC Alert Triage Mini-SOAR System")
    parser.add_argument('input_file', help="Path to input SIEM alerts CSV")
    parser.add_argument('--config', default='config.yaml', help="Path to configuration file")
    parser.add_argument('--output', default='triaged_alerts.csv', help="Path to output CSV")
    
    args = parser.parse_args()
    
    triage_system = AlertTriageSystem(args.config)
    triage_system.run(args.input_file, args.output)

if __name__ == "__main__":
    main()
