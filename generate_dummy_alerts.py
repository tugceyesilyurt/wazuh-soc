import pandas as pd
import random
from datetime import datetime, timedelta

def generate_random_alerts(num_rows=100):
    rules = ["Failed Login Spike", "Privilege Escalation Attempt", "Data Exfiltration", "Malware Beaconing", "Suspicious Process Execution", "Port Scan Detected"]
    severities = ["Low", "Medium", "High", "Critical"]
    usernames = ["admin", "root", "svc_backup", "t.yesilyurt", "guest", "ceo", "cfo", "j.doe"]
    src_ips = ["192.168.1.5", "10.0.5.20", "203.0.113.45", "8.8.8.8", "172.16.0.50", "45.33.12.1"]
    dst_ips = ["10.0.1.1", "192.168.1.100", "8.8.4.4"]

    data = []
    base_time = datetime.now() - timedelta(days=2)
    
    for i in range(num_rows):
        timestamp = (base_time + timedelta(hours=random.randint(0, 48), minutes=random.randint(0,60))).strftime('%Y-%m-%d %H:%M:%S')
        rule_name = random.choice(rules)
        severity = random.choice(severities)
        src_ip = random.choice(src_ips)
        dst_ip = random.choice(dst_ips)
        username = random.choice(usernames)
        
        if random.random() > 0.95:
            event_count = random.randint(1500, 10000)
        else:
            event_count = random.randint(1, 85)
            
        message = f"[{severity}] Alert triggered for {rule_name}. Expected actions to be handled."
        
        data.append({
            'timestamp': timestamp,
            'rule_name': rule_name,
            'severity': severity,
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'username': username,
            'event_count': event_count,
            'message': message
        })
        
    df = pd.DataFrame(data)
    df.to_csv('alerts.csv', index=False)
    print(f"[{num_rows} logs] Generated dummy SIEM data -> alerts.csv")

if __name__ == "__main__":
    generate_random_alerts()
