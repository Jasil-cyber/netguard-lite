# logger.py
import json
from datetime import datetime
from config import LOG_FILE

def log_alert(alert_type, details):
    entry = {
        "timestamp": datetime.now().isoformat(),
        "type": alert_type,
        "details": details
    }
    
    # Print to screen so you see it live
    print(f"[ALERT] {alert_type}: {details}")
    
    # Also save to file as JSON, one alert per line
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(entry) + "\n")