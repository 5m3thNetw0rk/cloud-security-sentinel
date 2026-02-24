import json
import os
import urllib.request
from datetime import datetime

def get_ip_geo(ip):
    """Fetches country data for an IP. Returns 'Local' for private IPs."""
    if ip.startswith(("192.168.", "10.", "127.")):
        return "Internal/VPN"
    try:
        url = f"http://ip-api.com/json/{ip}?fields=country"
        with urllib.request.urlopen(url, timeout=3) as response:
            data = json.loads(response.read().decode())
            return data.get("country", "Unknown")
    except:
        return "Unknown"

def analyze_cloudtrail(log_file):
    """
    Analyzes AWS CloudTrail logs for high-risk API calls + Geolocation.
    """
    ALLOWED_COUNTRIES = ["United Kingdom", "United States", "Internal/VPN"]
    
    SUSPICIOUS_EVENTS = {
        "CreateUser": "Persistence (New user created)",
        "AttachUserPolicy": "Privilege Escalation (Policy attached)",
        "CreateAccessKey": "Persistence (New credentials generated)",
        "DeleteLogGroup": "Defense Evasion (Log deletion)",
        "StopLogging": "Defense Evasion (CloudTrail disabled)"
    }

    if not os.path.exists(log_file):
        print(f"[!] Log file {log_file} not found.")
        return

    print(f"[*] Analyzing CloudTrail Logs: {log_file}")
    print("-" * 60)

    try:
        with open(log_file, "r") as f:
            events = json.load(f)

        threats_found = 0
        for event in events:
            event_name = event.get("eventName")
            source_ip = event.get("sourceIPAddress", "0.0.0.0")
            user_arn = event.get("userIdentity", {}).get("arn", "Unknown")
            
            # 1. Check for suspicious API calls
            is_suspicious_event = event_name in SUSPICIOUS_EVENTS
            
            # 2. Check for Geo-Fencing violations
            country = get_ip_geo(source_ip)
            is_geo_violation = country not in ALLOWED_COUNTRIES

            if is_suspicious_event or is_geo_violation:
                threats_found += 1
                alert_type = SUSPICIOUS_EVENTS.get(event_name, "Unusual Geo-Location")
                
                print(f"[🚨] ALERT: {alert_type}")
                print(f"    - Event: {event_name}")
                print(f"    - Actor: {user_arn}")
                print(f"    - Location: {country} ({source_ip})")
                
                if is_geo_violation:
                    print(f"    - WARNING: Access from unauthorized country!")

                params = event.get("requestParameters", {})
                if "AdministratorAccess" in str(params):
                    print(f"    - CRITICAL: AdministratorAccess policy was granted!")
                print("-" * 30)

        print(f"[!] Total Cloud Threats Detected: {threats_found}")

    except Exception as e:
        print(f"[!] Error parsing logs: {e}")

if __name__ == "__main__":
    analyze_cloudtrail("cloudtrail_log.json")
