import sys
import os

# Add project root to path
sys.path.append(r"c:\Users\ADMIN\Desktop\Argus V2\project_argus")

from engine import threat_scoring
from utils.detection import detect_threats

# Simulate a recon request
ip = "192.168.1.100"
path = "/.env"
body = ""
ua = "sqlmap/1.0"
method = "GET"

print(f"Initial global score: {threat_scoring.get_global_score()}")

threats, raw_score = detect_threats(path, body, ua, method)
print(f"Detected threats: {threats}, Raw score increment: {raw_score}")

global_score = threat_scoring.update(ip, threats, raw_score)
print(f"Updated global score: {global_score}")

print(f"IP Score: {threat_scoring.get_ip_score(ip)}")
