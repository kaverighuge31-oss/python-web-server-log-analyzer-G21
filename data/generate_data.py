
import random
from datetime import datetime, timedelta
from pathlib import Path

# Generate reproducible sample data
random.seed(42)

# Project paths
BASE_DIR = Path(__file__).resolve().parent
LOG_FILE = BASE_DIR / "access.log"

# Sample IP addresses
normal_ips = [
    "192.168.1.10",
    "192.168.1.11",
    "10.0.0.5",
    "172.16.0.8",
    "203.0.113.15",
    "198.51.100.20",
    "192.0.2.25",
    "203.0.113.30",
]

suspicious_ips = [
    "45.33.32.156",
    "185.199.110.153",
    "91.240.118.172",
]

# Website URLs
normal_urls = [
    "/",
    "/index.html",
    "/about",
    "/contact",
    "/products",
    "/services",
    "/blog",
    "/images/logo.png",
    "/css/style.css",
    "/login",
]

attack_urls = [
    "/admin",
    "/admin/login",
    "/wp-admin",
    "/config.php",
    "/backup.php",
    "/shell.php",
    "/.env",
]

# HTTP methods
methods = ["GET", "GET", "GET", "POST", "PUT", "DELETE"]

# User agents
normal_agents = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
    "Mozilla/5.0 (X11; Linux x86_64)",
]

bot_agents = [
    "Googlebot/2.1",
    "Python-urllib/3.11",
    "sqlmap/1.7",
    "curl/8.0",
    "Nikto/2.1.6",
]

# Status codes
normal_statuses = [200, 200, 200, 200, 301, 304, 404, 500]

start_time = datetime(2026, 1, 1, 0, 0, 0)

total_records = 5500
corrupted_records = 50

logs = []

for i in range(total_records):

    timestamp = start_time + timedelta(
        seconds=random.randint(0, 30 * 24 * 60 * 60)
    )

    # Generate normal or suspicious visitor
    if random.random() < 0.15:

        ip = random.choice(suspicious_ips)
        url = random.choice(attack_urls)
        method = random.choice(["GET", "POST"])
        status = random.choice([403, 404, 404, 500])
        user_agent = random.choice(bot_agents)

    else:

        ip = random.choice(normal_ips)
        url = random.choice(normal_urls)
        method = random.choice(methods)
        status = random.choice(normal_statuses)
        user_agent = random.choice(normal_agents)

    size = random.randint(100, 50000)

    log_line = (
        f'{ip} - - '
        f'[{timestamp.strftime("%d/%b/%Y:%H:%M:%S +0000")}] '
        f'"{method} {url} HTTP/1.1" '
        f'{status} {size} '
        f'"https://example.com" '
        f'"{user_agent}"'
    )

    logs.append(log_line)

# Add intentionally corrupted records
for i in range(corrupted_records):

    corrupted_lines = [
        "INVALID LOG RECORD",
        "192.168.1.10 - - [wrong-date] GET /home 200",
        "This is a damaged server log line",
        "10.0.0.5 malformed request",
        "",
    ]

    logs.append(random.choice(corrupted_lines))

# Shuffle records so corrupted lines are mixed in
random.shuffle(logs)

# Save logs to file
with open(LOG_FILE, "w", encoding="utf-8") as file:

    for line in logs:
        file.write(line + "\n")

print("=" * 50)
print("WEB SERVER LOG DATASET GENERATED")
print("=" * 50)
print(f"Total records created : {len(logs)}")
print(f"Expected valid records: {total_records}")
print(f"Corrupted records added: {corrupted_records}")
print(f"Output file: {LOG_FILE}")
print("=" * 50)
