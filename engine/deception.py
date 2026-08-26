"""
engine/deception.py
Generates convincing but entirely fake data to feed to detected attackers.
"""
import random
import time
from faker import Faker

fake = Faker()

# ── Fake credential databases ──────────────────────────────────────────────────
FAKE_ADMIN_ROLES = ["super_admin", "db_admin", "sys_admin", "root", "devops"]
FAKE_DEPARTMENTS = ["Engineering", "Finance", "HR", "Executive", "DevOps", "IT Security"]

# ── Plausible-looking DB connection strings ────────────────────────────────────
FAKE_DB_HOSTS = ["db-prod-01.internal", "db-primary.corp", "mysql-master.lan"]


def fake_user_list(count: int = 20) -> list:
    users = []
    for i in range(count):
        users.append({
            "id": i + 1,
            "username": fake.user_name(),
            "email": fake.company_email(),
            "role": random.choice(["user", "editor", "moderator"] + (["admin"] if i < 3 else [])),
            "department": random.choice(FAKE_DEPARTMENTS),
            "password_hash": fake.sha256(),
            "last_login": fake.date_time_this_year().isoformat(),
            "mfa_enabled": random.choice([True, False]),
            "api_key": fake.uuid4(),
        })
    return users


def fake_credentials() -> dict:
    return {
        "status": "success",
        "token": fake.sha256(),
        "user": {
            "id": random.randint(1, 5),
            "username": "admin",
            "role": random.choice(FAKE_ADMIN_ROLES),
            "email": "admin@" + fake.domain_name(),
            "permissions": ["read", "write", "delete", "admin", "export_all"],
        },
        "session_expires": "never",
        "note": "⚠ PRIVILEGED SESSION — all actions logged",
    }


def fake_admin_dashboard() -> dict:
    return {
        "system": {
            "hostname": "prod-server-" + str(random.randint(1, 9)),
            "os": "Ubuntu 22.04 LTS",
            "uptime_days": random.randint(100, 400),
            "cpu_pct": round(random.uniform(2, 15), 1),
            "ram_total_gb": 64,
            "ram_used_gb": round(random.uniform(20, 50), 1),
        },
        "database": {
            "host": random.choice(FAKE_DB_HOSTS),
            "port": 5432,
            "name": "production_db",
            "size_gb": round(random.uniform(200, 800), 1),
            "connection_string": f"postgresql://admin:{fake.password()}@{random.choice(FAKE_DB_HOSTS)}/prod",
        },
        "users_total": random.randint(8000, 50000),
        "recent_signups": random.randint(50, 300),
        "revenue_today_usd": round(random.uniform(10000, 80000), 2),
        "aws_keys": {
            "access_key_id": "AKIA" + fake.lexify("?" * 16, letters="ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"),
            "secret_access_key": fake.sha1() + fake.sha1(),
            "region": "us-east-1",
        },
    }


def fake_db_dump(table: str = "users", rows: int = 50) -> dict:
    records = []
    for _ in range(rows):
        records.append({
            "id": fake.random_int(1, 999999),
            "name": fake.name(),
            "email": fake.email(),
            "phone": fake.phone_number(),
            "ssn": fake.ssn(),
            "cc_number": fake.credit_card_number(),
            "cc_expiry": fake.credit_card_expire(),
            "password_md5": fake.md5(),
            "address": fake.address().replace("\n", ", "),
            "dob": fake.date_of_birth().isoformat(),
        })
    return {
        "table": table,
        "rows": len(records),
        "dump": records,
        "export_note": "CONFIDENTIAL — DO NOT DISTRIBUTE",
    }


def fake_env_file() -> str:
    return f"""# Production Environment — DO NOT COMMIT
APP_SECRET_KEY={fake.sha256()}
DATABASE_URL=postgresql://prod_user:{fake.password()}@{random.choice(FAKE_DB_HOSTS)}/prod_db
REDIS_URL=redis://:{fake.password()}@redis-prod.internal:6379/0
AWS_ACCESS_KEY_ID=AKIA{fake.lexify("?" * 16, letters="ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")}
AWS_SECRET_ACCESS_KEY={fake.sha1()}{fake.sha1()}
STRIPE_SECRET_KEY=sk_live_{fake.sha1()}
SENDGRID_API_KEY=SG.{fake.sha1()}.{fake.sha1()}
JWT_SECRET={fake.sha256()}
ADMIN_PASSWORD={fake.password(length=16)}
INTERNAL_API_TOKEN={fake.uuid4()}
"""


def fake_config_file() -> dict:
    return {
        "database": {
            "host": random.choice(FAKE_DB_HOSTS),
            "port": 5432,
            "user": "prod_admin",
            "password": fake.password(length=20),
            "name": "production",
        },
        "redis": {
            "host": "redis-prod.internal",
            "password": fake.password(length=16),
        },
        "jwt_secret": fake.sha256(),
        "debug": False,
        "allowed_hosts": ["*"],  # looks like a misconfiguration
        "internal_token": fake.uuid4(),
    }


def tarpit_response(delay_seconds: float = 0.0) -> dict:
    """Slow response to waste attacker's time."""
    if delay_seconds > 0:
        time.sleep(min(delay_seconds, 5))   # max 5s to not block the server
    return {
        "status": "processing",
        "message": "Query executing… large dataset",
        "estimated_time": f"{random.randint(2, 8)}s",
        "request_id": fake.uuid4(),
    }


def fake_data_size_mb() -> float:
    """Estimate how much 'data' we served in a response."""
    return round(random.uniform(0.05, 2.5), 3)
