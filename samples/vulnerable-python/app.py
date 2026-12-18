"""INTENTIONALLY VULNERABLE demo code for SENTINEL X. Never deploy. All values are fake."""
import hashlib
import subprocess

import yaml

DB_PASSWORD = "demo-not-a-real-password-123"  # B105 demo hardcoded credential (fake)


def run_ping(host: str) -> str:
    return subprocess.check_output("ping -c 1 " + host, shell=True).decode()  # B602 shell injection


def load_config(text: str):
    return yaml.load(text, Loader=yaml.Loader)  # B506 unsafe yaml load


def fingerprint(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()  # B324 weak hash


def get_user(cur, name: str):
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")  # SQL injection (demo)


def calc(expr: str):
    return eval(expr)  # code injection (demo)
