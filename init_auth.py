import sqlite3
import os
import sys
from dotenv import load_dotenv
from auth.security import get_password_hash

load_dotenv()


def init_db():
    # Require password via environment / .env instead of hardcoding credentials
    email = os.environ.get("PHISHGUARD_DEMO_EMAIL", "analyst@phishguard.local")
    password = os.environ.get("PHISHGUARD_DEMO_PASSWORD", "").strip()
    if not password or password == "change-this-demo-password":
        print("[-] Configuration error: set PHISHGUARD_DEMO_PASSWORD in .env or environment before initializing auth.db.")
        sys.exit(1)

    conn = sqlite3.connect("auth.db")
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            display_name TEXT NOT NULL,
            role TEXT NOT NULL
        )
    ''')
    
    cursor.execute("SELECT id FROM users WHERE email = ?", (email,))
    if cursor.fetchone() is None:
        pwd_hash = get_password_hash(password)
        cursor.execute(
            "INSERT INTO users (email, password_hash, display_name, role) VALUES (?, ?, ?, ?)",
            (email, pwd_hash, "SOC Analyst", "SOC Analyst")
        )
        print(f"[+] User {email} created successfully.")
    else:
        print(f"[i] User {email} already exists.")
        
    conn.commit()
    conn.close()

if __name__ == "__main__":
    init_db()
