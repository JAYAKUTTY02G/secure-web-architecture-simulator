import os
import sqlite3
import secrets
import hashlib
import hmac
import time
import random

DB_NAME = "auth.db"
MAX_FAILED_ATTEMPTS = 3
LOCK_TIME_SECONDS = 300
OTP_VALID_SECONDS = 120

def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until REAL NOT NULL DEFAULT 0,
            otp_enabled INTEGER NOT NULL DEFAULT 1,
            otp_code TEXT,
            otp_expires_at REAL
        )
    """)
    conn.commit()
    return conn

def hash_password(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        200000
    ).hex()

def register_user(conn, username, password, otp_enabled=True):
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."

    existing = conn.execute(
        "SELECT username FROM users WHERE username = ?",
        (username,)
    ).fetchone()

    if existing:
        return False, "Username already exists."

    salt = secrets.token_bytes(16)
    password_hash = hash_password(password, salt)

    conn.execute(
        """INSERT INTO users
           (username, password_hash, salt, failed_attempts, locked_until, otp_enabled)
           VALUES (?, ?, ?, 0, 0, ?)""",
        (username, password_hash, salt.hex(), int(otp_enabled))
    )
    conn.commit()
    return True, "Registration successful."

def login_user(conn, username, password):
    user = conn.execute(
        """SELECT password_hash, salt, failed_attempts, locked_until, otp_enabled
           FROM users WHERE username = ?""",
        (username,)
    ).fetchone()

    if not user:
        return False, "Invalid username or password."

    stored_hash, salt_hex, failed_attempts, locked_until, otp_enabled = user
    now = time.time()

    if locked_until > now:
        return False, "Account temporarily locked due to failed attempts."

    salt = bytes.fromhex(salt_hex)
    computed_hash = hash_password(password, salt)

    if not hmac.compare_digest(computed_hash, stored_hash):
        failed_attempts += 1
        if failed_attempts >= MAX_FAILED_ATTEMPTS:
            conn.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = ? WHERE username = ?",
                (now + LOCK_TIME_SECONDS, username)
            )
            conn.commit()
            return False, "Too many failed attempts. Account locked."

        conn.execute(
            "UPDATE users SET failed_attempts = ? WHERE username = ?",
            (failed_attempts, username)
        )
        conn.commit()
        return False, f"Invalid password. Failed attempts: {failed_attempts}."

    conn.execute(
        "UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE username = ?",
        (username,)
    )

    if otp_enabled:
        otp = f"{random.randint(0, 999999):06d}"
        expires_at = now + OTP_VALID_SECONDS
        conn.execute(
            "UPDATE users SET otp_code = ?, otp_expires_at = ? WHERE username = ?",
            (otp, expires_at, username)
        )
        conn.commit()
        return True, otp

    conn.commit()
    return True, "Login successful."

def verify_otp(conn, username, otp_input):
    user = conn.execute(
        "SELECT otp_code, otp_expires_at FROM users WHERE username = ?",
        (username,)
    ).fetchone()

    if not user:
        return False, "User not found."

    otp_code, otp_expires_at = user
    now = time.time()

    if not otp_code:
        return False, "No OTP pending verification."

    if now > otp_expires_at:
        return False, "OTP expired."

    if otp_input != otp_code:
        return False, "Invalid OTP."

    conn.execute(
        "UPDATE users SET otp_code = NULL, otp_expires_at = NULL WHERE username = ?",
        (username,)
    )
    conn.commit()
    return True, "OTP verified. Login complete."

def main():
    conn = get_db()

    while True:
        print("\n1. Register")
        print("2. Login")
        print("3. Verify OTP")
        print("4. Exit")

        choice = input("Choose an option: ").strip()

        if choice == "1":
            username = input("Username: ").strip()
            password = input("Password: ").strip()
            otp_choice = input("Enable OTP? (y/n): ").strip().lower()
            ok, msg = register_user(conn, username, password, otp_enabled=(otp_choice == "y"))
            print(msg)

        elif choice == "2":
            username = input("Username: ").strip()
            password = input("Password: ").strip()
            ok, msg = login_user(conn, username, password)

            if ok and len(msg) == 6 and msg.isdigit():
                print("Password verified.")
                print(f"OTP for demo purposes: {msg}")
            else:
                print(msg)

        elif choice == "3":
            username = input("Username: ").strip()
            otp = input("OTP: ").strip()
            ok, msg = verify_otp(conn, username, otp)
            print(msg)

        elif choice == "4":
            print("thankyou")
            break

        else:
            print("Invalid option.")

    conn.close()

if __name__ == "__main__":
    main()