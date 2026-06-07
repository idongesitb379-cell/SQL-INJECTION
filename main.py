import os
import sqlite3
import hashlib
import secrets
import re
import logging
from datetime import datetime, timedelta
from fastapi import FastAPI, HTTPException, Header, Request, Response
from pydantic import BaseModel, Field
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

app = FastAPI(title="SQL Injection Prevention System")

# --- LAYER 2: SYSTEM CRYPTOGRAPHY (AES-256-GCM) ---
# Persist an AES-256 key to allow restart-safe encryption/decryption.
KEY_FILE = "enc_key.bin"

def load_or_create_key(path: str = KEY_FILE) -> bytes:
    if os.path.exists(path):
        with open(path, "rb") as f:
            return f.read()
    key = AESGCM.generate_key(bit_length=256)
    with open(path, "wb") as f:
        f.write(key)
    return key

ENCRYPTION_KEY = load_or_create_key()
aesgcm = AESGCM(ENCRYPTION_KEY)

def encrypt_data(plaintext: str) -> str:
    """Encrypts text using AES-256-GCM and outputs a safe hex string."""
    nonce = os.urandom(12)  # Secure initialization vector
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode(), None)
    return (nonce + ciphertext).hex()

def decrypt_data(ciphertext_hex: str) -> str:
    """Decrypts AES-256-GCM hex strings back into readable text."""
    try:
        data = bytes.fromhex(ciphertext_hex)
        nonce = data[:12]
        ciphertext = data[12:]
        return aesgcm.decrypt(nonce, ciphertext, None).decode()
    except Exception:
        raise HTTPException(status_code=500, detail="Data decryption failed.")

# --- DATABASE MANAGEMENT ---
def init_database():
    """Initializes a local secure database engine instantly on startup."""
    conn = sqlite3.connect("secure_vault.db")
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS vault_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            encrypted_ssn TEXT,
            encrypted_card TEXT
        );
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS capabilities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code_hash TEXT UNIQUE,
            template_key TEXT,
            expires_at TEXT
        );
    """)
    conn.commit()
    conn.close()

# Run the database initialization immediately
init_database()

# --- LAYER 1: THE CAPABILITY REGISTRY ---
# We strictly lock database patterns into an immutable dictionary.
# This ensures structural SQL statements can never be manipulated by user input.
CAPABILITY_REGISTRY = {
    "CAP_WRITE_RECORD": "INSERT INTO vault_records (username, encrypted_ssn, encrypted_card) VALUES (?, ?, ?);",
    "CAP_READ_RECORD": "SELECT username, encrypted_ssn, encrypted_card FROM vault_records WHERE username = ?;"
}

# Simple file logger for suspicious activity
logging.basicConfig(filename="sqli_attempts.log", level=logging.INFO,
                    format="%(asctime)s [%(levelname)s] %(message)s")

# SQLi detection heuristics (simple demo rules)
SQLI_PATTERNS = re.compile(r"(--|;\s*--|/\*|\*/|\bUNION\b|\bSELECT\b.*\bFROM\b.*\bINFORMATION_SCHEMA\b|\bOR\b\s+\d+=\d+|\bAND\b\s+\d+=\d+|\bSLEEP\b|\bBENCHMARK\b)", re.IGNORECASE)

def detect_sqli(s: str) -> bool:
    if not s:
        return False
    if SQLI_PATTERNS.search(s):
        logging.warning("SQLi pattern detected: %s", s)
        return True
    return False

def store_capability(code_plain: str, template_key: str, ttl_minutes: int = 60):
    code_hash = hashlib.sha256(code_plain.encode()).hexdigest()
    expires = (datetime.utcnow() + timedelta(minutes=ttl_minutes)).isoformat()
    conn = sqlite3.connect("secure_vault.db")
    cursor = conn.cursor()
    cursor.execute("INSERT OR REPLACE INTO capabilities (code_hash, template_key, expires_at) VALUES (?, ?, ?)",
                   (code_hash, template_key, expires))
    conn.commit()
    conn.close()

def validate_capability(code_plain: str) -> str | None:
    """Return SQL template key if capability is valid and not expired, else None."""
    code_hash = hashlib.sha256(code_plain.encode()).hexdigest()
    conn = sqlite3.connect("secure_vault.db")
    cursor = conn.cursor()
    cursor.execute("SELECT template_key, expires_at FROM capabilities WHERE code_hash = ?", (code_hash,))
    row = cursor.fetchone()
    conn.close()
    if not row:
        return None
    template_key, expires_at = row
    if datetime.fromisoformat(expires_at) < datetime.utcnow():
        return None
    return template_key

# --- DATA TRANSFERS SCHEMAS ---
class RecordInput(BaseModel):
    username: str = Field(..., max_length=30)
    ssn: str
    credit_card: str

# =====================================================================
# --- SECURE APIS ENDPOINTS ---
# =====================================================================

@app.post("/admin/issue_capability", summary="Issue Capability Token")
async def issue_capability(
    request: Request, 
    response: Response, 
    x_admin_secret: str = Header(..., description="Admin secret passkey")
):
    """Issues a short-lived capability token bound to a template key.

    Protect this endpoint with an admin secret passed as header `X-Admin-Secret`.
    Returns a token (opaque) that can be used in the `X-Capability-Code` header.
    """
    ADMIN_SECRET = os.environ.get("ADMIN_SECRET", "demo-admin-secret")
    if x_admin_secret != ADMIN_SECRET:
        raise HTTPException(status_code=403, detail="Admin secret required.")
    
    body = await request.json()
    template_key = body.get("template_key")
    ttl = int(body.get("ttl_minutes", 60))
    if template_key not in CAPABILITY_REGISTRY:
        raise HTTPException(status_code=400, detail="Unknown template key.")
    
    # Create an opaque token and persist its hash
    token = secrets.token_urlsafe(24)
    store_capability(token, template_key, ttl_minutes=ttl)
    return {"token": token, "template_key": template_key, "ttl_minutes": ttl}  


@app.post("/api/vault/store", summary="Secure Store")
async def secure_store(
    input_data: RecordInput,
    x_capability_code: str = Header(..., description="Valid capability token generated by admin")
):
    """Securely encrypts and records identity details."""
    template_key = validate_capability(x_capability_code)
    if not template_key or template_key != "CAP_WRITE_RECORD":
        raise HTTPException(status_code=403, detail="Invalid, expired, or unauthorized capability token.")

    if detect_sqli(input_data.username):
        raise HTTPException(status_code=400, detail="Suspicious payload pattern detected.")

    enc_ssn = encrypt_data(input_data.ssn)
    enc_card = encrypt_data(input_data.credit_card)
    query_template = CAPABILITY_REGISTRY[template_key]

    try:
        conn = sqlite3.connect("secure_vault.db")
        cursor = conn.cursor()
        cursor.execute(query_template, (input_data.username, enc_ssn, enc_card))
        conn.commit()
        conn.close()
        return {"status": "Success", "message": f"Data securely vaulted for user: {input_data.username}."}
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="Username already exists in the secure vault.")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Database operational failure: {str(e)}")


@app.get("/api/vault/retrieve/{username}", summary="Secure Retrieve")
async def secure_retrieve(
    username: str,
    x_capability_code: str = Header(..., description="Valid capability token generated by admin")
):
    """Dynamically reads and decrypts identity details."""
    template_key = validate_capability(x_capability_code)
    if not template_key or template_key != "CAP_READ_RECORD":
        raise HTTPException(status_code=403, detail="Invalid, expired, or unauthorized capability token.")

    if detect_sqli(username):
        raise HTTPException(status_code=400, detail="Malicious path argument blocked.")

    query_template = CAPABILITY_REGISTRY[template_key]

    try:
        conn = sqlite3.connect("secure_vault.db")
        cursor = conn.cursor()
        cursor.execute(query_template, (username,))
        row = cursor.fetchone()
        conn.close()

        if not row:
            raise HTTPException(status_code=404, detail="Requested identity profile not found.")

        decrypted_ssn = decrypt_data(row[1])
        decrypted_card = decrypt_data(row[2])

        return {
            "username": row[0],
            "ssn": decrypted_ssn,
            "credit_card": decrypted_card,
            "decryption_protocol": "AES-256-GCM"
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Internal secure subsystem error: {str(e)}")


@app.post("/demo/attempt", summary="Demo Attempt")
async def demo_attempt(payload: dict):
    """Helper route designed exclusively for video capture to showcase active heuristics."""
    raw_input = str(payload.get("input", ""))
    attack_detected = detect_sqli(raw_input)
    
    return {
        "analyzed_input": raw_input,
        "sqli_detected": attack_detected,
        "action_taken": "Logged to audit trail and dropped" if attack_detected else "Passed checks"
    }