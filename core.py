"""Secure classroom voting core. Python 3.10+."""
import base64
import hashlib
import hmac
import os
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BASE = Path(__file__).resolve().parent
AUTH_DB = BASE / 'students.sqlite3'
VOTE_DB = BASE / 'ballots.sqlite3'
KEY_FILE = BASE / '.aes_key'
CANDIDATES = ('Sara', 'Lina', 'Nora')

class VoteError(ValueError):
    pass

@contextmanager
def connect(path):
    con = sqlite3.connect(path, timeout=15, isolation_level=None)
    con.execute('PRAGMA busy_timeout=15000')
    try:
        yield con
    finally:
        con.close()

def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 250000)
    return base64.b64encode(salt + derived).decode()

def verify_password(password, encoded):
    raw = base64.b64decode(encoded)
    expected = hashlib.pbkdf2_hmac('sha256', password.encode(), raw[:16], 250000)
    return hmac.compare_digest(expected, raw[16:])

def init_databases():
    with connect(AUTH_DB) as db:
        db.execute('CREATE TABLE IF NOT EXISTS students (username TEXT PRIMARY KEY, password_hash TEXT NOT NULL, issued INTEGER NOT NULL DEFAULT 0)')
    with connect(VOTE_DB) as db:
        db.execute('CREATE TABLE IF NOT EXISTS tokens (token_hash TEXT PRIMARY KEY, used INTEGER NOT NULL DEFAULT 0)')
        db.execute('CREATE TABLE IF NOT EXISTS votes (id INTEGER PRIMARY KEY AUTOINCREMENT, nonce BLOB NOT NULL, ciphertext BLOB NOT NULL)')
    get_key()

def get_key():
    env = os.getenv('VOTING_AES_KEY')
    if env:
        key = base64.b64decode(env, validate=True)
    elif KEY_FILE.exists():
        key = base64.b64decode(KEY_FILE.read_text().strip(), validate=True)
    else:
        key = AESGCM.generate_key(bit_length=256)
        # Local prototype only: store separately from DB; protect with OS permissions.
        fd = os.open(KEY_FILE, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'w') as f:
            f.write(base64.b64encode(key).decode())
    if len(key) != 32:
        raise ValueError('AES key must be 256 bits')
    return key

def add_student(username, password):
    if not username.strip() or len(password) < 6:
        raise ValueError('Username required; password minimum 6 characters')
    with connect(AUTH_DB) as db:
        db.execute('INSERT INTO students(username,password_hash) VALUES (?,?)', (username, hash_password(password)))

def authenticate(username, password):
    with connect(AUTH_DB) as db:
        row = db.execute('SELECT password_hash FROM students WHERE username=?', (username,)).fetchone()
    return bool(row and verify_password(password, row[0]))

def issue_token(username, password):
    if not authenticate(username, password):
        raise VoteError('Invalid student credentials')
    with connect(AUTH_DB) as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT issued FROM students WHERE username=?', (username,)).fetchone()
        if not row or row[0]:
            db.rollback()
            raise VoteError('A token has already been issued to this student')
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        # Independent token registry; does not store the student's identity.
        try:
            with connect(VOTE_DB) as votes:
                votes.execute('INSERT INTO tokens(token_hash) VALUES (?)', (token_hash,))
            db.execute('UPDATE students SET issued=1 WHERE username=?', (username,))
            db.commit()
        except Exception:
            db.rollback()
            with connect(VOTE_DB) as votes:
                votes.execute('DELETE FROM tokens WHERE token_hash=? AND used=0', (token_hash,))
            raise
    return token

def validate_token(token):
    digest = hashlib.sha256(token.encode()).hexdigest()
    with connect(VOTE_DB) as db:
        row = db.execute('SELECT used FROM tokens WHERE token_hash=?', (digest,)).fetchone()
    return bool(row and not row[0])

def deadline_passed(deadline, now=None):
    if deadline.tzinfo is None:
        raise ValueError('Deadline must be timezone-aware')
    now = now or datetime.now(timezone.utc)
    return now >= deadline

def submit_vote(token, candidate, deadline, now=None):
    if candidate not in CANDIDATES:
        raise VoteError('Invalid candidate')
    if deadline_passed(deadline, now):
        raise VoteError('Voting is closed')
    digest = hashlib.sha256(token.encode()).hexdigest()
    nonce = os.urandom(12)
    ciphertext = AESGCM(get_key()).encrypt(nonce, candidate.encode(), None)
    with connect(VOTE_DB) as db:
        try:
            db.execute('BEGIN IMMEDIATE')
            # Recheck time after lock; prevents late submissions queued behind another transaction.
            if deadline_passed(deadline, now):
                raise VoteError('Voting is closed')
            changed = db.execute('UPDATE tokens SET used=1 WHERE token_hash=? AND used=0', (digest,)).rowcount
            if changed != 1:
                raise VoteError('Invalid or already used token')
            db.execute('INSERT INTO votes(nonce,ciphertext) VALUES (?,?)', (nonce, ciphertext))
            db.commit()
        except Exception:
            db.rollback()
            raise

def get_results(deadline, admin_authorized=False, now=None):
    if not admin_authorized:
        raise VoteError('Administrator authorization required')
    if not deadline_passed(deadline, now):
        raise VoteError('Results available only after voting closes')
    counts = {name: 0 for name in CANDIDATES}
    aes = AESGCM(get_key())
    with connect(VOTE_DB) as db:
        rows = db.execute('SELECT nonce,ciphertext FROM votes').fetchall()
    for nonce, ciphertext in rows:
        candidate = aes.decrypt(nonce, ciphertext, None).decode()
        if candidate not in counts:
            raise VoteError('Unexpected candidate in stored vote')
        counts[candidate] += 1
    maximum = max(counts.values())
    winners = [name for name, count in counts.items() if count == maximum] if maximum else []
    return counts, winners
