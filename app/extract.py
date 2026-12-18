# ======================================================================
# MODUL 3 - EXTRACT (Orang 4)
# Login, role, kunci Ed25519 per user, audit log setiap akses,
# dan two-person rule untuk download bukti.
# ======================================================================
import json
import re
import secrets
import sqlite3
from contextlib import closing

import bcrypt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse

from . import protect
from .core import P, push_alert, render, utc_now

router = APIRouter()
# Tiga role yang tersedia
ROLES = ("examiner", "reviewer", "admin")
# User default yang dibuat otomatis kalau database masih kosong. Ganti password sebelum demo
DEFAULT_USERS = [("admin", "admin123", "admin"),
                 ("examiner1", "examiner123", "examiner"),
                 ("examiner2", "examiner123", "examiner"),
                 ("reviewer1", "reviewer123", "reviewer")]
# Sesi login disimpan di memori: token cookie -> data user + kunci privat yang sudah dibuka
SESSIONS = {}


# ---------- database ----------

# Koneksi SQLite + buat tabel users dan requests kalau belum ada
def db(paths=P):
    con = sqlite3.connect(paths.db, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("""CREATE TABLE IF NOT EXISTS users(
        username TEXT PRIMARY KEY, pw_hash TEXT NOT NULL, role TEXT NOT NULL,
        pubkey TEXT NOT NULL, enc_key BLOB NOT NULL, created_utc TEXT NOT NULL)""")
    con.execute("""CREATE TABLE IF NOT EXISTS requests(
        id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT, file_sha256 TEXT, requester TEXT,
        reason TEXT, status TEXT, approver TEXT, created_utc TEXT, decided_utc TEXT)""")
    return con


# Buat user: hash password bcrypt, buat keypair Ed25519, kunci privat dienkripsi dengan password user
def create_user(username, password, role, paths=P):
    if role not in ROLES:
        raise ValueError("role tidak dikenal")
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{3,32}", username):
        raise ValueError("username 3-32 karakter: huruf, angka, _ . -")
    if len(password) < 6:
        raise ValueError("password minimal 6 karakter")
    key = Ed25519PrivateKey.generate()
    enc = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.BestAvailableEncryption(password.encode()))
    pw_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
    with closing(db(paths)) as con, con:
        con.execute("INSERT INTO users VALUES (?,?,?,?,?,?)",
                    (username, pw_hash, role, protect.pub_hex(key.public_key()), enc, utc_now()))
    export_pubkeys(paths)


# Daftar user tanpa data rahasia
def list_users(paths=P):
    with closing(db(paths)) as con:
        return [dict(r) for r in con.execute(
            "SELECT username, role, pubkey, created_utc FROM users ORDER BY role, username")]


# Peta username -> kunci publik, dipakai verifier untuk cek tanda tangan tiap entri
def pubkeys(paths=P):
    return {u["username"]: u["pubkey"] for u in list_users(paths)}


# Simpan semua kunci publik ke keys/pubkeys.json untuk verifikasi di luar aplikasi
def export_pubkeys(paths=P):
    data = {u["username"]: {"role": u["role"], "pubkey": u["pubkey"]} for u in list_users(paths)}
    (paths.keys / "pubkeys.json").write_text(json.dumps(data, indent=2), encoding="utf-8")


# Buat user default saat pertama kali jalan
def ensure_default_users(paths=P):
    if list_users(paths):
        return
    for username, password, role in DEFAULT_USERS:
        create_user(username, password, role, paths)
    print("[locker] user default dibuat: " + ", ".join(f"{u}/{p}" for u, p, _ in DEFAULT_USERS))


# Cek password lalu buka kunci privat user. Hasilnya dict user yang dipakai semua modul
def authenticate(username, password, paths=P):
    with closing(db(paths)) as con:
        row = con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if not row or not bcrypt.checkpw(password.encode(), row["pw_hash"].encode()):
        return None
    key = serialization.load_pem_private_key(row["enc_key"], password.encode())
    return {"username": row["username"], "role": row["role"], "key": key}


# ---------- sesi dan role ----------

# Dependency FastAPI: ambil user dari cookie, kalau belum login arahkan ke /login
def current_user(request: Request):
    user = SESSIONS.get(request.cookies.get("session", ""))
    if not user:
        raise HTTPException(status_code=303, headers={"Location": "/login"})
    return user


# Dependency FastAPI: hanya role tertentu yang boleh mengakses endpoint
def require(*roles):
    def dep(user=Depends(current_user)):
        if user["role"] not in roles:
            raise HTTPException(status_code=403, detail=f"Butuh role: {', '.join(roles)}")
        return user
    return dep


# ---------- audit log ----------

# Catat akses ke audit.jsonl. Kalau audit log sudah di-tamper, catatan ditolak dan muncul notifikasi
def audit(request, actor, action, target=None, details=None, paths=P):
    actor = actor["username"] if isinstance(actor, dict) else actor
    ip = request.client.host if request is not None and request.client else None
    try:
        return protect.append_audit(actor, action, target, ip, details, paths)
    except protect.ChainError as e:
        push_alert("audit_blocked", f"Audit log menolak entri baru: {e}",
                   {"actor": actor, "action": action, "target": target}, paths)
        return None


# Semua entri audit yang valid
def audit_entries(paths=P):
    from .core import read_jsonl
    return [r["obj"] for r in read_jsonl(paths.audit) if r["obj"]]


# ---------- two-person rule untuk download ----------

# Two-person rule langkah 1: examiner minta izin download dengan alasan
def create_request(user, case_id, sha, reason, paths=P):
    with closing(db(paths)) as con, con:
        cur = con.execute("INSERT INTO requests(case_id, file_sha256, requester, reason, status, created_utc) "
                          "VALUES (?,?,?,?, 'pending', ?)", (case_id, sha, user["username"], reason, utc_now()))
        rid = cur.lastrowid
    protect.append_custody("download_request", user, case_id, sha, {"request_id": rid, "reason": reason}, paths)
    return rid


# Two-person rule langkah 2: reviewer lain setuju atau tolak. Tidak boleh memutuskan permintaan sendiri
def decide_request(user, rid, approve, paths=P):
    with closing(db(paths)) as con:
        row = con.execute("SELECT * FROM requests WHERE id=?", (rid,)).fetchone()
    if not row or row["status"] != "pending":
        raise ValueError("permintaan tidak ditemukan atau sudah diputuskan")
    if row["requester"] == user["username"]:
        raise ValueError("two-person rule: tidak boleh menyetujui permintaan sendiri")
    status = "approved" if approve else "rejected"
    with closing(db(paths)) as con, con:
        con.execute("UPDATE requests SET status=?, approver=?, decided_utc=? WHERE id=?",
                    (status, user["username"], utc_now(), rid))
    protect.append_custody(f"download_{status}", user, row["case_id"], row["file_sha256"],
                           {"request_id": rid, "requester": row["requester"]}, paths)


# Two-person rule langkah 3: izin dipakai saat download dan hanya berlaku sekali
def consume_approval(user, sha, paths=P):
    with closing(db(paths)) as con, con:
        row = con.execute("SELECT id FROM requests WHERE requester=? AND file_sha256=? AND status='approved' "
                          "ORDER BY id LIMIT 1", (user["username"], sha)).fetchone()
        if not row:
            return None
        con.execute("UPDATE requests SET status='used' WHERE id=?", (row["id"],))
        return row["id"]


# Daftar permintaan download untuk ditampilkan di halaman kasus
def list_requests(case_id=None, paths=P):
    with closing(db(paths)) as con:
        if case_id:
            rows = con.execute("SELECT * FROM requests WHERE case_id=? ORDER BY id DESC", (case_id,))
        else:
            rows = con.execute("SELECT * FROM requests ORDER BY id DESC")
        return [dict(r) for r in rows]


# ---------- route ----------

# Halaman login
@router.get("/login")
def login_page(request: Request):
    return render(request, "login.html")


# Proses login. Gagal atau berhasil sama-sama dicatat di audit
@router.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...)):
    user = authenticate(username, password)
    if not user:
        audit(request, username, "login_failed")
        return render(request, "login.html", err="Username atau password salah", status_code=401)
    token = secrets.token_urlsafe(32)
    SESSIONS[token] = user
    audit(request, user, "login", details={"role": user["role"]})
    resp = RedirectResponse("/", status_code=303)
    resp.set_cookie("session", token, httponly=True, samesite="lax")
    return resp


# Logout
@router.get("/logout")
def logout(request: Request):
    user = SESSIONS.pop(request.cookies.get("session", ""), None)
    if user:
        audit(request, user, "logout")
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie("session")
    return resp


# Halaman kelola user (admin)
@router.get("/users")
def users_page(request: Request, user=Depends(require("admin"))):
    return render(request, "users.html", user, users=list_users(), roles=ROLES)


# Tambah user baru (admin)
@router.post("/users")
def users_create(request: Request, username: str = Form(...), password: str = Form(...),
                 role: str = Form(...), user=Depends(require("admin"))):
    try:
        create_user(username.strip(), password, role)
        audit(request, user, "user_created", username, {"role": role})
        return RedirectResponse(f"/users?msg=User {username} dibuat", status_code=303)
    except (ValueError, sqlite3.IntegrityError) as e:
        return RedirectResponse(f"/users?err={e}", status_code=303)


# Kirim permintaan download
@router.post("/requests")
def request_download(request: Request, case_id: str = Form(...), file_sha256: str = Form(...),
                     reason: str = Form(...), user=Depends(require("examiner", "admin"))):
    try:
        create_request(user, case_id, file_sha256, reason)
        return RedirectResponse(f"/cases/{case_id}?msg=Permintaan download dikirim, tunggu persetujuan",
                                status_code=303)
    except protect.ChainError as e:
        return RedirectResponse(f"/cases/{case_id}?err={e}", status_code=303)


# Setujui atau tolak permintaan download
@router.post("/requests/{rid}/{decision}")
def request_decide(rid: int, decision: str, case_id: str = Form(...),
                   user=Depends(require("reviewer", "admin"))):
    if decision not in ("approve", "reject"):
        raise HTTPException(status_code=404)
    try:
        decide_request(user, rid, decision == "approve")
        return RedirectResponse(f"/cases/{case_id}?msg=Permintaan #{rid} diputuskan", status_code=303)
    except (ValueError, protect.ChainError) as e:
        return RedirectResponse(f"/cases/{case_id}?err={e}", status_code=303)
