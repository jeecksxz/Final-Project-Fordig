# ======================================================================
# CORE 
# Utilitas bersama dipakai semua modul: lokasi folder data, waktu UTC,
# hash SHA-256, JSON kanonik, pembaca file JSONL, notifikasi, dan render template.
# ======================================================================
import hashlib
import json
import os
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.templating import Jinja2Templates

# Lokasi folder, bisa diubah lewat environment variable
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("LOCKER_DATA", BASE_DIR / "data"))
REPLICA_DIR = os.environ.get("LOCKER_REPLICA")
PUBLIC_URL = os.environ.get("LOCKER_PUBLIC_URL", "http://localhost:8000").rstrip("/")
TSA_URL = os.environ.get("LOCKER_TSA_URL", "https://freetsa.org/tsr")
CHUNK_SIZE = 4096
GENESIS = "0" * 64


# Semua path file data dikumpulkan di satu tempat supaya modul lain tidak hardcode path
class Paths:
    def __init__(self, base, replica=None):
        self.base = Path(base)
        self.evidence = self.base / "evidence"
        self.replica = Path(replica) if replica else self.base / "replica"
        self.merkle = self.base / "merkle"
        self.quarantine = self.base / "quarantine"
        self.keys = self.base / "keys"
        self.reports = self.base / "reports"
        self.anchors = self.base / "anchors"
        self.chain = self.base / "chain.jsonl"
        self.audit = self.base / "audit.jsonl"
        self.head = self.base / "head.json"
        self.db = self.base / "users.db"
        self.alerts = self.base / "alerts.jsonl"

    def ensure(self):
        for d in (self.base, self.evidence, self.replica, self.merkle, self.quarantine,
                  self.keys, self.reports, self.anchors):
            d.mkdir(parents=True, exist_ok=True)
        return self


# Objek Paths default yang dipakai aplikasi
P = Paths(DATA_DIR, REPLICA_DIR)


# Waktu sekarang dalam UTC, format ISO 8601 dengan milidetik dan akhiran Z
def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


# Ubah timestamp epoch (misal mtime file) ke format UTC yang sama
def epoch_to_utc(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


# Kebalikan epoch_to_utc, dipakai untuk menghitung selisih waktu
def utc_to_epoch(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc).timestamp()


# WIB hanya untuk tampilan. Data tetap disimpan dalam UTC karena ikut di-hash
WIB = timezone(timedelta(hours=7))
BULAN = ["Jan", "Feb", "Mar", "Apr", "Mei", "Jun", "Jul", "Agu", "Sep", "Okt", "Nov", "Des"]


# Ubah string UTC (dengan atau tanpa milidetik) ke teks WIB, misal "18 Des 2026 06:06:30 WIB"
def to_wib(s):
    if not s:
        return ""
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            w = datetime.strptime(str(s), fmt).replace(tzinfo=timezone.utc).astimezone(WIB)
            return f"{w.day} {BULAN[w.month - 1]} {w.year} {w:%H:%M:%S} WIB"
        except ValueError:
            continue
    return ""


# UTC diikuti WIB dalam kurung, untuk kalimat
def utc_wib(s):
    w = to_wib(s)
    return f"{s} ({w})" if w else str(s or "")


# JSON kanonik: key diurutkan, tanpa spasi. Wajib supaya hash selalu sama untuk isi yang sama
def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# SHA-256 dari bytes
def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


# SHA-256 file dibaca per 1 MB, aman untuk file besar
def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


# Baca file JSONL baris per baris. Baris rusak tidak bikin crash, tapi ditandai error
def read_jsonl(path):
    rows = []
    if not Path(path).exists():
        return rows
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for n, raw in enumerate(f, 1):
            raw = raw.rstrip("\n")
            if not raw.strip():
                continue
            try:
                obj = json.loads(raw)
                if not isinstance(obj, dict):
                    raise ValueError("bukan objek")
                rows.append({"line": n, "raw": raw, "obj": obj, "error": None})
            except ValueError as e:
                rows.append({"line": n, "raw": raw, "obj": None, "error": str(e)})
    return rows


# Daftar notifikasi tamper di memori, dibaca halaman web lewat /api/alerts
ALERTS = []
_alert_lock = threading.Lock()


# Tambah notifikasi baru dan simpan juga ke alerts.jsonl
def push_alert(kind, message, details=None, paths=None):
    paths = paths or P
    with _alert_lock:
        alert = {"id": len(ALERTS) + 1, "time_utc": utc_now(), "kind": kind,
                 "message": message, "details": details or {}}
        ALERTS.append(alert)
        try:
            with open(paths.alerts, "a", encoding="utf-8") as f:
                f.write(json.dumps(alert, ensure_ascii=False) + "\n")
        except OSError:
            pass
        return alert


# Potong string panjang (misal hash) untuk tampilan
def short(value, n=12):
    value = str(value or "")
    return value if len(value) <= n else value[:n] + "…"


# Template HTML Jinja2
templates = Jinja2Templates(directory=str(BASE_DIR / "app" / "templates"))
templates.env.filters["short"] = short
templates.env.filters["wib"] = to_wib
templates.env.filters["utcwib"] = utc_wib


# Render template dengan user, pesan sukses (msg), dan pesan error (err) dari query string
def render(request, name, user=None, status_code=200, **ctx):
    ctx.setdefault("msg", request.query_params.get("msg"))
    ctx.setdefault("err", request.query_params.get("err"))
    return templates.TemplateResponse(request, name, {"user": user, **ctx}, status_code=status_code)