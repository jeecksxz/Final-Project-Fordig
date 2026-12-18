# ======================================================================
# MODUL 2 - PROTECT
# Menulis custody log berantai (hash chain), menjaga head.json yang
# ditandatangani server, membuat Merkle tree per file, dan anchor ke TSA (RFC 3161).
# ======================================================================
import json
import os
import re
import subprocess
import threading
from datetime import datetime, timezone

import requests
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse

from .core import CHUNK_SIZE, GENESIS, TSA_URL, P, canonical, read_jsonl, sha256_bytes, utc_now

# LOCK mencegah dua penulisan chain berjalan bersamaan. Verifier juga memakainya saat membaca
LOCK = threading.RLock()
router = APIRouter()


# Error khusus saat chain/head tidak konsisten. Penulisan baru ditolak supaya hasil tamper tidak ikut disahkan
class ChainError(Exception):
    pass


# ---------- kunci server ----------

# Ambil kunci privat Ed25519 server. Dibuat otomatis saat pertama kali jalan
def server_key(paths=P):
    priv = paths.keys / "server_ed25519.pem"
    if not priv.exists():
        paths.keys.mkdir(parents=True, exist_ok=True)
        key = Ed25519PrivateKey.generate()
        priv.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
        os.chmod(priv, 0o600)
        (paths.keys / "server_pub.pem").write_bytes(key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return serialization.load_pem_private_key(priv.read_bytes(), None)


# Kunci publik server, dipakai untuk mengecek tanda tangan
def server_pub(paths=P):
    return serialization.load_pem_public_key((paths.keys / "server_pub.pem").read_bytes())


# Kunci publik dalam bentuk hex 64 karakter, disimpan di database user
def pub_hex(pub):
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


# Cek tanda tangan Ed25519. Hasil True kalau valid
def verify_sig(pub, sig_hex, message):
    try:
        if isinstance(pub, str):
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub))
        pub.verify(bytes.fromhex(sig_hex), message)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


# ---------- hash chain ----------

# Hash satu entri = SHA-256 JSON kanonik semua field kecuali entry_hash dan sig
def entry_hash(entry):
    body = {k: v for k, v in entry.items() if k not in ("entry_hash", "sig")}
    return sha256_bytes(canonical(body))


# Ambil entri terakhir dari file log
def _last(path):
    rows = read_jsonl(path)
    if not rows:
        return None
    if rows[-1]["obj"] is None:
        raise ChainError(f"{path.name}: baris terakhir rusak, jalankan verifier")
    return rows[-1]["obj"]


# Baca head.json (jumlah entri + hash terakhir chain dan audit)
def read_head(paths=P):
    if not paths.head.exists():
        return None
    try:
        return json.loads(paths.head.read_text(encoding="utf-8"))
    except ValueError:
        return {"_corrupt": True}


# Cek tanda tangan server pada head.json
def head_signature_ok(head, paths=P):
    if not head or "sig" not in head:
        return False
    body = {k: v for k, v in head.items() if k != "sig"}
    return verify_sig(server_pub(paths), head["sig"], canonical(body))


# Perbarui head untuk satu log (chain atau audit) lalu tandatangani ulang dengan kunci server
def _write_head(kind, last, paths):
    head = read_head(paths) or {}
    head.pop("sig", None)
    head.pop("_corrupt", None)
    head.setdefault("chain", {"len": 0, "head": GENESIS})
    head.setdefault("audit", {"len": 0, "head": GENESIS})
    head[kind] = {"len": last["seq"], "head": last["entry_hash"]}
    head["updated_utc"] = utc_now()
    head["sig"] = server_key(paths).sign(canonical(head)).hex()
    tmp = paths.head.with_suffix(".tmp")
    tmp.write_text(json.dumps(head, indent=2), encoding="utf-8")
    os.replace(tmp, paths.head)


# Sebelum menulis, pastikan isi file masih sama dengan head yang ditandatangani. Kalau beda berarti ada tamper
def _check_head(kind, last, paths):
    head = read_head(paths)
    if head is None:
        if last is not None:
            raise ChainError("head.json hilang padahal log berisi entri")
        return
    if head.get("_corrupt") or not head_signature_ok(head, paths):
        raise ChainError("tanda tangan head.json tidak valid")
    rec = head.get(kind, {"len": 0, "head": GENESIS})
    cur_len = last["seq"] if last else 0
    cur_head = last["entry_hash"] if last else GENESIS
    if rec["len"] != cur_len or rec["head"] != cur_head:
        raise ChainError(f"{kind}.jsonl tidak cocok dengan head terakhir yang ditandatangani")


# Inti hash chain: buat entri baru dengan seq, waktu, prev_hash, entry_hash, tanda tangan, lalu tulis + fsync
def _append(kind, record, signer=None, paths=P):
    path = paths.chain if kind == "chain" else paths.audit
    with LOCK:
        last = _last(path)
        _check_head(kind, last, paths)
        entry = {"seq": last["seq"] + 1 if last else 1, "time_utc": utc_now(), **record,
                 "prev_hash": last["entry_hash"] if last else GENESIS}
        entry["entry_hash"] = entry_hash(entry)
        if signer is not None:
            entry["sig"] = signer.sign(bytes.fromhex(entry["entry_hash"])).hex()
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())
        _write_head(kind, entry, paths)
        return entry


# Tulis kejadian custody (upload, transfer, review, dll). Ditandatangani kunci user pelakunya
def append_custody(action, user, case_id=None, file_sha256=None, details=None, paths=P):
    record = {"action": action, "actor": user["username"], "role": user["role"],
              "case_id": case_id, "file_sha256": file_sha256, "details": details or {}}
    return _append("chain", record, signer=user["key"], paths=paths)


# Tulis log akses (login, view, download). Ikut berantai tapi tanpa tanda tangan user
def append_audit(actor, action, target=None, ip=None, details=None, paths=P):
    record = {"action": action, "actor": actor, "target": target, "ip": ip, "details": details or {}}
    return _append("audit", record, paths=paths)


# ---------- Merkle tree ----------

# Merkle tree tahap 1: hash setiap blok 4 KB file
def merkle_leaves(path, chunk_size=CHUNK_SIZE):
    leaves = []
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(chunk_size), b""):
            leaves.append(sha256_bytes(block))
    return leaves or [sha256_bytes(b"")]


# Merkle tree tahap 2: gabungkan hash berpasangan sampai tersisa satu root
def merkle_root(leaves):
    level = [bytes.fromhex(x) for x in leaves]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [bytes.fromhex(sha256_bytes(level[i] + level[i + 1])) for i in range(0, len(level), 2)]
    return level[0].hex()


# Simpan daftar hash blok ke merkle/<sha256>.json, kembalikan root-nya
def save_merkle(sha, leaves, paths=P):
    root = merkle_root(leaves)
    data = {"file_sha256": sha, "chunk_size": CHUNK_SIZE, "root": root, "leaves": leaves}
    (paths.merkle / f"{sha}.json").write_text(json.dumps(data), encoding="utf-8")
    return root


# Baca catatan Merkle sebuah file
def load_merkle(sha, paths=P):
    f = paths.merkle / f"{sha}.json"
    if not f.exists():
        return None
    try:
        return json.loads(f.read_text(encoding="utf-8"))
    except ValueError:
        return None


# ---------- anchor RFC 3161 ----------

# Panggil perintah openssl ts (dipakai untuk RFC 3161)
def _openssl(*args):
    return subprocess.run(["openssl", "ts", *args], check=True, capture_output=True, text=True)


# Ambil waktu dari output openssl, misal "Dec 17 23:06:30.76 2026 GMT". Pecahan detik dibuang
def parse_tsa_time(text):
    m = re.search(r"Time stamp: (.+)", text)
    if not m:
        return None
    raw = m.group(1).strip()
    try:
        dt = datetime.strptime(re.sub(r"\.\d+", "", raw), "%b %d %H:%M:%S %Y %Z")
    except ValueError:
        return raw
    return dt.replace(tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# Anchor: kirim hash terakhir chain ke TSA, simpan token .tsr sebagai bukti waktu dari pihak ketiga
def anchor_now(actor, paths=P):
    with LOCK:
        last = _last(paths.chain)
    if not last:
        raise ChainError("chain masih kosong")
    stem = paths.anchors / f"anchor_{last['seq']:05d}"
    data_file, tsq, tsr = stem.with_suffix(".txt"), stem.with_suffix(".tsq"), stem.with_suffix(".tsr")
    data_file.write_text(last["entry_hash"], encoding="ascii")
    _openssl("-query", "-data", str(data_file), "-sha256", "-cert", "-out", str(tsq))
    resp = requests.post(TSA_URL, data=tsq.read_bytes(), timeout=20,
                         headers={"Content-Type": "application/timestamp-query"})
    resp.raise_for_status()
    tsr.write_bytes(resp.content)
    gen_time = parse_tsa_time(_openssl("-reply", "-in", str(tsr), "-text").stdout)
    rec = {"seq": last["seq"], "entry_hash": last["entry_hash"], "tsa": TSA_URL, "tsa_time_utc": gen_time,
           "tsr": tsr.name, "data": data_file.name, "by": actor, "time_utc": utc_now()}
    with open(paths.anchors / "anchors.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")
    return rec


# Daftar anchor yang pernah dibuat
def list_anchors(paths=P):
    return [r["obj"] for r in read_jsonl(paths.anchors / "anchors.jsonl") if r["obj"]]


# Cek token TSA. Butuh tsa_cacert.pem dan tsa.crt di folder anchors, kalau tidak ada hasilnya None
def verify_anchor_token(rec, paths=P):
    ca, cert = paths.anchors / "tsa_cacert.pem", paths.anchors / "tsa.crt"
    if not (ca.exists() and cert.exists()):
        return None
    try:
        _openssl("-verify", "-data", str(paths.anchors / rec["data"]), "-in", str(paths.anchors / rec["tsr"]),
                 "-CAfile", str(ca), "-untrusted", str(cert))
        return True
    except (subprocess.CalledProcessError, KeyError):
        return False


# Hanya admin dan reviewer yang boleh anchor
def _anchor_user(request: Request):
    from .extract import current_user
    user = current_user(request)
    if user["role"] not in ("admin", "reviewer"):
        raise HTTPException(status_code=403, detail="Role tidak diizinkan")
    return user


# Route tombol Anchor di halaman verifikasi
@router.post("/anchor")
def anchor_route(user=Depends(_anchor_user)):
    # Anchor hanya untuk kondisi utuh, supaya yang dicap TSA bukan chain yang sudah diubah
    from .detect import verify
    if verify()["status"] != "OK":
        return RedirectResponse("/verify?err=Anchor ditolak: locker sedang TAMPERED. "
                                "Anchor hanya untuk kondisi utuh, pulihkan atau reset dulu", status_code=303)
    try:
        rec = anchor_now(user["username"])
        return RedirectResponse(f"/verify?msg=Head chain seq {rec['seq']} sudah di-anchor ke TSA "
                                f"({rec['tsa_time_utc']})", status_code=303)
    except Exception as e:
        return RedirectResponse(f"/verify?err=Anchor gagal: {e}", status_code=303)