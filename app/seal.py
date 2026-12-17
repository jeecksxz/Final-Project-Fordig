# ======================================================================
# MODUL 5 - REPORT, bagian segel
# Segel laporan (tanda tangan + QR), halaman cek publik /check, dan chain explorer /chain.
# ======================================================================
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Request
from reportlab.graphics.barcode.qr import QrCodeWidget
from reportlab.graphics.shapes import Drawing
from reportlab.lib.units import mm

from . import detect, extract, protect
from .core import PUBLIC_URL, P, canonical, read_jsonl, render, utc_now

router = APIRouter()


# Segel: tandatangani {kasus, jumlah entri, head hash, waktu} lalu buat URL /check untuk QR
def make_seal(case_id, paths=P):
    head = protect.read_head(paths) or {}
    chain = head.get("chain", {"len": 0, "head": "0" * 64})
    payload = {"case": case_id, "n": chain["len"], "h": chain["head"], "t": utc_now()}
    sig = protect.server_key(paths).sign(canonical(payload)).hex()
    url = f"{PUBLIC_URL}/check?{urlencode({**payload, 's': sig})}"
    return payload, sig, url


# Cek tanda tangan segel dan apakah entri chain tersebut masih sama
def check_seal(payload, sig, paths=P):
    seal_ok = protect.verify_sig(protect.server_pub(paths), sig, canonical(payload)) if sig else False
    entry = next((r["obj"] for r in read_jsonl(paths.chain)
                  if r["obj"] and r["obj"].get("seq") == payload["n"]), None)
    entry_ok = bool(entry and entry.get("entry_hash") == payload["h"])
    return seal_ok, entry_ok


# Gambar QR code untuk PDF
def qr_drawing(data, size=34 * mm):
    w = QrCodeWidget(data)
    x1, y1, x2, y2 = w.getBounds()
    d = Drawing(size, size, transform=[size / (x2 - x1), 0, 0, size / (y2 - y1), 0, 0])
    d.add(w)
    return d


# Halaman publik hasil scan QR, tidak perlu login
@router.get("/check")
def public_check(request: Request, case: str = "", n: int = 0, h: str = "", t: str = "", s: str = ""):
    payload = {"case": case, "n": n, "h": h, "t": t}
    seal_ok, entry_ok = check_seal(payload, s)
    res = detect.verify()
    extract.audit(request, "public", "seal_check", case, {"seal_ok": seal_ok, "entry_ok": entry_ok})
    return render(request, "check.html", None, payload=payload, seal_ok=seal_ok, entry_ok=entry_ok,
                  locker_status=res["status"], summary=res["summary"])


# Chain explorer: tampilkan entri sebagai blok berwarna sesuai hasil verifikasi
@router.get("/chain")
def chain_explorer(request: Request, user=Depends(extract.current_user)):
    res = detect.verify()
    extract.audit(request, user, "view_chain")
    return render(request, "chain.html", user, res=res)
