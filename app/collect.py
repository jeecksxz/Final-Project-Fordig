
# ======================================================================
# MODUL 1 - COLLECT (Orang 2)
# Menerima bukti tanpa mengubahnya: buka kasus, upload + SHA-256 streaming,
# simpan di evidence/<sha256>, triage otomatis, halaman kasus/bukti, dan download.
# ======================================================================
import hashlib
import math
import os
import re
import secrets
import shutil
from collections import Counter

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, RedirectResponse

from . import extract, protect
from .core import P, push_alert, read_jsonl, render, sha256_file

router = APIRouter()
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
CASE_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")

# Tanda tangan format file (magic bytes) dan ekstensi yang wajar untuk tiap format
MAGIC = [
    (b"%PDF", "pdf", {"pdf"}),
    (b"\x89PNG\r\n\x1a\n", "png", {"png"}),
    (b"\xff\xd8\xff", "jpeg", {"jpg", "jpeg", "jfif"}),
    (b"GIF87a", "gif", {"gif"}),
    (b"GIF89a", "gif", {"gif"}),
    (b"PK\x03\x04", "zip", {"zip", "docx", "xlsx", "pptx", "apk", "jar", "odt", "ods"}),
    (b"\x7fELF", "elf", {"", "elf", "so", "bin", "out"}),
    (b"MZ", "exe", {"exe", "dll", "sys", "scr"}),
    (b"SQLite format 3\x00", "sqlite", {"db", "sqlite", "sqlite3"}),
    (b"\x1f\x8b", "gzip", {"gz", "tgz"}),
    (b"Rar!\x1a\x07", "rar", {"rar"}),
    (b"7z\xbc\xaf\x27\x1c", "7z", {"7z"}),
    (b"\xd4\xc3\xb2\xa1", "pcap", {"pcap", "cap"}),
    (b"\xa1\xb2\xc3\xd4", "pcap", {"pcap", "cap"}),
    (b"\x0a\x0d\x0d\x0a", "pcapng", {"pcapng"}),
    (b"RIFF", "riff", {"wav", "avi", "webp"}),
]
# Format yang memang wajar entropinya tinggi
COMPRESSED = {"png", "jpeg", "gif", "zip", "gzip", "rar", "7z", "mp4", "riff"}
# Ekstensi yang seharusnya file biner, bukan teks
BINARY_EXT = {"exe", "dll", "jpg", "jpeg", "png", "gif", "pdf", "zip", "docx", "xlsx", "pptx", "apk",
              "db", "sqlite", "pcap", "pcapng", "mp4", "gz", "rar", "7z"}


# ---------- triage metadata ----------

# Tentukan tipe asli file dari byte awalnya, bukan dari ekstensi
def detect_type(head):
    for sig, name, exts in MAGIC:
        if head.startswith(sig):
            return name, exts
    if head[4:8] == b"ftyp":
        return "mp4", {"mp4", "mov", "m4a", "heic", "3gp"}
    if head and b"\x00" not in head:
        try:
            head.decode("utf-8")
            return "text", None
        except UnicodeDecodeError:
            pass
    return "unknown", None


# Entropi Shannon 0 sampai 8. Mendekati 8 berarti data acak (terenkripsi atau terkompres)
def entropy(data):
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return round(-sum(c / n * math.log2(c / n) for c in counts.values()), 3)


# Baca metadata EXIF gambar: kamera, software editor, waktu, GPS
def read_exif(path):
    try:
        from PIL import ExifTags, Image
        with Image.open(path) as img:
            info = {"width": img.width, "height": img.height}
            exif = img.getexif()
            for tag_id, value in exif.items():
                tag = ExifTags.TAGS.get(tag_id, str(tag_id))
                if tag in ("Make", "Model", "DateTime", "Software", "Artist"):
                    info[tag] = str(value)
            gps = _read_gps(exif)
            if gps:
                info.update(gps)
            return info
    except Exception:
        return None


# Ambil koordinat GPS dari EXIF (derajat, menit, detik) lalu ubah ke desimal + link Google Maps
def _read_gps(exif):
    try:
        g = exif.get_ifd(0x8825)
    except Exception:
        return None
    if not g:
        return None
    if 2 not in g or 4 not in g:
        return {"GPS": "ada, tanpa koordinat"}

    def to_deg(v):
        d, m, s = (float(x) for x in v)
        return d + m / 60 + s / 3600

    lat = to_deg(g[2]) * (-1 if str(g.get(1, "N")).upper().startswith("S") else 1)
    lon = to_deg(g[4]) * (-1 if str(g.get(3, "E")).upper().startswith("W") else 1)
    return {"GPS": f"{lat:.6f}, {lon:.6f}",
            "GPS_map": f"https://www.google.com/maps?q={lat:.6f},{lon:.6f}"}


# Triage otomatis: gabungkan tipe asli, entropi, EXIF, dan buat daftar peringatan
def build_metadata(path, original_name):
    ext = original_name.rsplit(".", 1)[-1].lower() if "." in original_name else ""
    with open(path, "rb") as f:
        head = f.read(1 << 20)
    ftype, exts = detect_type(head)
    ent = entropy(head)
    warnings = []
    mismatch = False
    if exts is not None and ext not in exts:
        mismatch = True
        warnings.append(f"Ekstensi .{ext or '(kosong)'} tapi isi file bertipe {ftype.upper()}")
    elif ftype == "text" and ext in BINARY_EXT:
        mismatch = True
        warnings.append(f"Ekstensi .{ext} tapi isi file berupa teks biasa")
    if ent > 7.5 and ftype not in COMPRESSED:
        warnings.append(f"Entropi tinggi ({ent}): kemungkinan terenkripsi atau terkompres")
    exif = read_exif(path) if ftype in ("jpeg", "png", "gif", "riff") else None
    if exif and exif.get("GPS"):
        warnings.append("Gambar menyimpan koordinat GPS")
    if exif and exif.get("Software"):
        warnings.append(f"Gambar pernah diproses software: {exif['Software']}")
    return {"original_name": original_name, "extension": ext, "size": os.path.getsize(path),
            "detected_type": ftype, "ext_mismatch": mismatch, "entropy": ent,
            "exif": exif, "warnings": warnings}


# ---------- logika kasus dan intake ----------

# Ambil semua entri chain yang valid JSON
def chain_entries(paths=P):
    return [r["obj"] for r in read_jsonl(paths.chain) if r["obj"]]


# Buka kasus baru, dicatat sebagai case_open di chain
def open_case(case_id, title, description, user, paths=P):
    if not CASE_RE.match(case_id):
        raise ValueError("Case ID hanya huruf, angka, _ dan -, maksimal 40 karakter")
    if any(c["case_id"] == case_id for c in list_cases(paths)):
        raise ValueError(f"Kasus {case_id} sudah ada")
    return protect.append_custody("case_open", user, case_id,
                                  details={"title": title, "description": description}, paths=paths)


# Intake bukti: hash sambil streaming, simpan read-only, buat replika, Merkle, triage, lalu catat di chain
def ingest(fileobj, original_name, case_id, source, note, user, paths=P):
    paths.ensure()
    original_name = os.path.basename(original_name or "tanpa_nama")
    with protect.LOCK:
        tmp = paths.evidence / f".incoming_{secrets.token_hex(8)}"
        h = hashlib.sha256()
        with open(tmp, "wb") as out:
            for block in iter(lambda: fileobj.read(1 << 20), b""):
                h.update(block)
                out.write(block)
        sha = h.hexdigest()
        dest = paths.evidence / sha
        duplicate = dest.exists()
        if duplicate:
            tmp.unlink()
        else:
            os.replace(tmp, dest)
            os.chmod(dest, 0o444)
        rep = paths.replica / sha
        if not rep.exists():
            shutil.copy2(dest, rep)
            os.chmod(rep, 0o444)
        leaves = protect.merkle_leaves(dest)
        root = protect.save_merkle(sha, leaves, paths)
        meta = build_metadata(dest, original_name)
        details = {"source": source, "note": note, "merkle_root": root, "chunks": len(leaves),
                   "duplicate": duplicate, **meta}
        return protect.append_custody("intake", user, case_id, sha, details, paths)


# Pindahkan custody kasus ke user lain
def transfer(case_id, to_user, reason, user, paths=P):
    case = get_case(case_id, paths)
    if not case:
        raise ValueError("kasus tidak ditemukan")
    if to_user not in extract.pubkeys(paths):
        raise ValueError("user tujuan tidak ditemukan")
    return protect.append_custody("transfer", user, case_id,
                                  details={"from": case["custodian"], "to": to_user, "reason": reason},
                                  paths=paths)


# Catatan review dari reviewer
def review(case_id, note, user, paths=P):
    return protect.append_custody("review", user, case_id, details={"note": note}, paths=paths)


# Susun daftar kasus dengan membaca ulang chain dari awal
def list_cases(paths=P):
    cases = {}
    for e in chain_entries(paths):
        cid = e.get("case_id")
        if e.get("action") == "case_open" and cid not in cases:
            d = e.get("details", {})
            cases[cid] = {"case_id": cid, "title": d.get("title"), "description": d.get("description"),
                          "opened_by": e.get("actor"), "opened_utc": e.get("time_utc"),
                          "custodian": e.get("actor"), "evidence": 0, "last_utc": e.get("time_utc")}
        elif cid in cases:
            cases[cid]["last_utc"] = e.get("time_utc")
            if e.get("action") == "intake":
                cases[cid]["evidence"] += 1
            elif e.get("action") == "transfer":
                cases[cid]["custodian"] = e.get("details", {}).get("to")
    return list(cases.values())


# Detail satu kasus: daftar bukti dan semua entri custody-nya
def get_case(case_id, paths=P):
    case = next((c for c in list_cases(paths) if c["case_id"] == case_id), None)
    if not case:
        return None
    entries = [e for e in chain_entries(paths) if e.get("case_id") == case_id]
    evidence, seen = [], set()
    for e in entries:
        if e.get("action") == "intake" and e.get("file_sha256") not in seen:
            seen.add(e["file_sha256"])
            evidence.append({"sha256": e["file_sha256"], "intake_utc": e["time_utc"], "by": e["actor"],
                             **e.get("details", {})})
    # Review terakhir yang dibuat SESUDAH bukti terakhir masuk. Bukti baru berarti harus direview ulang
    last_intake = max((e["seq"] for e in entries if e.get("action") == "intake"), default=0)
    reviews = [e for e in entries if e.get("action") == "review" and e["seq"] > last_intake]
    case.update({"evidence_list": evidence, "custody": entries,
                 "last_review": reviews[-1] if reviews else None})
    return case


# Entri intake dan riwayat custody satu file bukti
def evidence_info(sha, paths=P):
    entries = [e for e in chain_entries(paths) if e.get("file_sha256") == sha]
    intake = next((e for e in entries if e.get("action") == "intake"), None)
    return intake, entries


# Tampilan hex 256 byte pertama file
def hex_preview(path, n=256):
    with open(path, "rb") as f:
        data = f.read(n)
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hexs = " ".join(f"{b:02x}" for b in chunk)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{i:08x}  {hexs:<47}  {text}")
    return "\n".join(lines)


# ---------- route ----------

# Validasi parameter sha di URL supaya tidak bisa path traversal
def _check_sha(sha):
    if not SHA_RE.match(sha):
        raise HTTPException(status_code=404)


# Halaman dashboard daftar kasus
@router.get("/")
def dashboard(request: Request, user=Depends(extract.current_user)):
    return render(request, "dashboard.html", user, cases=list_cases())


# Form buka kasus
@router.post("/cases")
def create_case(case_id: str = Form(...), title: str = Form(...), description: str = Form(""),
                user=Depends(extract.require("examiner", "admin"))):
    try:
        open_case(case_id.strip(), title.strip(), description.strip(), user)
        return RedirectResponse(f"/cases/{case_id.strip()}?msg=Kasus dibuat", status_code=303)
    except (ValueError, protect.ChainError) as e:
        return RedirectResponse(f"/?err={e}", status_code=303)


# Halaman kasus. Setiap kunjungan dicatat di audit log
@router.get("/cases/{case_id}")
def case_page(request: Request, case_id: str, user=Depends(extract.current_user)):
    case = get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Kasus tidak ditemukan")
    extract.audit(request, user, "view_case", case_id)
    return render(request, "case.html", user, case=case, requests=extract.list_requests(case_id),
                  users=extract.list_users())


# Upload bukti baru
@router.post("/cases/{case_id}/upload")
def upload(case_id: str, file: UploadFile = File(...), source: str = Form(...), note: str = Form(""),
           user=Depends(extract.require("examiner", "admin"))):
    if not get_case(case_id):
        raise HTTPException(status_code=404)
    try:
        e = ingest(file.file, file.filename, case_id, source, note, user)
        warn = e["details"]["warnings"]
        msg = f"Bukti diterima, SHA-256 {e['file_sha256'][:16]}…" + (f" | Peringatan: {'; '.join(warn)}" if warn else "")
        return RedirectResponse(f"/cases/{case_id}?msg={msg}", status_code=303)
    except protect.ChainError as e:
        return RedirectResponse(f"/cases/{case_id}?err={e}", status_code=303)


# Transfer custody
@router.post("/cases/{case_id}/transfer")
def transfer_route(case_id: str, to_user: str = Form(...), reason: str = Form(...),
                   user=Depends(extract.require("examiner", "admin"))):
    try:
        transfer(case_id, to_user, reason, user)
        return RedirectResponse(f"/cases/{case_id}?msg=Custody dipindahkan ke {to_user}", status_code=303)
    except (ValueError, protect.ChainError) as e:
        return RedirectResponse(f"/cases/{case_id}?err={e}", status_code=303)


# Simpan catatan review
@router.post("/cases/{case_id}/review")
def review_route(case_id: str, note: str = Form(...), user=Depends(extract.require("reviewer", "admin"))):
    try:
        review(case_id, note, user)
        return RedirectResponse(f"/cases/{case_id}?msg=Catatan review disimpan", status_code=303)
    except protect.ChainError as e:
        return RedirectResponse(f"/cases/{case_id}?err={e}", status_code=303)


# Halaman detail bukti
@router.get("/evidence/{sha}")
def evidence_page(request: Request, sha: str, user=Depends(extract.current_user)):
    _check_sha(sha)
    intake, entries = evidence_info(sha)
    if not intake:
        raise HTTPException(status_code=404, detail="Bukti tidak tercatat di chain")
    extract.audit(request, user, "view_evidence", sha, {"case_id": intake["case_id"]})
    path = P.evidence / sha
    preview = hex_preview(path) if path.exists() else None
    merkle = protect.load_merkle(sha)
    return render(request, "evidence.html", user, sha=sha, intake=intake, entries=entries,
                  preview=preview, merkle=merkle)


# Download bukti: cek hash dulu, lalu cek izin two-person rule
@router.get("/evidence/{sha}/download")
def download(request: Request, sha: str, user=Depends(extract.current_user)):
    _check_sha(sha)
    intake, _ = evidence_info(sha)
    if not intake:
        raise HTTPException(status_code=404)
    path = P.evidence / sha
    if not path.exists() or sha256_file(path) != sha:
        push_alert("download_blocked", f"Download ditolak: hash file {sha[:16]}… tidak cocok", {"sha256": sha})
        extract.audit(request, user, "download_blocked", sha)
        return RedirectResponse(f"/cases/{intake['case_id']}?err=File bukti berubah, download diblokir. "
                                f"Jalankan verifier.", status_code=303)
    rid = extract.consume_approval(user, sha)
    if rid is None:
        return RedirectResponse(f"/cases/{intake['case_id']}?err=Download butuh persetujuan reviewer "
                                f"(two-person rule)", status_code=303)
    extract.audit(request, user, "download", sha, {"request_id": rid, "case_id": intake["case_id"]})
    # no-store supaya browser tidak menyimpan cache dan tiap klik benar-benar dicek ke server
    return FileResponse(path, filename=intake["details"].get("original_name", sha),
                        media_type="application/octet-stream",
                        headers={"Cache-Control": "no-store, max-age=0", "Pragma": "no-cache"})
