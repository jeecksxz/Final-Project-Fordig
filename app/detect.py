# ======================================================================
# MODUL 4 - DETECT (Orang 1)
# Verifier: cek hash chain, head, anchor, dan setiap file bukti.
# Juga hex diff, analisis waktu tamper, live watcher, dan restore dari replika.
# ======================================================================
import os
import shutil
import threading

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from . import extract, protect
from .core import (ALERTS, CHUNK_SIZE, GENESIS, P, epoch_to_utc, push_alert, read_jsonl, render,
                   sha256_file, short, utc_now, utc_to_epoch)

router = APIRouter()
# Waktu event terakhir yang dilihat watcher per file, dipakai analisis tamper
WATCH_EVENTS = {}
# Urutan tingkat keparahan temuan
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "WARNING": 2, "INFO": 3}


# Format standar satu temuan
def _finding(severity, category, target, message, proof=None, analysis=None, sha=None, restorable=False):
    return {"severity": severity, "category": category, "target": target, "message": message,
            "proof": proof or {}, "analysis": analysis, "sha": sha, "restorable": restorable}


# ---------- cek log berantai ----------

# Telusuri log dari atas: cek entry_hash, prev_hash, urutan seq, dan tanda tangan pelaku. Catat titik putus pertama
def check_log(rows, kind, keys=None):
    findings, status = [], {}
    prev, expected_seq, first_break = GENESIS, 1, None
    for r in rows:
        line, e = r["line"], r["obj"]
        if e is None:
            findings.append(_finding("CRITICAL", f"{kind}_corrupt", f"{kind}.jsonl baris {line}",
                                     f"Baris {line} bukan JSON valid ({r['error']})", {"raw": r["raw"][:200]}))
            status[line] = "bad"
            first_break = first_break or {"line": line, "seq": None}
            continue
        problems = []
        calc = protect.entry_hash(e)
        if calc != e.get("entry_hash"):
            problems.append(("isi entri diubah", {"hash_tersimpan": e.get("entry_hash"), "hash_dihitung": calc}))
        if e.get("prev_hash") != prev:
            problems.append(("rantai putus: ada entri yang dihapus, disisipkan, atau ditukar",
                             {"prev_hash_tercatat": e.get("prev_hash"), "hash_entri_sebelumnya": prev}))
        if e.get("seq") != expected_seq:
            problems.append(("nomor urut melompat", {"seq_tercatat": e.get("seq"), "seq_seharusnya": expected_seq}))
        if keys is not None:
            pub = keys.get(e.get("actor"))
            if "sig" not in e:
                problems.append(("tanda tangan pelaku hilang", {"actor": e.get("actor")}))
            elif not pub or not protect.verify_sig(pub, e["sig"], bytes.fromhex(calc)):
                problems.append(("tanda tangan pelaku tidak valid", {"actor": e.get("actor"), "pubkey": pub}))
        if problems:
            status[line] = "bad"
            first_break = first_break or {"line": line, "seq": e.get("seq")}
            for msg, proof in problems:
                findings.append(_finding("CRITICAL", f"{kind}_break", f"{kind}.jsonl seq {e.get('seq')} (baris {line})",
                                         f"{kind}.jsonl seq {e.get('seq')}: {msg}",
                                         {**proof, "action": e.get("action"), "actor": e.get("actor")}))
        else:
            status[line] = "after" if first_break else "ok"
        prev = e.get("entry_hash")
        expected_seq = (e["seq"] if isinstance(e.get("seq"), int) else expected_seq) + 1
    last = next((r["obj"] for r in reversed(rows) if r["obj"]), None)
    return {"findings": findings, "status": status, "first_break": first_break, "count": len(rows),
            "last": last, "ok": not findings}


# Cek head.json: tanda tangan server valid dan isinya sama dengan kondisi file sekarang
def check_head(head, chain_res, audit_res, paths):
    findings = []
    if head is None:
        if chain_res["count"] or audit_res["count"]:
            findings.append(_finding("CRITICAL", "head", "head.json", "head.json hilang padahal log berisi entri"))
        return findings
    if head.get("_corrupt") or not protect.head_signature_ok(head, paths):
        findings.append(_finding("CRITICAL", "head", "head.json",
                                 "Tanda tangan server pada head.json tidak valid: head dipalsukan"))
        return findings
    for kind, res in (("chain", chain_res), ("audit", audit_res)):
        rec = head.get(kind, {"len": 0, "head": GENESIS})
        last = res["last"]
        cur = {"len": last.get("seq") if last else 0, "head": last.get("entry_hash") if last else GENESIS}
        if rec["len"] != cur["len"] or rec["head"] != cur["head"]:
            findings.append(_finding(
                "CRITICAL", "head_mismatch", f"{kind}.jsonl",
                f"{kind}.jsonl tidak sama dengan kondisi terakhir yang ditandatangani server "
                f"(tercatat {rec['len']} entri, sekarang {cur['len']}): ada entri dihapus/ditambah "
                f"atau hash dihitung ulang", {"head_tercatat": rec, "kondisi_sekarang": cur}))
    return findings


# Cek apakah chain masih sama dengan hash yang pernah di-anchor ke TSA
def check_anchors(chain_res, rows, paths):
    findings = []
    by_seq = {r["obj"].get("seq"): r["obj"] for r in rows if r["obj"]}
    for rec in protect.list_anchors(paths):
        e = by_seq.get(rec.get("seq"))
        if not e or e.get("entry_hash") != rec.get("entry_hash"):
            findings.append(_finding("CRITICAL", "anchor", f"anchor seq {rec.get('seq')}",
                                     f"Chain seq {rec.get('seq')} berbeda dari hash yang di-anchor ke TSA "
                                     f"pada {rec.get('tsa_time_utc')}",
                                     {"hash_anchor": rec.get("entry_hash"),
                                      "hash_sekarang": e.get("entry_hash") if e else None}))
        token = protect.verify_anchor_token(rec, paths)
        if token is False:
            findings.append(_finding("HIGH", "anchor", f"anchor seq {rec.get('seq')}",
                                     "Token timestamp TSA tidak valid untuk data anchor"))
    return findings


# ---------- cek file bukti ----------

# Bandingkan hash per blok untuk tahu blok mana yang berubah
def merkle_diff(stored, path):
    if not stored:
        return None
    current = protect.merkle_leaves(path, stored.get("chunk_size", CHUNK_SIZE))
    size = os.path.getsize(path)
    cs = stored.get("chunk_size", CHUNK_SIZE)
    changed = [i for i in range(max(len(current), len(stored["leaves"])))
               if i >= len(current) or i >= len(stored["leaves"]) or current[i] != stored["leaves"][i]]
    return {"chunk_size": cs, "total_chunks_awal": len(stored["leaves"]), "total_chunks_sekarang": len(current),
            "chunk_berubah": changed[:50],
            "rentang_byte": [f"{i * cs}-{min((i + 1) * cs, size) - 1}" for i in changed[:10]]}


# Bandingkan file dengan replika byte per byte, ambil maksimal 20 perbedaan pertama
def byte_diff(original, tampered, limit=20):
    diffs, offset = [], 0
    with open(original, "rb") as a, open(tampered, "rb") as b:
        while len(diffs) < limit:
            x, y = a.read(65536), b.read(65536)
            if not x and not y:
                break
            for i in range(max(len(x), len(y))):
                bx = x[i] if i < len(x) else None
                by = y[i] if i < len(y) else None
                if bx != by:
                    diffs.append({"offset": offset + i, "offset_hex": hex(offset + i),
                                  "asli": f"{bx:02x}" if bx is not None else "-",
                                  "sekarang": f"{by:02x}" if by is not None else "-"})
                    if len(diffs) >= limit:
                        break
            offset += max(len(x), len(y))
    return {"ukuran_asli": os.path.getsize(original), "ukuran_sekarang": os.path.getsize(tampered),
            "perbedaan": diffs}


# Perkiraan kapan dan siapa: mtime/ctime file, event watcher, akses dan login terakhir sebelum perubahan
def analyze_tamper(path, target, audit_rows, reference_utc=None):
    info = {}
    if path.exists():
        st = os.stat(path)
        info["mtime_utc"] = epoch_to_utc(st.st_mtime)
        info["ctime_utc"] = epoch_to_utc(st.st_ctime)
        if reference_utc:
            gap = st.st_mtime - utc_to_epoch(reference_utc)
            if gap > 2:
                info["kesimpulan_waktu"] = (f"File terakhir dimodifikasi {info['mtime_utc']}, "
                                            f"{round(gap)} detik setelah catatan sah terakhir ({reference_utc}): "
                                            f"perubahan terjadi di luar aplikasi")
    ev = WATCH_EVENTS.get(str(path))
    if ev:
        info["watcher_event"] = ev
    cutoff = info.get("mtime_utc") or utc_now()
    before = [a for a in audit_rows if a.get("time_utc", "") <= cutoff]
    info["akses_terakhir_sebelumnya"] = [
        {"time_utc": a["time_utc"], "actor": a.get("actor"), "action": a.get("action"), "ip": a.get("ip")}
        for a in before if a.get("target") == target][-3:]
    info["login_terakhir_sebelumnya"] = [
        {"time_utc": a["time_utc"], "actor": a.get("actor"), "ip": a.get("ip")}
        for a in before if a.get("action") == "login"][-3:]
    return info


# Cek setiap file bukti: hilang, isi berubah, catatan Merkle berubah, replika rusak, atau file asing
def check_evidence(chain_rows, audit_rows, paths):
    findings, intakes = [], {}
    for r in chain_rows:
        e = r["obj"]
        if e and e.get("action") == "intake" and e.get("file_sha256"):
            intakes.setdefault(e["file_sha256"], e)
    for sha, e in intakes.items():
        f = paths.evidence / sha
        rep = paths.replica / sha
        replica_ok = rep.exists() and sha256_file(rep) == sha
        name = e.get("details", {}).get("original_name", sha)
        target = f"{name} ({short(sha, 16)})"
        if not f.exists():
            findings.append(_finding("CRITICAL", "evidence_missing", target, f"File bukti {name} hilang dari locker",
                                     {"sha256_seharusnya": sha}, analyze_tamper(paths.evidence, sha, audit_rows),
                                     sha, replica_ok))
        else:
            actual = sha256_file(f)
            if actual != sha:
                stored = protect.load_merkle(sha, paths)
                proof = {"sha256_seharusnya": sha, "sha256_sekarang": actual, "merkle": merkle_diff(stored, f)}
                if replica_ok:
                    proof["hex_diff"] = byte_diff(rep, f)
                findings.append(_finding("CRITICAL", "evidence_tampered", target,
                                         f"Isi file bukti {name} berubah", proof,
                                         analyze_tamper(f, sha, audit_rows, e.get("time_utc")), sha, replica_ok))
        stored = protect.load_merkle(sha, paths)
        root = e.get("details", {}).get("merkle_root")
        if stored is None or protect.merkle_root(stored.get("leaves", [])) != root:
            findings.append(_finding("HIGH", "merkle_tampered", target, f"Catatan Merkle untuk {name} hilang atau diubah",
                                     {"root_di_chain": root}, sha=sha))
        if not replica_ok:
            findings.append(_finding("WARNING", "replica", target, f"Replika sealed untuk {name} hilang atau berubah",
                                     sha=sha))
    if paths.evidence.exists():
        for f in paths.evidence.iterdir():
            if f.is_file() and not f.name.startswith(".") and f.name not in intakes:
                findings.append(_finding("HIGH", "orphan", f.name, f"File {f.name} ada di locker tapi tidak tercatat di chain",
                                         {"sha256_file": sha256_file(f)}, analyze_tamper(f, f.name, audit_rows)))
    return findings, len(intakes)


# ---------- verifikasi utama ----------

# Verifikasi utama, menggabungkan semua cek di atas. Status TAMPERED kalau ada temuan CRITICAL atau HIGH
def verify(paths=P):
    with protect.LOCK:
        chain_rows = read_jsonl(paths.chain)
        audit_rows = read_jsonl(paths.audit)
        head = protect.read_head(paths)
        try:
            keys = extract.pubkeys(paths)
        except Exception:
            keys = {}
        chain_res = check_log(chain_rows, "chain", keys)
        audit_res = check_log(audit_rows, "audit")
        findings = chain_res["findings"] + audit_res["findings"]
        findings += check_head(head, chain_res, audit_res, paths)
        findings += check_anchors(chain_res, chain_rows, paths)
        audit_objs = [r["obj"] for r in audit_rows if r["obj"]]
        ev_findings, ev_count = check_evidence(chain_rows, audit_objs, paths)
        findings += ev_findings
        for kind, path, res in (("chain", paths.chain, chain_res), ("audit", paths.audit, audit_res)):
            if any(f["category"].startswith(kind) or f["target"] == f"{kind}.jsonl" for f in findings) and path.exists():
                ref = res["last"].get("time_utc") if res["last"] else None
                findings.append(_finding("INFO", "analysis", f"{kind}.jsonl", f"Analisis waktu perubahan {kind}.jsonl",
                                         analysis=analyze_tamper(path, f"{kind}.jsonl", audit_objs, ref)))
    findings.sort(key=lambda f: SEVERITY_ORDER[f["severity"]])
    summary = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITY_ORDER}
    tampered = summary["CRITICAL"] + summary["HIGH"] > 0
    return {"time_utc": utc_now(), "status": "TAMPERED" if tampered else "OK", "summary": summary,
            "findings": findings, "chain": chain_res, "audit": audit_res, "chain_rows": chain_rows,
            "audit_rows": audit_rows, "head": head, "evidence_count": ev_count}


# ---------- restore dari replika ----------

# Pulihkan file dari replika. Versi tamper disalin ke quarantine sebagai barang bukti serangan
def restore(sha, user, paths=P):
    rep = paths.replica / sha
    if not rep.exists() or sha256_file(rep) != sha:
        raise ValueError("replika tidak tersedia atau ikut berubah")
    with protect.LOCK:
        f = paths.evidence / sha
        details = {"reason": "pemulihan dari replika sealed setelah tamper terdeteksi"}
        if f.exists():
            details["sha256_sebelum_restore"] = sha256_file(f)
            q = paths.quarantine / f"{sha}_{utc_now().replace(':', '')}"
            shutil.copy2(f, q)
            details["salinan_tamper"] = q.name
        tmp = paths.evidence / f".restore_{sha}"
        shutil.copy2(rep, tmp)
        os.chmod(tmp, 0o444)
        os.replace(tmp, f)
        return protect.append_custody("restore", user, None, sha, details, paths)


# ---------- live watcher ----------

# Watcher: setiap ada file berubah di folder data, tunggu 1,5 detik lalu jalankan verify
class _Handler(FileSystemEventHandler):
    IGNORE = ("/reports/", "/anchors/", "/quarantine/", "alerts.jsonl", "users.db", ".incoming_", ".restore_", ".tmp")

    def __init__(self, paths):
        self.paths = paths
        self.timer = None
        self.last_sig = None

    def on_any_event(self, event):
        if event.is_directory or event.event_type not in ("modified", "created", "deleted", "moved"):
            return
        p = str(event.src_path)
        if any(x in p for x in self.IGNORE):
            return
        WATCH_EVENTS[p] = {"type": event.event_type, "time_utc": utc_now()}
        if self.timer:
            self.timer.cancel()
        self.timer = threading.Timer(1.5, self.run)
        self.timer.daemon = True
        self.timer.start()

    def run(self):
        try:
            res = verify(self.paths)
        except Exception as e:
            push_alert("watcher_error", f"Watcher gagal menjalankan verifier: {e}", paths=self.paths)
            return
        sig = tuple(sorted(f["message"] for f in res["findings"] if f["severity"] in ("CRITICAL", "HIGH")))
        if res["status"] == "TAMPERED" and sig != self.last_sig:
            push_alert("tamper", f"TAMPER TERDETEKSI: {len(sig)} temuan. {sig[0] if sig else ''}",
                       {"findings": list(sig)[:10]}, self.paths)
        self.last_sig = sig if res["status"] == "TAMPERED" else None


# Observer watchdog yang berjalan di background
_observer = None


# Mulai watcher saat aplikasi start
def start_watcher(paths=P):
    global _observer
    if _observer:
        return
    _observer = Observer()
    _observer.schedule(_Handler(paths), str(paths.base), recursive=True)
    if paths.replica.resolve().parent != paths.base.resolve():
        _observer.schedule(_Handler(paths), str(paths.replica), recursive=True)
    _observer.daemon = True
    _observer.start()


# Hentikan watcher saat aplikasi berhenti
def stop_watcher():
    global _observer
    if _observer:
        _observer.stop()
        _observer = None


# ---------- route ----------

# Halaman hasil verifikasi
@router.get("/verify")
def verify_page(request: Request, user=Depends(extract.current_user)):
    res = verify()
    extract.audit(request, user, "verify_run", details={"status": res["status"], "summary": res["summary"]})
    return render(request, "verify.html", user, res=res, anchors=protect.list_anchors())


# Tombol restore (admin)
@router.post("/evidence/{sha}/restore")
def restore_route(sha: str, user=Depends(extract.require("admin"))):
    if len(sha) != 64:
        raise HTTPException(status_code=404)
    try:
        restore(sha, user)
        return RedirectResponse(f"/verify?msg=File {sha[:16]}… dipulihkan dari replika, versi tamper dikarantina",
                                status_code=303)
    except (ValueError, protect.ChainError) as e:
        return RedirectResponse(f"/verify?err=Restore gagal: {e}", status_code=303)


# API notifikasi yang dibaca halaman web setiap 3 detik
@router.get("/api/alerts")
def alerts_api(after: int = 0, user=Depends(extract.current_user)):
    return JSONResponse([a for a in ALERTS if a["id"] > after])
