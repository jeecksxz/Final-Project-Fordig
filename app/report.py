
# ======================================================================
# MODUL 5 - REPORT (Orang 5)
# Membuat laporan PDF kasus beserta tanda tangan Ed25519 dan bundle zip.
# ======================================================================
import io
import json
import zipfile

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from . import collect, detect, extract, protect, seal
from .core import P, read_jsonl, sha256_bytes, short, to_wib, utc_now, utc_wib

router = APIRouter()

# Gaya teks PDF
SS = getSampleStyleSheet()
H1 = ParagraphStyle("h1", parent=SS["Title"], fontSize=18, spaceAfter=4)
H2 = ParagraphStyle("h2", parent=SS["Heading2"], fontSize=12, spaceBefore=10, spaceAfter=4,
                    textColor=colors.HexColor("#1f3a5f"))
BODY = ParagraphStyle("body", parent=SS["BodyText"], fontSize=8.5, leading=11)
SMALL = ParagraphStyle("small", parent=BODY, fontSize=7.5, leading=9.5)
MONO = ParagraphStyle("mono", parent=BODY, fontName="Courier", fontSize=7, leading=8.5, wordWrap="CJK")
SEV_COLOR = {"CRITICAL": "#b00020", "HIGH": "#d35400", "WARNING": "#b7950b", "INFO": "#2e86c1"}


# Helper paragraf PDF, karakter khusus di-escape
def _p(text, style=BODY):
    return Paragraph(str(text if text is not None else "-").replace("&", "&amp;").replace("<", "&lt;"), style)


# Helper tabel PDF dengan header berwarna
def _table(rows, widths, header=True):
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#b0b8c4")),
             ("VALIGN", (0, 0), (-1, -1), "TOP"),
             ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3)]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f3a5f")),
                  ("TEXTCOLOR", (0, 0), (-1, 0), colors.white)]
    t.setStyle(TableStyle(style))
    return t


# Sel waktu: UTC di atas, WIB di bawahnya
def _t(s):
    return Paragraph(f"{s or '-'}<br/><font color='#666666'>{to_wib(s)}</font>", SMALL)


# Baris header tabel
def _hdr(*cols):
    return [Paragraph(f"<b>{c}</b>", ParagraphStyle("th", parent=SMALL, textColor=colors.white)) for c in cols]


# Ringkasan satu entri custody untuk tabel timeline
def _detail_text(e):
    d = e.get("details") or {}
    a = e.get("action")
    if a == "case_open":
        return f"Kasus dibuka: {d.get('title')}"
    if a == "intake":
        return f"Intake {d.get('original_name')} ({d.get('size')} B, {d.get('detected_type')}) dari {d.get('source')}"
    if a == "transfer":
        return f"{d.get('from')} → {d.get('to')}: {d.get('reason')}"
    if a == "review":
        return f"Review: {d.get('note')}"
    if a.startswith("download"):
        return f"Request #{d.get('request_id')} {d.get('reason') or ''}"
    if a == "report_generated":
        return f"Laporan {short(d.get('report_sha256'), 16)} status {d.get('verify_status')}"
    if a == "restore":
        return d.get("reason", "")
    return json.dumps(d, ensure_ascii=False)[:120]


# Laporan hanya boleh dibuat kalau kasus sudah direview sesudah bukti terakhir masuk
class ReportNotReady(Exception):
    pass


# Susun isi PDF: info kasus, segel QR, hasil verifikasi, daftar bukti, timeline UTC, audit, anchor
def build_pdf(case_id, user, paths=P):
    case = collect.get_case(case_id, paths)
    if not case:
        raise ValueError("kasus tidak ditemukan")
    review = case.get("last_review")
    if not review:
        raise ReportNotReady("Laporan butuh catatan review sesudah bukti terakhir masuk")
    res = detect.verify(paths)
    payload, seal_sig, url = seal.make_seal(case_id, paths)
    shas = {ev["sha256"] for ev in case["evidence_list"]}
    audit = [r["obj"] for r in read_jsonl(paths.audit) if r["obj"]
             and (r["obj"].get("target") in shas or r["obj"].get("target") == case_id)]

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm,
                            topMargin=15 * mm, bottomMargin=15 * mm,
                            title=f"Laporan Kasus {case_id}", author="Evidence Locker")
    W = A4[0] - 30 * mm
    s = []

    s.append(Paragraph(f"Laporan Kasus {case_id}", H1))
    s.append(_p(f"Direview oleh {review['actor']} pada {utc_wib(review['time_utc'])}", BODY))
    s.append(_p(f"Catatan review: {review.get('details', {}).get('note', '-')}", SMALL))
    s.append(_p(f"Dibuat {utc_wib(payload['t'])} oleh {user['username']} ({user['role']}). Waktu ditulis dalam UTC, dengan WIB (UTC+7) sebagai keterangan.", SMALL))
    s.append(Spacer(1, 6))

    status_color = "#1e8449" if res["status"] == "OK" else "#b00020"
    info = [[_p("Judul"), _p(case["title"])], [_p("Deskripsi"), _p(case["description"])],
            [_p("Dibuka"), _p(f"{utc_wib(case['opened_utc'])} oleh {case['opened_by']}")],
            [_p("Custodian saat ini"), _p(case["custodian"])],
            [_p("Jumlah bukti"), _p(len(case["evidence_list"]))],
            [_p("Status integritas"), Paragraph(f"<font color='{status_color}'><b>{res['status']}</b></font> "
                                               f"(critical {res['summary']['CRITICAL']}, high {res['summary']['HIGH']}, "
                                               f"warning {res['summary']['WARNING']})", BODY)]]
    seal_box = [[_p("Segel laporan", H2)],
                [_p(f"Panjang chain: {payload['n']}", SMALL)],
                [_p("Head hash:", SMALL)], [_p(payload["h"], MONO)],
                [_p("Tanda tangan server (Ed25519):", SMALL)], [_p(seal_sig, MONO)],
                [_p("Pindai QR untuk mengecek segel dan kondisi chain saat ini.", SMALL)]]
    left = _table(info, [32 * mm, W - 32 * mm - 80 * mm], header=False)
    right = Table([[Table(seal_box, colWidths=[44 * mm]), seal.qr_drawing(url)]], colWidths=[44 * mm, 36 * mm])
    right.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#1f3a5f"))]))
    outer = Table([[left, right]], colWidths=[W - 80 * mm, 80 * mm])
    outer.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0)]))
    s.append(outer)

    s.append(Paragraph("1. Hasil verifikasi integritas", H2))
    if not res["findings"]:
        s.append(_p("Semua file bukti cocok dengan SHA-256 saat intake, hash chain dan audit log utuh, "
                    "tanda tangan setiap pelaku valid, dan head cocok dengan tanda tangan server."))
    else:
        rows = [_hdr("Severity", "Target", "Temuan dan bukti")]
        for f in res["findings"]:
            proof = json.dumps({**f["proof"], **({"analisis": f["analysis"]} if f["analysis"] else {})},
                               ensure_ascii=False)[:700]
            rows.append([Paragraph(f"<font color='{SEV_COLOR[f['severity']]}'><b>{f['severity']}</b></font>", SMALL),
                         _p(f["target"], SMALL), [_p(f["message"], SMALL), _p(proof, MONO)]])
        s.append(_table(rows, [18 * mm, 40 * mm, W - 58 * mm]))

    s.append(Paragraph("2. Daftar barang bukti", H2))
    rows = [_hdr("Nama asli", "SHA-256 / Merkle root", "Tipe", "Ukuran", "Catatan triage")]
    for ev in case["evidence_list"]:
        rows.append([_p(ev.get("original_name"), SMALL),
                     [_p(ev["sha256"], MONO), _p("merkle: " + str(ev.get("merkle_root")), MONO)],
                     _p(f"{ev.get('detected_type')} (.{ev.get('extension')})", SMALL),
                     _p(f"{ev.get('size')} B", SMALL),
                     _p("; ".join(ev.get("warnings") or []) or "-", SMALL)])
    s.append(_table(rows, [30 * mm, 62 * mm, 22 * mm, 16 * mm, W - 130 * mm]))

    s.append(Paragraph("3. Timeline custody (UTC / WIB)", H2))
    rows = [_hdr("Waktu UTC / WIB", "Seq", "Aksi", "Pelaku", "Detail", "Entry hash")]
    for e in case["custody"]:
        rows.append([_t(e["time_utc"]), _p(e["seq"], SMALL), _p(e["action"], SMALL),
                     _p(f"{e['actor']} ({e['role']})", SMALL), _p(_detail_text(e), SMALL),
                     _p(short(e["entry_hash"], 16), MONO)])
    s.append(_table(rows, [36 * mm, 10 * mm, 26 * mm, 28 * mm, W - 130 * mm, 30 * mm]))

    s.append(Paragraph("4. Audit akses bukti (UTC / WIB)", H2))
    if audit:
        rows = [_hdr("Waktu UTC / WIB", "Pelaku", "Aksi", "Target", "IP")]
        for a in audit[-60:]:
            rows.append([_t(a["time_utc"]), _p(a.get("actor"), SMALL), _p(a.get("action"), SMALL),
                         _p(short(a.get("target"), 20), MONO), _p(a.get("ip"), SMALL)])
        s.append(_table(rows, [36 * mm, 28 * mm, 30 * mm, W - 124 * mm, 30 * mm]))
    else:
        s.append(_p("Belum ada akses tercatat."))

    s.append(Paragraph("5. Anchor timestamp eksternal (RFC 3161)", H2))
    anchors = protect.list_anchors(paths)
    if anchors:
        rows = [_hdr("Seq", "Hash yang di-anchor", "Waktu TSA (UTC / WIB)", "TSA")]
        for a in anchors:
            rows.append([_p(a["seq"], SMALL), _p(a["entry_hash"], MONO), _t(a.get("tsa_time_utc")),
                         _p(a.get("tsa"), SMALL)])
        s.append(_table(rows, [12 * mm, 80 * mm, 35 * mm, W - 127 * mm]))
    else:
        s.append(_p("Belum ada anchor."))

    s.append(Paragraph("6. Cara memverifikasi laporan ini", H2))
    s.append(_p("File PDF ini disertai file .sig berisi tanda tangan Ed25519 server atas seluruh byte PDF. "
                "Jalankan: python verify.py report bundle.zip. Kalau PDF diubah sedikit saja, tanda tangan gagal. "
                "Segel di halaman pertama bisa dicek lewat QR atau URL berikut:"))
    s.append(_p(url, MONO))

    def footer(canvas, doc_):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.grey)
        canvas.drawString(15 * mm, 8 * mm, f"Evidence Locker · {case_id} · head {short(payload['h'], 16)}")
        canvas.drawRightString(A4[0] - 15 * mm, 8 * mm, f"Halaman {doc_.page}")
        canvas.restoreState()

    doc.build(s, onFirstPage=footer, onLaterPages=footer)
    pdf = buf.getvalue()
    return pdf, res


# Tandatangani PDF, catat report_generated di chain, lalu bungkus jadi zip
def generate_bundle(case_id, user, paths=P):
    pdf, res = build_pdf(case_id, user, paths)
    sig = protect.server_key(paths).sign(pdf).hex()
    pdf_sha = sha256_bytes(pdf)
    stamp = utc_now().replace(":", "").replace("-", "").replace(".", "")
    name = f"{case_id}_{stamp}"
    (paths.reports / f"{name}.pdf").write_bytes(pdf)
    (paths.reports / f"{name}.pdf.sig").write_text(sig)
    protect.append_custody("report_generated", user, case_id,
                           details={"report_sha256": pdf_sha, "report_file": f"{name}.pdf",
                                    "verify_status": res["status"]}, paths=paths)
    readme = (f"Bundle laporan kasus {case_id}\n\n"
              f"report.pdf         laporan\nreport.pdf.sig     tanda tangan Ed25519 (hex) atas byte report.pdf\n"
              f"server_pub.pem     public key server\npubkeys.json       public key setiap user\n\n"
              f"SHA-256 report.pdf: {pdf_sha}\n\nVerifikasi: python verify.py report {name}.zip\n")
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("report.pdf", pdf)
        z.writestr("report.pdf.sig", sig)
        z.write(paths.keys / "server_pub.pem", "server_pub.pem")
        if (paths.keys / "pubkeys.json").exists():
            z.write(paths.keys / "pubkeys.json", "pubkeys.json")
        z.writestr("VERIFY.txt", readme)
    return name, zbuf.getvalue()


# ---------- route ----------

# Tombol buat laporan di halaman kasus, aktif setelah ada catatan review
@router.post("/cases/{case_id}/report")
def report_route(request: Request, case_id: str, user=Depends(extract.current_user)):
    try:
        name, data = generate_bundle(case_id, user)
    except ReportNotReady as e:
        return RedirectResponse(f"/cases/{case_id}?err={e}", status_code=303)
    except ValueError:
        raise HTTPException(status_code=404)
    except protect.ChainError as e:
        return RedirectResponse(f"/cases/{case_id}?err=Laporan tidak bisa dicatat ke chain: {e}", status_code=303)
    extract.audit(request, user, "report_download", case_id, {"bundle": f"{name}.zip"})
    return Response(data, media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{name}.zip"'})
