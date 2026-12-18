# ======================================================================
# DATA LATIHAN (milik Orang 5)
# Membuat kasus FD-DEMO-01 berisi 3 bukti contoh untuk latihan dan demo.
# Jalankan: python scripts/seed_demo.py
# ======================================================================
import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from PIL import Image

from app import collect, extract, protect
from app.core import P

P.ensure()
protect.server_key()
extract.ensure_default_users()

# Login sebagai user default
ex = extract.authenticate("examiner1", "examiner123")
ex2 = extract.authenticate("examiner2", "examiner123")
rv = extract.authenticate("reviewer1", "reviewer123")
CASE = "FD-DEMO-01"

# Buka kasus kalau belum ada
if not collect.get_case(CASE):
    collect.open_case(CASE, "Kebocoran data pelanggan PT Contoh",
                      "Dugaan exfiltrasi database pelanggan lewat akun karyawan", ex)

# Bukti 1: log teks biasa
log = "\n".join(f"Dec 10 0{i}:1{i}:00 web sshd[1{i}2]: Accepted password for budi from 10.0.0.{i} port 22"
                for i in range(1, 9)).encode() * 200
collect.ingest(io.BytesIO(log), "auth.log", CASE, "Server web /var/log", "Salinan log autentikasi", ex)

# Bukti 2: foto dengan EXIF yang menunjukkan pernah diedit Photoshop
img = Image.new("RGB", (320, 200), (40, 90, 160))
exif = Image.Exif()
exif[271], exif[272], exif[305], exif[306] = "Canon", "EOS 80D", "Adobe Photoshop 25.0", "2026:12:09 21:14:02"
buf = io.BytesIO()
img.save(buf, "JPEG", exif=exif)
buf.seek(0)
collect.ingest(buf, "foto_meja_kerja.jpg", CASE, "HP tersangka, DCIM", "Foto meja kerja", ex)

# Bukti 3: file ELF yang menyamar sebagai .pdf
collect.ingest(io.BytesIO(b"\x7fELF\x02\x01\x01" + os.urandom(6000)), "laporan_keuangan.pdf", CASE,
               "Flashdisk tersangka", "Nama file mencurigakan", ex)

# Contoh aktivitas: view, transfer custody, dan review
for action in ("view_case", "view_evidence"):
    extract.audit(None, ex, action, CASE)
collect.transfer(CASE, "examiner2", "Analisis lanjutan oleh tim lab", ex)
collect.review(CASE, "Hash semua bukti sudah dicek ulang, intake sesuai prosedur", rv)
print(f"Kasus {CASE} siap. Login: examiner1/examiner123, examiner2/examiner123, reviewer1/reviewer123, admin/admin123")
