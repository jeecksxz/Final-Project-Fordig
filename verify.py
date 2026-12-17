# ======================================================================
# VERIFIER INDEPENDEN
# Dipakai di luar aplikasi web:
#   python verify.py report <bundle.zip>   cek tanda tangan laporan PDF
#   python verify.py locker [data_dir]     jalankan verifier penuh pada folder data
# ======================================================================
import json
import sys
import zipfile


# Cek tanda tangan PDF hanya dengan kunci publik dari dalam bundle
def verify_report(bundle):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    import hashlib

    with zipfile.ZipFile(bundle) as z:
        pdf = z.read("report.pdf")
        sig = bytes.fromhex(z.read("report.pdf.sig").decode().strip())
        pub = serialization.load_pem_public_key(z.read("server_pub.pem"))
    print(f"SHA-256 report.pdf : {hashlib.sha256(pdf).hexdigest()}")
    try:
        pub.verify(sig, pdf)
        print("Tanda tangan       : VALID, PDF asli dan tidak diubah sejak ditandatangani")
        return 0
    except InvalidSignature:
        print("Tanda tangan       : TIDAK VALID, PDF sudah diubah atau bukan dari server ini")
        return 1


# Jalankan verifier penuh lalu cetak temuan ke terminal
def verify_locker(data_dir=None):
    from app import detect
    from app.core import DATA_DIR, Paths

    res = detect.verify(Paths(data_dir or DATA_DIR))
    print(f"Status : {res['status']}  {json.dumps(res['summary'])}")
    print(f"Chain  : {res['chain']['count']} entri, audit: {res['audit']['count']} entri, bukti: {res['evidence_count']} file")
    for f in res["findings"]:
        print(f"\n[{f['severity']}] {f['message']}\n  target: {f['target']}")
        for k, v in f["proof"].items():
            print(f"  {k}: {json.dumps(v, ensure_ascii=False)[:300]}")
        if f["analysis"]:
            print(f"  analisis: {json.dumps(f['analysis'], ensure_ascii=False)[:400]}")
    return 0 if res["status"] == "OK" else 1


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in ("report", "locker"):
        print("Pemakaian:\n  python verify.py report <bundle.zip>\n  python verify.py locker [data_dir]")
        sys.exit(2)
    if sys.argv[1] == "report":
        sys.exit(verify_report(sys.argv[2]))
    sys.exit(verify_locker(sys.argv[2] if len(sys.argv) > 2 else None))
