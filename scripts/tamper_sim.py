# ======================================================================
# SIMULASI SERANGAN
# Menguji 12 skenario serangan pada SALINAN folder data, lalu mencetak tabel
# hasil deteksi untuk laporan. Data asli tidak disentuh.
# Jalankan: python scripts/tamper_sim.py [data_dir]
# ======================================================================
import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import detect, protect
from app.core import DATA_DIR, Paths


# Helper baca/tulis baris
def lines(p):
    return p.read_text(encoding="utf-8").splitlines()


def save(p, ls):
    p.write_text("\n".join(ls) + "\n", encoding="utf-8")


# Ambil file bukti pertama sebagai target serangan
def first_evidence(P):
    return next(f for f in P.evidence.iterdir() if not f.name.startswith("."))


# Serangan 1: balik bit 1 byte di tengah file bukti
def flip_byte(P):
    f = first_evidence(P)
    os.chmod(f, 0o644)
    data = bytearray(f.read_bytes())
    data[len(data) // 2] ^= 0xFF
    f.write_bytes(bytes(data))


# Serangan 2: ubah nama pelaku di entri chain ke-2
def edit_entry(P):
    ls = lines(P.chain)
    e = json.loads(ls[1])
    e["actor"] = "penyusup"
    ls[1] = json.dumps(e)
    save(P.chain, ls)


# Serangan 3: hapus entri chain ke-3
def delete_entry(P):
    ls = lines(P.chain)
    del ls[2]
    save(P.chain, ls)


# Serangan 4: sisipkan duplikat entri
def insert_entry(P):
    ls = lines(P.chain)
    ls.insert(2, ls[1])
    save(P.chain, ls)


# Serangan 5: tukar urutan dua entri
def swap_entries(P):
    ls = lines(P.chain)
    ls[1], ls[2] = ls[2], ls[1]
    save(P.chain, ls)


# Serangan 6: hapus entri terakhir
def truncate_last(P):
    save(P.chain, lines(P.chain)[:-1])


# Serangan 7: edit entri lalu hitung ulang semua hash supaya rantai terlihat utuh
def edit_recompute(P):
    ls = [json.loads(x) for x in lines(P.chain)]
    ls[1]["details"]["note"] = "diubah penyerang"
    for i in range(1, len(ls)):
        ls[i]["prev_hash"] = ls[i - 1]["entry_hash"]
        ls[i]["entry_hash"] = protect.entry_hash(ls[i])
    save(P.chain, [json.dumps(x) for x in ls])


# Serangan 8: ubah entri audit log
def edit_audit(P):
    ls = lines(P.audit)
    e = json.loads(ls[0])
    e["actor"] = "orang_lain"
    ls[0] = json.dumps(e)
    save(P.audit, ls)


# Serangan 9: hapus file bukti
def delete_file(P):
    first_evidence(P).unlink()


# Serangan 10: taruh file asing di folder evidence
def orphan_file(P):
    (P.evidence / "barang_titipan.bin").write_bytes(b"bukan bukti resmi")


# Serangan 11: ubah catatan Merkle
def edit_merkle(P):
    f = next(P.merkle.iterdir())
    d = json.loads(f.read_text())
    d["leaves"][0] = "0" * 64
    f.write_text(json.dumps(d))


# Serangan 12: palsukan head.json
def forge_head(P):
    h = json.loads(P.head.read_text())
    h["chain"]["len"] += 5
    P.head.write_text(json.dumps(h))


# Daftar skenario yang diuji
SCENARIOS = [
    ("Ubah 1 byte file bukti", flip_byte),
    ("Edit 1 field entri chain", edit_entry),
    ("Hapus 1 entri chain", delete_entry),
    ("Sisipkan entri palsu (duplikat)", insert_entry),
    ("Tukar urutan 2 entri", swap_entries),
    ("Hapus entri terakhir", truncate_last),
    ("Edit entri + hitung ulang semua hash", edit_recompute),
    ("Edit 1 entri audit log", edit_audit),
    ("Hapus file bukti", delete_file),
    ("Taruh file asing di locker", orphan_file),
    ("Ubah catatan Merkle", edit_merkle),
    ("Palsukan head.json", forge_head),
]


# Jalankan setiap skenario pada salinan data lalu cetak tabel Markdown
def main():
    src = Paths(sys.argv[1] if len(sys.argv) > 1 else DATA_DIR)
    base = detect.verify(src)
    print(f"Kondisi awal: {base['status']}\n")
    print("| No | Skenario | Terdeteksi | Temuan utama |")
    print("|---|---|---|---|")
    ok = 0
    for i, (name, fn) in enumerate(SCENARIOS, 1):
        tmp = tempfile.mkdtemp()
        shutil.copytree(src.base, tmp, dirs_exist_ok=True)
        P = Paths(tmp)
        fn(P)
        res = detect.verify(P)
        hit = res["status"] == "TAMPERED"
        ok += hit
        top = res["findings"][0]["message"] if res["findings"] else "-"
        print(f"| {i} | {name} | {'Ya' if hit else 'TIDAK'} | {top} |")
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\nTerdeteksi {ok}/{len(SCENARIOS)} skenario")


if __name__ == "__main__":
    main()
