# Final-Project-Fordig

Anggota
| Name | NRP |
| --- | --- |
| Benjamin Khawarizmi Habibi | 5027231078 |
| Gandhi Ert Julio | 5027231081 |
| Kharisma Fahrun Nisa | 5027231086 |
| Syela Zeruya Tandi Lalong | 5027231076 |
| Fadlillah Cantika Sari Hermawan | 5027231042 |

# Evidence Locker

Final Project Forensik Digital (ET234712), Project 10.

Web app penyimpanan barang bukti digital. Setiap perubahan pada file bukti atau
custody log terdeteksi, lengkap dengan posisi, waktu, dan buktinya.

## Fitur

| Role | Fitur inti | Fitur tambahan |
|---|---|---|
| 1 Collect | Upload + SHA-256 streaming, simpan di `evidence/<sha256>` read-only | Triage magic bytes, entropi, EXIF, replika sealed |
| 2 Protect | Hash chain (`prev_hash`, `entry_hash`) untuk custody dan audit log | Head ditandatangani Ed25519, Merkle tree per blok 4 KB, anchor TSA RFC 3161 |
| 3 Extract | Login bcrypt, role examiner/reviewer/admin, audit log | Keypair Ed25519 per user, two-person rule untuk download |
| 4 Detect | Verifier: rehash file, telusuri chain sampai titik putus pertama | Live watcher, hex diff, analisis waktu tamper, restore + karantina |
| 5 Report | Laporan PDF dengan timeline UTC dan hash terakhir, tanda tangan Ed25519 | QR segel + halaman cek publik, chain explorer |

## Struktur

```
evidence-locker/
├── app/
│   ├── core.py          utilitas bersama
│   ├── collect.py       modul 1
│   ├── protect.py       modul 2
│   ├── extract.py       modul 3
│   ├── detect.py        modul 4
│   ├── report.py        modul 5 (PDF)
│   ├── seal.py          modul 5 (segel, /check, /chain)
│   ├── main.py          perakit aplikasi
│   ├── templates/       halaman HTML
│   └── static/          CSS
├── scripts/
│   ├── seed_demo.py     data latihan
│   └── tamper_sim.py    uji 12 skenario serangan
├── tests/test_protect.py
├── verify.py            verifier di luar aplikasi
├── Dockerfile, docker-compose.yml, nginx/nginx.conf, reset.sh
└── requirements.txt
```

## Jalan di laptop (untuk development)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
python scripts/seed_demo.py
uvicorn app.main:app --port 8000
```

Buka http://localhost:8000. Akun default:

| Username | Password | Role |
|---|---|---|
| admin | admin123 | admin |
| examiner1 | examiner123 | examiner |
| examiner2 | examiner123 | examiner |
| reviewer1 | reviewer123 | reviewer |

## Deploy ke VM Azure

VM Azure sudah disiapkan. Di VM butuh Docker + Docker Compose, dan port 80 dibuka di Network Security Group.

```bash
ssh <user>@<IP-VM>
git clone <url-repo> evidence-locker && cd evidence-locker
echo "LOCKER_PUBLIC_URL=http://<IP-VM>" > .env
./reset.sh
```

`reset.sh` membackup data lama, membangun container, mengisi data latihan, lalu menjalankan verifier.
Setelah itu buka `http://<IP-VM>`.

Perintah lain di VM:

```bash
docker compose logs -f app                          # lihat log aplikasi
docker compose exec app python scripts/tamper_sim.py  # uji 12 skenario serangan
docker compose exec app python verify.py locker       # cek integritas dari terminal
docker compose down                                   # matikan
```

Selesai dipakai, Stop VM dari portal Azure (shutdown dari Ubuntu tetap ditagih).

## Uji

```bash
pytest tests/ -v                       # unit test Protect
python scripts/tamper_sim.py           # harus 12/12
python verify.py report <bundle.zip>   # cek tanda tangan laporan
```

## Opsional: verifikasi token TSA penuh

Unduh `https://freetsa.org/files/cacert.pem` sebagai `data/anchors/tsa_cacert.pem`
dan `https://freetsa.org/files/tsa.crt` sebagai `data/anchors/tsa.crt`.

## Batasan

- Sesi login disimpan di memori, jadi hilang kalau container di-restart
- Penyerang dengan akses root yang mencuri `data/keys/server_ed25519.pem` bisa memalsukan head. Anchor TSA menjadi pertahanan terakhir untuk kasus ini
- Password default wajib diganti sebelum demo
