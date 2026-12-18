#!/usr/bin/env bash
# ======================================================================
# INFRA (Orang 1)
# Kembalikan locker ke kondisi bersih untuk demo:
# backup data lama, hapus, nyalakan ulang, lalu isi data latihan.
# Jalankan di VM: ./reset.sh
# ======================================================================
set -euo pipefail
cd "$(dirname "$0")"

STAMP=$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p backups

# Matikan container dulu. Kalau folder data dihapus saat container jalan,
# container masih memegang folder lama dan tidak bisa menulis ke folder baru
echo "[reset] matikan container"
docker compose down

if [ -d data ]; then
  echo "[reset] backup data lama ke backups/data_${STAMP}.tar.gz"
  sudo tar -czf "backups/data_${STAMP}.tar.gz" data
  sudo rm -rf data
fi
mkdir -p data

echo "[reset] build dan nyalakan container"
docker compose up -d --build --force-recreate

echo "[reset] tunggu aplikasi siap"
sleep 5

echo "[reset] isi data latihan"
docker compose exec -T app python scripts/seed_demo.py

echo "[reset] cek integritas awal"
docker compose exec -T app python verify.py locker

echo "[reset] selesai. Ambil snapshot VM di portal Azure sekarang kalau ini kondisi untuk demo."