#!/usr/bin/env bash
set -euo pipefail

echo "=================================================================="
echo " UJI PEMULIHAN BENCANA (DISASTER RECOVERY & RTO TEST - BAGIAN 15 #7)"
echo "=================================================================="

BACKUP_ROOT="/home/arvin/backups"
LATEST_BACKUP=$(ls -1 "${BACKUP_ROOT}" 2>/dev/null | grep '^backup-' | sort -r | head -n 1 || true)

if [ -z "${LATEST_BACKUP}" ]; then
  echo "[1/4] Belum ada arsip backup. Membuat backup awal terlebih dahulu..."
  docker exec cdv-app node -e "require('./dist/db').initDatabaseAndStorage().then(() => require('./dist/worker').createSystemBackup('dr_script')).then(r => { console.log('Backup dibuat:', r.backup_id); process.exit(0); })"
  LATEST_BACKUP=$(ls -1 "${BACKUP_ROOT}" | grep '^backup-' | sort -r | head -n 1)
fi

echo "[2/4] Menggunakan arsip backup: ${LATEST_BACKUP}"
echo "[3/4] Menyimulasikan kegagalan/kehilangan data (menghapus koleksi files & versions)..."
docker exec cdv-mongodb mongosh cloud_versioning --quiet --eval "db.files.deleteMany({}); db.versions.deleteMany({}); print('State setelah simulasi bencana -> files:', db.files.countDocuments(), 'versions:', db.versions.countDocuments());"

echo "[4/4] Menjalankan pemulihan otomatis (mongorestore --gzip + SeaweedFS Object Restore) & menghitung RTO..."
START_MS=$(date +%s%3N)

docker exec cdv-app node -e "require('./dist/db').initDatabaseAndStorage().then(() => require('./dist/worker').restoreSystemBackup('${LATEST_BACKUP}', 'dr_test_script')).then(r => { console.log(JSON.stringify(r, null, 2)); process.exit(0); })"

END_MS=$(date +%s%3N)
ELAPSED_MS=$((END_MS - START_MS))

echo "------------------------------------------------------------------"
docker exec cdv-mongodb mongosh cloud_versioning --quiet --eval "print('Verifikasi pasca-restore -> files:', db.files.countDocuments(), 'versions:', db.versions.countDocuments(), 'storage_metadata:', db.storage_metadata.countDocuments());"
echo "Total Waktu Pemulihan End-to-End (RTO): ${ELAPSED_MS} ms"
echo "=================================================================="
