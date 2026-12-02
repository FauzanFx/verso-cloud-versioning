#!/usr/bin/env bash
set -euo pipefail

echo "=== Mengembalikan Verso ke Kondisi Stabil Sebelum Upgrade AMJ (branch main / v1.0-pre-amj) ==="
cd /home/arvin/cloud-data-versioning

sudo systemctl stop named postfix 2>/dev/null || true
sudo systemctl disable named postfix 2>/dev/null || true

git checkout main
sudo docker compose down --remove-orphans
sudo docker compose up -d --build

echo "=== Rollback Selesai: Kembali ke branch main (v1.0-pre-amj) ==="
git log --oneline -n 1
