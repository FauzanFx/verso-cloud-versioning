#!/usr/bin/env bash
set -euo pipefail

echo "=== [Tahap 1] Memasang Paket Dasar Host Ubuntu ==="
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y \
  docker.io \
  docker-compose-v2 \
  wireguard \
  wireguard-tools \
  qrencode \
  ufw \
  fail2ban \
  nmap \
  jq \
  curl \
  openssl

systemctl enable --now docker
usermod -aG docker arvin || true

mkdir -p /home/arvin/backups
chown -R arvin:arvin /home/arvin/backups /home/arvin/cloud-data-versioning

echo "=== Instalasi Paket Dasar Host Selesai ==="
docker --version
docker compose version
