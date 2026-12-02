#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="/home/arvin/cloud-data-versioning"
CERT_DIR="${PROJECT_DIR}/infra/nginx/certs"
mkdir -p "${CERT_DIR}"

echo "=== [1/5] Membuat Sertifikat TLS/HTTPS untuk Nginx ==="
if [ ! -f "${CERT_DIR}/server.crt" ]; then
  openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
    -keyout "${CERT_DIR}/server.key" \
    -out "${CERT_DIR}/server.crt" \
    -subj "/C=ID/ST=Jakarta/L=Jakarta/O=CloudDataVersioning/OU=CloudNetwork/CN=100.111.95.33" \
    -addext "subjectAltName=IP:100.111.95.33,IP:10.8.0.1,IP:10.0.2.15,IP:127.0.0.1,DNS:localhost,DNS:cloudversion.local"
  chmod 644 "${CERT_DIR}/server.crt" "${CERT_DIR}/server.key"
fi

echo "=== [2/5] Mengonfigurasi VPN WireGuard (wg0: 10.8.0.1/24) ==="
mkdir -p /etc/wireguard
umask 077
if [ ! -f /etc/wireguard/server_private.key ]; then
  wg genkey | tee /etc/wireguard/server_private.key | wg pubkey > /etc/wireguard/server_public.key
  wg genkey | tee /etc/wireguard/client_private.key | wg pubkey > /etc/wireguard/client_public.key
fi

SERVER_PRIV=$(cat /etc/wireguard/server_private.key)
SERVER_PUB=$(cat /etc/wireguard/server_public.key)
CLIENT_PRIV=$(cat /etc/wireguard/client_private.key)
CLIENT_PUB=$(cat /etc/wireguard/client_public.key)

cat > /etc/wireguard/wg0.conf <<EOF
[Interface]
Address = 10.8.0.1/24
ListenPort = 51820
PrivateKey = ${SERVER_PRIV}

# Peer 1: Admin Laptop / Host
[Peer]
PublicKey = ${CLIENT_PUB}
AllowedIPs = 10.8.0.2/32
EOF

systemctl enable wg-quick@wg0
systemctl restart wg-quick@wg0

cat > "${PROJECT_DIR}/wireguard-admin-client.conf" <<EOF
[Interface]
PrivateKey = ${CLIENT_PRIV}
Address = 10.8.0.2/24

[Peer]
PublicKey = ${SERVER_PUB}
Endpoint = 100.111.95.33:51820
AllowedIPs = 10.8.0.0/24
PersistentKeepalive = 25
EOF
chown arvin:arvin "${PROJECT_DIR}/wireguard-admin-client.conf"
chmod 600 "${PROJECT_DIR}/wireguard-admin-client.conf"

echo "=== [3/5] Mengonfigurasi Firewall UFW (Dengan Proteksi Sesi SSH Tailscale) ==="
ufw --force reset
ufw default deny incoming
ufw default allow outgoing

# Whitelist mutlak untuk jaringan Tailscale & IP Admin agar SSH tidak pernah terputus
ufw allow in on tailscale0
ufw allow from 100.123.158.16
ufw allow in on wg0

# Port yang diizinkan sesuai N1 PRD: 80 (HTTP), 443 (HTTPS), 22 (SSH), 51820/udp (WireGuard VPN)
ufw allow 22/tcp
ufw allow 80/tcp
ufw allow 443/tcp
ufw allow 51820/udp

ufw --force enable
ufw status verbose

echo "=== [4/5] Mengonfigurasi Fail2ban (Proteksi Brute-Force SSH) ==="
cat > /etc/fail2ban/jail.local <<EOF
[DEFAULT]
ignoreip = 127.0.0.1/8 ::1 100.123.158.16 100.111.95.33 10.8.0.0/24
bantime  = 10m
findtime = 10m
maxretry = 3

[sshd]
enabled = true
port    = ssh
logpath = %(sshd_log)s
backend = %(sshd_backend)s
EOF

systemctl enable fail2ban
systemctl restart fail2ban

echo "=== [5/5] Mengaktifkan Ngrok Static HTTPS Tunnel (deflate-moonlit-breeding.ngrok-free.dev) ==="
cat > /etc/systemd/system/cdv-tunnel.service <<EOF
[Unit]
Description=Ngrok Static HTTPS Tunnel for Verso (deflate-moonlit-breeding.ngrok-free.dev)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=arvin
ExecStart=/usr/local/bin/ngrok http --url=deflate-moonlit-breeding.ngrok-free.dev 127.0.0.1:8080 --log=/home/arvin/cloud-data-versioning/tunnel.log
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now cdv-tunnel.service

echo "=== Konfigurasi Jaringan & Keamanan Selesai ==="
