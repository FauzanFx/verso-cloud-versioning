#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="/home/arvin/cloud-data-versioning"
CERT_DIR="${PROJECT_DIR}/infra/nginx/certs"

echo "=== [1/5] Instalasi Paket Bind9 (DNS Server) & Postfix (Mail Server MTA) ==="
export DEBIAN_FRONTEND=noninteractive
debconf-set-selections <<< "postfix postfix/mailname string verso.local"
debconf-set-selections <<< "postfix postfix/main_mailer_type string 'Internet Site'"

apt-get update -y
apt-get install -y bind9 bind9utils dnsutils postfix mailutils

echo "=== [2/5] Menerapkan Konfigurasi Zona DNS Bind9 (verso.local & 0.8.10.in-addr.arpa) ==="
cp "${PROJECT_DIR}/infra/bind9/named.conf.options" /etc/bind/named.conf.options
cp "${PROJECT_DIR}/infra/bind9/named.conf.local" /etc/bind/named.conf.local
cp "${PROJECT_DIR}/infra/bind9/db.verso.local" /etc/bind/db.verso.local
cp "${PROJECT_DIR}/infra/bind9/db.10.8.0" /etc/bind/db.10.8.0

named-checkconf
named-checkzone verso.local /etc/bind/db.verso.local
named-checkzone 0.8.10.in-addr.arpa /etc/bind/db.10.8.0

systemctl enable named
systemctl restart named

echo "=== [3/5] Mengonfigurasi Postfix MTA (Relay ke Mailpit 127.0.0.1:1025, Tertutup dari Publik) ==="
echo "verso.local" > /etc/mailname
DOCKER_GW=$(docker network inspect cloud-data-versioning_cdv-net --format '{{range .IPAM.Config}}{{.Gateway}}{{end}}' 2>/dev/null || echo "172.18.0.1")

postconf -e "myhostname = mail.verso.local"
postconf -e "mydomain = verso.local"
postconf -e "myorigin = /etc/mailname"
postconf -e "mydestination = localhost"
postconf -e "inet_interfaces = 127.0.0.1, 10.8.0.1, ${DOCKER_GW}"
postconf -e "inet_protocols = ipv4"
postconf -e "mynetworks = 127.0.0.0/8, 10.8.0.0/24, 172.16.0.0/12"
postconf -e "relayhost = [127.0.0.1]:1025"
postconf -e "smtp_tls_security_level = none"

systemctl enable postfix
systemctl restart postfix

echo "=== [4/5] Memperbarui Sertifikat TLS SAN untuk *.verso.local & IP VPN ==="
mkdir -p "${CERT_DIR}"
openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout "${CERT_DIR}/server.key" \
  -out "${CERT_DIR}/server.crt" \
  -subj "/C=ID/ST=DIY/L=Yogyakarta/O=VersoCloud/OU=AMJ/CN=verso.local" \
  -addext "subjectAltName=DNS:verso.local,DNS:*.verso.local,DNS:app.verso.local,DNS:admin.verso.local,DNS:mail.verso.local,DNS:status.verso.local,DNS:storage.verso.local,DNS:localhost,IP:10.8.0.1,IP:100.111.95.33,IP:10.0.2.15,IP:127.0.0.1"
chmod 644 "${CERT_DIR}/server.crt" "${CERT_DIR}/server.key"

echo "=== [5/5] Menambahkan Aturan Firewall UFW Khusus Internal/VPN untuk DNS (53) & SMTP (25) ==="
# Pastikan DNS & SMTP hanya dapat diakses dari VPN wg0 dan jaringan internal Docker (TIDAK dari publik)
ufw allow from 172.16.0.0/12 to any port 25 proto tcp
ufw allow from 172.16.0.0/12 to any port 53
ufw allow in on wg0 to any port 53
ufw reload

echo "=== Instalasi & Konfigurasi Layanan AMJ (Bind9 + Postfix + TLS SAN) Selesai ==="
