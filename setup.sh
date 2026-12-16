#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Verso — Cloud Data Versioning & AMJ Infrastructure Setup Script
# ==============================================================================
# Mode:
#   ./setup.sh            -> Quick Docker setup (.env, s3.json, TLS cert, 6 containers)
#   sudo ./setup.sh --full -> Full Ubuntu 24.04 server + AMJ host services
#                             (Docker, WireGuard, UFW, Fail2ban, Bind9, Postfix, 6 containers)
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERT_DIR="${SCRIPT_DIR}/infra/nginx/certs"
MODE="docker"
START_CONTAINERS=true

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
RED='\033[0;31m'
NC='\033[0m'

log_info()  { echo -e "${BLUE}[INFO]${NC} $*"; }
log_ok()    { echo -e "${GREEN}[OK]${NC}   $*"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
log_err()   { echo -e "${RED}[ERR]${NC}  $*" >&2; }

usage() {
  cat <<EOF
Penggunaan: $0 [OPSI]

Opsi:
  --docker       (Default) Menyiapkan .env, s3.json, sertifikat TLS, dan menjalankan 6 kontainer Docker.
  --full         Instalasi lengkap di Ubuntu 24.04 LTS (memerlukan sudo/root):
                 paket host + WireGuard VPN + UFW + Fail2ban + Bind9 DNS + Postfix MTA + Docker stack.
  --no-start     Hanya menyiapkan konfigurasi (.env, s3.json, TLS) tanpa menjalankan docker compose up.
  -h, --help     Menampilkan bantuan ini.

Contoh:
  ./setup.sh
  ./setup.sh --docker --no-start
  sudo ./setup.sh --full
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --docker)   MODE="docker"; shift ;;
    --full)     MODE="full"; shift ;;
    --no-start) START_CONTAINERS=false; shift ;;
    -h|--help)  usage; exit 0 ;;
    *)          log_err "Opsi tidak dikenal: $1"; usage; exit 1 ;;
  esac
done

rand_hex() {
  local bytes="${1:-24}"
  openssl rand -hex "${bytes}"
}

check_cmd() {
  command -v "$1" >/dev/null 2>&1 || {
    log_err "Perintah '$1' tidak ditemukan. Silakan pasang terlebih dahulu."
    exit 1
  }
}

# ------------------------------------------------------------------------------
# 1. Siapkan .env & infra/seaweedfs/s3.json dari template .example (idempoten)
# ------------------------------------------------------------------------------
init_env_and_s3() {
  log_info "Menyiapkan berkas konfigurasi .env dan infra/seaweedfs/s3.json..."

  local env_file="${SCRIPT_DIR}/.env"
  local s3_file="${SCRIPT_DIR}/infra/seaweedfs/s3.json"
  local generated_new=false

  if [[ ! -f "${env_file}" ]]; then
    if [[ ! -f "${SCRIPT_DIR}/.env.example" ]]; then
      log_err "Template .env.example tidak ditemukan di ${SCRIPT_DIR}"
      exit 1
    fi

    local jwt_secret s3_access s3_secret admin_pass
    jwt_secret="$(rand_hex 32)"
    s3_access="verso_$(rand_hex 8)"
    s3_secret="$(rand_hex 24)"
    admin_pass="VersoAdmin_$(rand_hex 6)!"

    cp "${SCRIPT_DIR}/.env.example" "${env_file}"
    sed -i "s|^JWT_SECRET=.*|JWT_SECRET=${jwt_secret}|" "${env_file}"
    sed -i "s|^S3_ACCESS_KEY=.*|S3_ACCESS_KEY=${s3_access}|" "${env_file}"
    sed -i "s|^S3_SECRET_KEY=.*|S3_SECRET_KEY=${s3_secret}|" "${env_file}"
    sed -i "s|^ADMIN_PASSWORD=.*|ADMIN_PASSWORD=${admin_pass}|" "${env_file}"
    chmod 600 "${env_file}"
    generated_new=true
    log_ok ".env baru berhasil dibuat dengan kredensial acak."
  else
    log_ok ".env sudah ada — tidak ditimpa."
  fi

  # Ambil kredensial S3 dari .env aktif agar SeaweedFS selalu sinkron
  local current_s3_access current_s3_secret
  current_s3_access="$(grep -E '^S3_ACCESS_KEY=' "${env_file}" | head -n1 | cut -d= -f2-)"
  current_s3_secret="$(grep -E '^S3_SECRET_KEY=' "${env_file}" | head -n1 | cut -d= -f2-)"

  if [[ ! -f "${s3_file}" ]]; then
    mkdir -p "${SCRIPT_DIR}/infra/seaweedfs"
    cat > "${s3_file}" <<EOF
{
  "identities": [
    {
      "name": "admin",
      "credentials": [
        {
          "accessKey": "${current_s3_access}",
          "secretKey": "${current_s3_secret}"
        }
      ],
      "actions": [
        "Admin",
        "Read",
        "List",
        "Tagging",
        "Write"
      ]
    }
  ]
}
EOF
    chmod 600 "${s3_file}"
    log_ok "infra/seaweedfs/s3.json dibuat dan disinkronkan dengan .env."
  else
    log_ok "infra/seaweedfs/s3.json sudah ada — tidak ditimpa."
  fi

  if [[ "${generated_new}" == true ]]; then
    local admin_user admin_pw
    admin_user="$(grep -E '^ADMIN_USERNAME=' "${env_file}" | head -n1 | cut -d= -f2-)"
    admin_pw="$(grep -E '^ADMIN_PASSWORD=' "${env_file}" | head -n1 | cut -d= -f2-)"
    echo ""
    log_warn "Catat kredensial Administrator yang baru dibuat (tersimpan di .env):"
    echo "       Username : ${admin_user}"
    echo "       Password : ${admin_pw}"
    echo ""
  fi
}

# ------------------------------------------------------------------------------
# 2. Siapkan sertifikat TLS SAN (*.verso.local, localhost, 10.8.0.1, 127.0.0.1)
# ------------------------------------------------------------------------------
init_tls_certs() {
  mkdir -p "${CERT_DIR}"
  if [[ ! -f "${CERT_DIR}/server.crt" || ! -f "${CERT_DIR}/server.key" ]]; then
    log_info "Membuat sertifikat TLS self-signed SAN untuk *.verso.local & localhost..."
    openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
      -keyout "${CERT_DIR}/server.key" \
      -out "${CERT_DIR}/server.crt" \
      -subj "/C=ID/ST=DIY/L=Yogyakarta/O=VersoCloud/OU=AMJ/CN=verso.local" \
      -addext "subjectAltName=DNS:verso.local,DNS:*.verso.local,DNS:app.verso.local,DNS:admin.verso.local,DNS:mail.verso.local,DNS:status.verso.local,DNS:storage.verso.local,DNS:localhost,IP:10.8.0.1,IP:127.0.0.1" \
      >/dev/null 2>&1
    chmod 644 "${CERT_DIR}/server.crt" "${CERT_DIR}/server.key"
    log_ok "Sertifikat TLS dibuat di ${CERT_DIR}."
  else
    log_ok "Sertifikat TLS sudah ada di ${CERT_DIR} — tidak ditimpa."
  fi
}

# ------------------------------------------------------------------------------
# 3. Siapkan direktori backup (sesuaikan volume docker-compose jika user bukan arvin)
# ------------------------------------------------------------------------------
ensure_backup_dir() {
  local target_backup_dir="/home/arvin/backups"
  if [[ ! -d "${target_backup_dir}" ]]; then
    if mkdir -p "${target_backup_dir}" 2>/dev/null; then
      log_ok "Direktori backup dibuat: ${target_backup_dir}"
    else
      mkdir -p "${SCRIPT_DIR}/backups"
      log_warn "Tidak bisa membuat ${target_backup_dir}; buat direktori lokal ${SCRIPT_DIR}/backups."
      log_warn "Sesuaikan mount volume '/home/arvin/backups:/backups' pada docker-compose.yml bila menjalankan di user selain 'arvin'."
    fi
  else
    log_ok "Direktori backup tersedia: ${target_backup_dir}"
  fi
}

# ------------------------------------------------------------------------------
# 4. Mode --full: Instalasi layanan host Ubuntu 24.04 (AMJ Infrastructure)
# ------------------------------------------------------------------------------
setup_full_host_services() {
  if [[ "${EUID}" -ne 0 ]]; then
    log_err "Mode --full harus dijalankan dengan sudo/root: sudo $0 --full"
    exit 1
  fi

  local real_user="${SUDO_USER:-$(whoami)}"
  log_info "=== [FULL 1/5] Memasang paket host Ubuntu (Docker, WireGuard, UFW, Fail2ban, Bind9, Postfix) ==="
  export DEBIAN_FRONTEND=noninteractive
  debconf-set-selections <<< "postfix postfix/mailname string verso.local"
  debconf-set-selections <<< "postfix postfix/main_mailer_type string 'Internet Site'"

  apt-get update -y
  apt-get install -y \
    docker.io docker-compose-v2 \
    wireguard wireguard-tools qrencode \
    ufw fail2ban bind9 bind9utils dnsutils \
    postfix mailutils jq curl openssl

  systemctl enable --now docker
  if id "${real_user}" >/dev/null 2>&1; then
    usermod -aG docker "${real_user}" || true
  fi

  log_info "=== [FULL 2/5] Mengonfigurasi WireGuard VPN (wg0: 10.8.0.1/24) ==="
  mkdir -p /etc/wireguard
  if [[ ! -f /etc/wireguard/wg0.conf ]]; then
    (
      umask 077
      wg genkey | tee /etc/wireguard/server_private.key | wg pubkey > /etc/wireguard/server_public.key
      wg genkey | tee /etc/wireguard/client_private.key | wg pubkey > /etc/wireguard/client_public.key
    )
    local srv_priv srv_pub cli_priv cli_pub srv_ip
    srv_priv="$(cat /etc/wireguard/server_private.key)"
    srv_pub="$(cat /etc/wireguard/server_public.key)"
    cli_priv="$(cat /etc/wireguard/client_private.key)"
    cli_pub="$(cat /etc/wireguard/client_public.key)"
    srv_ip="$(hostname -I | awk '{print $1}')"

    cat > /etc/wireguard/wg0.conf <<EOF
[Interface]
Address = 10.8.0.1/24
ListenPort = 51820
PrivateKey = ${srv_priv}

[Peer]
PublicKey = ${cli_pub}
AllowedIPs = 10.8.0.2/32
EOF
    chmod 600 /etc/wireguard/wg0.conf

    cat > "${SCRIPT_DIR}/wireguard-admin-client.conf" <<EOF
[Interface]
PrivateKey = ${cli_priv}
Address = 10.8.0.2/24
DNS = 10.8.0.1

[Peer]
PublicKey = ${srv_pub}
Endpoint = ${srv_ip}:51820
AllowedIPs = 10.8.0.0/24
PersistentKeepalive = 25
EOF
    chown "${real_user}:${real_user}" "${SCRIPT_DIR}/wireguard-admin-client.conf" || true
    chmod 600 "${SCRIPT_DIR}/wireguard-admin-client.conf"
    log_ok "Konfigurasi WireGuard server & wireguard-admin-client.conf dibuat."
  else
    log_ok "/etc/wireguard/wg0.conf sudah ada — tidak ditimpa."
  fi
  systemctl enable --now wg-quick@wg0

  log_info "=== [FULL 3/5] Mengonfigurasi Bind9 Private DNS (verso.local) ==="
  cp "${SCRIPT_DIR}/infra/bind9/named.conf.options" /etc/bind/named.conf.options
  cp "${SCRIPT_DIR}/infra/bind9/named.conf.local"   /etc/bind/named.conf.local
  cp "${SCRIPT_DIR}/infra/bind9/db.verso.local"     /etc/bind/db.verso.local
  cp "${SCRIPT_DIR}/infra/bind9/db.10.8.0"          /etc/bind/db.10.8.0
  named-checkconf
  named-checkzone verso.local /etc/bind/db.verso.local
  named-checkzone 0.8.10.in-addr.arpa /etc/bind/db.10.8.0
  systemctl enable --now named
  systemctl restart named
  log_ok "Bind9 DNS aktif untuk zona verso.local."

  log_info "=== [FULL 4/5] Mengonfigurasi Firewall UFW & Fail2ban (SSH) ==="
  ufw allow 22/tcp
  ufw allow 80/tcp
  ufw allow 443/tcp
  ufw allow 51820/udp
  ufw allow in on wg0
  ufw allow from 172.16.0.0/12 to any port 25 proto tcp
  ufw allow from 172.16.0.0/12 to any port 53
  ufw --force enable

  if [[ -f "${SCRIPT_DIR}/infra/host-backup/jail.local" && ! -f /etc/fail2ban/jail.local ]]; then
    cp "${SCRIPT_DIR}/infra/host-backup/jail.local" /etc/fail2ban/jail.local
  fi
  systemctl enable --now fail2ban
  log_ok "UFW & Fail2ban aktif."

  log_info "=== [FULL 5/5] Menyiapkan systemd boot-order override untuk Postfix ==="
  mkdir -p /etc/systemd/system/postfix@-.service.d
  cat > /etc/systemd/system/postfix@-.service.d/after-docker-wg.conf <<'EOF'
[Unit]
After=network-online.target docker.service wg-quick@wg0.service
Wants=docker.service wg-quick@wg0.service

[Service]
Restart=on-failure
RestartSec=5s
EOF
  systemctl daemon-reload
  log_ok "Override systemd Postfix (menunggu Docker & WireGuard saat reboot) terpasang."
}

configure_postfix_after_docker() {
  if [[ "${MODE}" != "full" ]]; then
    return
  fi
  log_info "Mengonfigurasi Postfix MTA menuju gateway Docker & relay Mailpit (127.0.0.1:1025)..."
  echo "verso.local" > /etc/mailname
  local docker_gw
  docker_gw="$(docker network inspect "$(basename "${SCRIPT_DIR}")_cdv-net" --format '{{range .IPAM.Config}}{{.Gateway}}{{end}}' 2>/dev/null || echo "172.18.0.1")"
  [[ -z "${docker_gw}" ]] && docker_gw="172.18.0.1"

  postconf -e "myhostname = mail.verso.local"
  postconf -e "mydomain = verso.local"
  postconf -e "myorigin = /etc/mailname"
  postconf -e "mydestination = localhost"
  postconf -e "inet_interfaces = 127.0.0.1, 10.8.0.1, ${docker_gw}"
  postconf -e "inet_protocols = ipv4"
  postconf -e "mynetworks = 127.0.0.0/8, 10.8.0.0/24, 172.16.0.0/12"
  postconf -e "relayhost = [127.0.0.1]:1025"
  postconf -e "smtp_tls_security_level = none"

  systemctl enable --now postfix
  systemctl restart postfix
  log_ok "Postfix MTA aktif pada 127.0.0.1, 10.8.0.1, dan ${docker_gw}."
}

# ------------------------------------------------------------------------------
# Main Execution
# ------------------------------------------------------------------------------
echo "======================================================================"
echo " Verso — Setup Otomatis (Mode: ${MODE})"
echo "======================================================================"

if [[ "${MODE}" == "full" ]]; then
  setup_full_host_services
else
  check_cmd docker
  check_cmd openssl
fi

init_env_and_s3
init_tls_certs
ensure_backup_dir

if [[ "${START_CONTAINERS}" == true ]]; then
  log_info "Membangun & menjalankan 6 kontainer Docker Verso..."
  cd "${SCRIPT_DIR}"
  docker compose up -d --build
  configure_postfix_after_docker

  echo ""
  log_ok "Seluruh layanan Verso berhasil dijalankan!"
  docker compose ps
  echo ""
  echo "Akses Layanan:"
  echo "  - Portal Pengguna (HTTP) : http://127.0.0.1:8080"
  echo "  - Portal Pengguna (VPN)  : https://app.verso.local"
  echo "  - Panel Admin (VPN Only) : https://admin.verso.local"
  echo "  - Uptime Kuma (VPN Only) : https://status.verso.local"
  echo "  - Mailpit Web (VPN Only) : https://mail.verso.local"
  echo "  - SeaweedFS UI (VPN Only): https://storage.verso.local"
else
  log_ok "Persiapan konfigurasi selesai (--no-start). Jalankan 'docker compose up -d --build' untuk memulai."
fi
