#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Сайт + сертификат Let's Encrypt для схемы self-steal (свой домен вместо
# маскировки под чужой сайт). Общий блок для Ubuntu/Debian и Arch.
#
# Параметры (переменные окружения):
#   DOMAIN         — свой домен (обязательно), например api-cfg.online
#   TAG            — метка сайта (по умолчанию имя хоста)
#   EMAIL          — e-mail для Let's Encrypt (по умолчанию admin@<DOMAIN>)
#   SITE_PORT      — локальный TLS-порт сайта (по умолчанию 8443) — цель REALITY
#   SITE_HTTP_PORT — локальный HTTP-порт сайта (по умолчанию 8080) — цель
#                    masquerade Hysteria2 (без hairpin и без проверки сертификата)
#
# Что делает:
#   * ставит nginx (apt или pacman) и открывает 80/tcp (ufw или iptables);
#   * поднимает сайт на :80 (ACME-челлендж + редирект на https);
#   * выпускает LE-сертификат (HTTP-01, webroot /var/www/html);
#   * поднимает TLS-сайт на 127.0.0.1:<SITE_PORT> — цель для REALITY;
#     в этом блоке server_name содержит catch-all "_", чтобы зонд БЕЗ SNI
#     тоже получил настоящий сертификат (иначе IP выглядит "голым VPS");
#   * поднимает HTTP-сайт на 127.0.0.1:<SITE_HTTP_PORT> — цель для
#     masquerade Hysteria2;
#   * вешает автопродление с перезагрузкой nginx.
#
# Идемпотентен: повторный запуск обновляет конфиг и перевыпускает сертификат.
# ---------------------------------------------------------------------------
set -euo pipefail

DOMAIN="${DOMAIN:?задайте DOMAIN}"
TAG="${TAG:-$(hostname -s)}"
EMAIL="${EMAIL:-admin@${DOMAIN}}"
SITE_PORT="${SITE_PORT:-8443}"
SITE_HTTP_PORT="${SITE_HTTP_PORT:-8080}"

SITE="/etc/nginx/sites-available/${TAG}"
WEBROOT="/var/www/html"
CONTENT="/var/www/site"
LE_DIR="/etc/letsencrypt/live/${DOMAIN}"

log() { echo "==> $*"; }

# --- определение ОС / пакетного менеджера ---------------------------------
PKG=""
if command -v apt-get >/dev/null 2>&1; then
  PKG="apt"
elif command -v pacman >/dev/null 2>&1; then
  PKG="pacman"
fi

log "[1/6] nginx и certbot"
need_pkgs=""
command -v nginx    >/dev/null 2>&1 || need_pkgs="${need_pkgs} nginx"
command -v certbot  >/dev/null 2>&1 || need_pkgs="${need_pkgs} certbot"
if [ -n "$need_pkgs" ]; then
  case "$PKG" in
    apt)
      export DEBIAN_FRONTEND=noninteractive
      apt-get update -qq || true
      # shellcheck disable=SC2086
      apt-get install -y -qq $need_pkgs || true
      ;;
    pacman)
      # shellcheck disable=SC2086
      pacman -Sy --noconfirm --needed $need_pkgs || true
      ;;
    *)
      echo "ОШИБКА: не найден ни apt-get, ни pacman"; exit 1
      ;;
  esac
fi
command -v nginx   >/dev/null 2>&1 || { echo "ОШИБКА: nginx не установлен"; exit 1; }
command -v certbot >/dev/null 2>&1 || { echo "ОШИБКА: certbot не установлен"; exit 1; }
nginx -v 2>&1 | head -1 || true

log "[2/6] firewall: открыть 80/tcp"
if command -v ufw >/dev/null 2>&1; then
  ufw allow 80/tcp >/dev/null 2>&1 || true
elif command -v iptables >/dev/null 2>&1; then
  iptables -C INPUT -p tcp --dport 80 -j ACCEPT >/dev/null 2>&1 || \
    iptables -I INPUT -p tcp --dport 80 -j ACCEPT || true
fi

log "[3/6] контент сайта"
mkdir -p "${CONTENT}" "${WEBROOT}/.well-known/acme-challenge"
if [ ! -f "${CONTENT}/index.html" ]; then
  cat > "${CONTENT}/index.html" <<HTML
<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<title>${DOMAIN}</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
  :root { color-scheme: light dark; }
  body{font:16px/1.65 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
       margin:0;padding:0;background:#0f1115;color:#e6e8ee;}
  main{max-width:720px;margin:0 auto;padding:72px 24px;}
  h1{font-size:30px;margin:0 0 6px;letter-spacing:-.02em}
  h2{font-size:17px;margin:40px 0 10px;color:#9aa4b8;font-weight:600}
  p{color:#aab2c0;margin:0 0 14px}
  code{background:#1a1e27;border:1px solid #262c38;border-radius:6px;
       padding:2px 7px;font-size:13px;color:#7ee0c0}
  ul{color:#aab2c0;padding-left:20px}
  footer{margin-top:56px;padding-top:18px;border-top:1px solid #262c38;
         color:#5d6675;font-size:13px}
  a{color:#7ee0c0}
</style>
</head>
<body><main>
  <h1>${DOMAIN}</h1>
  <p>Personal API configuration endpoint. Online and healthy.</p>
  <h2>Endpoints</h2>
  <ul>
    <li><code>GET /health</code> — service status</li>
    <li><code>GET /config</code> — public configuration profile</li>
  </ul>
  <h2>Notes</h2>
  <p>This host serves its own TLS certificate and answers on the standard
     HTTPS port. No third-party content is proxied through it.</p>
  <footer>${DOMAIN} &middot; powered by a self-hosted stack</footer>
</main></body></html>
HTML
fi

cat > "${CONTENT}/health" <<'HEALTH'
{"status":"ok"}
HEALTH
cat > "${CONTENT}/config" <<'CFG'
{"domain":"DOMAIN_PLACEHOLDER","api_version":"1","tls":"lets-encrypt"}
CFG
sed -i "s/DOMAIN_PLACEHOLDER/${DOMAIN}/" "${CONTENT}/config"

# --- :80 (ACME + редирект) и локальный HTTP для masquerade ------------------
log "[4/6] nginx: :80, 127.0.0.1:${SITE_HTTP_PORT}"
cat > "$SITE" <<NGINX
server {
    listen 80;
    listen [::]:80;
    server_name ${DOMAIN} www.${DOMAIN};

    location /.well-known/acme-challenge/ { root ${WEBROOT}; }
    location / { return 301 https://${DOMAIN}\$request_uri; }
}

# Локальная HTTP-точка для masquerade Hysteria2: отдаёт тот же сайт,
# но без редиректа и без hairpin на публичный IP.
server {
    listen 127.0.0.1:${SITE_HTTP_PORT};
    listen [::1]:${SITE_HTTP_PORT};
    server_name ${DOMAIN} www.${DOMAIN} _;

    root ${CONTENT};
    index index.html;
    location / { try_files \$uri \$uri/ =404; }
}
NGINX
rm -f /etc/nginx/sites-enabled/default 2>/dev/null || true
mkdir -p /etc/nginx/sites-enabled
ln -sf "$SITE" "/etc/nginx/sites-enabled/${TAG}"
nginx -t || { echo "ОШИБКА: конфиг nginx невалиден"; nginx -t 2>&1 || true; exit 1; }
systemctl restart nginx
systemctl enable nginx >/dev/null 2>&1 || true
sleep 2

# --- Let's Encrypt ---------------------------------------------------------
log "[5/6] Let's Encrypt (HTTP-01)"
if command -v certbot >/dev/null 2>&1; then
  if [ -f "${LE_DIR}/fullchain.pem" ]; then
    echo "    сертификат уже есть: ${LE_DIR}"
  else
    ok=0
    for attempt in 1 2 3; do
      echo "    попытка $attempt"
      if certbot certonly --non-interactive --agree-tos --no-eff-email \
          --email "${EMAIL}" --webroot -w "${WEBROOT}" \
          -d "${DOMAIN}" -d "www.${DOMAIN}"; then
        ok=1; break
      fi
      sleep 10
    done
    [ "$ok" = "1" ] || { echo "ОШИБКА: сертификат не выпущен"; exit 1; }
  fi
else
  echo "ОШИБКА: certbot не установлен (apt: certbot / pacman: certbot)"; exit 1
fi
[ -f "${LE_DIR}/fullchain.pem" ] || { echo "ОШИБКА: нет ${LE_DIR}/fullchain.pem"; exit 1; }

# --- TLS-блок (цель для REALITY) -------------------------------------------
log "[6/6] nginx: 127.0.0.1:${SITE_PORT} (TLS, цель REALITY)"
cat > "$SITE" <<NGINX
server {
    listen 80;
    listen [::]:80;
    server_name ${DOMAIN} www.${DOMAIN};

    location /.well-known/acme-challenge/ { root ${WEBROOT}; }
    location / { return 301 https://${DOMAIN}\$request_uri; }
}

server {
    listen 127.0.0.1:${SITE_HTTP_PORT};
    listen [::1]:${SITE_HTTP_PORT};
    server_name ${DOMAIN} www.${DOMAIN} _;

    root ${CONTENT};
    index index.html;
    location / { try_files \$uri \$uri/ =404; }
}

# Локальная TLS-точка входа для REALITY: сюда xray отдаёт "посторонних"
# клиентов, поэтому зонд видит обычный сайт с настоящим сертификатом.
# server_name не ограничивается (catch-all "_") — иначе IP снаружи
# выглядит "голым VPS", а TLS-зонд без SNI получает чужой сертификат.
server {
    listen 127.0.0.1:${SITE_PORT} ssl;
    listen [::1]:${SITE_PORT} ssl;
    server_name ${DOMAIN} www.${DOMAIN} _;

    ssl_certificate     ${LE_DIR}/fullchain.pem;
    ssl_certificate_key ${LE_DIR}/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;

    root ${CONTENT};
    index index.html;
    location / { try_files \$uri \$uri/ =404; }
}
NGINX
nginx -t || { echo "ОШИБКА: конфиг nginx невалиден"; nginx -t 2>&1 || true; exit 1; }
systemctl reload nginx
sleep 2

# --- автопродление --------------------------------------------------------
if command -v systemctl >/dev/null 2>&1; then
  cat > /etc/systemd/system/certbot-renew.service <<'UNIT'
[Unit]
Description=Renew Let's Encrypt certificates and reload nginx
[Service]
Type=oneshot
ExecStart=/bin/sh -c "certbot renew --quiet --deploy-hook 'systemctl reload nginx'"
UNIT
  cat > /etc/systemd/system/certbot-renew.timer <<'TIMER'
[Unit]
Description=Renew Let's Encrypt certificates twice daily
[Timer]
OnCalendar=*-*-* 03,15:00:00
RandomizedDelaySec=3600
Persistent=true
[Install]
WantedBy=timers.target
TIMER
  systemctl daemon-reload || true
  systemctl enable --now certbot-renew.timer >/dev/null 2>&1 || true
fi

echo
echo "=== СЕРТИФИКАТ ==="
openssl x509 -in "${LE_DIR}/fullchain.pem" -noout -subject -issuer -enddate || true
echo
echo "=== ПРОВЕРКА САЙТА ==="
curl -sk -o /dev/null -w "  127.0.0.1:${SITE_PORT}: HTTP %{http_code}\n" --max-time 10 \
  --resolve "${DOMAIN}:${SITE_PORT}:127.0.0.1" "https://${DOMAIN}:${SITE_PORT}/" || true
curl -s -o /dev/null -w "  127.0.0.1:${SITE_HTTP_PORT}: HTTP %{http_code}\n" --max-time 10 \
  "http://127.0.0.1:${SITE_HTTP_PORT}/" || true
curl -s -o /dev/null -w "  :80 -> HTTP %{http_code} (редирект %{redirect_url})\n" --max-time 10 \
  "http://${DOMAIN}/" || true
echo
echo "ГОТОВО: сайт и сертификат для ${DOMAIN}"
