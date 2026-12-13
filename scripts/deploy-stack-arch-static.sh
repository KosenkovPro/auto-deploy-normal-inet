#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Развёртывание VPN-сервера в схеме self-steal — Arch-образы, где пакетный
# менеджер непригоден (как Frankfurt: «Arch» с ядром arch1, но userspace
# Debian и несовместимые репозитории — pacman там обёртка над apt).
#
# Ставится всё из статических бинарников:
#   Caddy 2.10.0 (веб) + lego 5.9.0 (ACME) + 3x-ui 3.5.0 (панель, вручную)
#   + Xray 26.2.6 (REALITY) + Hysteria2 2.10.0. Файрвол — iptables.
#
# Параметры (переменные окружения):
#   DOMAIN  — свой домен (обязательно), например api-cfg.online
#   TAG     — метка ноды (по умолчанию frankfurt)
#   EMAIL   — e-mail для Let's Encrypt (по умолчанию admin@<DOMAIN>)
#   SECRETS — файл секретов (по умолчанию /root/<TAG>-secrets.env)
#   STAGE   — 1 (бинарники/сайт/LE/панель) или 2 (Xray/Hysteria2/inbound/файрвол)
#
# Грабли, учтённые (проверено на Frankfurt, SQYL):
#   * gen() без SIGPIPE: `head -c N` закрывает пайп, `tr` ловит 141 и роняет
#     скрипт на `set -euo pipefail` — забираем строку целиком и режем.
#   * `| head -1` на пайпах — всегда `|| true`.
#   * 3x-ui 3.5.0: inbound создаётся/меняется ТОЛЬКО через API панели;
#     прямая правка БД отбрасывается при старте.
#   * у клиента 3x-ui `tgId` — число 0.
#   * панель слушает только 127.0.0.1 (`x-ui setting -listenIP 127.0.0.1`).
#   * существующий inbound на 443/tcp не пересоздаём, а ОБНОВЛЯЕМ.
#   * Xray фиксируем на 26.2.6 (26.7.11+ ломает REALITY).
#   * Caddy: адрес ":8443" без домена — catch-all, чтобы зонд БЕЗ SNI тоже
#     получил сайт с настоящим сертификатом.
#   * masquerade Hysteria2 указывает на локальный HTTP-порт сайта.
# ---------------------------------------------------------------------------
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

DOMAIN="${DOMAIN:?задайте DOMAIN}"
TAG="${TAG:-frankfurt}"
EMAIL="${EMAIL:-admin@${DOMAIN}}"
SECRETS="${SECRETS:-/root/${TAG}-secrets.env}"
STAGE="${STAGE:-2}"
XUI_VER="v3.5.0"
XRAY_VER="26.2.6"
HY_VERSION="2.10.0"
XUI_DIR="/usr/local/x-ui"
XUI_ETC="/etc/x-ui"
HY_DIR="/etc/hysteria"
LE_DIR="/etc/ssl/le"
CADDYFILE="/etc/caddy/Caddyfile"
SITE_PORT="8443"
SITE_HTTP_PORT="8080"

log() { echo "==> $*"; }

# ---------- секреты ----------
# без SIGPIPE: head -c закрывает пайп, tr ловит 141 и роняет скрипт на pipefail
gen() {
  local s
  s="$(head -c 256 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')"
  printf '%s' "${s:0:${1}}"
}

if [ ! -f "$SECRETS" ]; then
  {
    echo "PANEL_USER=$(gen 8)"
    echo "PANEL_PASS=$(gen 16)"
    echo "PANEL_PATH=$(gen 10)"
    echo "UUID=$(cat /proc/sys/kernel/random/uuid)"
    echo "HY_AUTH=$(gen 22)"
    echo "HY_OBFS=$(gen 22)"
  } > "$SECRETS"
  chmod 600 "$SECRETS"
  log "создан файл секретов $SECRETS"
fi
# shellcheck disable=SC1090
. "$SECRETS"

fetch() {  # fetch <url> <file>
  echo "    скачиваю $(basename "$2")"
  curl -fL --retry 5 --retry-delay 3 --connect-timeout 20 --max-time 900 -o "$2" "$1"
}

# ---------- общий блок сайта ----------
site_block() {
  mkdir -p /var/www/site /var/www/html/.well-known/acme-challenge
  if [ ! -f /var/www/site/index.html ]; then
    cat > /var/www/site/index.html <<HTML
<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<title>${DOMAIN}</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
  body{font:16px/1.65 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
       margin:0;padding:0;background:#0f1115;color:#e6e8ee;}
  main{max-width:720px;margin:0 auto;padding:72px 24px;}
  h1{font-size:30px;margin:0 0 6px;letter-spacing:-.02em}
  h2{font-size:17px;margin:40px 0 10px;color:#9aa4b8;font-weight:600}
  p{color:#aab2c0;margin:0 0 14px}
  code{background:#1a1e27;border:1px solid #262c38;border-radius:6px;
       padding:2px 7px;font-size:13px;color:#7ee0c0}
  footer{margin-top:56px;padding-top:18px;border-top:1px solid #262c38;
         color:#5d6675;font-size:13px}
</style>
</head>
<body><main>
  <h1>${DOMAIN}</h1>
  <p>Personal API configuration endpoint. Online and healthy.</p>
  <h2>Endpoints</h2>
  <p><code>GET /health</code> — service status</p>
  <p><code>GET /config</code> — public configuration profile</p>
  <footer>${DOMAIN} &middot; self-hosted stack</footer>
</main></body></html>
HTML
  fi
  printf '{"status":"ok"}\n' > /var/www/site/health
  printf '{"domain":"%s","api_version":"1","tls":"lets-encrypt"}\n' "${DOMAIN}" > /var/www/site/config
}

if [ "$STAGE" = "1" ]; then
  log "[1/6] статические бинарники: Caddy, lego"
  mkdir -p /usr/local/bin /var/www/site /var/www/html "$LE_DIR"

  # Caddy не стартует, если файлы сертификата из Caddyfile отсутствуют →
  # сначала кладём самоподписанную заглушку, после ACME заменяем на настоящий.
  if [ ! -f "${LE_DIR}/privkey.pem" ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "${LE_DIR}/privkey.pem" \
      -out "${LE_DIR}/fullchain.pem" -days 2 -subj "/CN=${DOMAIN}" >/dev/null 2>&1 \
      && echo "    создана самоподписанная заглушка сертификата" \
      || echo "    ВНИМАНИЕ: openssl не смог создать заглушку"
    chmod 600 "${LE_DIR}/privkey.pem" 2>/dev/null || true
    chmod 644 "${LE_DIR}/fullchain.pem" 2>/dev/null || true
  fi

  if [ ! -x /usr/local/bin/caddy ]; then
    fetch "https://github.com/caddyserver/caddy/releases/download/v2.10.0/caddy_2.10.0_linux_amd64.tar.gz" /tmp/caddy.tgz
    tar -xzf /tmp/caddy.tgz -C /tmp caddy
    install -m 755 /tmp/caddy /usr/local/bin/caddy
    rm -f /tmp/caddy /tmp/caddy.tgz
  fi
  /usr/local/bin/caddy version 2>&1 | head -1 || true

  if [ ! -x /usr/local/bin/lego ]; then
    fetch "https://github.com/go-acme/lego/releases/download/v5.9.0/lego_v5.9.0_linux_amd64.tar.gz" /tmp/lego.tgz
    tar -xzf /tmp/lego.tgz -C /tmp lego
    install -m 755 /tmp/lego /usr/local/bin/lego
    rm -f /tmp/lego /tmp/lego.tgz
  fi
  /usr/local/bin/lego --version 2>&1 | head -1 || true

  log "[2/6] Caddy: конфигурация и сервис"
  mkdir -p /etc/caddy
  site_block
  cat > "$CADDYFILE" <<CADDY
{
    auto_https off
    admin off
}

# Порт 80: ACME-челлендж + редирект на https (443 = Xray/Reality).
http://${DOMAIN}, http://www.${DOMAIN} {
    root * /var/www/html
    handle /.well-known/acme-challenge/* {
        file_server
    }
    handle {
        redir "https://${DOMAIN}{uri}" permanent
    }
}

# Локальная HTTP-точка для masquerade Hysteria2: тот же сайт, но без
# редиректа и без hairpin на публичный IP.
http://127.0.0.1:${SITE_HTTP_PORT} {
    root * /var/www/site
    file_server
}

# Локальная точка входа для REALITY: сюда xray отдаёт "посторонних" клиентов,
# поэтому зонд видит обычный сайт с настоящим сертификатом.
# ВАЖНО: домен здесь обязателен — Caddy матчит Host/SNI, и зонд приходит
# с SNI=\${DOMAIN}. Иначе сайт не отдаётся (404).
# Пустой адрес ":8443" — catch-all: клиент без SNI тоже получает сайт с
# настоящим сертификатом (иначе IP снаружи выглядит "голым VPS").
https://${DOMAIN}:${SITE_PORT}, https://www.${DOMAIN}:${SITE_PORT}, :${SITE_PORT} {
    tls ${LE_DIR}/fullchain.pem ${LE_DIR}/privkey.pem
    root * /var/www/site
    file_server
}
CADDY
  cat > /etc/systemd/system/caddy.service <<'UNIT'
[Unit]
Description=Caddy web server
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
ExecStart=/usr/local/bin/caddy run --environ --config /etc/caddy/Caddyfile
ExecReload=/usr/local/bin/caddy reload --config /etc/caddy/Caddyfile --force
Restart=on-failure
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable caddy >/dev/null 2>&1 || true
  systemctl restart caddy
  sleep 3
  systemctl is-active caddy || true

  log "[3/6] Let's Encrypt (lego v5, HTTP-01)"
  if [ -f "${LE_DIR}/.le_done" ]; then
    echo "    сертификат уже есть"
  else
    mkdir -p /root/.lego
    LEGO_OK=0
    for attempt in 1 2 3; do
      echo "    попытка $attempt"
      # lego v5: обязателен подкомандный синтаксис `run`
      if /usr/local/bin/lego run --accept-tos --email "${EMAIL}" \
          --http --http.webroot /var/www/html --path /root/.lego \
          --domains "${DOMAIN}" --domains "www.${DOMAIN}"; then
        LEGO_OK=1
        break
      fi
      sleep 10
    done
    CERT_DIR="/root/.lego/certificates"
    CRT="$(ls -1 ${CERT_DIR}/*.crt 2>/dev/null | grep -v issuer | head -1 || true)"
    KEY="$(ls -1 ${CERT_DIR}/*.key 2>/dev/null | head -1 || true)"
    ISS="$(ls -1 ${CERT_DIR}/*.issuer.crt 2>/dev/null | head -1 || true)"
    if [ -z "${CRT:-}" ] || [ -z "${KEY:-}" ]; then
      echo "ОШИБКА: сертификат не выпущен (lego ok=${LEGO_OK}); содержимое ${CERT_DIR}:"
      ls -la "${CERT_DIR}" 2>&1 | sed 's/^/    /'
      exit 1
    fi
    install -m 644 "$CRT" "${LE_DIR}/fullchain.pem"
    install -m 600 "$KEY" "${LE_DIR}/privkey.pem"
    # lego отдаёт только leaf — добавляем промежуточный issuer.crt
    if [ -n "${ISS:-}" ] && [ -f "$ISS" ]; then
      cat "$ISS" >> "${LE_DIR}/fullchain.pem"
    fi
    chmod 644 "${LE_DIR}/fullchain.pem"
    touch "${LE_DIR}/.le_done"
    systemctl restart caddy
    sleep 3
  fi
  openssl x509 -in "${LE_DIR}/fullchain.pem" -noout -subject -issuer -enddate || true

  # автопродление: lego renew + перезапуск caddy и hysteria
  cat > /usr/local/bin/renew-cert.sh <<'RENEW'
#!/bin/sh
set -e
/usr/local/bin/lego renew --accept-tos --email "EMAIL_PLACEHOLDER" \
  --http --http.webroot /var/www/html --path /root/.lego \
  --domains "DOMAIN_PLACEHOLDER" --domains "www.DOMAIN_PLACEHOLDER" || true
CERT_DIR="/root/.lego/certificates"
CRT="$(ls -1 ${CERT_DIR}/*.crt 2>/dev/null | grep -v issuer | head -1 || true)"
KEY="$(ls -1 ${CERT_DIR}/*.key 2>/dev/null | head -1 || true)"
ISS="$(ls -1 ${CERT_DIR}/*.issuer.crt 2>/dev/null | head -1 || true)"
if [ -n "${CRT:-}" ] && [ -n "${KEY:-}" ]; then
  cp -f "$CRT" /etc/ssl/le/fullchain.pem
  cp -f "$KEY" /etc/ssl/le/privkey.pem
  if [ -n "${ISS:-}" ] && [ -f "$ISS" ]; then
    cat "$ISS" >> /etc/ssl/le/fullchain.pem
  fi
  chmod 644 /etc/ssl/le/fullchain.pem
  chmod 600 /etc/ssl/le/privkey.pem
  cp -f /etc/ssl/le/fullchain.pem /etc/hysteria/certs/cert.pem
  cp -f /etc/ssl/le/privkey.pem /etc/hysteria/certs/key.pem
  chown hysteria:hysteria /etc/hysteria/certs/cert.pem /etc/hysteria/certs/key.pem 2>/dev/null || true
  chmod 600 /etc/hysteria/certs/key.pem 2>/dev/null || true
  systemctl restart caddy || true
  systemctl restart hysteria-server || true
fi
RENEW
  sed -i "s/EMAIL_PLACEHOLDER/${EMAIL}/g; s/DOMAIN_PLACEHOLDER/${DOMAIN}/g" /usr/local/bin/renew-cert.sh
  chmod +x /usr/local/bin/renew-cert.sh
  mkdir -p /etc/cron.d
  cat > /etc/cron.d/renew-cert <<CRON
SHELL=/bin/sh
0 3 * * * root /usr/local/bin/renew-cert.sh
CRON

  log "[4/6] 3x-ui ${XUI_VER} (ручная установка, без установщика)"
  if [ ! -f "${XUI_DIR}/x-ui" ] || [ ! -x "${XUI_DIR}/x-ui" ]; then
    fetch "https://github.com/MHSanaei/3x-ui/releases/download/${XUI_VER}/x-ui-linux-amd64.tar.gz" /tmp/xui.tgz
    # архив v3.5.0 содержит верхний каталог x-ui/ → распаковываем без него
    rm -rf "${XUI_DIR}/x-ui"
    mkdir -p "$XUI_DIR"
    tar -xzf /tmp/xui.tgz -C "$XUI_DIR" --strip-components=1
    rm -f /tmp/xui.tgz
    echo "    распаковано: $(ls "$XUI_DIR" | tr '\n' ' ')"
    chmod +x "${XUI_DIR}/x-ui" "${XUI_DIR}"/bin/* 2>/dev/null || true
    [ -f "${XUI_DIR}/x-ui.sh" ] && install -m 755 "${XUI_DIR}/x-ui.sh" /usr/bin/x-ui
    if [ -f "${XUI_DIR}/x-ui.service.arch" ]; then
      install -m 644 "${XUI_DIR}/x-ui.service.arch" /etc/systemd/system/x-ui.service
    elif [ -f "${XUI_DIR}/x-ui.service.debian" ]; then
      install -m 644 "${XUI_DIR}/x-ui.service.debian" /etc/systemd/system/x-ui.service
    elif [ -f "${XUI_DIR}/x-ui.service" ]; then
      install -m 644 "${XUI_DIR}/x-ui.service" /etc/systemd/system/x-ui.service
    else
      cat > /etc/systemd/system/x-ui.service <<'UNIT'
[Unit]
Description=3x-ui Panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/usr/local/x-ui
ExecStart=/usr/local/x-ui/x-ui
Restart=on-failure
RestartSec=5s
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
UNIT
    fi
    mkdir -p "$XUI_ETC" /var/log/x-ui
  fi
  [ -f "${XUI_DIR}/x-ui.sh" ] && install -m 755 "${XUI_DIR}/x-ui.sh" /usr/bin/x-ui
  chmod +x "${XUI_DIR}/x-ui" "${XUI_DIR}"/bin/* 2>/dev/null || true
  systemctl daemon-reload
  systemctl enable x-ui >/dev/null 2>&1 || true

  log "[5/6] учётные данные панели"
  systemctl stop x-ui 2>/dev/null || true
  sleep 2
  # listenIP 127.0.0.1 — панель не светится наружу даже при сбое файрвола
  "${XUI_DIR}/x-ui" setting -username "${PANEL_USER}" -password "${PANEL_PASS}" -port 48200 \
    -webBasePath "${PANEL_PATH}" -listenIP 127.0.0.1 2>&1 | tail -5 || true
  systemctl start x-ui
  sleep 10
  echo "    версия: $("${XUI_DIR}/x-ui" -v 2>&1 | head -1 || true)"
  if ! systemctl is-active --quiet x-ui; then
    echo "ОШИБКА: x-ui не запустился. Журнал:"
    journalctl -u x-ui -n 30 --no-pager 2>&1 | sed 's/^/    /'
    exit 1
  fi
  ls -la "${XUI_ETC}/x-ui.db" 2>/dev/null || echo "    БД не создана"

  log "[6/6] проверка сайта"
  curl -s -o /dev/null -w "    :80 -> HTTP %{http_code}\n" --max-time 10 "http://${DOMAIN}/" || true
  curl -sk -o /dev/null -w "    8443 (SNI ${DOMAIN}): HTTP %{http_code}\n" --max-time 10 \
    --resolve "${DOMAIN}:${SITE_PORT}:127.0.0.1" "https://${DOMAIN}:${SITE_PORT}/" || true
  exit 0
fi

# ================= STAGE 2 =================
[ -d "${XUI_DIR}" ] || { echo "ОШИБКА: ${XUI_DIR} отсутствует — сначала выполните STAGE 1"; exit 1; }
log "[1/7] Xray ${XRAY_VER}"
systemctl stop x-ui 2>/dev/null || true
if [ ! -x "${XUI_DIR}/bin/xray-linux-amd64" ] || ! "${XUI_DIR}/bin/xray-linux-amd64" version 2>&1 | grep -q "Xray ${XRAY_VER}"; then
  fetch "https://github.com/XTLS/Xray-core/releases/download/v${XRAY_VER}/Xray-linux-64.zip" /tmp/xray.zip
  mkdir -p "${XUI_DIR}/bin"
  # unzip есть не везде (минимальные образы) → распаковываем через python3 zipfile
  if command -v unzip >/dev/null 2>&1; then
    unzip -o /tmp/xray.zip -d "${XUI_DIR}/bin" >/dev/null
  else
    python3 -m zipfile -e /tmp/xray.zip "${XUI_DIR}/bin"
  fi
  rm -f /tmp/xray.zip
  # В архиве Xray бинарник называется "xray", а панель 3x-ui запускает
  # "xray-linux-amd64". Без этой подстановки продолжает работать старый бинарник
  # из бандла панели (26.7.11+), а он ломает REALITY.
  if [ -f "${XUI_DIR}/bin/xray" ]; then
    [ -f "${XUI_DIR}/bin/xray-linux-amd64" ] && \
      cp -f "${XUI_DIR}/bin/xray-linux-amd64" "${XUI_DIR}/bin/xray-linux-amd64.bak" || true
    # install нельзя применять, когда источник и приёмник — один файл
    cp -f "${XUI_DIR}/bin/xray" "${XUI_DIR}/bin/xray.tmp"
    install -m 755 "${XUI_DIR}/bin/xray.tmp" "${XUI_DIR}/bin/xray-linux-amd64"
    rm -f "${XUI_DIR}/bin/xray.tmp"
  fi
  chmod +x "${XUI_DIR}/bin/xray-linux-amd64" "${XUI_DIR}/bin/xray" 2>/dev/null || true
fi
"${XUI_DIR}/bin/xray-linux-amd64" version 2>&1 | head -1 || true

log "[2/7] ключи Reality"
if grep -q '^PRIV=' "$SECRETS" 2>/dev/null; then
  echo "    используем ключи из $SECRETS"
else
  KEYS="$("${XUI_DIR}/bin/xray-linux-amd64" x25519)"
  PRIV="$(echo "$KEYS" | awk -F': ' '/PrivateKey/{print $2}')"
  PUB="$(echo "$KEYS" | awk -F': ' '/Password/{print $2}')"
  SID="$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  {
    echo "PRIV=$PRIV"; echo "PUB=$PUB"; echo "SID=$SID"
    echo "SNI=${DOMAIN}"; echo "TARGET=127.0.0.1:${SITE_PORT}"; echo "DOMAIN=${DOMAIN}"
  } >> "$SECRETS"
  chmod 600 "$SECRETS"
fi
# shellcheck disable=SC1090
. "$SECRETS"

log "[3/7] Hysteria2 ${HY_VERSION}"
HY_USER=hysteria
if ! id hysteria >/dev/null 2>&1; then
  if command -v useradd >/dev/null 2>&1; then
    useradd -r -s /usr/sbin/nologin -M hysteria
  else
    echo "    useradd отсутствует — hysteria будет работать от root"
    HY_USER=root
  fi
fi
if [ "$HY_USER" = "hysteria" ]; then
  mkdir -p /var/lib/hysteria "${HY_DIR}/certs"
  chown hysteria:hysteria /var/lib/hysteria || true
  chmod 750 /var/lib/hysteria || true
  command -v usermod >/dev/null 2>&1 && usermod -d /var/lib/hysteria -s /usr/sbin/nologin hysteria || true
  install -m 644 "${LE_DIR}/fullchain.pem" "${HY_DIR}/certs/cert.pem"
  install -m 600 "${LE_DIR}/privkey.pem" "${HY_DIR}/certs/key.pem"
  chown hysteria:hysteria "${HY_DIR}/certs/cert.pem" "${HY_DIR}/certs/key.pem" 2>/dev/null || true
  chown hysteria:hysteria "${HY_DIR}/certs" 2>/dev/null || true
  chmod 750 "${HY_DIR}/certs"
  chmod 640 "${HY_DIR}/certs/key.pem"
else
  mkdir -p "${HY_DIR}/certs"
  install -m 644 "${LE_DIR}/fullchain.pem" "${HY_DIR}/certs/cert.pem"
  install -m 600 "${LE_DIR}/privkey.pem" "${HY_DIR}/certs/key.pem"
fi
if [ ! -x /usr/local/bin/hysteria ]; then
  fetch "https://github.com/apernet/hysteria/releases/download/app/v${HY_VERSION}/hysteria-linux-amd64" /tmp/hysteria
  install -m 755 /tmp/hysteria /usr/local/bin/hysteria
  rm -f /tmp/hysteria
fi
cat > /etc/systemd/system/hysteria-server.service <<UNIT
[Unit]
Description=Hysteria Server Service
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/hysteria server --config ${HY_DIR}/config.yaml
WorkingDirectory=~
User=hysteria
Group=hysteria
Environment=HYSTERIA_LOG_LEVEL=info
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
UNIT
if [ "$HY_USER" = "root" ]; then
  sed -i '/^User=hysteria$/d; /^Group=hysteria$/d' /etc/systemd/system/hysteria-server.service
fi
cat > "${HY_DIR}/config.yaml" <<EOF
listen: :443

tls:
  cert: ${HY_DIR}/certs/cert.pem
  key: ${HY_DIR}/certs/key.pem

obfs:
  type: salamander
  salamander:
    password: ${HY_OBFS}

auth:
  type: password
  password: ${HY_AUTH}

masquerade:
  type: proxy
  proxy:
    url: http://127.0.0.1:${SITE_HTTP_PORT}/
    rewriteHost: true

quic:
  initStreamReceiveWindow: 8388608
  maxStreamReceiveWindow: 8388608
  initConnReceiveWindow: 20971520
  maxConnReceiveWindow: 20971520
EOF
if [ "$HY_USER" = "hysteria" ]; then
  chown hysteria:hysteria "${HY_DIR}/config.yaml"
  chmod 640 "${HY_DIR}/config.yaml"
fi

log "[4/7] inbound REALITY через API панели 3x-ui 3.5.0"
systemctl start x-ui
# панель поднимается 10-20 секунд — ждём готовности порта
for i in $(seq 1 30); do
  if curl -s -o /dev/null --max-time 3 "http://127.0.0.1:48200/${PANEL_PATH}/"; then
    echo "    панель отвечает (ожидание ${i} с)"
    break
  fi
  sleep 2
done
TOKEN="$("${XUI_DIR}/x-ui" setting -getApiToken 2>/dev/null | grep -oE 'apiToken: [A-Za-z0-9]+' | awk '{print $2}' || true)"
[ -n "${TOKEN:-}" ] || { echo "ОШИБКА: не удалось получить api-токен"; exit 1; }
python3 - "$TOKEN" "$PANEL_PATH" "$PRIV" "$PUB" "$SID" "$UUID" "$DOMAIN" "$TAG" "$SITE_PORT" <<'PYEOF'
import json, sys, urllib.request, urllib.error

token, base, priv, pub, sid, uuid, domain, tag, site_port = sys.argv[1:10]
H = {'Authorization': f'Bearer {token}', 'Content-Type': 'application/json'}
URL = f"http://127.0.0.1:48200/{base}/panel/api"


def call(method, path, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(URL + path, data=data, headers=H, method=method)
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors='replace')[:300]


st, lst = call('GET', '/inbounds/list')
if not (isinstance(lst, dict) and lst.get('success')):
    sys.exit(f'ОШИБКА: список inbound не получен: {st} {lst}')

existing = None
for i in lst.get('obj') or []:
    if (i.get('streamSettings') or {}).get('security') == 'reality' and int(i.get('port') or 0) == 443:
        existing = i
        break

client = {"id": uuid, "flow": "xtls-rprx-vision", "email": tag, "limitIp": 0, "totalGB": 0,
          "expiryTime": 0, "enable": True, "tgId": 0, "subId": "", "comment": "", "reset": 0}

if existing:
    iid = existing['id']
    rs = dict((existing.get('streamSettings') or {}).get('realitySettings') or {})
    rs.update({
        "dest": f"127.0.0.1:{site_port}",
        "target": f"127.0.0.1:{site_port}",
        "serverNames": [domain],
        "xver": 0,
    })
    settings = existing.get('settings') or {}
    clients = settings.get('clients') or []
    if not any(c.get('id') == uuid for c in clients):
        clients.append(client)
    settings['clients'] = clients
    settings.setdefault('decryption', 'none')
    stream = dict(existing.get('streamSettings') or {})
    stream['security'] = 'reality'
    stream['network'] = 'tcp'
    stream['realitySettings'] = rs
    payload = {
        "id": iid, "up": 0, "down": 0, "total": 0,
        "remark": existing.get('remark') or f'reality-{tag}',
        "enable": True, "expiryTime": 0, "listen": existing.get('listen', ''),
        "port": 443, "protocol": existing.get('protocol') or 'vless',
        "settings": settings, "streamSettings": stream,
        "sniffing": existing.get('sniffing') or {
            "enabled": True, "destOverride": ["http", "tls", "quic"],
            "routeOnly": False, "metadataOnly": False, "domainStrategy": "AsIs"},
        "tag": existing.get('tag') or f"inbound-reality-{tag}",
    }
    st, res = call('POST', f"/inbounds/update/{iid}", payload)
    print('   update inbound ->', st, str(res)[:180])
    if not (isinstance(res, dict) and res.get('success')):
        sys.exit('ОШИБКА: панель не приняла обновление inbound')
else:
    settings = {"clients": [client], "decryption": "none", "fallbacks": []}
    stream = {"network": "tcp", "security": "reality", "externalProxy": [],
              "realitySettings": {"show": False, "xver": 0,
                                   "dest": f"127.0.0.1:{site_port}",
                                   "target": f"127.0.0.1:{site_port}", "serverNames": [domain],
                                   "privateKey": priv, "minClient": "", "maxClient": "",
                                   "maxTimediff": 0, "shortIds": [sid],
                                   "settings": {"publicKey": pub, "fingerprint": "chrome",
                                                "serverName": "", "spiderX": "/"}},
              "tcpSettings": {"acceptProxyProtocol": False, "header": {"type": "none"}}}
    sniff = {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": False,
             "metadataOnly": False, "domainStrategy": "AsIs"}
    payload = {"up": 0, "down": 0, "total": 0, "remark": f'reality-{tag}', "enable": True,
               "expiryTime": 0, "listen": "", "port": 443, "protocol": "vless",
               "settings": settings, "streamSettings": stream, "sniffing": sniff,
               "tag": f"inbound-reality-{tag}"}
    st, res = call('POST', '/inbounds/add', payload)
    print('   add inbound ->', st, str(res)[:180])
    if not (isinstance(res, dict) and res.get('success')):
        sys.exit('ОШИБКА: панель не приняла inbound')
PYEOF

log "[5/7] sysctl и файрвол (iptables)"
cat > /etc/sysctl.d/99-vpn.conf <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_fastopen = 1
EOF
sysctl --system >/dev/null 2>&1 || true

mkdir -p /etc/iptables
if iptables -L INPUT -n >/dev/null 2>&1; then
  echo "    iptables доступен, настраиваю правила"
  iptables -F 2>/dev/null || true
  iptables -X 2>/dev/null || true
  iptables -P INPUT ACCEPT
  iptables -P FORWARD DROP
  iptables -P OUTPUT ACCEPT
  iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  iptables -A INPUT -i lo -j ACCEPT
  iptables -A INPUT -p tcp --dport 22 -j ACCEPT
  iptables -A INPUT -p tcp --dport 80 -j ACCEPT
  iptables -A INPUT -p tcp --dport 443 -j ACCEPT
  iptables -A INPUT -p udp --dport 443 -j ACCEPT
  iptables -A INPUT -p icmp --icmp-type echo-request -j ACCEPT
  iptables -P INPUT DROP
  echo "    $(iptables -S | grep '^-P INPUT' | head -1 || true)"
else
  echo "    ВНИМАНИЕ: iptables недоступен — файрвол не настроен (панель закрыта listenIP)"
fi
if command -v iptables-save >/dev/null 2>&1; then
  iptables-save > /etc/iptables/iptables.rules
  IPT_RESTORE="$(command -v iptables-restore || true)"
  if [ -n "$IPT_RESTORE" ]; then
    cat > /etc/systemd/system/iptables-restore.service <<UNIT
[Unit]
Description=Restore IPv4 firewall rules
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=${IPT_RESTORE} /etc/iptables/iptables.rules
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable iptables-restore.service >/dev/null 2>&1 || true
  fi
fi

log "[6/7] старт сервисов"
systemctl daemon-reload
systemctl enable x-ui >/dev/null 2>&1 || true
systemctl enable hysteria-server >/dev/null 2>&1 || true
systemctl enable caddy >/dev/null 2>&1 || true
systemctl restart x-ui
systemctl restart hysteria-server
systemctl restart caddy
sleep 8

log "[7/7] итог"
IP="$(curl -s -m 10 https://api.ipify.org || true)"
IPV6="$(ip -6 addr show scope global 2>/dev/null | grep -oP 'inet6 \K[0-9a-f:]+' | head -1 || true)"
grep -q '^API_TOKEN=' "$SECRETS" || echo "API_TOKEN=${TOKEN}" >> "$SECRETS"
chmod 600 "$SECRETS"

echo
echo "=== СОСТОЯНИЕ ==="
for s in x-ui hysteria-server caddy; do printf "  %-16s %s\n" "$s" "$(systemctl is-active $s 2>&1)"; done
ss -tulpn 2>/dev/null | grep -E ':(80|443|8443|48200|2096)\b' || echo "  (нет слушающих портов)"
echo
echo "=== REALITY в config.json ==="
python3 - <<'PY'
import json
c = json.load(open('/usr/local/x-ui/bin/config.json'))
for i in c.get('inbounds', []):
    if i.get('port') == 443:
        r = i['streamSettings']['realitySettings']
        print('  dest:', r.get('dest'), '| target:', r.get('target'),
              '| sni:', r.get('serverNames'), '| xver:', r.get('xver'))
PY
echo
echo "=== СЕРТИФИКАТ ==="
openssl x509 -in "${LE_DIR}/fullchain.pem" -noout -subject -issuer -enddate 2>/dev/null | sed 's/^/  /' || true
echo
echo "=== ССЫЛКИ (файл ${SECRETS%.env}-links.txt) ==="
LINKS="${SECRETS%.env}-links.txt"
{
  echo "vless://${UUID}@${IP}:443?type=tcp&security=reality&pbk=${PUB}&fp=chrome&sni=${DOMAIN}&sid=${SID}&spx=%2F&flow=xtls-rprx-vision#Reality-${TAG}"
  [ -n "${IPV6:-}" ] && echo "vless://${UUID}@[${IPV6}]:443?type=tcp&security=reality&pbk=${PUB}&fp=chrome&sni=${DOMAIN}&sid=${SID}&spx=%2F&flow=xtls-rprx-vision#Reality-${TAG}-IPv6"
  echo "hysteria2://${HY_AUTH}@${IP}:443?obfs=salamander&obfs-password=${HY_OBFS}&security=tls&sni=${DOMAIN}&insecure=0#Hy2-${TAG}"
  [ -n "${IPV6:-}" ] && echo "hysteria2://${HY_AUTH}@[${IPV6}]:443?obfs=salamander&obfs-password=${HY_OBFS}&security=tls&sni=${DOMAIN}&insecure=0#Hy2-${TAG}-IPv6"
} > "$LINKS"
chmod 600 "$LINKS"
echo "  ${LINKS} (${IP:-IP неизвестен} / ${IPV6:-ipv6 нет}) — содержимое только в файле"
echo
echo "=== ПАНЕЛЬ ==="
echo "  http://127.0.0.1:48200/${PANEL_PATH}/  (через SSH-туннель)"
echo "  логин ${PANEL_USER}, пароль — в ${SECRETS}"
echo
echo "ГОТОВО"
