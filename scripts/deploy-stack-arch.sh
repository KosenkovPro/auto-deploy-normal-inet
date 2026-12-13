#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Развёртывание VPN-сервера в схеме self-steal — Arch Linux.
#
# Отличия от Ubuntu-варианта:
#   * пакеты через pacman (зеркала чинятся перед синхронизацией);
#   * файрвол через iptables (ufw в Arch нет);
#   * certbot ставится в venv, если нет в репозитории.
#
# Параметры (переменные окружения):
#   DOMAIN  — свой домен (обязательно), например api-cfg.online
#   TAG     — метка ноды (по умолчанию имя хоста)
#   EMAIL   — e-mail для Let's Encrypt
#   SECRETS — файл секретов (по умолчанию /root/<TAG>-secrets.env)
#   STAGE   — 1 (пакеты/сайт/LE/панель) или 2 (Xray/Hysteria2/inbound/файрвол)
#
# Грабли, учтённые (проверено на Paris, SQYL, Frankfurt):
#   * gen() без SIGPIPE: `head -c N` закрывает пайп, `tr` ловит 141 и роняет
#     скрипт на `set -euo pipefail` — забираем строку целиком и режем.
#   * `| head -1` на пайпах — всегда `|| true`.
#   * 3x-ui 3.5.0: inbound создаётся/меняется ТОЛЬКО через API панели
#     (Authorization: Bearer <api-token>); прямая правка БД отбрасывается.
#   * у клиента 3x-ui `tgId` — число 0.
#   * панель слушает только 127.0.0.1 (`x-ui setting -listenIP 127.0.0.1`).
#   * существующий inbound на 443/tcp не пересоздаём, а ОБНОВЛЯЕМ.
#   * Xray фиксируем на 26.2.6 (26.7.11+ ломает REALITY).
#   * masquerade Hysteria2 указывает на локальный HTTP-порт сайта, а не на
#     публичный домен — иначе запрос уходит сам к себе на 443 (Reality).
# ---------------------------------------------------------------------------
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

DOMAIN="${DOMAIN:?задайте DOMAIN}"
TAG="${TAG:-$(hostname -s)}"
EMAIL="${EMAIL:-admin@${DOMAIN}}"
SECRETS="${SECRETS:-/root/${TAG}-secrets.env}"
STAGE="${STAGE:-2}"
XUI_VER="v3.5.0"
XRAY_VER="26.2.6"
HY_VERSION="2.10.0"
XUI_DIR="/usr/local/x-ui"
XUI_ETC="/etc/x-ui"
HY_DIR="/etc/hysteria"
SITE="/etc/nginx/sites-available/${TAG}"
SITE_PORT="8443"
SITE_HTTP_PORT="8080"
LE_DIR="/etc/letsencrypt/live/${DOMAIN}"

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

# ---------- зеркала pacman ----------
fix_mirrors() {
  echo "    рабочие зеркала pacman"
  local backup="/etc/pacman.d/mirrorlist.bak.$(date +%s)"
  cp /etc/pacman.d/mirrorlist "$backup" 2>/dev/null || true
  cat > /etc/pacman.d/mirrorlist <<'EOF'
Server = https://mirror.rackspace.com/archlinux/$repo/os/$arch
Server = https://europe.mirror.pkgbuild.com/$repo/os/$arch
Server = https://geo.mirror.pkgbuild.com/$repo/os/$arch
Server = https://mirrors.edge.kernel.org/archlinux/$repo/os/$arch
Server = https://mirror.chaoticum.net/arch/$repo/os/$arch
EOF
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
  log "[1/6] пакеты (pacman)"
  fix_mirrors
  for attempt in 1 2 3; do
    if pacman -Sy --noconfirm >/dev/null 2>&1; then break; fi
    echo "    повтор синхронизации баз ($attempt)"
    sleep 8
  done
  pacman -S --noconfirm --needed nginx sqlite ca-certificates openssl tzdata iptables \
    curl unzip python python-pip >/dev/null

  log "[2/6] nginx: :80 + 127.0.0.1:${SITE_HTTP_PORT} (цель masquerade)"
  site_block
  cat > "$SITE" <<NGINX
server {
    listen 80;
    listen [::]:80;
    server_name ${DOMAIN} www.${DOMAIN};

    location /.well-known/acme-challenge/ { root /var/www/html; }
    location / { return 301 https://${DOMAIN}\$request_uri; }
}

server {
    listen 127.0.0.1:${SITE_HTTP_PORT};
    listen [::1]:${SITE_HTTP_PORT};
    server_name ${DOMAIN} www.${DOMAIN} _;

    root /var/www/site;
    index index.html;
    location / { try_files \$uri \$uri/ =404; }
}
NGINX
  rm -f /etc/nginx/sites-enabled/default 2>/dev/null || true
  ln -sf "$SITE" "/etc/nginx/sites-enabled/${TAG}"
  nginx -t
  systemctl enable --now nginx >/dev/null 2>&1 || true
  systemctl restart nginx
  sleep 2

  log "[3/6] Let's Encrypt (HTTP-01)"
  if [ -f "${LE_DIR}/fullchain.pem" ]; then
    echo "    сертификат уже есть"
  else
    if ! command -v certbot >/dev/null 2>&1; then
      if ! python -m venv /opt/certbot >/dev/null 2>&1; then
        pacman -S --noconfirm --needed python-virtualenv >/dev/null || true
        python -m venv /opt/certbot >/dev/null
      fi
      /opt/certbot/bin/pip install --quiet --upgrade pip certbot >/dev/null 2>&1 || true
    fi
    CERTBOT="certbot"
    command -v certbot >/dev/null 2>&1 || CERTBOT="/opt/certbot/bin/certbot"
    ok=0
    for attempt in 1 2 3; do
      echo "    попытка $attempt"
      if "${CERTBOT}" certonly --non-interactive --agree-tos --no-eff-email \
          --email "${EMAIL}" --webroot -w /var/www/html \
          -d "${DOMAIN}" -d "www.${DOMAIN}"; then
        ok=1; break
      fi
      sleep 10
    done
    [ "$ok" = "1" ] && [ -f "${LE_DIR}/fullchain.pem" ] \
      || { echo "ОШИБКА: сертификат не выпущен"; exit 1; }
  fi

  log "[4/6] 3x-ui ${XUI_VER}"
  if [ ! -x "${XUI_DIR}/x-ui" ]; then
    XUI_USERNAME="${PANEL_USER}" XUI_PASSWORD="${PANEL_PASS}" \
    XUI_PANEL_PORT=48200 XUI_WEB_BASE_PATH="${PANEL_PATH}" XUI_DB_TYPE=sqlite \
    bash <(curl -Ls "https://raw.githubusercontent.com/MHSanaei/3x-ui/${XUI_VER}/install.sh") "${XUI_VER}" || true
    echo "    (установщик мог перезапустить ssh — связь может оборваться, это нормально)"
  else
    echo "    уже установлен: $("${XUI_DIR}/x-ui" -v 2>&1 | head -1 || true)"
  fi

  log "[5/6] панель только на localhost"
  systemctl stop x-ui 2>/dev/null || true
  sleep 2
  "${XUI_DIR}/x-ui" setting -username "${PANEL_USER}" -password "${PANEL_PASS}" \
    -port 48200 -webBasePath "${PANEL_PATH}" -listenIP 127.0.0.1 2>&1 | tail -3 || true
  systemctl start x-ui
  sleep 8

  log "[6/6] проверка"
  systemctl is-active x-ui || true
  ls -la "${XUI_DIR}/x-ui" 2>/dev/null | tail -1 || echo "    x-ui не установлен"
  ls /etc/letsencrypt/live/*/fullchain.pem 2>/dev/null || echo "    сертификата нет"
  exit 0
fi

# ================= STAGE 2 =================
log "[1/7] Xray ${XRAY_VER}"
systemctl stop x-ui 2>/dev/null || true
if [ ! -x "${XUI_DIR}/bin/xray-linux-amd64" ] || ! "${XUI_DIR}/bin/xray-linux-amd64" version 2>&1 | grep -q "Xray ${XRAY_VER}"; then
  curl -fL --retry 5 --retry-delay 3 --connect-timeout 20 --max-time 600 \
    -o /tmp/xray.zip "https://github.com/XTLS/Xray-core/releases/download/v${XRAY_VER}/Xray-linux-64.zip"
  mkdir -p "${XUI_DIR}/bin"
  unzip -o /tmp/xray.zip -d "${XUI_DIR}/bin" >/dev/null
  rm -f /tmp/xray.zip
  # В архиве Xray бинарник называется "xray", а панель 3x-ui запускает
  # "xray-linux-amd64". Без этой подстановки продолжает работать старый бинарник
  # из бандла панели (26.7.11+), а он ломает REALITY.
  if [ -f "${XUI_DIR}/bin/xray" ]; then
    [ -f "${XUI_DIR}/bin/xray-linux-amd64" ] && \
      cp -f "${XUI_DIR}/bin/xray-linux-amd64" "${XUI_DIR}/bin/xray-linux-amd64.bak" || true
    cp -f "${XUI_DIR}/bin/xray" "${XUI_DIR}/bin/xray.tmp"
    install -m 755 "${XUI_DIR}/bin/xray.tmp" "${XUI_DIR}/bin/xray-linux-amd64"
    rm -f "${XUI_DIR}/bin/xray.tmp"
  fi
  chmod +x "${XUI_DIR}/bin/xray-linux-amd64" 2>/dev/null || true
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

log "[3/7] nginx: 127.0.0.1:${SITE_PORT} (цель REALITY, catch-all)"
cat > "$SITE" <<NGINX
server {
    listen 80;
    listen [::]:80;
    server_name ${DOMAIN} www.${DOMAIN};

    location /.well-known/acme-challenge/ { root /var/www/html; }
    location / { return 301 https://${DOMAIN}\$request_uri; }
}

server {
    listen 127.0.0.1:${SITE_HTTP_PORT};
    listen [::1]:${SITE_HTTP_PORT};
    server_name ${DOMAIN} www.${DOMAIN} _;

    root /var/www/site;
    index index.html;
    location / { try_files \$uri \$uri/ =404; }
}

# Локальная TLS-точка входа для REALITY: сюда xray отдаёт "посторонних"
# клиентов, поэтому зонд видит обычный сайт с настоящим сертификатом.
# server_name с "_" — catch-all: иначе IP снаружи выглядит "голым VPS",
# а TLS-зонд без SNI получает чужой сертификат.
server {
    listen 127.0.0.1:${SITE_PORT} ssl;
    listen [::1]:${SITE_PORT} ssl;
    server_name ${DOMAIN} www.${DOMAIN} _;

    ssl_certificate     ${LE_DIR}/fullchain.pem;
    ssl_certificate_key ${LE_DIR}/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;

    root /var/www/site;
    index index.html;
    location / { try_files \$uri \$uri/ =404; }
}
NGINX
nginx -t
systemctl reload nginx
sleep 2

log "[4/7] Hysteria2 ${HY_VERSION}"
if ! id hysteria >/dev/null 2>&1; then useradd -r -s /usr/sbin/nologin -M hysteria; fi
mkdir -p /var/lib/hysteria "${HY_DIR}/certs"
chown hysteria:hysteria /var/lib/hysteria || true
chmod 750 /var/lib/hysteria || true
usermod -d /var/lib/hysteria -s /usr/sbin/nologin hysteria || true
if [ ! -x /usr/local/bin/hysteria ]; then
  curl -fL --retry 5 --retry-delay 3 --connect-timeout 20 --max-time 600 \
    -o /usr/local/bin/hysteria \
    "https://github.com/apernet/hysteria/releases/download/app/v${HY_VERSION}/hysteria-linux-amd64"
  chmod +x /usr/local/bin/hysteria
fi
install -m 644 -o hysteria -g hysteria "${LE_DIR}/fullchain.pem" "${HY_DIR}/certs/cert.pem"
install -m 600 -o hysteria -g hysteria "${LE_DIR}/privkey.pem" "${HY_DIR}/certs/key.pem"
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
chown hysteria:hysteria "${HY_DIR}/config.yaml"
chmod 640 "${HY_DIR}/config.yaml"

mkdir -p /etc/letsencrypt/renewal-hooks/deploy
cat > /etc/letsencrypt/renewal-hooks/deploy/hysteria-restart.sh <<HOOK
#!/bin/sh
set -e
cp -f ${LE_DIR}/fullchain.pem ${HY_DIR}/certs/cert.pem
cp -f ${LE_DIR}/privkey.pem ${HY_DIR}/certs/key.pem
chown hysteria:hysteria ${HY_DIR}/certs/cert.pem ${HY_DIR}/certs/key.pem
chmod 600 ${HY_DIR}/certs/key.pem
systemctl restart hysteria-server || true
HOOK
chmod +x /etc/letsencrypt/renewal-hooks/deploy/hysteria-restart.sh

log "[5/7] inbound REALITY через API панели 3x-ui 3.5.0"
systemctl start x-ui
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

log "[6/7] sysctl и файрвол (iptables)"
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

log "[7/7] старт сервисов"
systemctl daemon-reload
systemctl enable x-ui >/dev/null 2>&1 || true
systemctl enable hysteria-server >/dev/null 2>&1 || true
systemctl enable nginx >/dev/null 2>&1 || true
systemctl restart x-ui
systemctl restart hysteria-server
systemctl restart nginx
sleep 8

IP="$(curl -s -m 10 https://api.ipify.org || true)"
IPV6="$(ip -6 addr show scope global 2>/dev/null | grep -oP 'inet6 \K[0-9a-f:]+' | head -1 || true)"
grep -q '^API_TOKEN=' "$SECRETS" || echo "API_TOKEN=${TOKEN}" >> "$SECRETS"
chmod 600 "$SECRETS"

echo
echo "=== СОСТОЯНИЕ ==="
for s in x-ui hysteria-server nginx; do printf "  %-16s %s\n" "$s" "$(systemctl is-active $s 2>&1)"; done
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
echo "=== ССЫЛКИ ==="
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
