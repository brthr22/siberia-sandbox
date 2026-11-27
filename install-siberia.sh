#!/bin/bash
# =============================================================================
#  SIBERIA SANDBOX — installer for Astra Linux 1.7.x / 1.8.x (Special Edition)
#  Разработчик: Иван Сергеевич Бычков (Поль)
#
#  OFFLINE (closed networks): use the bundle built by tools/build-offline.sh:
#    sudo bash install-offline.sh
#
#  ONLINE, one command on a clean dedicated Astra server:
#    curl -fsSL https://raw.githubusercontent.com/brthr22/siberia-sandbox/main/install-siberia.sh | sudo bash
#
#  Options (environment variables):
#    SIBERIA_ALLOWED_NETS="10.10.5.0/24,10.10.6.0/24"  only these subnets may open the UI/API
#    SIBERIA_PORT=8080                                  HTTPS port
#    SIBERIA_ADMIN=admin                                first administrator login
#    SIBERIA_REPO=brthr22/siberia-sandbox  SIBERIA_REF=main   source to install
#    SIBERIA_SKIP_REPOS=1                               do not add Astra online repositories
#    PIP_INDEX_URL=...                                  corporate PyPI mirror
#  Re-running the script upgrades code and keeps data, users, secrets and certificates.
# =============================================================================
set -euo pipefail

REPO="${SIBERIA_REPO:-brthr22/siberia-sandbox}"
REF="${SIBERIA_REF:-main}"
PORT="${SIBERIA_PORT:-8080}"
ADMIN="${SIBERIA_ADMIN:-admin}"
HOME_DIR=/opt/siberia
DATA_DIR=/var/lib/siberia
CONF_DIR=/etc/siberia
ENV_FILE=$CONF_DIR/siberia.env
TLS_DIR=$CONF_DIR/tls
RUN_UID=64000
ASTRA_REPO_LIST=/etc/apt/sources.list.d/siberia-astra-online.list
ASTRA_VER=$(cat /etc/astra_version 2>/dev/null || echo "?")
ASTRA_SERIES=$(cut -d. -f1,2 <<<"$ASTRA_VER")   # 1.7 | 1.8
PKGS=(python3-venv python3-pip bubblewrap auditd tcpdump yara iproute2 iptables file p7zip-full
      util-linux procps openssl curl ca-certificates psmisc)

c_ok=$'\e[32m'; c_warn=$'\e[33m'; c_err=$'\e[31m'; c_end=$'\e[0m'
step() { printf '\n%s==>%s %s\n' "$c_ok" "$c_end" "$*"; }
warn() { printf '%s[!]%s %s\n' "$c_warn" "$c_end" "$*" >&2; }
die()  { printf '%s[x]%s %s\n' "$c_err" "$c_end" "$*" >&2; exit 1; }

# ----------------------------------------------------------------- checks
preflight() {
  [[ $EUID -eq 0 ]] || die "запустите от root: sudo bash install-siberia.sh"
  [[ -f /etc/astra_version ]] || warn "это не Astra Linux — установка не тестировалась"
  case $ASTRA_VER in
    1.7*|1.8*) echo "    Astra Linux $ASTRA_VER, Python $(python3 -c 'import platform; print(platform.python_version())')" ;;
    *) warn "проверено на Astra 1.7.x и 1.8.x, обнаружена $ASTRA_VER" ;;
  esac
  python3 -c 'import sys; sys.exit(sys.version_info < (3, 7))' || die "нужен Python 3.7 или новее"
  [[ $(uname -m) == x86_64 ]] || die "нужна архитектура x86_64"
  [[ $PORT =~ ^[0-9]+$ ]] && (( PORT >= 1024 && PORT <= 65535 )) || die "SIBERIA_PORT должен быть 1024-65535"
  [[ $ADMIN =~ ^[a-z0-9._-]{2,32}$ ]] || die "SIBERIA_ADMIN: 2-32 символа a-z 0-9 . _ -"
  local mem; mem=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo)
  (( mem >= 1800 )) || warn "мало памяти (${mem} МБ), рекомендуется от 4 ГБ"
  local free; free=$(df -Pm /var | awk 'NR==2{print $4}')
  (( free >= 5000 )) || warn "на /var меньше 5 ГБ свободно"
  if [[ -n "${SIBERIA_ALLOWED_NETS:-}" ]]; then
    [[ $SIBERIA_ALLOWED_NETS =~ ^[0-9a-fA-F:.,/\ \;]+$ ]] || die "SIBERIA_ALLOWED_NETS: недопустимые символы"
    python3 - "$SIBERIA_ALLOWED_NETS" <<'PY' || die "SIBERIA_ALLOWED_NETS: неверный формат"
import ipaddress, sys
[ipaddress.ip_network(n.strip(), strict=False) for n in sys.argv[1].replace(";", ",").split(",") if n.strip()]
PY
  fi
  cat <<'TXT'

  SIBERIA SANDBOX исполняет вредоносные образцы на ЭТОМ сервере (bubblewrap + netns + auditd).
  Используйте выделенный сервер/ВМ анализа, не рабочую станцию и не боевой сервер.
  Сеть анализа изолирована: образцы видят только FakeNet, наружу трафик не уходит.

TXT
}

# ----------------------------------------------------------------- packages
missing_packages() {
  local p out=()
  for p in "${PKGS[@]}"; do
    dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'install ok installed' || out+=("$p")
  done
  echo "${out[@]:-}"
}

dpkg_busy() {
  local lock
  for lock in /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock; do
    if command -v fuser >/dev/null; then fuser "$lock" >/dev/null 2>&1 && return 0
    else pgrep -x 'apt|apt-get|dpkg' >/dev/null && return 0; fi
  done
  return 1
}

wait_dpkg_lock() {
  local i
  for i in $(seq 1 120); do
    dpkg_busy || return 0
    (( i == 1 )) && warn "dpkg занят другим процессом (apt/обновление), жду..."
    sleep 5
  done
  die "dpkg так и не освободился"
}

install_packages_offline() {
  local here; here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
  [[ -f $here/debs/Packages ]] || die "офлайн-режим: нет каталога debs/ рядом со скриптом"
  local target; target=$(cat "$here/ASTRA_TARGET" 2>/dev/null || echo "?")
  [[ $target == "$ASTRA_SERIES" ]]     || die "комплект собран для Astra $target, а здесь Astra $ASTRA_VER — нужен комплект для $ASTRA_SERIES"
  local tmp; tmp=$(mktemp -d)
  echo "deb [trusted=yes] file:$here/debs ./" > "$tmp/sources.list"
  mkdir -p "$tmp/lists/partial"
  # apt sees ONLY the bundled repository; system sources and network are not used
  local opts=(-o Dir::Etc::SourceList="$tmp/sources.list" -o Dir::Etc::SourceParts=/nonexistent
              -o Dir::State::Lists="$tmp/lists" -o APT::Get::List-Cleanup=0 -o Acquire::Languages=none)
  wait_dpkg_lock
  export DEBIAN_FRONTEND=noninteractive
  apt-get "${opts[@]}" update -q >/dev/null || die "не удалось прочитать локальный репозиторий debs/"
  # shellcheck disable=SC2086
  apt-get "${opts[@]}" install -y -q --no-install-recommends $1 >/dev/null || die "не удалось установить из debs/: $1"
  rm -rf "$tmp"
  echo "    установлено из комплекта: $1"
}

# yara lives in repository-extended, which a default Astra install does not enable
add_astra_repos() {
  [[ -f $ASTRA_REPO_LIST ]] && return
  local srcs=(/etc/apt/sources.list /etc/apt/sources.list.d/*.list) main
  grep -hqs '^deb .*repository-extended' "${srcs[@]}" && return
  main=$(grep -hs '^deb .*dl.astralinux.ru.*repository-main' "${srcs[@]}" | head -1 || true)
  if [[ -n $main ]]; then
    echo "    подключаю repository-extended рядом с repository-main -> $ASTRA_REPO_LIST"
    sed 's/repository-main/repository-extended/' <<<"$main" > "$ASTRA_REPO_LIST"
  elif [[ $ASTRA_SERIES == 1.7 ]]; then
    echo "    подключаю онлайн-репозитории Astra 1.7 -> $ASTRA_REPO_LIST"
    cat > "$ASTRA_REPO_LIST" <<EOF
deb https://dl.astralinux.ru/astra/stable/1.7_x86-64/repository-main/ 1.7_x86-64 main contrib non-free
deb https://dl.astralinux.ru/astra/stable/1.7_x86-64/repository-update/ 1.7_x86-64 main contrib non-free
deb https://dl.astralinux.ru/astra/stable/1.7_x86-64/repository-base/ 1.7_x86-64 main contrib non-free
deb https://dl.astralinux.ru/astra/stable/1.7_x86-64/repository-extended/ 1.7_x86-64 main contrib non-free
EOF
  else
    echo "    подключаю онлайн-репозитории Astra 1.8 -> $ASTRA_REPO_LIST"
    cat > "$ASTRA_REPO_LIST" <<EOF
deb https://dl.astralinux.ru/astra/stable/1.8_x86-64/repository-main/ 1.8_x86-64 main contrib non-free non-free-firmware
deb https://dl.astralinux.ru/astra/stable/1.8_x86-64/repository-extended/ 1.8_x86-64 main contrib non-free non-free-firmware
EOF
  fi
}

install_packages() {
  step "Пакеты"
  local missing; missing=$(missing_packages)
  if [[ -z $missing ]]; then echo "    все пакеты уже установлены"; return; fi
  if [[ -n "${SIBERIA_OFFLINE:-}" ]]; then install_packages_offline "$missing"; return; fi
  [[ -z "${SIBERIA_SKIP_REPOS:-}" ]] && add_astra_repos
  wait_dpkg_lock
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -q >/dev/null || die "apt-get update завершился ошибкой"
  # shellcheck disable=SC2086
  apt-get install -y -q $missing >/dev/null || die "не удалось установить: $missing"
  echo "    установлено: $missing"
}

# ----------------------------------------------------------------- source
fetch_source() {
  step "Исходный код"
  local here=""
  if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
    here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
  fi
  if [[ -n $here && -d $here/siberia && -f $here/requirements.txt ]]; then
    SRC=$here
    echo "    локальная копия: $SRC"
    return
  fi
  [[ -z "${SIBERIA_OFFLINE:-}" ]] || die "офлайн-режим: исходники должны лежать рядом со скриптом"
  SRC=$(mktemp -d /tmp/siberia-src.XXXXXX)
  trap 'rm -rf "$SRC"' EXIT
  local url="https://codeload.github.com/${REPO}/tar.gz/${REF}"
  echo "    загрузка $url"
  curl -fsSL --retry 3 --proto '=https' "$url" | tar xz -C "$SRC" --strip-components=1 \
    || die "не удалось скачать $url"
  [[ -d $SRC/siberia && -f $SRC/requirements.txt ]] || die "в архиве нет исходников SIBERIA"
}

# ----------------------------------------------------------------- install
create_users() {
  step "Системные пользователи"
  id siberia >/dev/null 2>&1 || useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin siberia
  getent group siberia-run >/dev/null || groupadd --system --gid "$RUN_UID" siberia-run
  id siberia-run >/dev/null 2>&1 || useradd --system --uid "$RUN_UID" --gid "$RUN_UID" \
      --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin siberia-run 2>/dev/null
  echo "    siberia (веб), siberia-run uid $RUN_UID (детонация)"
}

install_code() {
  step "Код и окружение Python"
  mkdir -p "$HOME_DIR"
  rm -rf "$HOME_DIR/siberia" "$HOME_DIR/rules" "$HOME_DIR/deploy"
  cp -r "$SRC/siberia" "$SRC/rules" "$SRC/deploy" "$SRC"/requirements*.txt "$HOME_DIR/"
  find "$HOME_DIR" -name '__pycache__' -prune -exec rm -rf {} +
  [[ -x $HOME_DIR/venv/bin/python ]] || python3 -m venv "$HOME_DIR/venv"
  local pip_src=() req=requirements.txt
  if [[ -d $SRC/wheels ]]; then
    pip_src=(--no-index --find-links "$SRC/wheels")
    echo "    Python-модули из комплекта wheels/"
  fi
  if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))'; then
    req=requirements-py37.txt   # Astra 1.7: Python 3.7; its pip 18 cannot install manylinux2014 wheels
    "$HOME_DIR/venv/bin/pip" install -q --disable-pip-version-check "${pip_src[@]}" -U "pip<24.1"       || die "не удалось обновить pip в окружении"
  fi
  echo "    зависимости: $req"
  "$HOME_DIR/venv/bin/pip" install -q --disable-pip-version-check "${pip_src[@]}" -r "$SRC/$req" \
    || die "pip install не удался (офлайн: проверьте wheels/; онлайн: доступ к PyPI или PIP_INDEX_URL)"
  cat > /usr/local/sbin/siberia-admin <<EOF
#!/bin/sh
# SIBERIA SANDBOX administration (users, retention). Run as root.
set -a; . $ENV_FILE; set +a
cd $HOME_DIR && exec runuser -u siberia -- $HOME_DIR/venv/bin/python -m siberia.cli "\$@"
EOF
  chmod 750 /usr/local/sbin/siberia-admin
  chown -R root:root "$HOME_DIR"; chmod -R go-w "$HOME_DIR"
}

setup_data() {
  step "Каталоги данных"
  install -d -o siberia -g siberia -m 2770 "$DATA_DIR" "$DATA_DIR/samples" "$DATA_DIR/tasks"
  local f
  for f in "$DATA_DIR"/siberia.db "$DATA_DIR"/siberia.db-wal "$DATA_DIR"/siberia.db-shm; do
    [[ -e $f ]] && { chown siberia:siberia "$f"; chmod 660 "$f"; }
  done
  return 0
}

env_set() {  # env_set KEY VALUE — add or replace a key in siberia.env (values validated by caller)
  if grep -q "^$1=" "$ENV_FILE"; then sed -i "s|^$1=.*|$1=$2|" "$ENV_FILE"; else echo "$1=$2" >> "$ENV_FILE"; fi
}

setup_config() {
  step "Конфигурация $ENV_FILE"
  install -d -m 750 -g siberia "$CONF_DIR"
  [[ -f $ENV_FILE ]] || install -m 640 -g siberia /dev/null "$ENV_FILE"
  sed -i '/^SIBERIA_ADMIN_USER=/d;/^SIBERIA_ADMIN_PASSWORD=/d;/^SIBERIA_API_TOKEN=/d' "$ENV_FILE"  # 1.0 keys
  grep -q '^SIBERIA_SECRET_KEY=' "$ENV_FILE" || env_set SIBERIA_SECRET_KEY "$(openssl rand -hex 32)"
  env_set SIBERIA_HOME "$HOME_DIR"
  env_set SIBERIA_DATA "$DATA_DIR"
  env_set SIBERIA_PORT "$PORT"
  grep -q '^SIBERIA_BIND=' "$ENV_FILE" || env_set SIBERIA_BIND 0.0.0.0
  if [[ -n "${SIBERIA_ALLOWED_NETS:-}" ]]; then env_set SIBERIA_ALLOWED_NETS "${SIBERIA_ALLOWED_NETS// /}"; fi
  local kv
  for kv in SIBERIA_TIMEOUT=60 SIBERIA_MAX_TIMEOUT=300 SIBERIA_MEM_MB=512 SIBERIA_RUN_UID=$RUN_UID \
            SIBERIA_RUN_GID=$RUN_UID SIBERIA_ARCHIVE_PW=infected SIBERIA_SESSION_HOURS=8 \
            SIBERIA_RETENTION_DAYS=90 SIBERIA_AUDIT_RETENTION_DAYS=365 SIBERIA_MAX_UPLOAD_MB=64 \
            SIBERIA_LOGIN_MAX_FAILURES=5 SIBERIA_LOGIN_LOCK_MINUTES=15 SIBERIA_MAX_QUEUE_PER_USER=50; do
    grep -q "^${kv%%=*}=" "$ENV_FILE" || echo "$kv" >> "$ENV_FILE"
  done
  if [[ ! -f $TLS_DIR/cert.pem ]]; then
    install -d -m 750 -g siberia "$TLS_DIR"
    local ip; ip=$(hostname -I | awk '{print $1}')
    openssl req -x509 -newkey rsa:3072 -nodes -days 1825 -subj "/CN=SIBERIA SANDBOX" \
      -addext "subjectAltName=IP:${ip},DNS:$(hostname),DNS:localhost" \
      -keyout "$TLS_DIR/key.pem" -out "$TLS_DIR/cert.pem" 2>/dev/null
    chgrp siberia "$TLS_DIR"/*.pem; chmod 640 "$TLS_DIR"/*.pem
    echo "    самоподписанный сертификат: $TLS_DIR/cert.pem (можно заменить корпоративным)"
  fi
  env_set SIBERIA_TLS_CERT "$TLS_DIR/cert.pem"
  env_set SIBERIA_TLS_KEY "$TLS_DIR/key.pem"
  chgrp siberia "$ENV_FILE"; chmod 640 "$ENV_FILE"
}

setup_audit() {
  step "Правила auditd"
  install -m 640 "$HOME_DIR/deploy/siberia.rules" /etc/audit/rules.d/50-siberia.rules
  systemctl enable --now auditd >/dev/null 2>&1 || true
  augenrules --load >/dev/null 2>&1 || true
  rules_loaded() { [[ "$(auditctl -l 2>/dev/null)" == *"key=siberia"* ]]; }  # no grep -q: SIGPIPE+pipefail
  rules_loaded || auditctl -R /etc/audit/rules.d/50-siberia.rules >/dev/null
  rules_loaded || die "правила auditd не загрузились"
  local rules; rules=$(auditctl -l)
  echo "    $(grep -c 'key=siberia' <<<"$rules") правил"
}

setup_services() {
  step "Службы systemd"
  install -m 644 "$HOME_DIR/deploy/siberia-worker.service" "$HOME_DIR/deploy/siberia-web.service" /etc/systemd/system/
  systemctl daemon-reload
  systemctl enable siberia-worker siberia-web >/dev/null 2>&1
  systemctl restart siberia-worker siberia-web
  local i
  for i in $(seq 1 30); do
    curl -ksf -o /dev/null "https://127.0.0.1:${PORT}/login" && { echo "    веб-интерфейс отвечает"; return; }
    sleep 1
  done
  journalctl -u siberia-web -n 20 --no-pager >&2
  die "веб-интерфейс не запустился"
}

create_admin() {
  step "Администратор"
  local listing; listing=$(/usr/local/sbin/siberia-admin list-users)
  if awk '$2 == "admin" && $3 == "active"' <<<"$listing" | grep -q .; then
    echo "    активный администратор уже есть — пароли не меняю"
    return
  fi
  local pw; pw="$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | cut -c1-16)7k"
  printf '%s\n' "$pw" | /usr/local/sbin/siberia-admin create-user "$ADMIN" --role admin \
      --name "Администратор" >/dev/null || die "не удалось создать администратора $ADMIN"
  (umask 077; printf 'login: %s\npassword: %s\n' "$ADMIN" "$pw" > /root/siberia-initial-admin.txt)
  INITIAL_PW=$pw
}

main() {
  preflight
  install_packages
  fetch_source
  create_users
  install_code
  setup_data
  setup_config
  setup_audit
  setup_services
  create_admin
  local ip; ip=$(hostname -I | awk '{print $1}')
  printf '\n%sSIBERIA SANDBOX установлен%s\n' "$c_ok" "$c_end"
  echo "  Адрес:   https://${ip}:${PORT}"
  if [[ -n "${INITIAL_PW:-}" ]]; then
    echo "  Логин:   $ADMIN"
    echo "  Пароль:  записан в /root/siberia-initial-admin.txt (только root) — смените после входа"
  fi
  echo "  Новый сотрудник: sudo siberia-admin create-user ivanov --role analyst"
  if [[ -z "$(grep '^SIBERIA_ALLOWED_NETS=' "$ENV_FILE" | cut -d= -f2)" ]]; then
    warn "доступ открыт со всех адресов — задайте SIBERIA_ALLOWED_NETS в $ENV_FILE и перезапустите siberia-web"
  fi
  return 0
}

main "$@"
