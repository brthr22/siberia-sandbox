#!/bin/bash
# Build the SIBERIA SANDBOX offline bundle on an Astra Linux x86_64 machine WITH internet.
# Build on the same series you deploy to: a 1.7 bundle on 1.7, a 1.8 bundle on 1.8.
#   sudo bash tools/build-offline.sh [OUTPUT_DIR]
# Result: OUTPUT_DIR/siberia-sandbox-offline-<ver>/ (+ .tar.gz) containing
#   install-offline.sh  install-siberia.sh  debs/ (local apt repo)  wheels/ (pip)  source  SHA256SUMS
# Copy the folder to the isolated server and run:  sudo bash install-offline.sh
set -euo pipefail
export LC_ALL=C   # apt output is parsed below; localized "Кандидат:" would break it

ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=${1:-$ROOT/dist}
VER=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$ROOT/siberia/__init__.py")
ASTRA_SERIES=$(cut -d. -f1,2 /etc/astra_version 2>/dev/null || echo unknown)
[[ $ASTRA_SERIES =~ ^1\.[78]$ ]] || { echo "build on Astra Linux 1.7 or 1.8 (found $ASTRA_SERIES)" >&2; exit 1; }
NAME=siberia-sandbox-offline-$VER-astra$ASTRA_SERIES
DEST=$OUT/$NAME
eval "$(sed -n '/^PKGS=(/,/)/p' "$ROOT/install-siberia.sh")"   # same package list as the installer

[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
(( ${#PKGS[@]} > 5 )) || { echo "cannot read PKGS from install-siberia.sh" >&2; exit 1; }
command -v apt-ftparchive >/dev/null || apt-get install -y -q apt-utils >/dev/null

echo "==> bundle $DEST"
rm -rf "$DEST"; mkdir -p "$DEST/debs" "$DEST/wheels"

echo "==> resolving .deb dependency closure for ${#PKGS[@]} packages"
apt-cache depends --recurse --no-recommends --no-suggests --no-conflicts --no-breaks \
    --no-replaces --no-enhances "${PKGS[@]}" 2>/dev/null | grep '^[a-z0-9]' | sort -u > "$OUT/.wanted"
# keep only real packages that have a download candidate (drops virtual ones)
xargs -a "$OUT/.wanted" apt-cache policy 2>/dev/null \
  | awk '/^[a-z0-9].*:$/{p=substr($1,1,length($1)-1)} /Candidate:/{ if ($2 != "(none)") print p }' \
  | sort -u > "$OUT/.downloadable"
echo "    $(wc -l < "$OUT/.downloadable") packages"
(( $(wc -l < "$OUT/.downloadable") > 20 )) || { echo "dependency resolution failed" >&2; exit 1; }

echo "==> downloading .deb files"
chown _apt "$DEST/debs" 2>/dev/null || true
( cd "$DEST/debs" && xargs -a "$OUT/.downloadable" apt-get download -q >/dev/null )
rm -f "$OUT/.wanted" "$OUT/.downloadable"
( cd "$DEST/debs"
  apt-ftparchive packages . > Packages
  gzip -9kf Packages
  apt-ftparchive release . > Release )
chown -R root:root "$DEST/debs"
echo "    $(find "$DEST/debs" -name '*.deb' | wc -l) .deb, $(du -sh "$DEST/debs" | cut -f1)"

echo "==> downloading Python wheels"
TMPV=$(mktemp -d)
python3 -m venv "$TMPV/v"
if python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))'; then
  "$TMPV/v/bin/pip" download -q --disable-pip-version-check -d "$DEST/wheels" -r "$ROOT/requirements.txt"
else  # Python 3.7: bundle a newer pip too (pip 18 cannot install manylinux2014 wheels)
  "$TMPV/v/bin/pip" install -q --disable-pip-version-check -U "pip<24.1"
  "$TMPV/v/bin/pip" download -q --disable-pip-version-check -d "$DEST/wheels" "pip<24.1" -r "$ROOT/requirements-py37.txt"
fi
rm -rf "$TMPV"
echo "    $(find "$DEST/wheels" -type f | wc -l) files"

echo "==> source + scripts"
cp -r "$ROOT/siberia" "$ROOT/rules" "$ROOT/deploy" "$ROOT/tests" "$ROOT"/requirements*.txt \
      "$ROOT/install-siberia.sh" "$ROOT/README.md" "$ROOT/LICENSE" "$DEST/"
find "$DEST" -name '__pycache__' -prune -exec rm -rf {} +
echo "$ASTRA_SERIES" > "$DEST/ASTRA_TARGET"
cat > "$DEST/install-offline.sh" <<'SH'
#!/bin/bash
# SIBERIA SANDBOX — offline installation (no internet needed).   sudo bash install-offline.sh
# Optional: SIBERIA_ALLOWED_NETS="10.0.5.0/24" SIBERIA_PORT=8080 SIBERIA_ADMIN=admin
cd "$(dirname "$0")" || exit 1
echo "Проверка целостности комплекта..."
sha256sum --quiet -c SHA256SUMS || { echo "[x] комплект повреждён (SHA256SUMS не совпадает)" >&2; exit 1; }
SIBERIA_OFFLINE=1 exec bash ./install-siberia.sh "$@"
SH
chmod +x "$DEST/install-offline.sh" "$DEST/install-siberia.sh"
cat > "$DEST/УСТАНОВКА.txt" <<TXT
SIBERIA SANDBOX $VER — офлайн-установка для Astra Linux $ASTRA_SERIES
Разработчик: Иван Сергеевич Бычков (Поль)

Требования: выделенный сервер/ВМ Astra Linux $ASTRA_SERIES.x x86_64, root, 4+ ГБ ОЗУ, 10+ ГБ на /var.
Интернет не нужен: системные пакеты ставятся из debs/, Python-модули из wheels/.
Комплект только для Astra $ASTRA_SERIES: для другой версии Astra нужен свой комплект.

1. Скопируйте эту папку на сервер (флешка, scp).
2. Выполните:      sudo bash install-offline.sh
   Доступ только из подсети ИБ:
                   sudo SIBERIA_ALLOWED_NETS="10.0.5.0/24" bash install-offline.sh
3. Откройте        https://<IP сервера>:8080
   Логин admin, пароль — в файле /root/siberia-initial-admin.txt (смените после входа).
4. Сотрудники:     sudo siberia-admin create-user ivanov --role analyst
5. Самопроверка:   sudo bash tests/e2e.sh
TXT
( cd "$DEST" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS )

echo "==> archive"
tar -C "$OUT" -czf "$OUT/$NAME.tar.gz" "$NAME"
echo "done: $DEST ($(du -sh "$DEST" | cut -f1)), $OUT/$NAME.tar.gz"
