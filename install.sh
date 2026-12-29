#!/usr/bin/env bash
# VPS-Ubuntu-Security-Updates. The two payloads must come from the same commit.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077

readonly revision='0a9d0d1ca043385424cbb825514b04b7efa29035'
readonly base="https://raw.githubusercontent.com/ArrrTTT666/VPS-Ubuntu-Security-Updates/$revision"
readonly security_sha='6bca74b63789bc5bf8396e6984e2dc272f81694b9dbf545190bcfcb61bf7b914'
readonly updates_sha='f418c0a50c9b5fad475f0477fb32446226f17c1fde4dc0ef2648551dd02032e8'

die() {
    printf 'Ошибка: %s\n' "$*" >&2
    exit 1
}

install_kit() {
    local offline='' file tool
    if [[ $# == 1 && $1 == --offline ]]; then
        offline=$(dirname -- "$(realpath -- "${BASH_SOURCE[0]}")")
    elif [[ $# != 0 ]]; then
        die 'Использование: bash install.sh [--offline]'
    fi
    (( EUID == 0 )) || die 'Запустите установщик от root или через sudo bash.'
    [[ -x /usr/bin/python3 ]] || die 'Установите системный Python командой apt-get install python3.'
    if [[ -z "$offline" ]]; then
        command -v curl >/dev/null || die 'Установите curl и ca-certificates.'
    fi
    for tool in sha256sum mktemp; do
        command -v "$tool" >/dev/null || die "Не найдена команда $tool."
    done
    [[ -d /run/systemd/system && $(</proc/1/comm) == systemd ]] ||
        die 'Нужна запущенная Ubuntu Server с systemd.'
    /usr/bin/python3 -I -c '
import platform, sys
info = platform.freedesktop_os_release() if sys.version_info >= (3, 10) else {}
if info.get("ID") != "ubuntu" or info.get("VERSION_ID") not in {"22.04", "24.04", "26.04"}:
    sys.exit("Поддерживаются Ubuntu Server 22.04, 24.04 и 26.04 LTS с системным Python 3.10+.")
'
    stage=$(mktemp -d /tmp/vps-security.XXXXXXXXXX)
    trap 'rm -rf -- "$stage"' EXIT
    cd "$stage"
    for file in vps-security.py vps-updates.py; do
        if [[ -n "$offline" ]]; then
            cp -- "$offline/$file" "$file"
            continue
        fi
        printf 'Загрузка %s…\n' "$file"
        curl -q --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
            --connect-timeout 15 --max-time 90 --retry 2 --max-filesize 1048576 \
            --output "$file" "$base/$file"
    done
    printf '%s  %s\n' "$security_sha" vps-security.py "$updates_sha" vps-updates.py | sha256sum --check -

    # Use the verified application's paths, locking and atomic file operations.
    /usr/bin/python3 -I - <<'PY'
import fcntl
import os
from pathlib import Path
import runpy
import stat
import sys

def install():
    main, source = app["APP"], app["UPD_SOURCE"]
    programs = {source: Path("vps-updates.py").read_bytes(), main: Path("vps-security.py").read_bytes()}
    previous = {}
    for dest, data in programs.items():
        compile(data, str(dest), "exec")
        for parent in reversed(dest.parents):
            if parent.exists() or parent.is_symlink():
                st = parent.lstat()
                if not stat.S_ISDIR(st.st_mode) or st.st_uid or st.st_mode & 0o022:
                    sys.exit(f"Проверьте владельца и права каталога {parent}.")
    app["secure_dir"](app["BASE"])
    with (app["BASE"] / "lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            sys.exit("Закройте открытое меню vps-security перед обновлением.")
        if app["PENDING"].exists():
            sys.exit("Есть незавершённое изменение. Проверьте vps-security recover.")
        for dest, data in programs.items():
            previous[dest] = None
            if dest.exists() or dest.is_symlink():
                app["trusted_program"](dest)
                st = dest.stat()
                if st.st_nlink != 1 or st.st_size > 1048576:
                    sys.exit(f"Нестандартный файл {dest}. Установка отменена.")
                old = dest.read_bytes()
                if old != data:
                    sys.exit(f"В {dest} уже другая версия. Установка отменена, файлы не заменены.")
                previous[dest] = (old, stat.S_IMODE(st.st_mode), (st.st_uid, st.st_gid))
        changed = []
        try:
            for dest, data in programs.items():
                mode = 0o755 if dest == main else 0o700
                if previous[dest] and previous[dest][1] == mode:
                    continue
                changed.append(dest)
                app["atomic"](dest, data, mode)
                app["trusted_program"](dest)
                if dest.read_bytes() != data:
                    sys.exit(f"Ошибка проверки {dest}")
        except BaseException:
            for dest in reversed(changed):
                if previous[dest] is None:
                    dest.unlink(missing_ok=True)
                else:
                    app["atomic"](dest, *previous[dest])
            raise
    print(f"Готово. Для открытия меню выполните {main} от root или sudo vps-security.")
    print(f"Для автообновлений выберите 15 → 3. Файл уже скачан в {source}.")
    if os.path.lexists("/root/vps-updates.py"):
        print("В /root есть другой файл. В пункте 15 → 3 укажите путь из строки выше.")
    print("Настройки сервера и расписание обновлений не менялись.")

app = runpy.run_path("vps-security.py")
try:
    install()
except (OSError, RuntimeError, SyntaxError, app["Problem"]) as error:
    sys.exit(str(error))
PY
}

install_kit "$@"
