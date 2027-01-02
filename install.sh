#!/usr/bin/env bash
# Both payloads must match the release checksums below.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C.UTF-8
die() {
    printf 'Ошибка: %s\n' "$*" >&2
    exit 1
}

install_kit() {
    if [[ -t 1 && -z ${NO_COLOR+x} && ${TERM:-dumb} != dumb ]]; then
        printf '\033[1;36mУстановка VPS Security 1.6.0\033[0m\n'
    else
        echo 'Установка VPS Security 1.6.0'
    fi
    local offline='' config=''
    local -a run_as_root=()
    if [[ ${1:-} == --offline ]]; then
        offline=$(dirname -- "$(realpath -- "${BASH_SOURCE[0]}")")
        shift
    fi
    if [[ $# == 3 && $1 == --config && -n $2 && $3 == --yes ]]; then
        config=$2
    elif [[ $# != 0 ]]; then
        die 'Использование: bash install.sh [--offline] [--config файл.json|- --yes]'
    fi
    if (( EUID != 0 )); then
        command -v sudo >/dev/null || die 'Войдите под root. На этом сервере нет sudo.'
        run_as_root=(sudo --)
        if [[ -n "$config" ]]; then
            run_as_root=(sudo -n --)
        fi
    fi
    # Pass a complete script to bash even when the caller uses curl | bash.
    # sudo closes inherited descriptors, so do not depend on $0 or /dev/fd.
    "${run_as_root[@]}" /bin/bash -s -- "$offline" "$config" <<'VPS_INSTALL'
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C.UTF-8
umask 077

readonly revision='main'
readonly base="https://raw.githubusercontent.com/ArrrTTT666/VPS-Ubuntu-Security-Updates/$revision"
readonly security_sha='29c1d37414419b6afd5abd5aa2687fc9a5eeec5b7dbdb41bc41812e3f399ff32'
readonly updates_sha='01ca1866c290b63f6f5d58e12771d8dfc2e7679ea96d0783f6e4a174f3237994'

die() {
    printf 'Ошибка: %s\n' "$*" >&2
    exit 1
}

run_installation() {
    local offline=$1 config=$2 file tool
    [[ -d /run/systemd/system && $(</proc/1/comm) == systemd ]] ||
        die 'Нужна запущенная Ubuntu Server с systemd.'
    # shellcheck disable=SC1091
    . /etc/os-release
    case "${ID:-}:${VERSION_ID:-}" in
        ubuntu:22.04|ubuntu:24.04|ubuntu:26.04) ;;
        *) die 'Поддерживаются Ubuntu Server 22.04, 24.04 и 26.04 LTS.' ;;
    esac
    local -a packages=()
    [[ -x /usr/bin/python3 ]] || packages+=(python3)
    command -v ss >/dev/null || packages+=(iproute2)
    command -v sysctl >/dev/null || packages+=(procps)
    command -v modprobe >/dev/null || packages+=(kmod)
    command -v ssh-keygen >/dev/null || packages+=(openssh-client)
    if [[ -z "$offline" ]]; then
        command -v curl >/dev/null || packages+=(curl)
        [[ -s /etc/ssl/certs/ca-certificates.crt ]] || packages+=(ca-certificates)
    fi
    if (( ${#packages[@]} )); then
        [[ -z "$offline" ]] || die "Для автономной установки не хватает пакетов: ${packages[*]}"
        echo "Устанавливаю недостающие пакеты: ${packages[*]}"
        (umask 022
         export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
         local until_time=$((SECONDS + 600))
         while systemctl is-active --quiet apt-daily.service apt-daily-upgrade.service ||
               { command -v lslocks >/dev/null && lslocks -nr -o PATH | grep -Eq '^/var/(lib/dpkg/lock(-frontend)?|lib/apt/lists/lock|cache/apt/archives/lock)$'; }; do
             (( SECONDS < until_time )) || die 'APT занят более 10 минут. Повторите позже.'
             printf 'Ожидание APT · осталось %d с\n' "$((until_time - SECONDS))"
             sleep 5
         done
         apt-get -o Acquire::Retries=2 update
         apt-get -y --no-install-recommends --no-remove install "${packages[@]}")
    fi
    for tool in sha256sum mktemp; do
        command -v "$tool" >/dev/null || die "Не найдена команда $tool."
    done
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
from pathlib import Path
import runpy
import sys

def install():
    main, source = app["APP"], app["UPD_SOURCE"]
    programs = {source: Path("vps-updates.py").read_bytes(), main: Path("vps-security.py").read_bytes()}
    app["secure_dir"](app["BASE"])
    with (app["BASE"] / "lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            sys.exit("Закройте открытое меню vps-security перед обновлением.")
        releases = {
            main: {"281481391523b720146132a97c5d5c33973772c18c81b43bf632d22dbf187e1a",
                   "5a1f0e8cb113c2810e2658ee4adf30a9adf4cfb03ff661f1af82fe5db863fec7",
                   "f0386ea424c7e58f2f17ada7f98738bfaec28bb546989393eb99aa65e0d31df7",
                   "6bca74b63789bc5bf8396e6984e2dc272f81694b9dbf545190bcfcb61bf7b914",
                   "c98a04999e65a675afc1363be7c60918e01f1073c6f565be5c883c7919a6af4b",
                   "65feee21fe55861136775ded484fefce5c89b3bb6fe8bc06d2f118e0b98cea81",
                   "4272189657c90f5cc3a3fc273f697667aea430e48ace10bea061a4bc514f7971",
                   "410c33ee819d8ba0c2d9dbf96f12805e7ca1f5d6770b7fd28bc8a4a789e98851",
                   "9e4637ba1383c49afa95f1221b9eac7be70ef91cde5170233ca9e0b39e2ffc9d",
                   "50731e5f40a8db0ce8525b6e2147bef6d091f828718d9c039645f718e890fa55",
                   "4a677bbb98b7063ea864ca930fb87f502bffd63c5b1f6af77e90984a01612215",
                   "a8557d4af213e9bdd8c4639831d56023c41105910ab3cef3ba0e5c9ee6a0c663",
                   "56123a9ade510e088b1ed9f4bb8ad561bf77a8b8469581b9680a12fdfa7e3f69",
                   "4e7ea13e137192be97f29729ddb21866b5a43acb4b4302226d9cfe556c592e08"},
            source: {"4eacbe279c20429bffdf810074435f3b7850b94725b73f052f786d27344e69e8",
                     "b3de83d2cf113da4f75d1dbe5c360bb5785341e9c70b5b5b6511ddbc9d551a3d",
                     "f418c0a50c9b5fad475f0477fb32446226f17c1fde4dc0ef2648551dd02032e8",
                     "6e97154926aa2c4026642f9658e5028d1eb918e4d5acf2a26b35f4bebc7364b5",
                     "d859e9dab1819ae5b312e9247d994f6184a4163abbf64ea20f64969089a9e66d",
                     "437c671867ffc85ca3373f0644f6e01429047c2a12dc01253a0df494e455a6c0"},
        }
        with app["deploy_programs"](programs, releases):
            pass

app = runpy.run_path("vps-security.py")
try:
    install()
except (OSError, RuntimeError, SyntaxError, app["Problem"]) as error:
    sys.exit(str(error))
PY
    cd /
    rm -rf -- "$stage"
    trap - EXIT
    # The installer uses a restricted PATH. Launch the verified file directly.
    local menu=/usr/local/sbin/vps-security
    [[ -f "$menu" && -x "$menu" ]] || die "Файл $menu отсутствует или не исполняется."
    if [[ -n "$config" ]]; then
        echo 'Установка завершена. Перехожу к проверке конфигурации.'
        return
    fi
    echo 'Установка завершена. Автообновления настраиваются отдельно в пункте 15 → 1.'
    echo 'SSH, файрвол и расписание обновлений не менялись.'
    echo 'Для повторного запуска используйте vps-security (для пользователя с правами sudo — sudo vps-security).'
    if [[ -t 1 ]] && ( : </dev/tty ) 2>/dev/null; then
        exec "$menu" </dev/tty
    fi
}

run_installation "$1" "$2"
VPS_INSTALL
    # The installer heredoc is consumed. Original stdin still contains only JSON.
    if [[ -n "$config" ]]; then
        "${run_as_root[@]}" /usr/local/sbin/vps-security apply "$config" --yes
    fi
}

install_kit "$@"
