#!/usr/bin/python3 -I
"""Interactive security setup for Ubuntu Server. Standard library only."""
import argparse
import base64
import contextlib
import copy
import datetime
import fcntl
import grp
import gzip
import hashlib
import http.client
import ipaddress
import json
import locale
import os
from pathlib import Path
import platform
import pwd
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import termios
import textwrap
import time
import urllib.request
import zlib

VERSION = "1.4.0"
RELEASE_URL = "https://raw.githubusercontent.com/ArrrTTT666/VPS-Ubuntu-Security-Updates/main/"
RELEASE_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIErMENfjyNFuIAzaPDCSAl22rdn/6LfoGGOhffmxTgmQ"
RELEASE_NAMESPACE = "vps-ubuntu-security-updates"
UPD_RUNTIME = Path("/run/vps-updates")
APP = Path("/usr/local/sbin/vps-security")
UPDATES = Path("/usr/local/sbin/vps-updates")
UPD_SOURCE = Path("/usr/local/lib/vps-security/vps-updates.py")
UPD_PENDING = Path("/var/lib/vps-updates/transaction.json")
UPD_BACKUPS = Path("/var/lib/vps-updates/backups.json")
UPD_SCHEDULE = Path("/etc/vps-updates/schedule.json")
UPD_LOG = Path("/var/log/vps-updates/events.log")
APT_LOGS = Path("/var/log/apt")
LAST_CHECK = Path("/var/lib/vps-updates/last-success")
REBOOT_REQUIRED = Path("/run/reboot-required")
BASE = Path("/var/lib/vps-security")
STATE = BASE / "settings.json"
ARCHIVE = BASE / "backups.json"
PENDING = BASE / "transaction.json"
LOG = BASE / "events.log"
SSHD = Path("/etc/ssh/sshd_config.d/00-vps-security.conf")
SSH_RUNTIME = Path("/run/sshd")
SOCKET = Path("/etc/systemd/system/ssh.socket.d/zz-vps-security.conf")
JAIL = Path("/etc/fail2ban/jail.d/zz-vps-security.local")
UFW_SYSCTL = Path("/etc/ufw/sysctl.conf")
SYSCTL = Path("/etc/sysctl.d/99-zz-vps-security.conf")
BBR_CONF = Path("/etc/sysctl.d/99-zz-vps-security-bbr.conf")
BBR_MODULES = Path("/etc/modules-load.d/vps-security-bbr.conf")
CC = "net.ipv4.tcp_congestion_control"
AVAILABLE = "net.ipv4.tcp_available_congestion_control"
QDISC = "net.core.default_qdisc"
PING_FILES = [Path("/etc/ufw/before.rules"), Path("/etc/ufw/before6.rules")]
FIRE_FILES = [UFW_SYSCTL, Path("/etc/default/ufw"), Path("/etc/ufw/ufw.conf"),
              Path("/etc/ufw/user.rules"), Path("/etc/ufw/user6.rules"), *PING_FILES]
SCOPES = {"ssh": [SSHD, SOCKET], "ufw": FIRE_FILES, "ban": [JAIL], "net": [SYSCTL, UFW_SYSCTL],
          "bbr": [BBR_CONF, BBR_MODULES]}
SSH_KEYS = ("permitrootlogin", "passwordauthentication", "kbdinteractiveauthentication",
            "pubkeyauthentication", "authenticationmethods", "allowusers", "denyusers",
            "x11forwarding")
NET = {"net.ipv4.tcp_syncookies": "1"}
for family in ("ipv4", "ipv6"):
    for setting in ("accept_redirects", "accept_source_route"):
        for dev in ("all", "default"):
            NET[f"net.{family}.conf.{dev}.{setting}"] = "-1" if (family, setting) == ("ipv6", "accept_source_route") else "0"


class Problem(Exception):
    pass


def check(ok, message):
    if not ok:
        raise Problem(message)


def cmd(*args, optional=False, data=None, timeout=90, interactive=False):
    # No shell. Never put passwords or key data into arguments or logs.
    p = subprocess.run(list(map(str, args)), text=True, errors="replace", timeout=timeout,
                       input=data, stdout=None if interactive else subprocess.PIPE,
                       stderr=None if interactive else subprocess.PIPE)
    if p.returncode and not optional:
        detail = (p.stderr or p.stdout or "").strip()[-600:]
        raise Problem(f"{args[0]} завершился с кодом {p.returncode}" + (f". {detail}" if detail else ""))
    return p


def out(*args, **kw):
    return cmd(*args, **kw).stdout.strip()


def active(unit):
    return cmd("systemctl", "is-active", "--quiet", unit, optional=True).returncode == 0


def prop(unit, key):
    return out("systemctl", "show", unit, "-p", key, "--value", optional=True)


def secure_dir(path):
    path.mkdir(mode=0o700, exist_ok=True)
    s = path.lstat()
    check(stat.S_ISDIR(s.st_mode) and not s.st_uid and not s.st_mode & 0o077,
          f"{path} должен принадлежать root и иметь права 0700")


def stamp():
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def log(message):
    try:
        logline = (stamp() + " " + message[:500] + "\n").encode()
        if LOG.exists() and LOG.stat().st_size + len(logline) > 262144:
            LOG.replace(BASE / "events.log.1")
        with LOG.open("ab") as f:
            f.write(logline)
    except OSError:
        with contextlib.suppress(OSError):
            print("Не удалось записать журнал")


def atomic(path, content, mode=0o600, owner=None):
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    check(not path.is_symlink() and not path.parent.is_symlink(), f"Обнаружена символьная ссылка: {path}")
    fd, name = tempfile.mkstemp(prefix=".vps-security-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(content)
            file.flush()
            if owner:
                os.fchown(fd, *owner)
            os.fchmod(fd, mode)
            os.fsync(fd)
        os.replace(name, path)
        fd = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        Path(name).unlink(missing_ok=True)


def write(path, text, mode=0o644):
    if not path.exists() or path.read_bytes() != text.encode():
        atomic(path, text.encode(), mode)


def load(path):
    return json.loads(path.read_text()) if path.exists() else {}


def save(path, data):
    atomic(path, (json.dumps(data, sort_keys=True, ensure_ascii=False) + "\n").encode())


def color(text, code):
    if sys.stdout.isatty() and os.getenv("TERM") != "dumb" and "NO_COLOR" not in os.environ:
        return f"\033[{code}m{text}\033[0m"
    return text


def width():
    return max(20, min(88, shutil.get_terminal_size().columns - 1))


def heading(title):
    print("\n" + color(title, "1;36"))
    print(color("─" * min(width(), 60), "36"))


def gold_heading(title):
    gold = "38;5;221"  # #FFD75F
    size = min(width(), 60)
    line = color("═" * size, gold)
    print("\n" + line)
    print(color(textwrap.fill(title, size, break_on_hyphens=False), "1;" + gold))
    print(line)


def setup_terminal():
    if not sys.stdin.isatty():
        return
    # Keep the foreground menu and its children from being suspended with the lock held.
    signal.signal(signal.SIGTSTP, signal.SIG_IGN)
    locale.setlocale(locale.LC_CTYPE, "C.UTF-8")
    sys.stdin.reconfigure(encoding="utf-8", errors="strict")
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    try:
        import readline
        readline.set_auto_history(False)
        readline.parse_and_bind("set enable-bracketed-paste on")
        readline.parse_and_bind("tab: abort")
    except ImportError:
        # Minimal Python installations can lack the readline extension.
        attr = termios.tcgetattr(sys.stdin)
        attr[0] |= getattr(termios, "IUTF8", 0x4000)  # Linux IUTF8
        termios.tcsetattr(sys.stdin, termios.TCSANOW, attr)


def read_answer(label):
    # Keep ANSI escapes and multi-line labels outside readline's editable line.
    while True:
        try:
            print(color(label, "1"))
            value = input("  > ")
            value.encode("utf-8")
            if any(not c.isprintable() for c in value):
                raise UnicodeError
            return value.strip()
        except UnicodeError:
            print(color("Не удалось прочитать строку. Повторите ввод в UTF-8.", "31"))


class Back(Exception):
    """Return to the previous question without applying a partial answer."""


class Cancel(Exception):
    pass


def ask(prompt, default=""):
    ans = read_answer(prompt + (f" [{default}]" if default else ""))
    if ans == "!":
        raise Cancel
    if ans == "<":
        raise Back
    return ans or default


def validated(prompt, parse, default=""):
    while True:
        value = ask(prompt, default)
        try:
            return parse(value)
        except (Problem, ValueError) as error:
            print(color(f"Исправьте ввод. {error}", "31"))


def yes(prompt, default=False):
    while True:
        val = ask(prompt + (" [Y/n]" if default else " [y/N]")).lower()
        if not val:
            return default
        if val in ("y", "yes", "n", "no"):
            return val.startswith("y")
        print(color("Введите y (да) или n (нет).", "33"))


MENU_ERRORS = (Problem, ValueError, OSError, subprocess.SubprocessError)


def pause_result(menu=None):
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return
    target = f"в меню «{menu}»" if menu else "в главное меню"
    print("\n" + color("─" * min(width(), 60), "36"))
    print(color(f"Нажмите Enter, чтобы вернуться {target}...", "1;36"))
    input()


def menu_action(menu, action, *args):
    # A declined confirmation returns False. Never wait inside a transaction.
    try:
        if action(*args) is False:
            return
    except Back:
        return
    except MENU_ERRORS as exc:
        if PENDING.exists():
            raise
        print(color(f"Ошибка. {exc}", "31"))
    pause_result(menu)


def read_choice(count, default):
    while True:
        v = ask("Выберите пункт", default)
        if v in map(str, range(count + 1)):
            return int(v)
        print(color(f"Введите номер от 0 до {count}.", "33"))


def choose(title, items, default="0"):
    heading(title)
    for i, item in enumerate(items, 1):
        print(f" {i:2}. {item}")
    print("  0. Назад")
    return read_choice(len(items), default)


def main_menu(items):
    sections = {1: "Начало работы", 2: "Пользователи и SSH", 6: "Защита и сеть",
                11: "Проверка и восстановление", 15: "Обновления"}
    inner = min(width(), 60) - 4
    rule = "─" * (inner + 2)
    edge = color("│", "36")

    def row(label, number=None):
        prefix = "" if number is None else f"{number:2}. "
        for line in textwrap.wrap(label, inner, initial_indent=prefix,
                                  subsequent_indent=" " * len(prefix), break_on_hyphens=False):
            cell = line.ljust(inner)
            print(edge, color(cell, "1;36") if number is None else cell, edge)

    print("\n" + color("┌" + rule + "┐", "36"))
    print(edge, color("ГЛАВНОЕ МЕНЮ".center(inner), "1;36"), edge)
    for i, item in enumerate(items, 1):
        if i in sections:
            print(color("├" + rule + "┤", "36"))
            row(sections[i])
        row(item, i)
    print(color("├" + rule + "┤", "36"))
    row("Выход", 0)
    print(color("└" + rule + "┘", "36"))
    return read_choice(len(items), "0")


UNCHANGED = "без изменений"


def table(rows, *, changes=False):
    size = width()
    columns = [max(len(v) for v in column) for column in zip(*rows)]
    for index, row in enumerate(rows):
        if sum(columns) + 4 <= size:
            line = "  ".join(v.ljust(n) for v, n in zip(row, columns)).rstrip()
            if not index:
                print(color(line, "1;36"))
            elif changes and row[-1] != UNCHANGED:
                print(color(line, "1;33"))
            else:
                print(line)
        elif index:
            print(color(row[0], "1;36"))
            for column, (label, value) in enumerate(zip(rows[0][1:], row[1:]), 1):
                line = f"  {label}: {value}"
                print(color(line, "1;33") if changes and column == 2 and value != UNCHANGED else line)


def number(value, lower=1, upper=65535):
    check(re.fullmatch(r"[0-9]{1,9}", value) and lower <= int(value) <= upper,
          f"Нужно целое число от {lower} до {upper}")
    return int(value)


def username(value):
    check(re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", value), "Неверное имя пользователя")
    return value


def account(name):
    username(name)
    try:
        p = pwd.getpwnam(name)
    except KeyError:
        raise Problem(f"Нет пользователя {name}") from None
    check((name == "root" and p.pw_uid == 0) or 1000 <= p.pw_uid < 65534,
          "Изменение системных учётных записей запрещено")
    check(any(l.startswith(name + ":") for l in Path("/etc/passwd").read_text().splitlines()),
          "Поддерживаются только локальные пользователи")
    return p


def admin(name):
    return name == "root" or grp.getgrnam("sudo").gr_gid in os.getgrouplist(name, account(name).pw_gid)


def users():
    local = {line.partition(":")[0] for line in Path("/etc/passwd").read_text().splitlines()}
    return [p.pw_name for p in pwd.getpwall() if p.pw_name in local
            and (p.pw_name == "root" or 1000 <= p.pw_uid < 65534)
            and re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", p.pw_name)]


def show_users():
    table([("Пользователь", "UID", "Права")] + [
        (n, str(account(n).pw_uid), "root" if n == "root" else "sudo" if admin(n) else "обычные")
        for n in users()])


@contextlib.contextmanager
def as_user(p):
    # Never follow user-controlled paths with root privileges.
    if not p.pw_uid:
        yield
        return
    groups = os.getgroups()
    gid = os.getegid()
    try:
        os.setgroups([])
        os.setegid(p.pw_gid)
        os.seteuid(p.pw_uid)
        yield
    finally:
        os.seteuid(0)
        os.setegid(gid)
        os.setgroups(groups)


def keydir(p):
    home = Path(p.pw_dir)
    check(home.is_absolute() and home.resolve() == home and home != Path("/"), "Необычный путь домашнего каталога")
    for path in (home, home / ".ssh"):
        if path.exists() or path.is_symlink():
            s = path.lstat()
            check(stat.S_ISDIR(s.st_mode) and s.st_uid == p.pw_uid and not s.st_mode & 0o022,
                  f"Проверьте владельца и права {path}")
    return home / ".ssh"


def check_key(value):
    fields = value.split()
    check(len(value) < 16384 and len(fields) >= 2 and "\n" not in value and "\r" not in value
          and re.fullmatch(r"ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh.com", fields[0]),
          "Нужна одна строка открытого ключа без опций, например ssh-ed25519 AAAA…")
    result = out("ssh-keygen", "-lf", "-", data=" ".join(fields[:2]) + "\n", optional=True)
    check(len(result.splitlines()) == 1 and
          (fields[0] != "ssh-rsa" or int(result.split()[0]) >= 2048), "Неподходящий ключ")
    return result.split()[1]


def key_path(name):
    return keydir(account(name)) / "authorized_keys"


def lines_for(name):
    p = account(name)
    with as_user(p):
        path = key_path(name)
        record = read_record(path)
        if not record:
            return []
        check(record[2] == p.pw_uid and not record[1] & 0o022, f"Неверные права {path}")
        return base64.b64decode(record[0]).decode().splitlines()


def key_list(lines):
    found = {}
    for idx, line in enumerate(lines):
        if line.strip() and not line.lstrip().startswith("#"):
            try:
                fp = check_key(line)
            except (Problem, ValueError):
                continue
            found[idx] = fp
    return found


def add_key(lines, value):
    fp = check_key(value)
    if fp in key_list(lines).values():
        return lines
    for line in lines:
        check(value.split()[1] not in line.split(), "Этот ключ уже есть с ограничениями. Они сохранены.")
    return [*lines, value]


def read_record(path):
    try:
        s = path.lstat()
    except FileNotFoundError:
        return None
    check(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_size <= 2**20, f"Нестандартный файл {path}")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        check(os.path.samestat(s, os.fstat(f.fileno())), "Файл изменился во время проверки")
        data = f.read(2**20 + 1)
        check(len(data) <= 2**20, "Слишком большой файл настроек")
        return [base64.b64encode(data).decode(), stat.S_IMODE(s.st_mode), s.st_uid, s.st_gid]


def store_keys(name, lines):
    p = account(name)
    with as_user(p):
        path = key_path(name)
        path.parent.mkdir(mode=0o700, exist_ok=True)
        atomic(path, "".join(l + "\n" for l in lines).encode())


def connection_port():
    value = os.getenv("SSH_CONNECTION", "")
    if not value:
        # sudo may clear SSH_CONNECTION. Only consult the invoking login process.
        pid = os.getppid()
        for _ in range(12):
            if pid <= 1:
                break
            proc = Path("/proc") / str(pid)
            try:
                for v in (proc/"environ").read_bytes().split(b"\0"):
                    if v.startswith(b"SSH_CONNECTION="):
                        value = v.split(b"=", 1)[1].decode()
                        break
                pid = int(re.search(r"PPid:\s*(\d+)", (proc/"status").read_text())[1])
            except (OSError, ValueError, UnicodeError):
                break
            if value:
                break
    fields = value.split()
    if len(fields) == 4 and fields[3].isdigit():
        return int(fields[3])
    return None


def listeners():
    result = {}
    for line in out("ss", "-H", "-ltnp").splitlines():
        bits = line.split()
        if len(bits) >= 5:
            host, _, port = bits[3].rpartition(":")
            if port.isdigit():
                result.setdefault(int(port), []).append((host, " ".join(bits[5:])))
    return result


def socket_mode():
    return active("ssh.socket")


def ssh_ports():
    seen = listeners()
    ports = {p for p, entries in seen.items() if any('"sshd"' in proc for _, proc in entries)}
    # Forwarded ports of SSH clients must never become public login endpoints.
    main_pid = prop("ssh.service", "MainPID")
    if main_pid and main_pid != "0":
        ports = {p for p in ports if any(f"pid={main_pid}," in proc for _, proc in seen[p])}
    if socket_mode():
        ports |= {int(x) for x in re.findall(r":(\d+)\s+\(Stream\)", prop("ssh.socket", "Listen")) if int(x) in seen}
    check(ports, "Не найдены слушающие порты OpenSSH. Проверьте ssh.service и ssh.socket.")
    return sorted(ports)


def sshd_test(mode, *args):
    # Stopping ssh.service can remove its runtime directory while ssh.socket stays active.
    try:
        info = SSH_RUNTIME.lstat()
    except FileNotFoundError:
        cmd("install", "-d", "-m", "0755", SSH_RUNTIME)
        info = SSH_RUNTIME.lstat()
    check(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
          f"Проверьте владельца и права каталога {SSH_RUNTIME}.")
    return out("/usr/sbin/sshd", mode, *args)


def check_port(ports, session):
    # A session may outlive its listener after a restore.
    return session if session in ports else ports[0]


def effective(name=None, port=None):
    # OpenSSH 9.6 needs lport even for a non-user query if Match LocalPort is present.
    if port is None:
        port = check_port(ssh_ports(), connection_port())
    context = f"lport={port}"
    if name:
        fields = os.getenv("SSH_CONNECTION", "").split()
        try:
            ip, local = str(ipaddress.ip_address(fields[0])), str(ipaddress.ip_address(fields[2]))
        except (ValueError, IndexError):
            ip = local = "127.0.0.1"
        context = f"user={name},host={ip},addr={ip},laddr={local},{context}"
    result = {}
    for line in sshd_test("-T", "-C", context).splitlines():
        key, _, val = line.partition(" ")
        result[key] = (result.get(key, "") + " " + val).strip()
    check(result.get("permitrootlogin") and result.get("passwordauthentication"),
          "OpenSSH не вернул полные сведения о доступе.")
    return result


def ssh_text(s):
    lines = []
    if s.get("ssh_ports"):
        lines += ["Port " + str(p) for p in s["ssh_ports"]]
    if s.get("allow"):
        lines += ["PermitRootLogin " + ("prohibit-password" if "root" in s["allow"] else "no"),
                  "AllowUsers " + " ".join(s["allow"]), "AuthenticationMethods publickey",
                  "PubkeyAuthentication yes", "PasswordAuthentication no", "KbdInteractiveAuthentication no"]
    if s.get("blocked"):
        lines.append("DenyUsers " + " ".join(s["blocked"]))
    # Carry forward the old release's unmanaged lines until explicit retirement.
    if s.get("hard") and SSHD.exists():
        owned = {"port", "x11forwarding", *SSH_KEYS}
        lines.extend(line for line in SSHD.read_text().splitlines()
                     if line.strip() and line.split()[0].lower() not in owned)
    x11 = s.get("x11", False if s.get("hard") else None)
    if x11 is not None:
        lines.append("X11Forwarding " + ("yes" if x11 else "no"))
    return "\n".join(lines) + "\n"


def socket_text(ports):
    lines = ["[Socket]", "ListenStream=", "BindIPv6Only=ipv6-only"]
    for p in ports:
        lines.append(f"ListenStream=0.0.0.0:{p}")
        if Path("/proc/net/if_inet6").exists():
            lines.append(f"ListenStream=[::]:{p}")
    return "\n".join(lines) + "\n"


def validate_access(s, ports):
    allowed = s.get("allow", [])
    blocked = s.get("blocked", [])
    check(not set(allowed) & set(blocked), "Пользователь одновременно разрешён и заблокирован")
    if allowed:
        check(any(admin(n) for n in allowed), "Нужен хотя бы один администратор с ключом")
    for n in allowed:
        p = account(n)
        check(Path(p.pw_shell).name not in ("false", "nologin") and os.access(p.pw_shell, os.X_OK),
              f"У пользователя {n} нет рабочей оболочки")
        check(key_list(lines_for(n)), f"Нет проверенного обычного ключа для {n}")
        for port in ports:
            eff = effective(n, port)
            for k, expected in (("authenticationmethods", "publickey"), ("pubkeyauthentication", "yes"),
                                ("passwordauthentication", "no"), ("kbdinteractiveauthentication", "no")):
                check(eff.get(k) == expected, f"Конфликт SSH для {n}: {k}")
            check(set(eff.get("allowusers", "").split()) == set(allowed), "Конфликт AllowUsers")
            check(not eff.get("allowgroups") and not eff.get("denygroups") and
                  set(eff.get("denyusers", "").split()) == set(blocked), "Проверьте внешние правила допуска SSH")
            check(".ssh/authorized_keys" in eff.get("authorizedkeysfile", "").split(),
                  "Нестандартное расположение authorized_keys")
    for port in ports:
        e = effective("root", port)
        if allowed:
            root_values = ("without-password", "prohibit-password") if "root" in allowed else ("no",)
            check(e.get("permitrootlogin") in root_values, "Конфликт PermitRootLogin")
        if s.get("x11") is not None:
            expected = "yes" if s["x11"] else "no"
            check(e.get("x11forwarding") == expected, "Конфликт настроек X11 в OpenSSH.")
        check(set(blocked) <= set(e.get("denyusers", "").split()), "Не применилось правило DenyUsers")


def reload_ssh(port_change):
    sshd_test("-t")
    if port_change:
        cmd("systemctl", "daemon-reload")
    if socket_mode():
        if port_change:
            if active("ssh.service"):
                check(prop("ssh.service", "KillMode") == "process", "Нестандартный KillMode SSH")
                cmd("systemctl", "stop", "ssh.service")
            cmd("systemctl", "restart", "ssh.socket")
        elif active("ssh.service"):
            cmd("systemctl", "reload", "ssh.service")
    else:
        cmd("systemctl", "reload", "ssh.service")


def wait_ports(ports):
    for _ in range(24):
        try:
            if ssh_ports() == sorted(ports):
                return
        except Problem:
            pass
        time.sleep(0.25)
    raise Problem("Слушающие порты SSH не совпадают с планом")


def port_rules(value):
    if not value.strip() or value == "-":
        return []
    result = set()
    for entry in value.split(","):
        m = re.fullmatch(r"([0-9]+)(?:[-:]([0-9]+))?(?:/(tcp|udp))?", entry.strip().lower())
        check(m, f"Неверная запись порта: {entry}")
        a, b = number(m[1]), number(m[2] or m[1])
        check(a <= b, "Неверные границы диапазона")
        result.add((a, b, m[3] or "tcp"))
    check(len(result) <= 100, "Слишком много правил")
    return [f"{a}" + (f":{b}" if a != b else "") + "/" + proto for a, b, proto in sorted(result)]


def overlaps(rule, port):
    value, proto = rule.split("/")
    bounds = value.split(":")
    return proto == "tcp" and int(bounds[0]) <= port <= int(bounds[-1])


def ufw_on():
    return bool(shutil.which("ufw") and out("ufw", "status").startswith("Status: active"))


def ufw_rules():
    rows = out("ufw", "show", "added").splitlines()
    return [shlex.split(line) for line in rows if line.startswith("ufw ")]


def managed(rows):
    return {r[2] for r in rows if len(r) == 5 and r[:2] == ["ufw", "allow"]
            and r[3:] == ["comment", "vps-security"]}


def check_foreign_rules(rule, rows):
    """Do not turn scoped allowances or explicit denials into global allows."""
    for row in rows:
        if "port" in row and ("from" in row or "on" in row):
            for idx, part in enumerate(row[:-1]):
                if part != "port":
                    continue
                ports = row[idx+1].split(",")
                if rule.split("/")[0] in ports:
                    check(False, f"Для {rule} есть специальное правило UFW. Проверьте его вручную.")


def allow_rule(rule):
    rows = ufw_rules()
    if rule in managed(rows):
        return
    check_foreign_rules(rule, rows)
    for row in rows:
        if len(row) < 3 or row[2] not in (rule, rule.split("/")[0]):
            continue
        check(row[1] == "allow", f"Конфликт с существующим правилом UFW для {rule}")
        print(f"{rule} уже разрешён чужим правилом, сохраняю его")
        return
    cmd("ufw", "allow", rule, "comment", "vps-security")
    check(rule in managed(ufw_rules()), f"Не применилось правило UFW для {rule}")


def ping_rule(path, ipv6):
    if not path.exists():
        return "файл отсутствует", None
    text = path.read_text()
    chain = "ufw6-before-input" if ipv6 else "ufw-before-input"
    proto = r"(?:icmpv6|ipv6-icmp)" if ipv6 else "icmp"
    option = "icmpv6" if ipv6 else "icmp"
    number = "128" if ipv6 else "8"
    start = rf"^[ \t]*-A[ \t]+{chain}[ \t]+"
    kind = rf"--{option}-type[ \t]+(?:echo-request|{number}(?:/0)?)(?=[ \t])"
    # Refuse to edit duplicate, conditional or otherwise nonstandard rules.
    matches = re.findall(start + rf"[^#\n]*?{kind}", text, re.M)
    if not matches:
        return "правило не найдено", None
    if len(matches) > 1:
        return "несколько правил", None
    match = re.search(start + rf"-p[ \t]+{proto}[ \t]+{kind}[ \t]+-j[ \t]+"
                      r"(ACCEPT|DROP)[ \t]*(?:#.*)?$", text, re.M)
    if not match:
        return "особое правило", None
    return ("разрешён" if match[1] == "ACCEPT" else "заблокирован"), match


def ping_status():
    v4, v6 = [ping_rule(path, i == 1)[0] for i, path in enumerate(PING_FILES)]
    if v4 == v6 and v4 in ("разрешён", "заблокирован"):
        return v4
    return f"IPv4: {v4}, IPv6: {v6}"


def edit_ping(allow):
    updates = {}
    for i, path in enumerate(PING_FILES):
        status, match = ping_rule(path, i == 1)
        check(match, f"Ping в {path}: {status}. Проверьте входящие правила ICMP.")
        action = "ACCEPT" if allow else "DROP"
        updates[path] = match.string[:match.start(1)] + action + match.string[match.end(1):]
    for path, text in updates.items():
        write(path, text, stat.S_IMODE(path.stat().st_mode))


def external_ports(old, ports):
    """Offer to remove only exact, unannotated legacy SSH allows."""
    rows = ufw_rules()
    obsolete = set(old) - set(ports)
    candidates = {f"{p}/tcp" for p in obsolete}
    if 22 in obsolete:
        candidates.add("OpenSSH")
    selected = set()
    for spec in sorted(candidates):
        if ["ufw", "allow", spec] in rows:
            if yes(f"Есть прежнее правило ufw allow {spec}. Удалить после смены порта?"):
                selected.add(spec)
    return selected


def setup_fw(s, ports, old, mode, ping):
    activate = mode == "enable"
    if activate:
        check(re.search(r'^IPV6=["\x27]?yes', Path("/etc/default/ufw").read_text(), re.M),
              "UFW не обрабатывает IPv6. Проверьте IPV6 в /etc/default/ufw.")
    if activate or set(old) != set(ports):
        for p in sorted(set(old) | set(ports)):
            if not activate and p in old:
                continue
            allow_rule(f"{p}/tcp")
    if mode in ("enable", "rules"):
        for rule in s.get("rules", []):
            allow_rule(rule)
    ping_changed = ping is not None and ping_status() != ("разрешён" if ping else "заблокирован")
    if ping_changed:
        edit_ping(ping)
    if activate:
        status = out("ufw", "status", "verbose")
        if "deny (incoming)" not in status:
            cmd("ufw", "default", "deny", "incoming")
        if "allow (outgoing)" not in status:
            cmd("ufw", "default", "allow", "outgoing")
        if "Status: active" not in status:
            cmd("ufw", "--force", "enable")
        check(ufw_on(), "Не удалось включить UFW")
    if ping_changed and ufw_on():
        cmd("ufw", "reload")


def finish_fw(s, old, ports, previous, mode, remove_old):
    for spec in remove_old:
        check(["ufw", "allow", spec] in ufw_rules(), "Прежнее правило UFW изменилось")
        cmd("ufw", "--force", "delete", "allow", spec)
    wanted = set(s.get("rules", [])) | {f"{p}/tcp" for p in ports}
    redundant = {f"{p}/tcp" for p in set(old) - set(ports)}
    if mode in ("enable", "rules"):
        redundant |= set(previous.get("rules", [])) - wanted
    for rule in sorted(redundant - wanted):
        rows = ufw_rules()
        if rule in managed(rows):
            cmd("ufw", "--force", "delete", "allow", rule)
            check(rule not in managed(ufw_rules()), f"Не удалось убрать {rule}")
        elif any(r[:3] == ["ufw", "allow", rule] for r in rows):
            print(f"Внимание: ранее созданное вне утилиты правило {rule} осталось в UFW.")
    if ufw_on():
        print(out("ufw", "status", "verbose"))


def ban_config(ports, settings):
    return ("[sshd]\n" + ("enabled = true\n" if settings["enabled"] else "enabled = false\n")
            + "backend = systemd\nport = " + ",".join(map(str, ports))
            + f"\nmaxretry = {settings['tries']}\nfindtime = {settings['window']}m\nbantime = {settings['minutes']}m\n")


def apply_ban(s, ports):
    settings = s["ban"]
    write(JAIL, ban_config(ports, settings))
    cmd("fail2ban-client", "-t")
    if settings["enabled"]:
        cmd("systemctl", "enable", "--now", "fail2ban.service")
    if active("fail2ban.service"):
        for _ in range(25):
            if not cmd("fail2ban-client", "ping", optional=True).returncode:
                break
            time.sleep(.25)
        if settings["enabled"] and not cmd("fail2ban-client", "status", "sshd", optional=True).returncode:
            cmd("fail2ban-client", "reload", "--restart", "sshd")
        else:
            cmd("fail2ban-client", "reload")
        ok = not cmd("fail2ban-client", "status", "sshd", optional=True).returncode
        check(ok == settings["enabled"], "Состояние защиты SSH не совпало с планом")
    else:
        check(not settings["enabled"], "Служба Fail2ban не запустилась")


def kernel_value(name):
    try:
        return (Path("/proc/sys") / name.replace(".", "/")).read_text().strip()
    except OSError:
        return ""


def tcp_defaults():
    return {k: v for k in (CC, QDISC) if (v := kernel_value(k))}


def in_container():
    return bool(shutil.which("systemd-detect-virt") and
                not cmd("systemd-detect-virt", "--container", "--quiet", optional=True).returncode)


def can_load(module):
    return bool(shutil.which("modprobe") and not in_container() and not cmd(
        "modprobe", "--dry-run", "--use-blacklist", module, optional=True).returncode)


def bbr_status():
    current = kernel_value(CC)
    if current == "bbr":
        return "включён"
    if not current:
        return "не удалось прочитать параметры TCP"
    if "bbr" in kernel_value(AVAILABLE).split():
        return "выключен, доступен"
    if can_load("tcp_bbr"):
        return "выключен, найден модуль"
    return "недоступен в текущей системе"


def tcp_summary():
    values = tcp_defaults()
    field("Алгоритм TCP", values.get(CC, "—"))
    field("BBR", bbr_status())
    field("Очередь по умолчанию", values.get(QDISC, "—"))


def fq_prompt():
    current = kernel_value(QDISC)
    if current == "fq":
        print("Очередь по умолчанию уже fq.")
    elif current in ("fq_codel", "pfifo_fast") and not in_container():
        print(f"Сейчас по умолчанию {current}. Можно выбрать fq для вновь создаваемых очередей.")
        print("Действующие очереди интерфейсов останутся без изменений.")
        if yes("Установить fq по умолчанию?"):
            return "enable-fq"
    else:
        print("Текущая очередь сохраняется.")
    return "enable"


def managed_modules(targets):
    # A built-in kernel feature needs no modules-load.d entry.
    try:
        loaded = {line.split()[0] for line in Path("/proc/modules").read_text().splitlines() if line}
    except OSError:
        loaded = set()
    modules = []
    if targets.get(CC) == "bbr" and "tcp_bbr" in loaded:
        modules.append("tcp_bbr")
    if targets.get(QDISC) == "fq" and "sch_fq" in loaded:
        modules.append("sch_fq")
    return modules


def set_tcp(values):
    for k, v in values.items():
        check(k in (CC, QDISC) and re.fullmatch(r"[a-zA-Z0-9_-]+", v), "Некорректный параметр TCP")
        check(kernel_value(k), f"Параметр {k} недоступен")
        if kernel_value(k) != v:
            cmd("sysctl", "-q", "-w", f"{k}={v}")
        check(kernel_value(k) == v, f"Ядро не применило {k}={v}")


def bbr_apply(s, action):
    check(action in ("enable", "enable-fq", "disable", "restore"), "Неизвестный режим BBR")
    live = tcp_defaults()
    check(CC in live, "Этот VPS не предоставляет управление алгоритмом TCP")
    managed = s.get("tcp", {})
    original = dict(managed.get("original", {}))
    if not managed:
        check(not any(p.exists() or p.is_symlink() for p in (BBR_CONF, BBR_MODULES)),
              "Обнаружена конфигурация BBR без истории. Проверьте её перед изменением.")
    if action == "restore":
        check(original, "Нет сохранённых настроек TCP")
        set_tcp(original)
        BBR_CONF.unlink(missing_ok=True)
        BBR_MODULES.unlink(missing_ok=True)
        s.pop("tcp", None)
        return
    original.setdefault(CC, live[CC])
    if action == "disable":
        if live[CC] != "bbr" and managed.get("targets", {}).get(CC) != "bbr":
            print("BBR уже выключен.")
            return
        algo = original[CC] if original[CC] != "bbr" else "cubic"
        check(algo in kernel_value(AVAILABLE).split(), f"Алгоритм {algo} недоступен. Настройки оставлены.")
        targets = {CC: algo}
        if QDISC in original and live.get(QDISC) == managed.get("targets", {}).get(QDISC):
            targets[QDISC] = original[QDISC]
        elif QDISC in original:
            print("Очередь уже изменена вне утилиты. Сохраняю текущую настройку.")
    else:
        if "bbr" not in kernel_value(AVAILABLE).split():
            check(can_load("tcp_bbr"), "В этом ядре нет доступного модуля tcp_bbr")
            cmd("modprobe", "--use-blacklist", "tcp_bbr")
        check("bbr" in kernel_value(AVAILABLE).split(), "Ядро не предоставило BBR")
        targets = {CC: "bbr"}
        if action == "enable-fq" and live.get(QDISC) in ("fq", "fq_codel", "pfifo_fast") and not in_container():
            try:
                if live[QDISC] != "fq" and can_load("sch_fq"):
                    cmd("modprobe", "--use-blacklist", "sch_fq")
                set_tcp({QDISC: "fq"})
                original.setdefault(QDISC, live[QDISC])
                targets[QDISC] = "fq"
            except (OSError, Problem, subprocess.SubprocessError) as error:
                if kernel_value(QDISC) != live[QDISC]:
                    set_tcp({QDISC: live[QDISC]})
                print("Не удалось выбрать fq. Сохраняю прежнюю очередь.", error)
        elif QDISC in original and live.get(QDISC) == managed.get("targets", {}).get(QDISC):
            targets[QDISC] = live[QDISC]
    set_tcp(targets)
    modules = managed_modules(targets)
    if modules:
        write(BBR_MODULES, "".join(m + "\n" for m in modules))
    else:
        BBR_MODULES.unlink(missing_ok=True)
    write(BBR_CONF, "".join(f"{k} = {v}\n" for k, v in targets.items()))
    s["tcp"] = {"original": original, "targets": targets}


def bbr_menu():
    while True:
        s = load(STATE)
        tcp_summary()
        print("Алгоритмы ядра:", kernel_value(AVAILABLE) or "нет данных")
        print("Изменения затрагивают новые TCP-соединения. Ядро не заменяется.")
        choice = choose("BBR и очередь TCP", ["Включить BBR и выбрать очередь", "Отключить BBR",
                                             "Вернуть исходные параметры TCP", "Показать очереди интерфейсов"])
        if not choice:
            return
        menu_action("BBR и очередь TCP", bbr_action, choice, s)


def bbr_action(choice, s):
    if choice == 4:
        show_queues()
        return
    if choice == 1:
        action = fq_prompt()
    elif choice == 2:
        action = "disable"
        orig = s.get("tcp", {}).get("original", {}).get(CC, "cubic")
        print("Алгоритм после отключения:", orig if orig != "bbr" else "cubic")
    else:
        action = "restore"
        print("Будут удалены только настройки TCP, созданные утилитой.")
    if yes("Применить изменения TCP?"):
        apply_plan(s, bbr=action)
        tcp_summary()
    else:
        return False


def show_queues():
    if shutil.which("tc"):
        print(out("tc", "qdisc", "show", optional=True) or "Нет сведений об очередях")
    else:
        print("Для просмотра очередей нужна команда tc из iproute2")


def net_values():
    result = {}
    for key, value in NET.items():
        path = Path("/proc/sys") / key.replace(".", "/")
        if path.exists():
            result[key] = value
        if ".conf.default." in key:
            for entry in path.parent.parent.glob("*/" + path.name):
                dev = entry.parent.name
                if dev not in ("lo", "all", "default") and re.fullmatch(r"[a-zA-Z0-9_-]+", dev):
                    result[key.replace(".default.", f".{dev}.")] = value
    return result


def net_current():
    return {key: kernel_value(key) for key in net_values()}


def net_write(values):
    for k, v in values.items():
        if (Path("/proc/sys") / k.replace(".", "/")).exists():
            if kernel_value(k) == v:
                continue
            cmd("sysctl", "-q", "-w", f"{k}={v}")
            check(kernel_value(k) == v, f"Не применилось {k}")


EXTRAS = {
    "x11": ("X11 Forwarding", "Вывод графических окон с сервера через SSH. Для терминала не требуется."),
    "accept_redirects": ("ICMP Redirect", "Приём предложений шлюза изменить маршрут к адресу (IPv4 и IPv6)."),
    "accept_source_route": ("Source Routing", "Приём пакетов с маршрутом, указанным отправителем. "
                            "Для IPv6 включение разрешает заголовок маршрутизации типа 2."),
    "tcp_syncookies": ("SYN cookies", "Защита при переполнении очереди новых TCP-подключений."),
}


def net_group(key):
    return key.rsplit(".", 1)[-1]


def sync_ufw_sysctl(group, managed):
    # UFW loads its sysctl file again on reload, after systemd-sysctl.
    # Temporarily defer only conflicting entries to the selected menu setting.
    if not UFW_SYSCTL.exists():
        return
    marker = "# vps-security: "
    lines = UFW_SYSCTL.read_text().splitlines(keepends=True)
    for i, line in enumerate(lines):
        raw = line.removeprefix(marker)
        key = raw.partition("=")[0].strip().replace("/", ".")
        if key in NET and net_group(key) == group:
            lines[i] = marker + raw if managed else raw
    write(UFW_SYSCTL, "".join(lines), stat.S_IMODE(UFW_SYSCTL.stat().st_mode))


def net_apply(s, group, enabled):
    check(group in EXTRAS and group != "x11", "Неизвестный сетевой параметр.")
    live = {k: v for k, v in net_current().items() if net_group(k) == group}
    check(live and all(live.values()), "Не удалось прочитать все значения параметра.")
    lines = SYSCTL.read_text().splitlines() if SYSCTL.exists() else []
    # Only edit lines belonging to the selected option, including the 1.2 profile.
    targets = {k for k in NET if net_group(k) == group}
    targets.update(k.replace(".default.", ".*.") for k in tuple(targets))
    retained = [line for line in lines if line.partition("=")[0].strip() not in targets]
    originals = s.setdefault("network_original", {})
    if group not in originals and len(lines) != len(retained):
        legacy = load(ARCHIVE).get("original", {}).get("net", {})
        saved = {k: v for k, v in legacy.items() if net_group(k) == group}
        check(saved, "Нет исходной копии для прежнего сетевого профиля. Проверьте пункт 14.")
        originals[group] = saved
    if enabled is None:
        check(group in originals, "Утилита ещё не изменяла этот параметр.")
        previous = originals.pop(group)
        values = {}
        for k in live:
            fallback = re.sub(r"\.conf\.[^.]+\.", ".conf.default.", k)
            values[k] = previous.get(k, previous.get(fallback, live[k]))
        if not originals:
            s.pop("network_original")
    else:
        originals.setdefault(group, live)

        def value(key):
            if key.startswith("net.ipv6.") and group == "accept_source_route":
                return "0" if enabled else "-1"
            return "1" if enabled else "0"

        values = {k: value(k) for k in live}
        for k in sorted(targets):
            if k.replace(".*.", ".default.") in live:
                retained.append(f"{k} = {value(k)}")
    if retained:
        write(SYSCTL, "\n".join(retained) + "\n")
    else:
        SYSCTL.unlink(missing_ok=True)
    sync_ufw_sysctl(group, enabled is not None)
    net_write(values)


def extra_status(group, live):
    if group == "x11":
        return {"yes": "разрешено", "no": "запрещено"}.get(effective().get("x11forwarding"), "нет данных")
    states = set()
    for k, v in live.items():
        if net_group(k) != group:
            continue
        if not v:
            return "нет данных"
        if group == "tcp_syncookies" and v == "2":
            return "всегда включено"
        enabled = int(v) >= 0 if group == "accept_source_route" and k.startswith("net.ipv6.") else int(v) != 0
        states.add(enabled)
    if not states:
        return "недоступно"
    if len(states) > 1:
        return "разные значения"
    return "включено" if states.pop() else "выключено"


def extras_menu():
    while True:
        s = load(STATE)
        live = net_current()
        items = [f"{title:<16}  {extra_status(group, live)}" for group, (title, _) in EXTRAS.items()]
        if s.get("hard"):
            items.append("Снять прежний профиль SSH 1.2, сохранив настройку X11")
        i = choose("Дополнительная защита", items)
        if not i:
            return
        menu_action("Дополнительная защита", extra_action, i, s, live)


def extra_action(i, s, live):
    if i > len(EXTRAS):
        print("Лимиты попыток, времени входа и три других ограничения вернутся к системным значениям.")
        if not yes("Снять старый профиль SSH?"):
            return False
        s.pop("hard")
        s.setdefault("x11", False)
        apply_plan(s)
        return
    group = list(EXTRAS)[i - 1]
    title, description = EXTRAS[group]
    print(description)
    for key, value in live.items():
        if net_group(key) == group:
            print(f"  {key} = {value}")
    labels = ["Включить", "Выключить"] if group == "tcp_syncookies" else ["Разрешить", "Запретить"]
    labels.append("Вернуть исходную настройку")
    option = choose(title, labels)
    if not option:
        return False
    enabled = {1: True, 2: False, 3: None}[option]
    if not yes(f"{title} · {labels[option - 1].lower()}?"):
        return False
    if group == "x11":
        if enabled is None:
            check("x11" in s or s.get("hard"), "Утилита ещё не меняла X11.")
            s.pop("x11", None)
            if s.get("hard"):
                s["x11"] = None
        else:
            s["x11"] = enabled
        apply_plan(s)
    else:
        apply_plan(s, net=(group, enabled))


def snapshot(scopes, key_users=(), net_group_name=None):
    paths = {STATE}
    for scope in scopes:
        paths.update(SCOPES[scope])
    data = {"date": stamp(), "files": {str(p): read_record(p) for p in paths},
            "scopes": sorted(scopes), "keys": {}, "services": {}, "net": {}}
    for name in key_users:
        p = account(name)
        with as_user(p):
            data["keys"][name] = [p.pw_uid, p.pw_dir, read_record(key_path(name))]
    if "net" in scopes or "ufw" in scopes:
        data["net"] = {k: v for k, v in net_current().items()
                       if not net_group_name or net_group(k) == net_group_name}
    if "bbr" in scopes:
        data["net"].update(tcp_defaults())
    if "ssh" in scopes:
        data["services"]["ssh"] = [socket_mode(), ssh_ports()]
    if "ban" in scopes:
        data["services"]["ban"] = [active("fail2ban.service"),
                                   prop("fail2ban.service", "UnitFileState") == "enabled"]
    if "ufw" in scopes:
        data["services"]["ufw"] = ufw_on()
    return data


def remember(before, rename=None):
    db = load(ARCHIVE)
    if "original" not in db:
        db["original"] = before
    else:
        original = db["original"]
        # Add each newly touched component once, preserving its original contents.
        for group in ("files", "keys", "services", "net"):
            for name, value in before[group].items():
                original[group].setdefault(name, value)
        original["scopes"] = sorted(set(original["scopes"]) | set(before["scopes"]))
        db["previous"] = before
    if rename:
        rename_refs(db, *rename)
    save(ARCHIVE, db)


def put_record(path, item, user=False):
    if item is None:
        path.unlink(missing_ok=True)
    else:
        atomic(path, base64.b64decode(item[0], validate=True), item[1], None if user else item[2:])


def validate_snapshot(data):
    valid = {str(STATE)} | {str(p) for paths in SCOPES.values() for p in paths}
    check(set(data["files"]) <= valid and set(data["scopes"]) <= SCOPES.keys(), "Неверный формат копии")
    for name, (uid, home, _) in data["keys"].items():
        p = account(name)
        check((p.pw_uid, p.pw_dir) == (uid, home), f"Изменилась учётная запись {name}")
        keydir(p)


def recover(data):
    validate_snapshot(data)
    services = data["services"]
    if services.get("ufw") is False and ufw_on():
        cmd("ufw", "--force", "disable")
    for file, item in data["files"].items():
        put_record(Path(file), item)
    for name, (_, _, item) in data["keys"].items():
        p = account(name)
        with as_user(p):
            path = key_path(name)
            if item:
                path.parent.mkdir(mode=0o700, exist_ok=True)
            put_record(path, item, True)
    errors = []

    def attempt(fn, *args):
        try:
            fn(*args)
        except Exception as exc:
            errors.append(str(exc))

    if "ssh" in services:
        socket, ports = services["ssh"]
        attempt(cmd, "systemctl", "daemon-reload")
        if socket and not socket_mode():
            attempt(cmd, "systemctl", "restart", "ssh.socket")
        if not socket and not active("ssh.service"):
            attempt(cmd, "systemctl", "start", "ssh.service")
        attempt(reload_ssh, True)
        attempt(wait_ports, ports)
    if services.get("ufw"):
        attempt(cmd, "ufw", "--force", "enable")
        attempt(cmd, "ufw", "reload")
    if "ban" in services:
        was_on, enabled = services["ban"]
        attempt(cmd, "systemctl", "enable" if enabled else "disable", "fail2ban.service")
        attempt(cmd, "systemctl", "restart" if was_on else "stop", "fail2ban.service")
    if data["net"]:
        attempt(net_write, data["net"])
    check(not errors, "Неполный откат. Проверьте консоль и журнал. " + " / ".join(errors))


@contextlib.contextmanager
def changes(scopes, key_users=(), rename=None, net_group_name=None):
    check(not PENDING.exists(), "Сначала завершите откат через раздел резервных копий")
    before = snapshot(scopes, key_users, net_group_name)
    if ARCHIVE.exists():
        # Refuse to alter the server when its rollback archive is unreadable.
        for data in load(ARCHIVE).values():
            check("files" in data and "scopes" in data, "Повреждён архив настроек")
    save(PENDING, before)
    # Keep a disconnected terminal from interrupting a partially applied change.
    old_hup = signal.signal(signal.SIGHUP, signal.SIG_IGN)
    try:
        yield before
        after = snapshot(scopes, key_users, net_group_name)
        if any(before[k] != after[k] for k in ("files", "keys", "services", "net")):
            remember(before, rename)
            log("Изменены настройки: " + ", ".join(sorted(scopes) + list(key_users)))
    except BaseException:
        log("Откат изменений")
        recover(before)
        PENDING.unlink()
        print("Изменения конфигурации отменены.")
        raise
    finally:
        signal.signal(signal.SIGHUP, old_hup)
    PENDING.unlink()


def backups():
    if PENDING.exists():
        print(color("Обнаружена незавершённая операция.", "33"))
        if yes("Восстановить состояние до неё?"):
            recover(load(PENDING))
            PENDING.unlink()
            log("Завершён аварийный откат")
            print("Состояние до прерванной операции восстановлено.")
            return
        return False
    db = load(ARCHIVE)
    if not db:
        print("Резервных копий пока нет")
        return
    while db:
        names = list(db)
        i = choose("Восстановить настройки", [("Исходные" if k == "original" else "Предыдущие") +
                                             " · " + db[k]["date"] for k in names])
        if not i:
            return False
        menu_action("Восстановить настройки", restore_copy, db[names[i-1]])
        db = load(ARCHIVE)
    return False


def restore_copy(data):
    validate_snapshot(data)
    print("Разделы:", ", ".join(data["scopes"]), "Ключи:", ", ".join(data["keys"]) or "—")
    print("Это заменит файлы разделов, включая внесённые вручную изменения. SSH-доступ может измениться.")
    if yes("Восстановить выбранную копию?"):
        with changes(data["scopes"], data["keys"]):
            recover(data)
        print("Копия восстановлена")
    else:
        return False


def packages(names):
    missing = [n for n in names if out("dpkg-query", "-W", "-f=${Status}", n, optional=True)
               != "install ok installed"]
    if missing:
        print("Установка зависимостей:", ", ".join(missing))
        cmd("apt-get", "-o", "Acquire::Retries=2", "update", timeout=600, interactive=True)
        cmd("apt-get", "install", "-y", "--no-remove", "--no-install-recommends", *missing,
            interactive=True, timeout=None)


def check_switch(ports, old):
    busy = listeners()
    for p in set(ports) - set(old):
        check(p not in busy, f"TCP-порт {p} уже занят")
    for p in old:
        check(all(ip in ("0.0.0.0", "[::]", "*") for ip, _ in busy.get(p, [])),
              "Обнаружена привязка SSH к конкретному адресу. Автоматическое расширение запрещено.")
    if socket_mode():
        check(prop("ssh.socket", "Accept") == "no", "Сокет с Accept=yes требует ручной настройки")
        if active("ssh.service"):
            check(prop("ssh.service", "KillMode") == "process", "Нестандартный режим SSH")


def apply_plan(s, keys=None, fw=None, ping=None, ban=False, net=None, rename=None, bbr=None):
    before = load(STATE)
    keys = {u: lines for u, lines in (keys or {}).items() if lines != lines_for(u)}
    ports_changed = before.get("ssh_ports") != s.get("ssh_ports")
    ssh = ssh_text(s) != ssh_text(before) or ports_changed or bool(s.get("hard")) != bool(before.get("hard"))
    old = ssh_ports() if ssh or fw or ban or keys else []
    ports = s["ssh_ports"] if ports_changed else old
    requires_ufw = bool(fw or ping is not None or (ports_changed and shutil.which("ufw") and ufw_on()))
    if old and before.get("ssh_ports") and sorted(before["ssh_ports"]) != old and not ports_changed:
        check(not ssh, "SSH-порты изменены вне утилиты. Сначала согласуйте их в пункте 4.")
    if ports_changed:
        check_switch(ports, old)
        check(not any(overlaps(r, p) for r in s.get("rules", []) for p in ports),
              "Конфликт SSH с дополнительными портами. Сначала измените список UFW.")
        if "ban" in s:
            ban = True
        elif shutil.which("fail2ban-client") and active("fail2ban.service"):
            check(cmd("fail2ban-client", "status", "sshd", optional=True).returncode,
                  "Уже активна сторонняя защита sshd. Сначала настройте Fail2ban через меню.")
    if ssh or keys:
        sshd_test("-t")
        if before.get("allow") != s.get("allow") and s.get("allow"):
            for name in s["allow"]:
                check(key_list(keys[name] if name in keys else lines_for(name)), f"Нет ключа для {name}")
    if ssh and not ssh_text(before).strip():
        check(not SSHD.exists() and not SSHD.is_symlink(),
              f"Найдена неизвестная конфигурация SSH. Проверьте файл {SSHD}.")
    if not before and not ARCHIVE.exists():
        check(not any(p.exists() or p.is_symlink() for p in (SSHD, SOCKET, SYSCTL, JAIL)),
              "Есть одноимённые конфигурации без истории. Проверьте их перед первой настройкой.")
    if fw:
        packages(["ufw"])
    if ban:
        packages(["fail2ban", "python3-systemd", "nftables"])
    if ping is not None and not fw:
        check(shutil.which("ufw") and ufw_on(), "Для управления ping сначала включите UFW.")
    remove_old = external_ports(old, ports) if ports_changed and requires_ufw else set()
    scopes = {k for k, v in (("ssh", ssh), ("ufw", requires_ufw), ("ban", ban), ("net", net), ("bbr", bbr)) if v}
    if not scopes and not keys and s == before:
        print("Ничего менять не требуется")
        return
    with changes(scopes, keys, rename, net[0] if net else None) as backup:
        if requires_ufw:
            for group in s.get("network_original", {}):
                sync_ufw_sysctl(group, True)
        for name, lines in keys.items():
            store_keys(name, lines)
        if ssh:
            config = ssh_text(s)
            if config.strip():
                write(SSHD, config)
            else:
                SSHD.unlink(missing_ok=True)
            if ports_changed and (socket_mode() or SOCKET.exists()):
                write(SOCKET, socket_text(ports))
            sshd_test("-t")
            if ports_changed:
                check(sorted(map(int, effective(port=ports[0])["port"].split())) == sorted(ports),
                      "Задан дополнительный Port вне утилиты. Проверьте конфигурацию SSH.")
        if ssh or keys:
            validate_access(s, ports)
        if requires_ufw and (fw or ports_changed):
            setup_fw(s, ports, old, fw, ping)
        elif ping is not None:
            edit_ping(ping)
            cmd("ufw", "reload")
        if ssh:
            reload_ssh(ports_changed)
            if socket_mode() and ports_changed and not active("ssh.service"):
                cmd("systemctl", "start", "ssh.service")
            wait_ports(ports)
        if ban:
            apply_ban(s, ports)
        if requires_ufw and (fw or ports_changed):
            finish_fw(s, old, ports, before, fw, remove_old)
        if requires_ufw:
            # Preserve live network choices even when UFW reloads its own defaults.
            net_write(backup["net"])
        if net:
            net_apply(s, *net)
        if bbr:
            bbr_apply(s, bbr)
        if s != before:
            save(STATE, s)
    print(color("Настройки применены.", "32"))


def enter_port(s):
    current = ssh_ports()
    print("Текущие порты SSH:", ", ".join(map(str, current)))
    if s.get("pending"):
        print("Переход ещё не подтверждён. Enter сохранит действующие порты.")

    def candidate(value):
        if not value:
            return None
        port = number(value)
        check(not any(overlaps(r, port) for r in s.get("rules", [])),
              "Этот порт уже указан в дополнительных правилах UFW.")
        if port not in current:
            check(port not in listeners(), f"TCP-порт {port} уже занят.")
        return port

    while True:
        port = validated("Новый порт SSH (Enter — оставить)", candidate)
        if not port or current == [port]:
            return
        print(color("Заранее откройте новый TCP-порт в панели хостинга.", "33"))
        print("Смена действует на всех адресах SSH. Если UFW включён, порт откроется для всех IP.")
        try:
            variant = choose("Когда закрыть прежние порты?", ["Сразу при применении настроек",
                             "После проверки входа через новый порт"], "2")
        except Back:
            continue
        if variant:
            s["ssh_ports"] = [port] if variant == 1 else sorted(set(current + [port]))
            if variant == 2:
                s["pending"] = port
            else:
                s.pop("pending", None)
            return


def finish_pending(s):
    new = s.get("pending")
    if not new:
        return False
    old = sorted(set(s["ssh_ports"]) - {new})
    print(f"Ожидает подтверждения переход на {new}. Прежние порты: {old}")
    if connection_port() == new and new in ssh_ports():
        if yes(f"Текущий SSH-сеанс использует {new}. Закрыть прежние порты {old}?"):
            s["ssh_ports"] = [new]
            s.pop("pending")
            apply_plan(s)
        else:
            return False
    else:
        print(f"Для подтверждения войдите через {new} и откройте меню. Для ручной смены — пункт 4.")


def select_user(preferred, require_sudo):
    names = [name for name in users() if name != "root"]
    if not names:
        print("Помимо root, на сервере пока нет локальных пользователей.")
        if not yes("Создать пользователя?", True):
            raise Back
        return create_account(require_sudo=require_sudo)
    items = [n + (" (sudo)" if admin(n) else "") for n in names]
    default = str(names.index(preferred) + 1) if preferred in names else ""
    choice = choose("Выберите пользователя", items + ["Создать нового пользователя"], default)
    if not choice:
        raise Back
    if choice > len(names):
        return create_account(require_sudo=require_sudo)
    return names[choice - 1]


def select_list(value):
    names = list(dict.fromkeys(username(n.strip()) for n in value.split(",")))
    for name in names:
        if name not in users():
            available_name(name)
            print(f"Пользователя {name} пока нет.")
            if not yes("Перейти к созданию пользователя?", True):
                raise Problem("Исправьте список или нажмите < для возврата.")
            create_account(name, require_sudo=len(names) == 1)
    return names


def select_access(s, preferred=""):
    print("Список доступа в настройках программы:", ", ".join(s.get("allow", [])) or "не задан")
    print("Варианты 1–4 разрешают вход только по ключу. Пароль для sudo сохранится.")
    while True:
        mode = choose("Кому разрешить подключение по SSH?", ["Только root", "Одному пользователю без root",
                      "Root и ещё одному пользователю", "Списку пользователей", "Оставить текущие настройки"],
                      "5" if s.get("allow") else "")
        if not mode:
            raise Back
        if mode == 5:
            return None
        try:
            if mode == 1:
                selected = ["root"]
            elif mode in (2, 3):
                name = select_user(preferred, mode == 2)
                selected = (["root"] if mode == 3 else []) + [name]
            else:
                show_users()
                selected = validated("Имена через запятую, включая root, если нужен его доступ", select_list)
            for name in selected:
                p = account(name)
                check(Path(p.pw_shell).name not in ("false", "nologin") and os.access(p.pw_shell, os.X_OK),
                      f"У пользователя {name} нет рабочей оболочки.")
            check(any(admin(n) for n in selected), "Для управления сервером оставьте root или пользователя с sudo.")
            check(not set(selected) & set(s.get("blocked", [])), "Сначала разблокируйте пользователя в пункте 2.")
            if "root" not in selected and (not s.get("allow") or "root" in s["allow"]):
                print(color("Прямой вход root по SSH будет запрещён на всех портах.", "33"))
                print("Убедитесь, что у вас есть закрытый ключ и доступ к sudo.")
            return selected
        except Back:
            continue
        except Problem as exc:
            print(color(str(exc), "31"))


def key_input(names, keys):
    records = {name: keys[name] if name in keys else lines_for(name) for name in names}
    for name, lines in records.items():
        known = key_list(lines)
        print(f"{name} · SSH-ключей без ограничений: {len(known)}")
        for fp in known.values():
            print("  " + fp)

    def with_key(value):
        if not value:
            check(all(key_list(lines) for lines in records.values()), "Требуется публичный SSH-ключ.")
            return {}
        result = {}
        for name, lines in records.items():
            try:
                result[name] = add_key(lines, value)
            except Problem as exc:
                raise Problem(f"{name}: {exc}") from exc
        return result

    optional = all(key_list(lines) for lines in records.values())
    prompt = "Добавить публичный ключ (Enter — оставить)" if optional else "Вставьте публичный SSH-ключ"
    additions = validated(prompt, with_key)
    if additions:
        added = next((lines[-1] for n, lines in additions.items() if records[n] != lines), None)
        if added:
            print("Отпечаток нового ключа:", check_key(added))
    for name, lines in additions.items():
        if lines == records[name]:
            message = "Ключ уже в плане" if name in keys else "Ключ уже установлен"
        else:
            keys[name] = lines
            message = "Ключ будет добавлен"
        print(f"  {name}: {message}")
    if additions and not keys and len(names) > 1:
        print("Изменения ключей не требуются.")


def collect_keys(selected, keys):
    if not selected:
        return
    if len(selected) > 1 and yes("Добавить один и тот же публичный ключ для " + access_list(selected) +
                                 "? (n — проверить ключи каждого отдельно)"):
        key_input(selected, keys)
    else:
        for name in selected:
            key_input([name], keys)
    print("Вход по ключу:", access_list(selected))


def choose_access(s, keys, preferred=""):
    while True:
        selected = select_access(s, preferred)
        try:
            collect_keys(selected, keys)
        except Back:
            keys.clear()
            continue
        if selected and set(selected) != set(s.get("allow", [])):
            s["allow"] = selected
        return selected


def keys_menu():
    name = validated("Имя существующего пользователя", existing_name, "root")
    while True:
        lines = lines_for(name)
        known = key_list(lines)
        for idx, fp in known.items():
            print(f"  {idx+1}. {fp}")
        print("Строки с опциями или ограничениями не изменяются.")
        option = choose("Управление ключами", ["Добавить", "Заменить один", "Удалить один"])
        if not option:
            return
        menu_action("Управление ключами", key_action, name, lines, known, option)


def key_action(name, lines, known, option):
    if option in (2, 3):
        check(known, "Нет доступных ключей. Сначала добавьте ключ.")

        def key_index(value):
            idx = number(value, 1, len(lines)) - 1
            check(idx in known, "Выберите номер ключа из списка.")
            return idx

        idx = validated("Номер ключа", key_index)
        lines.pop(idx)
    if option in (1, 2):
        lines = validated("Вставьте публичный ключ", lambda value: add_key(lines, value))
    check(key_list(lines), "Нельзя удалить последний обычный ключ. Используйте замену.")
    if lines == lines_for(name):
        print(f"{name}: ключ уже установлен. Изменения не требуются.")
        return
    if option in (1, 2):
        print(f"{name}: отпечаток ключа: {check_key(lines[-1])}")
    if yes("Применить изменения для " + name + "?"):
        apply_plan(load(STATE), {name: lines})
    else:
        return False


def parse_rules(ports=(), existing=None, replace=False):
    print("Пример: 80,443,51820/udp,8000-8100/tcp. По умолчанию используется TCP.")
    print("Порты SSH учитываются отдельно. Enter — без изменений.")

    def parse(value):
        if not value and replace:
            raise Back
        rules = port_rules(value)
        check(not any(overlaps(r, p) for r in rules for p in ports), "Исключите порты SSH из списка.")
        if existing is not None:
            check(set(rules) <= existing, "Можно удалять только свои правила. Укажите диапазон целиком.")
        return rules

    return validated("Новый список (- для очистки)" if replace else "Дополнительные порты", parse)


def ban_prompt(s):
    b = s.get("ban", {"tries": 7, "minutes": 30, "window": 10})
    return {"enabled": True,
            "tries": validated("Сколько неудачных попыток до блокировки?", lambda x: number(x, 1, 100), str(b["tries"])),
            "minutes": validated("Длительность блокировки в минутах", lambda x: number(x, 1, 525600), str(b["minutes"])),
            "window": validated("За сколько минут считать попытки?", lambda x: number(x, 1, 10080), str(b["window"]))}


def f2b_menu():
    while True:
        s = load(STATE)
        if shutil.which("fail2ban-client"):
            print(out("fail2ban-client", "status", "sshd", optional=True) or "Защита sshd сейчас не активна")
        opt = choose("Fail2ban", ["Включить / настроить защиту SSH", "Отключить только защиту SSH",
                                "Снять блокировку с IP", "Проверить конфигурацию и статус"])
        if not opt:
            return
        menu_action("Fail2ban", f2b_action, opt, s)


def f2b_action(opt, s):
    if opt in (1, 2):
        if opt == 1:
            s["ban"] = ban_prompt(s)
        else:
            check("ban" in s, "Утилита пока не управляет защитой sshd")
            s["ban"]["enabled"] = False
        if yes("Применить параметры Fail2ban?"):
            apply_plan(s, ban=True)
        else:
            return False
    elif opt == 3:
        ip = str(validated("IP-адрес", ipaddress.ip_address))
        if yes("Разблокировать " + ip + "?"):
            print(out("fail2ban-client", "set", "sshd", "unbanip", ip))
        else:
            return False
    elif opt == 4:
        print(out("fail2ban-client", "-t"))
        print(out("fail2ban-client", "status"))


def firewall_menu():
    while True:
        s = load(STATE)
        existing = set(s.get("rules", []))
        print("Дополнительные порты утилиты:", ", ".join(sorted(existing)) or "—")
        if shutil.which("ufw"):
            print(out("ufw", "status", "verbose"))
            print(out("ufw", "show", "added"))
        i = choose("UFW", ["Добавить порты", "Закрыть выбранные управляемые порты",
                            "Заменить список утилиты (введите - для очистки)", "Включить UFW и защитить SSH"])
        if not i:
            return
        menu_action("UFW", firewall_action, i, s, existing)


def firewall_action(i, s, existing):
    if i != 4:
        rules = parse_rules(ssh_ports(), existing if i == 2 else None, i == 3)
        if not rules and i != 3:
            return False
        wanted = (existing | set(rules)) if i == 1 else (existing - set(rules)) if i == 2 else set(rules)
        s["rules"] = sorted(wanted)
    check(not any(overlaps(r, p) for r in s.get("rules", []) for p in ssh_ports()), "Порты SSH меняются отдельно")
    mode = "enable" if i == 4 or not ufw_on() else "rules"
    print("Итоговые дополнительные порты:", ", ".join(s.get("rules", [])) or "—")
    if mode == "enable":
        print("UFW будет включён. Входящие по умолчанию запрещены, исходящие разрешены.")
    if yes("Применить?"):
        apply_plan(s, fw=mode)
    else:
        return False


def ping_prompt():
    i = choose("Входящий ping IPv4 и IPv6", ["Разрешить", "Блокировать", "Оставить как есть"], "3")
    if not i:
        raise Back
    return {1: True, 2: False}.get(i)


def available_name(value):
    name = username(value)
    check(name != "root" and not out("getent", "passwd", name, optional=True)
          and not out("getent", "group", name, optional=True), "Это имя уже занято.")
    check(not os.path.lexists("/home/" + name), "Домашний каталог уже существует.")
    return name


def explain_password(name, sudo):
    print(color(f"Системный пароль пользователя {name}", "1;36"))
    if name == "root":
        print("root — главный администратор сервера.")
        print("Если хостинг выдал пароль для root, он относится к этой учётной записи.")
    elif sudo:
        print(f"При работе через sudo пользователь {name} обычно вводит этот пароль.")
    else:
        print(f"Этот пароль используется для входа в систему под именем {name}.")
    print("Пароль SSH-ключа и настройки SSH не меняются.")
    print("Если вход по SSH с паролем разрешён, используйте новый пароль.")


def run_passwd(name):
    # passwd owns the terminal and the secret. Reap it before returning to Readline.
    fd = sys.stdin.fileno()
    check(os.isatty(fd), "Для ввода пароля нужен интерактивный терминал.")
    saved = termios.tcgetattr(fd)
    try:
        with subprocess.Popen(["/usr/bin/passwd", name]) as child:
            try:
                return child.wait()
            except KeyboardInterrupt:
                # The foreground child also receives Ctrl+C. Some PAM stacks ignore it.
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()
                if child.returncode == 0:
                    return 0
                raise
    finally:
        termios.tcsetattr(fd, termios.TCSAFLUSH, saved)


def set_password(name):
    while True:
        print(f"Введите новый пароль для {name}, затем повторите его.")
        print("При вводе символы не отображаются.")
        print(color("Для отмены нажмите Ctrl+C.", "1;38;5;221"), flush=True)
        try:
            status = run_passwd(name)
            if status == 0:
                print(f"Пароль пользователя {name} установлен.")
                return
            if status != -signal.SIGINT:
                print(color(f"Не удалось установить пароль для {name}.", "33"))
                if yes("Повторить ввод пароля?"):
                    continue
        except KeyboardInterrupt:
            print()
        print("Ввод пароля отменён.")
        raise Back


def create_account(name="", require_sudo=True):
    if not name:
        name = validated("Имя нового пользователя", available_name)
    else:
        available_name(name)
    sudo = require_sudo or yes("Предоставить права sudo?", True)
    role = "с правами sudo" if sudo else "без прав sudo"
    print(color("Учётная запись создаётся сразу и сохранится при отмене мастера.", "33"))
    if not yes(f"Создать пользователя {name} {role}?"):
        raise Back
    if sudo:
        packages(["sudo"])
    cmd("useradd", "-m", "-U", "-s", "/bin/bash", *(["-G", "sudo"] if sudo else []), name)
    try:
        explain_password(name, sudo)
        set_password(name)
    except BaseException:
        print(f"Пользователь {name} уже создан. Пароль можно задать в меню 2 → 3.")
        if sudo:
            if cmd("gpasswd", "-d", name, "sudo", optional=True).returncode:
                print(color(f"Не удалось исключить {name} из группы sudo. Проверьте права в пункте 2.", "31"))
            else:
                print(f"{name} исключён из группы sudo. Вернуть членство можно в меню 2 → 4.")
        raise
    log(f"Создан пользователь {name} {role}")
    return name


def existing_name(value):
    account(value)
    return value


def password(name):
    account(name)
    explain_password(name, admin(name))
    if not yes(f"Изменить системный пароль пользователя {name}?"):
        return False
    set_password(name)
    log("Локальный пароль изменён: " + name)


def rename_settings(s, old, new):
    for field in ("allow", "blocked"):
        if field in s:
            s[field] = [new if n == old else n for n in s[field]]


def rename_refs(db, old, new):
    # A config restore must never grant the old login access after a rename.
    for data in db.values():
        keys = data["keys"]
        if old in keys:
            check(new not in keys, "В копии уже есть такое имя")
            keys[new] = keys.pop(old)
        for path in (STATE, SSHD):
            rec = data["files"].get(str(path))
            if not rec:
                continue
            content = base64.b64decode(rec[0]).decode()
            if path == STATE:
                state = json.loads(content)
                rename_settings(state, old, new)
                content = json.dumps(state, sort_keys=True, ensure_ascii=False) + "\n"
            else:
                content = re.sub(r"(?m)^(AllowUsers|DenyUsers) .+$",
                                 lambda m: " ".join(new if n == old else n for n in m[0].split()), content)
            rec[0] = base64.b64encode(content.encode()).decode()


def has_processes(uid):
    status = cmd("pgrep", "-u", uid, optional=True).returncode
    check(status in (0, 1), "Не удалось проверить процессы пользователя.")
    return status == 0


def rename_user(name):
    old = account(name)
    new = validated("Новое имя", available_name)
    check(not out("getent", "passwd", new, optional=True) and not out("getent", "group", new, optional=True),
          "Это имя занято")
    check(not has_processes(old.pw_uid),
          "Есть активные процессы. Завершите сеансы этого пользователя и войдите под другим администратором.")
    print("UID, домашний каталог и имя группы останутся прежними.")
    print("Ссылки на имя в сторонних службах, cron, пути и sudoers нужно проверить отдельно.")
    if not yes(f"Изменить логин {name} на {new}?"):
        return False
    s = load(STATE)
    rename_settings(s, name, new)
    db = load(ARCHIVE)
    rename_refs(copy.deepcopy(db), name, new)
    previous = load(STATE)
    cmd("usermod", "-l", new, name)
    try:
        if s != previous:
            apply_plan(s, rename=(name, new))
        elif db:
            rename_refs(db, name, new)
            save(ARCHIVE, db)
    except BaseException:
        cmd("usermod", "-l", name, new)
        raise
    log(f"Логин изменён: {name} → {new}")
    print("Новый логин:", new)


def other_ssh_admin(state, name):
    blocked = state.get("blocked", [])
    return any(n != name and n not in blocked and admin(n) for n in state.get("allow", []))


def select_account(action):
    state = load(STATE) if action in (5, 6, 7) else {}
    blocked = state.get("blocked", [])
    names = []
    labels = []
    for name in users():
        if name == "root" and action != 3:
            continue
        user = account(name)
        sudo = admin(name)
        if action == 2 and has_processes(user.pw_uid):
            continue
        if action == 4 and sudo:
            continue
        if action == 5 and (not sudo or user.pw_gid == grp.getgrnam("sudo").gr_gid):
            continue
        if action == 6 and (name in blocked or name not in state.get("allow", [])):
            continue
        if action in (5, 6) and not other_ssh_admin(state, name):
            continue
        if action == 7 and name not in blocked:
            continue
        role = "Главный администратор" if name == "root" else (
            "Пользователь с правами sudo" if sudo else "Обычный пользователь")
        names.append(name)
        labels.append(f"{name} — {role}")
    if not names:
        reasons = {
            2: "Нет пользователей для переименования. Завершите их активные сеансы и процессы.",
            4: "Нет пользователей, которых можно добавить в sudo.",
            5: "Нет подходящих участников sudo. Нужен другой администратор с доступом по SSH (пункт 5 главного меню).",
            6: "Нет подходящих пользователей. Проверьте список доступа и второго администратора в пункте 5 главного меню.",
            7: "Нет пользователей с блокировкой SSH, установленной этой утилитой.",
        }
        raise Problem(reasons.get(action, "Нет подходящих локальных пользователей."))
    choice = choose("Выберите пользователя", labels)
    if not choice:
        raise Back
    return names[choice - 1]


def users_menu():
    while True:
        show_users()
        i = choose("Пользователи", ["Создать пользователя с sudo", "Переименовать", "Изменить пароль",
                                   "Добавить в sudo", "Исключить из sudo", "Закрыть вход по SSH", "Снять блокировку SSH"])
        if not i:
            return
        menu_action("Пользователи", user_action, i)


def user_action(i):
    if i == 1:
        name = create_account()
        print(f"Пользователь {name} создан.")
        if yes("Сразу настроить доступ по ключам?", True):
            return access_menu(name)
        return
    name = select_account(i)
    if i == 3:
        return password(name)
    check(name != "root", "Доступ root настраивается в пункте 5")
    account(name)
    if i == 2:
        return rename_user(name)
    elif i in (4, 5):
        if i == 5:
            check(other_ssh_admin(load(STATE), name),
                  "Сначала настройте вход другого администратора через пункт 5")
            check(account(name).pw_gid != grp.getgrnam("sudo").gr_gid, "sudo — основная группа")
        question = f"Добавить {name} в группу sudo?" if i == 4 else f"Исключить {name} из группы sudo?"
        if yes(question):
            cmd("gpasswd", "-a" if i == 4 else "-d", name, "sudo")
            log(f"sudo {name}: {admin(name)}")
            print("Изменения вступят в силу в новых сеансах. Собственные правила sudoers не меняются.")
        else:
            return False
    else:
        s = load(STATE)
        blocked = set(s.get("blocked", []))
        if i == 6:
            check(name in s.get("allow", []) and other_ssh_admin(s, name),
                  "Проверьте доступ пользователя и другого администратора в пункте 5.")
            s["allow"] = [n for n in s["allow"] if n != name]
            blocked.add(name)
        else:
            check(name in blocked, "Блокировка уже снята.")
            blocked.remove(name)
            print("Для допуска к SSH добавьте пользователя в список разрешённых через пункт 5 главного меню.")
        s["blocked"] = sorted(blocked)
        if yes(f"Закрыть вход по SSH для {name}?" if i == 6 else f"Снять блокировку SSH для {name}?"):
            apply_plan(s)
        else:
            return False


def access_menu(preferred=""):
    while True:
        s = load(STATE)
        keys = {}
        show_users()
        if not choose_access(s, keys, preferred):
            return False
        menu_action("Доступ SSH", access_action, s, keys)
        preferred = ""


def access_action(s, keys):
    if not keys and s == load(STATE):
        print("Изменения не требуются.")
    elif yes("Применить правила доступа SSH?"):
        apply_plan(s, keys)
    else:
        return False


def missing_ufw_rules(wanted, status):
    # Compare both saved rules and the ports currently open to all addresses.
    rows = ufw_rules()
    missing = []
    ipv6 = bool(re.search(r"""^IPV6=["']?yes""", Path("/etc/default/ufw").read_text(), re.M))
    for rule in wanted:
        specs = {rule, rule.split("/")[0]}
        saved = any(row[:2] == ["ufw", "allow"] and len(row) >= 3 and row[2] in specs for row in rows)
        target = "(?:" + "|".join(map(re.escape, specs)) + ")"

        def opened(suffix):
            return re.search(rf"^{target}{suffix}[ \t]+ALLOW IN[ \t]+Anywhere{suffix}[ \t]*(?:#.*)?$",
                             status, re.M)

        if not saved or not opened("") or (ipv6 and not opened(r" \(v6\)")):
            missing.append(rule)
    return missing


def ban_values():
    result = {}
    for key, command in (("tries", "maxretry"), ("window", "findtime"), ("minutes", "bantime")):
        raw = out("fail2ban-client", "get", "sshd", command, optional=True)
        if re.fullmatch(r"-?[0-9]+", raw):
            result[key] = int(raw)
    return result


def plan_table(s, keys, fw, ping, ban, selected):
    old = load(STATE)
    ports = ssh_ports()
    planned = s["ssh_ports"] if s.get("ssh_ports") != old.get("ssh_ports") else ports
    port_change = planned != ports
    port = check_port(ports, connection_port())
    e = effective(port=port)
    root = root_access(effective("root", port))
    rows = [("Параметр", "Сейчас", "После")]

    def row(label, current, target=None):
        rows.append((label, current, target if target is not None and target != current else UNCHANGED))

    access_change = old.get("allow") != s.get("allow")
    if selected and not access_change and not port_change and not keys:
        # A saved choice alone does not prove sshd is using the expected policy.
        validate_access(s, ports)
    row("Доступ SSH", access_list(e.get("allowusers", "").split()), access_list(selected) if selected else None)
    row("Вход root", root, ("по ключу" if "root" in selected else "запрещён") if selected else None)
    row("Вход по паролю", password_access(e), "запрещён" if selected else None)
    if access_change and all(r[2] == UNCHANGED for r in rows[1:]):
        row("Правила доступа", "системные", "только по ключам через утилиту")
    for name in selected or []:
        lines = lines_for(name)
        if keys.get(name) == lines:
            keys.pop(name)
        row(f"Ключи · {name}", str(len(key_list(lines))), str(len(key_list(keys.get(name, lines)))))
    row("Порты SSH", ", ".join(map(str, ports)), ", ".join(map(str, planned)))
    if s.get("pending") != old.get("pending"):
        row("Переход SSH", str(old.get("pending", "—")), str(s.get("pending", "—")))

    active_fw = ufw_on()
    row("UFW", "включён" if active_fw else "выключен", "включён" if fw else None)
    row("Порты утилиты", rule_list(old.get("rules", [])), rule_list(s.get("rules", [])))
    if fw and active_fw:
        status = out("ufw", "status", "verbose")
        defaults_ok = "deny (incoming)" in status and "allow (outgoing)" in status
        if not defaults_ok:
            row("Политика UFW", "другая", "входящие запрещены, исходящие разрешены")
        wanted = set(s.get("rules", [])) | {f"{p}/tcp" for p in planned}
        missing = missing_ufw_rules(wanted, status)
        if missing:
            row("Открыть в UFW", "нет полного разрешения", rule_list(missing))
        if defaults_ok and not missing and s.get("rules") == old.get("rules"):
            fw = None
    current_ping = ping_status() if active_fw or fw else "—"
    next_ping = {None: None, True: "разрешён", False: "заблокирован"}[ping]
    row("Ping в UFW", current_ping, next_ping)
    if next_ping == current_ping:
        ping = None

    running = ban_active()
    row("Fail2ban · SSH", "активен" if running else "не активен", "активен" if ban else None)
    if ban:
        settings = s["ban"]
        live = ban_values() if running else {}
        matches = True
        for key, label, factor in (("tries", "Попыток входа", 1), ("window", "Период подсчёта", 60),
                                   ("minutes", "Блокировка", 60)):
            value = live.get(key)
            if value != settings[key] * factor:
                matches = False
            current = "—" if not running else "нет данных"
            if value is not None:
                current = str(value) if factor == 1 else (f"{value // 60} мин" if value % 60 == 0 else f"{value} с")
            row(label, current, str(settings[key]) + (" мин" if factor == 60 else ""))
        configured = (settings == old.get("ban") and JAIL.exists()
                      and JAIL.read_text() == ban_config(planned, settings))
        enabled = running and prop("fail2ban.service", "UnitFileState") == "enabled"
        if running and not enabled:
            row("Автозапуск Fail2ban", "не включён", "включён")
        if running and not configured:
            row("Файл Fail2ban", "другая конфигурация", "обновить")
        if configured and enabled and matches:
            ban = False

    table(rows, changes=True)
    if s == old and not keys and not fw and ping is None and not ban:
        print(color("Изменения не требуются.", "32"))
        return None
    if fw and not active_fw:
        print("UFW по умолчанию запретит входящие и разрешит исходящие подключения.")
    if port_change:
        if s.get("pending"):
            print(f"Прежние порты останутся до подтверждения входа через {s['pending']}.")
        if set(ports) - set(planned):
            print(color("Прежние порты SSH будут закрыты при применении плана.", "33"))
        if active_fw and not fw:
            print("Правила UFW для портов SSH будут обновлены.")
        if not ban and old.get("ban", {}).get("enabled"):
            print("Fail2ban продолжит защищать SSH на изменённых портах.")
    if access_change or port_change or keys:
        print(color("Не закрывайте текущий сеанс. Проверьте вход в новом окне и доступ к консоли хостинга.", "33"))
    if access_change:
        print("Правила доступа изменятся сразу на всех портах SSH.")
    return fw, ping, ban, bool(access_change or port_change or keys)


def full():
    initial = load(STATE)
    titles = ["Пользователь и sudo", "Доступ по SSH", "Публичные ключи", "Порт SSH",
              "Межсетевой экран UFW", "Ответы на ping", "Fail2ban", "План изменений"]
    print("Enter — предложенное значение, < — предыдущий шаг, ! — отменить мастер.")
    preferred = ""
    selected = None
    keys = {}
    connection = copy.deepcopy(initial)
    fw = ping = ban = None
    history = []
    step = 0
    while True:
        gold_heading(f"Шаг {step + 1} из {len(titles)} · {titles[step]}")
        try:
            if step == 0:
                show_users()
                if yes("Создать нового пользователя с правами sudo?"):
                    preferred = create_account()
            elif step == 1:
                choice = select_access(initial, preferred)
                if choice != selected:
                    keys.clear()
                selected = choice
            elif step == 2:
                collect_keys(selected, keys)
            elif step == 3:
                connection = copy.deepcopy(initial)
                if selected and set(selected) != set(initial.get("allow", [])):
                    connection["allow"] = selected
                enter_port(connection)
            elif step == 4:
                firewall = copy.deepcopy(connection)
                print("Политика по умолчанию: запретить входящие, разрешить исходящие.")
                fw = "enable" if yes("Настроить UFW?", True) else None
                if fw:
                    print("Дополнительные порты утилиты:", rule_list(firewall.get("rules", [])))
                    ports = firewall.get("ssh_ports") or ssh_ports()
                    rules = parse_rules(ports)
                    if rules:
                        firewall["rules"] = sorted(set(firewall.get("rules", [])) | set(rules))
                ping = None
            elif step == 5:
                ping = ping_prompt()
            elif step == 6:
                plan = copy.deepcopy(firewall)
                ban = yes("Настроить блокировку IP после неудачных попыток входа по SSH?", True)
                if ban:
                    plan["ban"] = ban_prompt(plan)
            else:
                changeset = plan_table(plan, keys, fw, ping, ban, selected)
                if changeset is None:
                    return
                apply_fw, apply_ping, apply_ban_rules, verify_ssh = changeset
                if yes("Применить план?"):
                    apply_plan(plan, keys, apply_fw, apply_ping, apply_ban_rules)
                    if verify_ssh:
                        print("Проверьте подключение в новом сеансе и работу sudo.")
                else:
                    print("План не применён.")
                    return False
                return
        except Back:
            if not history:
                return False
            step = history.pop()
            continue
        history.append(step)
        step += 1
        if step == 2 and not selected:
            step = 3
        if step == 5 and not (fw or ufw_on()):
            step = 6


def trusted_program(path):
    check(path.is_absolute() and path.resolve() == path, "Укажите прямой абсолютный путь к файлу")
    for p in [path, *path.parents]:
        meta = p.lstat()
        check(not meta.st_uid and not meta.st_mode & 0o022, f"Нужен безопасный путь root без чужой записи: {p}")
    check(path.is_file(), "Нужен обычный файл")


def version_number(value):
    check(isinstance(value, str) and re.fullmatch(r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}", value),
          "Неверный номер версии утилиты.")
    return tuple(map(int, value.split(".")))


def program_version(data):
    versions = re.findall(rb'^VERSION = "([0-9.]+)"$', data, re.M)
    check(len(versions) == 1, "Не удалось однозначно определить версию программы.")
    value = versions[0].decode("ascii")
    version_number(value)
    return value


def installed_version(path):
    if not path.exists() and not path.is_symlink():
        return None
    trusted_program(path)
    check(path.stat().st_size <= 1048576, f"Нестандартный файл {path}.")
    return program_version(path.read_bytes())


def newer(candidate, installed):
    return installed is None or version_number(candidate) > version_number(installed)


def check_update_state():
    check(not PENDING.exists(), "Сначала восстановите настройки в пункте 14.")
    check(not UPD_PENDING.exists(), "Сначала завершите восстановление в пункте 15 → 7.")


def check_program_parents(dest):
    for parent in dest.parents:
        if parent.exists() or parent.is_symlink():
            st = parent.lstat()
            check(stat.S_ISDIR(st.st_mode) and not st.st_uid and not st.st_mode & 0o022,
                  f"Проверьте владельца и права каталога {parent}.")


@contextlib.contextmanager
def deploy_programs(programs, known):
    """Called under the menu/installer lock. Keep the originals until startup checks pass."""
    check_update_state()
    previous = {}
    for dest, data in programs.items():
        check(dest in (APP, UPD_SOURCE, UPDATES), "Неизвестный путь установки.")
        try:
            compile(data, str(dest), "exec")
        except (SyntaxError, ValueError) as exc:
            raise Problem(f"Не удалось проверить синтаксис {dest.name}: {exc}") from exc
        check_program_parents(dest)
        previous[dest] = None
        if dest.exists() or dest.is_symlink():
            trusted_program(dest)
            st = dest.stat()
            check(st.st_nlink == 1 and st.st_size <= 1048576, f"Нестандартный файл {dest}.")
            old = dest.read_bytes()
            check(old == data or hashlib.sha256(old).hexdigest() in known[dest],
                  f"Неизвестная или изменённая копия {dest}. Обновление отменено.")
            previous[dest] = (old, stat.S_IMODE(st.st_mode), (st.st_uid, st.st_gid))
    changed = []
    old_hup = signal.signal(signal.SIGHUP, signal.SIG_IGN)
    try:
        for dest, data in programs.items():
            mode = 0o700 if dest == UPD_SOURCE else 0o755
            if previous[dest] and previous[dest][:2] == (data, mode):
                continue
            changed.append(dest)
            atomic(dest, data, mode)
            trusted_program(dest)
            check(dest.read_bytes() == data, f"Ошибка проверки {dest}")
            cmd("/usr/bin/python3", "-I", dest, "--help", timeout=15)
        signal.signal(signal.SIGHUP, old_hup)
        yield
    except BaseException as error:
        failed = []
        for dest in reversed(changed):
            try:
                if previous[dest] is None:
                    dest.unlink(missing_ok=True)
                else:
                    atomic(dest, *previous[dest])
            except (OSError, Problem) as exc:
                failed.append(f"{dest}: {exc}")
        if failed:
            raise Problem("Не удалось полностью вернуть прежние файлы. " + " / ".join(failed)) from error
        if changed:
            print("Прежние файлы утилит восстановлены.")
        raise
    finally:
        signal.signal(signal.SIGHUP, old_hup)


class NoReleaseRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def release_file(filename):
    limit = 65536 if filename == "version.json" else 1048576
    check(filename in ("version.json", "vps-security.py", "vps-updates.py"), "Неизвестный файл выпуска.")
    try:
        opener = urllib.request.build_opener(NoReleaseRedirect())
        with opener.open(RELEASE_URL + filename, timeout=15) as response:
            check(response.geturl() == RELEASE_URL + filename, "Неожиданное перенаправление GitHub.")
            data = response.read(limit + 1)
    except (OSError, http.client.HTTPException) as exc:
        raise Problem(f"Не удалось загрузить {filename} с GitHub. {exc}") from exc
    check(0 < len(data) <= limit, f"Недопустимый размер файла {filename}.")
    return data


def verified_release(data):
    try:
        envelope = json.loads(data)
        release, signature = envelope["release"], envelope["signature"]
        message = json.dumps(release, sort_keys=True, separators=(",", ":"))
        check(isinstance(signature, str) and signature.isascii(), "Некорректная подпись выпуска.")
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise Problem("Не удалось прочитать version.json.") from exc
    with tempfile.TemporaryDirectory() as folder:
        signers, sig = Path(folder) / "signers", Path(folder) / "release.sig"
        signers.write_text("publisher " + RELEASE_KEY + "\n")
        sig.write_text(signature)
        test = cmd("/usr/bin/ssh-keygen", "-Y", "verify", "-f", signers, "-I", "publisher",
                   "-n", RELEASE_NAMESPACE, "-s", sig, data=message, optional=True)
        check(test.returncode == 0, "Подпись выпуска не подтверждена. Обновление отменено.")
    check(isinstance(release, dict) and set(release) == {"vps-security", "vps-updates"},
          "В version.json нет сведений об обеих утилитах.")
    for spec in release.values():
        check(isinstance(spec, dict) and isinstance(spec.get("previous"), list), "Неверный формат выпуска.")
        version_number(spec.get("version"))
        for digest in [spec.get("sha256"), *spec["previous"]]:
            check(isinstance(digest, str) and re.fullmatch("[0-9a-f]{64}", digest),
                  "Некорректная контрольная сумма выпуска.")
    return release


def download_program(name, spec):
    data = release_file(name + ".py")
    check(hashlib.sha256(data).hexdigest() == spec["sha256"],
          f"Не совпала SHA256 для {name}. Возможно, публикация ещё не завершена.")
    check(program_version(data) == spec["version"], f"Версия {name} не совпадает с version.json.")
    return data


def release_options(security, updates, bundled, release):
    main = newer(release["vps-security"]["version"], security)
    target = release["vps-updates"]["version"]
    module = newer(target, updates or bundled) and (not bundled or not newer(bundled, target))
    options = {}
    if main and module and updates:
        options[1] = "Обновить обе утилиты"
    if main:
        options[2] = "Обновить VPS Security"
    if module:
        options[3] = "Обновить VPS Updates" if updates else "Обновить файл VPS Updates в комплекте"
    return options


@contextlib.contextmanager
def updates_lock():
    # Use the same non-inheritable lock as vps-updates. Never wait for the other lock.
    secure_dir(UPD_RUNTIME)
    with (UPD_RUNTIME / "lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Problem("Выполняется задание автообновлений. Повторите позже.") from None
        yield


def apply_release(choice, release, versions):
    _, updates, bundled = versions
    check(choice in release_options(*versions, release), "Обновление недоступно.")
    check_update_state()
    main = choice in (1, 2)
    active_module = choice in (1, 3) and updates is not None
    target = release["vps-updates"]["version"]
    programs, known = {}, {}
    # A Security update also refreshes the bundled installer, never activating it.
    if active_module or choice == 3 or (main and newer(target, bundled)):
        spec = release["vps-updates"]
        payload = download_program("vps-updates", spec)
        if newer(target, bundled):
            programs[UPD_SOURCE] = payload
            known[UPD_SOURCE] = spec["previous"]
        if active_module:
            programs[UPDATES] = payload
            known[UPDATES] = spec["previous"]
    if main:
        spec = release["vps-security"]
        programs[APP] = download_program("vps-security", spec)
        known[APP] = spec["previous"]
    with updates_lock():
        check((installed_version(APP), installed_version(UPDATES), installed_version(UPD_SOURCE)) == versions,
              "Версии на сервере изменились. Откройте раздел 16 заново.")
        if active_module:
            check(UPD_SCHEDULE.is_file(), "Нет сохранённого расписания. Проверьте раздел 15.")
        with deploy_programs(programs, known):
            if main:
                print(color("Файлы проверены. Открываю новую версию VPS Security.", "32"), flush=True)
                # Both flock descriptors are closed on successful exec, never on a failed exec.
                os.execv("/usr/bin/python3", ["/usr/bin/python3", "-I", str(APP)])
    print(color("Обновление завершено.", "32"))


def utilities_menu():
    check_update_state()
    print("Проверка обновлений на GitHub…", flush=True)
    release = verified_release(release_file("version.json"))
    versions = (installed_version(APP), installed_version(UPDATES), installed_version(UPD_SOURCE))
    security, updates, bundled = versions
    check(security == VERSION, "Запустите установленную версию VPS Security.")
    table([("Утилита", "Установлено", "На GitHub"),
           ("VPS Security", security, release["vps-security"]["version"]),
           ("VPS Updates", updates or "не установлен", release["vps-updates"]["version"])])
    print("VPS Updates в комплекте:", bundled or "нет файла")
    options = release_options(*versions, release)
    if not options:
        print("Более новых версий нет. Понижение версии не выполняется.")
        return
    choice = updates_choice("Доступные обновления", options)
    if not choice:
        return False
    if not updates:
        print("Автообновления Ubuntu не будут включены. Установка модуля доступна в разделе 15.")
    elif choice == 2:
        print("Действующая версия VPS Updates не изменится.")
    else:
        print("Расписание и состояние таймеров сохранятся.")
    if not yes(options[choice] + "?"):
        return False
    apply_release(choice, release, versions)


def schedule_api(program):
    return b"SCHEDULE_API = 1" in program.read_bytes().splitlines()


def run_updates(program, *args):
    trusted_program(program)
    # Older standalone modules return 0 for both success and cancellation.
    report_cancel = (args in (("schedule",), ("install",)) and
                     b"MENU_CANCEL = 20" in program.read_bytes().splitlines())
    if report_cancel:
        args += ("--report-cancel",)
    result = cmd("/usr/bin/python3", "-I", program, *args, interactive=True, timeout=None, optional=True)
    if report_cancel and result.returncode == 20:
        return False
    if args == ("status",) and result.returncode == 3:
        return True  # Completed report with findings already printed.
    check(not result.returncode, f"vps-updates завершился с кодом {result.returncode}.")
    return True


def updates_choice(title, options):
    # Keep shortcuts stable even when an action is temporarily unavailable.
    heading(title)
    for number, label in options.items():
        print(f" {number:2}. {label}")
    print("  0. Назад")
    while True:
        value = ask("Выберите пункт", "0")
        if value == "0" or value in map(str, options):
            return int(value)
        print(color("Выберите один из показанных номеров.", "33"))


def updates_options():
    if UPD_PENDING.exists():
        return {2: "Статус и диагностика", 5: "Журнал", 7: "Восстановить прерванную операцию"}
    options = {}
    if not UPDATES.is_file():
        options[1] = "Установить модуль"
    options[2] = "Статус и диагностика"
    if UPDATES.is_file():
        options[3] = "Изменить расписание"
        options[4] = "Восстановить работу автообновлений"
    options[5] = "Журнал"
    if UPDATES.is_file() or UPD_BACKUPS.exists():
        options[6] = "Резервные копии и восстановление"
    return options


def updates_reader():
    # The bundled version can display the new UI before the active module is upgraded.
    program = UPD_SOURCE if UPD_SOURCE.is_file() else UPDATES
    check(program.is_file(), "Нет файла модуля. Повторите установку VPS Security.")
    trusted_program(program)
    check(b"MENU_API = 2" in program.read_bytes().splitlines(),
          "Обновите комплект VPS Security для новой диагностики.")
    return program


def updates_menu():
    refresh = True
    while True:
        if refresh:
            try:
                run_updates(updates_reader(), "overview")
            except MENU_ERRORS as error:
                print(color(f"Сводка автообновлений недоступна. {error}", "33"))
        if UPD_PENDING.exists():
            print(color("Автообновления: незавершённая операция. Выберите пункт 7.", "1;33"))
        i = updates_choice("Автообновления Ubuntu", updates_options())
        if not i:
            return
        menu_action("Автообновления Ubuntu", updates_action, i)
        refresh = i not in (2, 5)


def updates_action(i):
    check(i in updates_options(), "Состояние модуля изменилось. Проверьте доступные действия.")
    if i == 2:
        return run_updates(updates_reader(), "status")
    if i == 5:
        return updates_log()
    if i == 6:
        return updates_backups()
    if i == 7:
        program = UPD_SOURCE if UPD_SOURCE.is_file() else UPDATES
        check(program.is_file(), "Нет файла модуля. Повторите установку VPS Security.")
        if not yes("Вернуть состояние до прерванной операции?"):
            return False
        return run_updates(program, "recover")
    if i == 1:
        check(UPD_SOURCE.is_file(), "Нет файла комплекта. Повторите установку VPS Security.")
        print(color("При необходимости сервер перезагрузится в назначенное время.", "33"))
        if not yes("Перейти к настройке автообновлений?"):
            return False
        return run_updates(UPD_SOURCE, "install")
    trusted_program(UPDATES)
    check(schedule_api(UPDATES), "Сначала обновите модуль через раздел 16 главного меню.")
    if i == 3:
        return run_updates(UPDATES, "schedule")
    check(i == 4 and UPD_SCHEDULE.is_file(),
          "Нет сохранённого расписания. Задайте его через пункт 3.")
    print("Будут восстановлены управляемые файлы и таймеры с сохранённым расписанием.")
    if not yes("Восстановить работу автообновлений?"):
        return False
    return run_updates(UPDATES, "install", "--keep-schedule")


def journal_time(value):
    try:
        return datetime.datetime.fromisoformat(value).strftime("%d.%m.%Y %H:%M")
    except (ValueError, TypeError):
        return value if isinstance(value, str) and value else "дата неизвестна"


def updates_system_log():
    cmd("journalctl", "--no-pager", "-n", "30", "-u", "apt-daily.service",
        "-u", "apt-daily-upgrade.service", "-u", "vps-updates-guard.service",
        "-u", "vps-updates-reboot.service", interactive=True)


def updates_log():
    while True:
        heading("Последние события автообновлений")
        entries = UPD_LOG.read_text(errors="replace").splitlines()[-20:] if UPD_LOG.is_file() else []
        if not entries:
            print("В журнале модуля пока нет записей.")
        for line in entries:
            stamp, _, message = line.partition(" ")
            print(journal_time(stamp), message)
        if not choose("Журнал", ["Показать подробный журнал systemd"]):
            return False
        menu_action("Журнал", updates_system_log)


def updates_backups():
    while True:
        if UPD_PENDING.exists():
            return False
        archive = load(UPD_BACKUPS)
        check(isinstance(archive, dict), "Не удалось прочитать список резервных копий.")
        options = {}
        for number, key, label in ((1, "previous", "Вернуть предыдущие настройки"),
                                   (2, "original", "Вернуть исходные настройки и удалить модуль")):
            if key in archive:
                check(isinstance(archive[key], dict), "Повреждена запись о резервной копии.")
                options[number] = f"{label} · {journal_time(archive[key].get('date'))}"
        if not options:
            print("Резервных копий автообновлений пока нет.")
            return
        choice = updates_choice("Резервные копии и восстановление", options)
        if not choice:
            return False
        menu_action("Резервные копии и восстановление", restore_updates, choice)


def restore_updates(choice):
    check(not UPD_PENDING.exists(), "Сначала восстановите прерванную операцию.")
    program = UPDATES if UPDATES.is_file() else UPD_SOURCE
    check(program.is_file(), "Нет файла модуля. Повторите установку VPS Security.")
    trusted_program(program)
    if choice == 1:
        if not yes("Вернуть предыдущие настройки автообновлений?"):
            return False
        return run_updates(program, "restore", "previous")
    if not yes("Вернуть исходные настройки и удалить действующий модуль автообновлений?"):
        return False
    return run_updates(program, "restore", "original")


def apt_upgrade_time():
    """Only completed APT transactions that actually upgraded packages."""
    for i in range(13):
        suffix = "" if i == 0 else f".{i}"
        path = APT_LOGS / ("history.log" + suffix)
        if not path.is_file():
            path = path.with_suffix(path.suffix + ".gz")
        if not path.is_file():
            continue
        opener = gzip.open if path.suffix == ".gz" else open
        latest = None
        pending = upgraded = failed = False
        try:
            with opener(path, "rt", errors="replace") as stream:
                for line in stream:
                    if line.startswith("Start-Date:"):
                        pending, upgraded, failed = True, False, False
                    elif pending and line.startswith("Upgrade:"):
                        upgraded = bool(line.partition(":")[2].strip())
                    elif pending and line.startswith("Error:"):
                        failed = True
                    elif pending and line.startswith("End-Date:"):
                        if upgraded and not failed:
                            value = " ".join(line.partition(":")[2].split())
                            with contextlib.suppress(ValueError):
                                latest = datetime.datetime.strptime(value, "%Y-%m-%d %H:%M:%S")
                        pending = False
        except (OSError, EOFError, zlib.error):
            continue
        if latest:
            return latest.strftime("%d.%m.%Y %H:%M")
    return "нет данных в журнале APT"


def last_check_time():
    try:
        value = datetime.datetime.fromisoformat(LAST_CHECK.read_text().strip())
        return value.astimezone().strftime("%d.%m.%Y %H:%M")
    except (OSError, ValueError, OverflowError):
        return "нет данных"


def next_upgrade_time():
    timer = "apt-daily-upgrade.timer"
    if not active(timer):
        return "таймер не активен"
    value = prop(timer, "NextElapseUSecRealtime")
    match = re.search(r"(\d{4})-(\d{2})-(\d{2}) (\d{2}:\d{2}):\d{2}(?: (\S+))?", value)
    if not match:
        return "время не назначено"
    year, month, day, hm, zone = match.groups()
    return f"{day}.{month}.{year} {hm} {zone or ''}".rstrip()


def field(label, value):
    name = label + ":"
    pad = 25 if len(str(value)) + 26 <= width() else 0
    print(color(name.ljust(pad), "1") + " " + str(value))


def access_list(names):
    return ", ".join(sorted(set(names), key=lambda name: (name != "root", name))) or "по правилам системы"


def rule_list(rules):
    return ", ".join(sorted(rules, key=lambda rule: (int(re.split(r"[:/]", rule)[0]), rule))) or "—"


def root_access(e):
    mode = e.get("permitrootlogin")
    allowed = e.get("allowusers", "").split()
    if mode == "no" or "root" in e.get("denyusers", "").split():
        return "запрещён"
    if allowed and "root" not in allowed and all(re.fullmatch(r"[a-z0-9_-]+", n) for n in allowed):
        return "запрещён"
    if mode == "forced-commands-only":
        return "только заданные команды"
    if mode not in ("yes", "prohibit-password", "without-password"):
        return "не определён"
    if e.get("authenticationmethods") == "publickey" and e.get("pubkeyauthentication") == "yes":
        return "по ключу"
    if mode != "yes":
        return "пароль запрещён"
    return "разрешён"


def password_access(e):
    return {"yes": "разрешён", "no": "запрещён"}.get(e.get("passwordauthentication"), "не определён")


def system_summary():
    usage = shutil.disk_usage("/")
    field("Диск /", f"свободно {usage.free / 2**30:.2f} из {usage.total / 2**30:.2f} ГиБ")
    field("Требуется перезагрузка", "да" if REBOOT_REQUIRED.exists() else "нет")
    tcp_summary()
    if UPDATES.is_file():
        timers = ("apt-daily.timer", "apt-daily-upgrade.timer", "vps-updates-guard.timer", "vps-updates-reboot.timer")
        field("Автообновления", "таймеры активны" if all(active(t) for t in timers) else "проверьте таймеры")
        field("Последняя проверка", last_check_time())
    else:
        field("Автообновления", "модуль не установлен")
    field("Обновление пакетов", apt_upgrade_time())
    field("Следующий запуск", next_upgrade_time())


def ban_active():
    return bool(shutil.which("fail2ban-client") and active("fail2ban.service") and
                not cmd("fail2ban-client", "status", "sshd", optional=True).returncode)


def summary():
    heading(f"VPS SECURITY {VERSION} · Ubuntu {platform.freedesktop_os_release().get('VERSION_ID')}")
    try:
        ports = ssh_ports()
        session = connection_port()
        port = check_port(ports, session)
        e = effective(port=port)
        field("Порты SSH", ", ".join(map(str, ports)))
        field("Порт текущего сеанса", session or "локальный / неизвестно")
        field("Вход root", root_access(effective("root", port)))
        field("Вход по паролю", password_access(e))
        field("Список доступа SSH", access_list(e.get("allowusers", "").split()))
    except (OSError, Problem) as exc:
        print(color(f"Проверка SSH. {exc}", "33"))
    try:
        fw = ufw_on()
        field("UFW", "включён" if fw else "выключен")
        field("Ping в UFW", ping_status() if fw else "—")
        field("Порты утилиты", rule_list(load(STATE).get("rules", [])))
        field("Fail2ban для SSH", "активен" if ban_active() else "не активен")
        field("IPv6", "доступен" if Path("/proc/net/if_inet6").exists() else "проверьте ОС")
        system_summary()
    except (OSError, Problem, ValueError) as exc:
        print(color(f"Неполная сводка. {exc}", "33"))
    if PENDING.exists():
        print(color("Есть незавершённое изменение. Откройте пункт 14.", "33"))


def events():
    heading("Последние операции")
    if LOG.exists():
        print("\n".join(LOG.read_text(errors="replace").splitlines()[-15:]))
    else:
        print("Нет записей об изменениях.")
    heading("Последние загрузки сервера")
    print(out("journalctl", "--list-boots", "--no-pager", "-n", "5", optional=True) or "Нет данных.")
    heading("События SSH и плановой перезагрузки")
    print(out("journalctl", "--no-pager", "-n", "20", "-u", "ssh.service",
              "-u", "vps-updates-reboot.service", optional=True) or "Нет данных.")


def details():
    heading("Фактические настройки SSH")
    e = effective()
    for k in SSH_KEYS:
        print(k, e.get(k, "—"))
    if shutil.which("ufw"):
        print(out("ufw", "status", "verbose"))
    print("Очереди интерфейсов")
    show_queues()
    print("Активные порты TCP/UDP")
    print(out("ss", "-lntup"))
    if shutil.which("fail2ban-client"):
        print(out("fail2ban-client", "status", "sshd", optional=True))
    for k, v in net_current().items():
        print(k, v)
    if ARCHIVE.exists():
        for key, data in load(ARCHIVE).items():
            print(key, data["date"])


def audit():
    heading("Аудит без изменения настроек")
    findings = []
    try:
        sshd_test("-t")
        ports = ssh_ports()
        s = load(STATE)
        port = check_port(ports, connection_port())
        e = effective(port=port)
        if s.get("ssh_ports") and ports != sorted(s["ssh_ports"]):
            findings.append("Порты SSH отличаются от сохранённой конфигурации")
        if s.get("pending"):
            findings.append("Переход SSH ещё не подтверждён")
        if e.get("passwordauthentication") == "yes" or e.get("kbdinteractiveauthentication") == "yes":
            findings.append("Проверьте парольный или интерактивный вход SSH")
        if effective("root", port).get("permitrootlogin") == "yes":
            findings.append("Root без отдельного ограничения метода входа")
        validate_access(s, ports)
    except (OSError, Problem) as exc:
        findings.append(str(exc))
    if not ufw_on():
        findings.append("UFW не активен")
    else:
        print(out("ufw", "status", "verbose"))
        if "IPV6=yes" not in Path("/etc/default/ufw").read_text():
            findings.append("Проверьте охват IPv6 в UFW")
    if not active("fail2ban.service") or cmd("fail2ban-client", "status", "sshd", optional=True).returncode:
        findings.append("Нет активной защиты sshd в Fail2ban")
    for key, expected in load(STATE).get("tcp", {}).get("targets", {}).items():
        if kernel_value(key) != expected:
            findings.append(f"TCP: ожидается {key} = {expected}. Проверьте пункт 10 и файлы sysctl.")
    if shutil.which("docker") and Path("/var/run/docker.sock").exists():
        # Restrict inspection to the server's own daemon.
        docker = cmd("docker", "--host=unix:///var/run/docker.sock", "ps", "--format",
                     "{{.Names}} {{.Ports}}", optional=True, timeout=15)
        if docker.returncode:
            findings.append("Не удалось проверить Docker")
        for line in docker.stdout.splitlines():
            if "->" in line:
                findings.append("Проверьте публикации Docker, они могут обходить UFW: " + line)
    heading("Результаты проверки")
    for item in findings:
        print("  •", item)
    if not findings:
        print("По выполненным проверкам замечаний нет")
    print("Внешняя доступность портов и облачный файрвол не проверяются.")


def port_action():
    s = load(STATE)
    if s.get("pending") and s["pending"] == connection_port():
        return finish_pending(s)
    enter_port(s)
    if s == load(STATE) or not yes(f"Применить порты SSH {s['ssh_ports']}?"):
        return False
    apply_plan(s)


def ping_menu():
    while True:
        ping = ping_prompt()
        if ping is None:
            return
        menu_action("Входящий ping IPv4 и IPv6", ping_action, ping)


def ping_action(ping):
    if ufw_on() and ping_status() == ("разрешён" if ping else "заблокирован"):
        print("Изменения не требуются.")
    else:
        apply_plan(load(STATE), ping=ping)


def menu():
    items = ("Первоначальная настройка", "Пользователи и sudo",
             "SSH-ключи", "Сменить SSH-порт", "Доступ SSH для root и пользователей",
             "UFW и порты", "Fail2ban", "Ping", "Дополнительная защита", "BBR и очередь TCP",
             "Журнал и перезагрузки", "Аудит без изменений", "Подробные настройки",
             "Резервные копии и восстановление", "Автообновления Ubuntu", "Обновление утилит")
    actions = {1: full, 4: port_action, 11: events, 12: audit, 13: details, 14: backups,
               16: utilities_menu}
    submenus = {2: users_menu, 3: keys_menu, 5: access_menu, 6: firewall_menu, 7: f2b_menu,
                8: ping_menu, 9: extras_menu, 10: bbr_menu, 15: updates_menu}
    first = True
    while True:
        try:
            summary()
            if first and not PENDING.exists():
                first = False
                menu_action(None, finish_pending, load(STATE))
            i = main_menu(items)
            if not i:
                return
            gold_heading(f"Раздел {i} · {items[i - 1]}")
            check(not PENDING.exists() or i in (11, 12, 13, 14), "Сначала восстановите настройки в пункте 14")
            if i in submenus:
                submenus[i]()
            else:
                menu_action(None, actions[i])
        except Back:
            continue
        except MENU_ERRORS as exc:
            print(color(f"Ошибка. {exc}", "31"))
            pause_result()
        except (Cancel, KeyboardInterrupt):
            print(color("\nНастройка отменена.", "33"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("menu", "install", "audit", "status", "recover"), nargs="?", default="menu")
    args = parser.parse_args()
    check(os.geteuid() == 0, "Используйте sudo или root")
    os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C.UTF-8", SYSTEMD_COLORS="0",
                      DEBIAN_FRONTEND="noninteractive")
    for k in ("APT_CONFIG", "SYSTEMD_UNIT_PATH", "SYSTEMD_HOST", "DOCKER_HOST", "DOCKER_CONTEXT"):
        os.environ.pop(k, None)
    os.environ.pop("TZ", None)
    time.tzset()
    os.umask(0o022)
    info = platform.freedesktop_os_release()
    check(info["ID"] == "ubuntu" and info["VERSION_ID"] in ("22.04", "24.04", "26.04"),
          "Нужна Ubuntu Server 22.04, 24.04 или 26.04 LTS")
    check(Path("/proc/1/comm").read_text().strip() == "systemd", "Нужен работающий systemd")
    if args.action in ("audit", "status"):
        summary()
        audit() if args.action == "audit" else details()
        return
    secure_dir(BASE)
    with (BASE / "lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Problem("Другая копия vps-security уже запущена") from None
        if args.action == "install":
            if APP.exists():
                check(b'"""Interactive security setup for Ubuntu Server.' in APP.read_bytes()[:200],
                      "Путь программы уже занят")
            atomic(APP, Path(__file__).read_text(encoding="utf-8-sig").encode(), 0o755)
            print("Установлено", APP, "· для запуска используйте sudo vps-security")
            return
        setup_terminal()
        if args.action == "recover":
            check(PENDING.exists(), "Нет незавершённой операции")
            backups()
            return
        print("Enter — предложенное значение, < — назад, ! — отменить настройку.")
        menu()


if __name__ == "__main__":
    try:
        main()
    except (Problem, ValueError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f"Ошибка: {error}")
    except (KeyboardInterrupt, EOFError):
        sys.exit("\nВыход")
