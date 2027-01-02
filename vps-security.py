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
import runpy
import select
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

VERSION = "1.6.0"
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


UNKNOWN = "не удалось определить"


def current_heading():
    heading("Текущие настройки")


def divider():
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
    if title:
        heading(title)
    else:
        divider()
    for i, item in enumerate(items, 1):
        print(f" {i:2}. {item}")
    print("  0. Назад")
    return read_choice(len(items), default)


def main_menu(items):
    sections = {1: "Начало работы", 2: "Пользователи и SSH", 6: "Защита и сеть",
                11: "Проверка и восстановление", 15: "Обновления", 17: "Конфигурации"}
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
        if sum(columns) + 2 * (len(columns) - 1) <= size:
            line = "  ".join(v.ljust(n) for v, n in zip(row, columns)).rstrip()
            if not index:
                print(color(line, "1;36"))
            elif changes and row[-1] != UNCHANGED:
                print(color(line, "1;33"))
            elif changes:
                print(line)
            else:
                print(color(line, "1"))
        elif index:
            print(color(row[0], "1;36"))
            for column, (label, value) in enumerate(zip(rows[0][1:], row[1:]), 1):
                highlight = changes and column == 2 and value != UNCHANGED
                field(label, value, indent=2, tone="1;33" if highlight else "1")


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
    names = [p.pw_name for p in pwd.getpwall() if p.pw_name in local
            and (p.pw_name == "root" or 1000 <= p.pw_uid < 65534)
            and re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", p.pw_name)]
    return sorted(names, key=lambda n: (n != "root", not admin(n), n))


def role(name):
    return "root" if name == "root" else "sudo" if admin(name) else "обычные"


def show_users():
    current_heading()
    table([("Пользователь", "UID", "Права")] + [
        (n, str(account(n).pw_uid), role(n))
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
    # Keep pre-1.5 settings intact until the owner confirms the transition.
    if s.get("allow"):
        lines += ["PermitRootLogin " + ("prohibit-password" if "root" in s["allow"] else "no"),
                  "AllowUsers " + " ".join(s["allow"]), "AuthenticationMethods publickey",
                  "PubkeyAuthentication yes", "PasswordAuthentication no", "KbdInteractiveAuthentication no"]
    if s.get("blocked"):
        lines.append("DenyUsers " + " ".join(s["blocked"]))
    if s.get("password_off"):
        lines += ["PasswordAuthentication no", "KbdInteractiveAuthentication no"]
    elif s.get("password_on"):
        lines += ["PasswordAuthentication yes", "KbdInteractiveAuthentication no"]
    # Carry forward the old release's unmanaged lines until explicit retirement.
    if s.get("hard") and SSHD.exists():
        owned = {"port", "x11forwarding", *SSH_KEYS}
        lines.extend(line for line in SSHD.read_text().splitlines()
                     if line.strip() and line.split()[0].lower() not in owned | {"match"})
    x11 = s.get("x11", False if s.get("hard") else None)
    if x11 is not None:
        lines.append("X11Forwarding " + ("yes" if x11 else "no"))
    # Match sections go last. Never replace a third-party AuthenticationMethods rule.
    for name, enabled in sorted(s.get("password_users", {}).items()):
        lines.append("Match User " + username(name))
        lines.append("    PasswordAuthentication " + ("yes" if enabled else "no"))
        lines.append("    KbdInteractiveAuthentication no")
        if enabled and name == "root":
            lines.append("    PermitRootLogin yes")
    return "\n".join(lines) + "\n"


def socket_text(ports):
    lines = ["[Socket]", "ListenStream=", "BindIPv6Only=ipv6-only"]
    for p in ports:
        lines.append(f"ListenStream=0.0.0.0:{p}")
        if Path("/proc/net/if_inet6").exists():
            lines.append(f"ListenStream=[::]:{p}")
    return "\n".join(lines) + "\n"


def legacy_rules(s):
    return bool(s.get("allow") or s.get("blocked"))


def login_policy(s):
    return tuple(s.get(k) for k in ("allow", "blocked", "password_off", "password_on", "password_users"))


def needs_admin_key(before, s):
    if s.get("password_off") and not before.get("password_off"):
        return True
    previous = before.get("password_users", {})
    current = s.get("password_users", {})
    return previous != current and any(
        admin(n) and not current.get(n) and previous.get(n) != current.get(n)
        for n in users() if n in previous or n in current)


def login_permitted(name, e):
    allowed = e.get("allowusers", "").split()
    denied = e.get("denyusers", "").split()
    # Complex Match, group and pattern rules cannot prove a fallback login.
    return (not e.get("allowgroups") and not e.get("denygroups")
            and (not allowed or name in allowed) and name not in denied
            and all(re.fullmatch(r"[a-z_][a-z0-9_-]*", n) for n in denied)
            and (name != "root" or e.get("permitrootlogin") in
                 ("yes", "without-password", "prohibit-password")))


def accepts_key(name, e):
    return (login_permitted(name, e) and e.get("pubkeyauthentication") == "yes"
            and ".ssh/authorized_keys" in e.get("authorizedkeysfile", "").split()
            and bool(set(e.get("authenticationmethods", "").split()) & {"any", "publickey"}))


def administrator_key(ports, exclude=None):
    for name in users():
        if name == exclude or not admin(name):
            continue
        try:
            shell = account(name).pw_shell
            if (Path(shell).name not in ("false", "nologin") and os.access(shell, os.X_OK)
                    and key_list(lines_for(name))
                    and all(accepts_key(name, effective(name, port)) for port in ports)):
                return name
        except MENU_ERRORS:
            continue
    return None


def require_admin_key(ports, exclude=None):
    check(administrator_key(ports, exclude),
          "Нужен проверенный SSH-ключ у root или пользователя с правами sudo. Проверьте раздел 3.")


def password_status(name, e):
    if (name == "root" and e.get("permitrootlogin") != "yes"
            or name in e.get("denyusers", "").split()):
        return "запрещён"
    methods = e.get("authenticationmethods", "any").split()
    if e.get("kbdinteractiveauthentication") == "yes":
        return "проверить PAM"
    if e.get("passwordauthentication") == "no" or methods == ["publickey"]:
        return "запрещён"
    if not login_permitted(name, e) or not set(methods) & {"any", "password"}:
        return "проверить"
    return password_access(e)


def validate_passwords(s, ports):
    overrides = s.get("password_users", {})
    if s.get("password_on"):
        for port in ports:
            check(effective(port=port).get("passwordauthentication") == "yes",
                  "Не удалось включить вход по паролю. Проверьте конфигурацию SSH.")
    if not overrides and not s.get("password_off"):
        return
    names = set(overrides)
    if s.get("password_off"):
        names.update(users())
    for port in ports:
        if s.get("password_off"):
            e = effective(port=port)
            check(e.get("passwordauthentication") == e.get("kbdinteractiveauthentication") == "no",
                  "Не удалось отключить парольный вход по умолчанию.")
        for name in sorted(names):
            e = effective(name, port)
            wanted = overrides.get(name, False)
            check(e.get("passwordauthentication") == ("yes" if wanted else "no")
                  and e.get("kbdinteractiveauthentication") == "no"
                  and (not wanted or password_status(name, e) == "разрешён"),
                  f"Конфликт правил пароля для {name} на порту {port}. Проверьте настройки OpenSSH.")


def validate_access(s, ports):
    validate_passwords(s, ports)
    allowed = s.get("allow", [])
    blocked = s.get("blocked", [])
    check(not set(allowed) & set(blocked), "Пользователь одновременно разрешён и заблокирован")
    if allowed:
        check(any(admin(n) and key_list(lines_for(n)) for n in allowed),
              "Нужен хотя бы один администратор с ключом")
    for n in allowed:
        p = account(n)
        check(Path(p.pw_shell).name not in ("false", "nologin") and os.access(p.pw_shell, os.X_OK),
              f"У пользователя {n} нет рабочей оболочки")
        # Individual users may intentionally have no keys.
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


def ufw_view():
    if not shutil.which("ufw"):
        return "не установлен", ""
    try:
        status = out("ufw", "status", "verbose")
    except MENU_ERRORS:
        return UNKNOWN, ""
    if status.startswith("Status: active"):
        return "включён", status
    return ("выключен" if status.startswith("Status: inactive") else UNKNOWN), ""


def ufw_policy(status, direction):
    match = re.search(r"\b(allow|deny|reject) \(" + direction + r"\)", status)
    if not match:
        return UNKNOWN
    return {"allow": "разрешены", "deny": "запрещены", "reject": "отклоняются"}[match[1]]


def ufw_inbound(status):
    """Keep the destination, protocol, interface and source of every incoming permission."""
    rules = {}
    for line in status.splitlines():
        # Verbose output expands application profiles to their actual ports.
        line = line.partition("#")[0].strip()
        match = re.fullmatch(r"(.+?)\s+(ALLOW|LIMIT)\s+IN\s+(.+)", line)
        if not match:
            continue
        target, action, source = match.groups()
        family = "IPv6" if "(v6)" in line or re.search(r":[a-fA-F0-9]*:", line) else "IPv4"
        target = target.replace(" (v6)", "").replace("Anywhere", "все порты")
        source = re.sub(r"\s+\(log(?:-all)?\)$", "", source.replace(" (v6)", ""))
        if source != "Anywhere":
            target += " от " + source
        if action == "LIMIT":
            target += " (лимит)"
        rules.setdefault(target, set()).add(family)
    if not rules:
        return "нет явных разрешений" if "Default:" in status else UNKNOWN
    return ", ".join(t if len(families) == 2 else f"{t} [{next(iter(families))}]"
                     for t, families in rules.items())


def show_firewall(saved=None, *, compact=False):
    state, status = ufw_view()
    if not compact:
        current_heading()
    field("UFW", state)
    if status:
        if not compact:
            field("Входящие по умолчанию", ufw_policy(status, "incoming"))
            field("Исходящие по умолчанию", ufw_policy(status, "outgoing"))
        elif ufw_policy(status, "incoming") != "запрещены":
            field("Входящие по умолчанию", ufw_policy(status, "incoming"))
    if not compact:
        try:
            ports = ", ".join(f"{p}/tcp" for p in ssh_ports())
        except MENU_ERRORS:
            ports = UNKNOWN
        field("Порты SSH", ports)
    if status:
        field("Разрешённые порты UFW", ufw_inbound(status))
        if re.search(r"(?m)^[^#\n]+\s(?:DENY|REJECT) IN\s", status):
            print("Есть запрещающие правила. Порядок правил смотрите в разделе 13.")
    if saved is not None:
        field("Список утилиты", rule_list(saved))
    return state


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
    return parse_ping_rule(path.read_text(), ipv6)


def parse_ping_rule(text, ipv6):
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
        v = allow.get(("ipv4", "ipv6")[i]) if isinstance(allow, dict) else allow
        if v is None:
            continue
        status, match = ping_rule(path, i == 1)
        check(match, f"Ping в {path}: {status}. Проверьте входящие правила ICMP.")
        action = "ACCEPT" if v else "DROP"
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
    if mode == "disable":
        if ufw_on():
            cmd("ufw", "--force", "disable")
            check(not ufw_on(), "Не удалось отключить UFW")
        return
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
    ping_changed = isinstance(ping, dict) or ping is not None and ping_status() != ("разрешён" if ping else "заблокирован")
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
        current_heading()
        tcp_summary()
        field("Алгоритмы ядра", kernel_value(AVAILABLE) or UNKNOWN)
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
        items = []
        for group, (title, _) in EXTRAS.items():
            try:
                status = extra_status(group, live)
            except MENU_ERRORS:
                status = UNKNOWN
            items.append(f"{title:<16}  " + color(status, "1"))
        if s.get("hard"):
            items.append("Снять прежний профиль SSH 1.2, сохранив настройку X11")
        i = choose("Текущие настройки", items)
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
    field(title, extra_status(group, live))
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
        i = choose("Доступные резервные копии", [("Исходные" if k == "original" else "Предыдущие") +
                                             " · " + color(db[k]["date"], "1") for k in names])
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
        if UPD_SOURCE.is_file():
            updates_api("wait_apt")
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


def apply_plan(s, keys=None, fw=None, ping=None, ban=False, net=None, rename=None, bbr=None, *, automated=False):
    before = load(STATE)
    previous_keys = {u: lines_for(u) for u in keys or {}}
    keys = {u: lines for u, lines in (keys or {}).items() if lines != previous_keys[u]}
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
    if ssh and ssh_text(before).strip():
        check(SSHD.is_file() and not SSHD.is_symlink() and SSHD.read_text() == ssh_text(before),
              f"Файл {SSHD} изменён вне программы. Сначала проверьте его вручную.")
    removing_key = any(admin(n) and set(key_list(previous_keys[n]).values()) - set(key_list(lines).values())
                       for n, lines in keys.items())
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
    remove_old = external_ports(old, ports) if ports_changed and requires_ufw and not automated else set()
    scopes = {k for k, v in (("ssh", ssh), ("ufw", requires_ufw), ("ban", ban), ("net", net), ("bbr", bbr)) if v}
    if not scopes and not keys and s == before:
        print("Ничего менять не требуется")
        return
    with changes(scopes, keys, rename, net[0] if net and not isinstance(net, dict) else None) as backup:
        if requires_ufw:
            for group in s.get("network_original", {}):
                sync_ufw_sysctl(group, True)
        for name, lines in keys.items():
            check(previous_keys[name] == lines_for(name), f"{name}: список ключей изменился. Повторите настройку.")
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
            if (removing_key or needs_admin_key(before, s) or (ports_changed and s.get("password_off"))
                    or (automated and s.get("password_off"))):
                require_admin_key(ports)
            for name in keys:
                if key_list(keys[name]) and not all(accepts_key(name, effective(name, p)) for p in ports):
                    check(not automated, f"{name}: ключ не разрешён действующими правилами SSH.")
                    print(color(f"{name}: проверьте правила OpenSSH. Вход по этому ключу не подтверждён.", "33"))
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
        if isinstance(net, dict):
            for group, value in net.items():
                net_apply(s, group, value)
        elif net:
            net_apply(s, *net)
        if bbr:
            bbr_apply(s, bbr)
            if automated and bbr == "enable-fq":
                check(kernel_value(QDISC) == "fq", "Не удалось выбрать очередь fq.")
        if s != before:
            save(STATE, s)
    print(color("Настройки применены.", "32"))


def enter_port(s):
    current = ssh_ports()
    current_heading()
    field("Порты SSH", ", ".join(map(str, current)))
    field("Порт текущего сеанса", connection_port() or "локальный / неизвестно")
    if s.get("pending"):
        field("Ожидает подтверждения", s["pending"])
    divider()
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
    current_heading()
    field("Прежние порты SSH", ", ".join(map(str, old)))
    field("Ожидает подтверждения", new)
    field("Порт текущего сеанса", connection_port() or "локальный / неизвестно")
    divider()
    if connection_port() == new and new in ssh_ports():
        if yes(f"Текущий SSH-сеанс использует {new}. Закрыть прежние порты {old}?"):
            s["ssh_ports"] = [new]
            s.pop("pending")
            apply_plan(s)
        else:
            return False
    else:
        print(f"Для подтверждения войдите через {new} и откройте меню. Для ручной смены — пункт 4.")


def pick_users(names, *, multiple=True, wizard=False):
    def parse(value):
        if not value or value == "0":
            if wizard and not value:
                return []
            raise Back
        items = value.split(",") if multiple else [value]
        return list(dict.fromkeys(names[number(item.strip(), 1, len(names)) - 1] for item in items))

    prompt = "Номера пользователей через запятую (например, 1,2)" if multiple else "Номер пользователя"
    if wizard:
        prompt += ". Enter — оставить ключи"
    else:
        prompt += " (Enter — назад)"
    return validated(prompt, parse)


def key_table():
    current_heading()
    names = users()
    rows = [("№", "Пользователь", "Права", "SSH-ключей")]
    extra = False
    for i, name in enumerate(names, 1):
        try:
            lines = lines_for(name)
            known = key_list(lines)
            other = any(j not in known and line.strip() and not line.lstrip().startswith("#")
                        for j, line in enumerate(lines))
            extra |= other
            count = str(len(known)) + ("*" if other else "")
        except MENU_ERRORS:
            count = "проверить"
        rows.append((str(i), name, role(name), count))
    table(rows)
    if extra:
        print("* Есть дополнительные записи с опциями или неизвестного формата. Они сохранены.")
    return names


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
    print("Проверены SSH-ключи:", access_list(selected))


def add_keys(names):
    keys = {}
    collect_keys(names, keys)
    if not keys:
        return
    if not yes("Добавить SSH-ключи для " + access_list(keys) + "?"):
        return False
    apply_plan(load(STATE), keys)


def keys_menu():
    while True:
        names = key_table()
        option = choose("SSH-ключи", ["Добавить SSH-ключ", "Заменить SSH-ключ",
                                      "Удалить SSH-ключ", "Просмотреть SSH-ключи"])
        if not option:
            return
        menu_action("SSH-ключи", key_action, names, option)


def key_action(names, option):
    selected = pick_users(names, multiple=option == 1)
    if option == 1:
        return add_keys(selected)
    name = selected[0]
    lines = lines_for(name).copy()
    known = key_list(lines)
    print(f"SSH-ключи · {name}")
    for i, (idx, fingerprint) in enumerate(known.items(), 1):
        print(f"  {i}. {lines[idx].split()[0]}  {fingerprint}")
    if not known:
        print("Нет обычных SSH-ключей.")
    print("Строки с опциями или ограничениями не изменяются.")
    if option == 4 or not known:
        return
    choice = validated("Номер ключа", lambda v: number(v, 1, len(known)))
    idx = list(known)[choice - 1]
    original = lines.copy()
    lines.pop(idx)
    if option == 2:
        def replacement(value):
            new = add_key(lines, value)
            check(len(new) > len(lines), "Этот ключ уже установлен. Выберите другой ключ.")
            return new
        lines = validated("Вставьте новый публичный SSH-ключ", replacement)
        if check_key(lines[-1]) == known[idx]:
            print("Этот ключ уже установлен. Изменения не требуются.")
            return
        print("Отпечаток нового ключа:", check_key(lines[-1]))
    elif not key_list(lines):
        print(color(f"Для {name} будет удалён последний обычный SSH-ключ.", "33"))
        if admin(name):
            require_admin_key(ssh_ports(), exclude=name)
    if not yes(f"Применить изменения для {name}?"):
        return False
    check(original == lines_for(name), "Список ключей изменился. Выберите ключ заново.")
    apply_plan(load(STATE), {name: lines})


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


BAN_FIELDS = (
    ("tries", "Попыток входа", "maxretry", "Сколько неудачных попыток до блокировки?", 7, 100),
    ("window", "Период подсчёта", "findtime", "За сколько минут считать попытки?", 10, 525600),
    ("minutes", "Блокировка", "bantime", "Длительность блокировки в минутах", 30, 525600),
)


def ban_status():
    if not shutil.which("fail2ban-client"):
        return "не установлен", "—"
    try:
        result = cmd("fail2ban-client", "status", "sshd", optional=True, timeout=5)
        if result.returncode:
            if ("does not exist" in result.stdout + result.stderr
                    or prop("fail2ban.service", "ActiveState") in ("inactive", "failed")):
                return "не активен", "—"
            return UNKNOWN, UNKNOWN
        count = re.search(r"Currently banned:\s*(\d+)", result.stdout)
        return "активен", count[1] if count else UNKNOWN
    except MENU_ERRORS:
        return UNKNOWN, UNKNOWN


def ban_values():
    result = {}
    for key, _, command, *_ in BAN_FIELDS:
        try:
            raw = out("fail2ban-client", "get", "sshd", command, timeout=5)
        except MENU_ERRORS:
            continue
        if re.fullmatch(r"-?[0-9]+", raw):
            result[key] = int(raw)
    return result


def ban_value(key, value):
    if value is None:
        return UNKNOWN
    if key == "tries":
        return str(value)
    if value < 0:
        return "бессрочно" if key == "minutes" else UNKNOWN
    return f"{value // 60} мин" if value % 60 == 0 else f"{value} с"


def show_ban():
    current_heading()
    status, count = ban_status()
    field("Fail2ban для SSH", status)
    if status == "активен":
        values = ban_values()
        for key, label, *_ in BAN_FIELDS:
            field(label, ban_value(key, values.get(key)))
        field("Заблокировано IP", count)


def ban_prompt():
    print("Enter — значения программы в квадратных скобках.")
    settings = {"enabled": True}
    for key, _, _, question, default, limit in BAN_FIELDS:
        settings[key] = validated(question, lambda v, upper=limit: number(v, 1, upper), str(default))
    return settings


def f2b_menu():
    while True:
        s = load(STATE)
        show_ban()
        opt = choose("Fail2ban", ["Включить / настроить защиту SSH", "Отключить только защиту SSH",
                                "Снять блокировку с IP", "Проверить конфигурацию и статус"])
        if not opt:
            return
        menu_action("Fail2ban", f2b_action, opt, s)


def f2b_action(opt, s):
    if opt in (1, 2):
        if opt == 1:
            s["ban"] = ban_prompt()
            b = s["ban"]
            field("Будет применено", f'попыток за {b["window"]} мин — {b["tries"]}, блокировка на {b["minutes"]} мин')
        else:
            check("ban" in s, "Утилита пока не управляет защитой sshd")
            s["ban"]["enabled"] = False
        if yes("Применить параметры Fail2ban?"):
            apply_plan(s, ban=True)
        else:
            return False
    elif opt == 3:
        blocked = out("fail2ban-client", "get", "sshd", "banip", timeout=5)
        field("Заблокированные IP", blocked or "нет")
        if not blocked:
            return
        ip = str(validated("IP-адрес", ipaddress.ip_address))
        if yes("Разблокировать " + ip + "?"):
            print(out("fail2ban-client", "set", "sshd", "unbanip", ip))
        else:
            return False
    elif opt == 4:
        print(out("fail2ban-client", "-t"))
        print(out("fail2ban-client", "status"))
        print(out("fail2ban-client", "status", "sshd", optional=True))


def firewall_menu():
    while True:
        s = load(STATE)
        existing = set(s.get("rules", []))
        show_firewall(existing)
        print("Удаление и замена касаются только списка утилиты. Полные правила — в разделе 13.")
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
    field("Список утилиты после изменения", rule_list(s.get("rules", [])))
    if mode == "enable":
        print("UFW будет включён. Входящие по умолчанию запрещены, исходящие разрешены.")
    if yes("Применить?"):
        apply_plan(s, fw=mode)
    else:
        return False


def ping_values(running):
    for index, version in enumerate(("IPv4", "IPv6")):
        try:
            saved = ping_rule(PING_FILES[index], bool(index))[0]
        except MENU_ERRORS:
            saved = UNKNOWN
        if not running:
            yield version, saved
            continue
        program, chain = (("iptables", "ufw-before-input"), ("ip6tables", "ufw6-before-input"))[index]
        try:
            raw = out(program, "-w", "2", "-S", chain, timeout=5)
            # iptables -S inserts an explicit match module before --icmp[v6]-type.
            raw = re.sub(r" -m (?:icmp|icmp6|ipv6-icmp) (?=--icmp)", " ", raw)
            live = parse_ping_rule(raw, bool(index))[0]
        except MENU_ERRORS:
            live = UNKNOWN
        yield version, live if saved == live else f"{live} (в файле: {saved})"


def show_ping(running=True):
    for version, value in ping_values(running):
        field("Входящий Ping " + version, value)


def ping_prompt():
    current_heading()
    state, _ = ufw_view()
    if state != "включён":
        field("UFW", state)
        print("Показаны настройки файлов UFW. Действие правил не подтверждено.")
    show_ping(state == "включён")
    i = choose(None, ["Разрешить", "Блокировать", "Оставить как есть"], "3")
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


def create_account(name=""):
    if not name:
        name = validated("Имя нового пользователя", available_name)
    else:
        available_name(name)
    print(color("Учётная запись создаётся сразу и сохранится при отмене мастера.", "33"))
    if not yes(f"Создать пользователя {name} с правами sudo?"):
        raise Back
    packages(["sudo"])
    cmd("useradd", "-m", "-U", "-s", "/bin/bash", "-G", "sudo", name)
    try:
        explain_password(name, True)
        set_password(name)
    except BaseException:
        print(f"Пользователь {name} уже создан. Пароль можно задать в меню 2 → 3.")
        if cmd("gpasswd", "-d", name, "sudo", optional=True).returncode:
            print(color(f"Не удалось исключить {name} из группы sudo. Проверьте права в пункте 2.", "31"))
        else:
            print(f"{name} исключён из группы sudo. Вернуть членство можно в меню 2 → 4.")
        raise
    log(f"Создан пользователь {name} с правами sudo")
    return name


def password(name):
    account(name)
    explain_password(name, admin(name))
    if not yes(f"Изменить системный пароль пользователя {name}?"):
        return False
    set_password(name)
    log("Локальный пароль изменён: " + name)


def rename_settings(s, old, new):
    rules = s.get("password_users", {})
    check(new not in rules, "Для нового имени уже существует правило пароля SSH.")
    if old in rules:
        rules[new] = rules.pop(old)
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
                # Keep the canonical block order for the next edit after restoring a backup.
                blocks = re.split(r"(?m)(?=^Match User )", content)
                if len(blocks) > 1:
                    prefix = blocks[0]
                    renamed = [re.sub(r"^Match User " + re.escape(old) + r"\n", "Match User " + new + "\n", b)
                               for b in blocks[1:]]
                    content = prefix + "".join(sorted(renamed))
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


def select_account(action):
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
        if action == 5 and not administrator_key(ssh_ports(), exclude=name):
            continue
        role = "Главный администратор" if name == "root" else (
            "Пользователь с правами sudo" if sudo else "Обычный пользователь")
        names.append(name)
        labels.append(f"{name} — {role}")
    if not names:
        reasons = {
            2: "Нет пользователей для переименования. Завершите их активные сеансы и процессы.",
            4: "Нет пользователей, которых можно добавить в sudo.",
            5: "Нужен другой администратор с проверенным SSH-ключом и подходящий участник группы sudo.",
        }
        raise Problem(reasons.get(action, "Нет подходящих локальных пользователей."))
    choice = choose("Выберите пользователя", labels)
    if not choice:
        raise Back
    return names[choice - 1]


def users_menu():
    while True:
        show_users()
        i = choose("Пользователи", ["Создать пользователя с правами sudo", "Переименовать", "Изменить пароль",
                                   "Добавить в sudo", "Исключить из sudo"])
        if not i:
            return
        menu_action("Пользователи", user_action, i)


def user_action(i):
    if i == 1:
        name = create_account()
        print(f"Пользователь {name} создан.")
        if yes("Сразу добавить публичный SSH-ключ?", True):
            return add_keys([name])
        return
    name = select_account(i)
    if i == 3:
        return password(name)
    check(name != "root", "Это действие недоступно для root.")
    account(name)
    if i == 2:
        return rename_user(name)
    elif i in (4, 5):
        if i == 5:
            require_admin_key(ssh_ports(), exclude=name)
            check(account(name).pw_gid != grp.getgrnam("sudo").gr_gid, "sudo — основная группа")
        question = f"Добавить {name} в группу sudo?" if i == 4 else f"Исключить {name} из группы sudo?"
        if yes(question):
            cmd("gpasswd", "-a" if i == 4 else "-d", name, "sudo")
            log(f"sudo {name}: {admin(name)}")
            print("Изменения вступят в силу в новых сеансах. Собственные правила sudoers не меняются.")
        else:
            return False


def password_table(s):
    current_heading()
    names = users()
    ports = ssh_ports()
    rows = [("№", "Пользователь", "Права", "Вход по паролю")]
    for i, name in enumerate(names, 1):
        by_port = {}
        for port in ports:
            try:
                by_port[port] = password_status(name, effective(name, port))
            except MENU_ERRORS:
                by_port[port] = UNKNOWN
        values = set(by_port.values())
        status = values.pop() if len(values) == 1 else ", ".join(f"{p} — {v}" for p, v in by_port.items())
        rows.append((str(i), name, role(name), status))
    table(rows)
    print("Показаны правила OpenSSH. Системные пароли и права sudo сохраняются.")
    if legacy_rules(s):
        print(color("Действуют ограничения прежней версии. Переход требует подтверждения.", "33"))
    return names


def change_password_rules(s, option, names):
    selected = pick_users(names) if option in (2, 3) else []
    if legacy_rules(s):
        print("Прежняя версия ограничивает список пользователей SSH.")
        if s.get("allow"):
            print("Ранее разрешены:", access_list(s["allow"]))
        if s.get("blocked"):
            print("Заблокированы:", access_list(s["blocked"]))
        print(color("После снятия ограничений другие пользователи, включая root, могут войти "
                    "со своими ключами. Пароль по умолчанию останется запрещён.", "33"))
        if not yes("Снять прежние ограничения утилиты и перейти на новые правила?"):
            return False
        s.pop("allow", None)
        s.pop("blocked", None)
        s["password_off"] = True
    if option == 1:
        s.pop("password_on", None)
        s["password_off"] = True
        s.pop("password_users", None)
    if option == 2 and "root" in selected:
        check(all(effective("root", port).get("permitrootlogin") in
                  ("yes", "without-password", "prohibit-password") for port in ssh_ports()),
              "Прямой вход root ограничен. Проверьте правила OpenSSH или сначала снимите прежние ограничения.")
        print(color("Внимание! Пароль root позволит войти напрямую с полными правами.", "33"))
        if not yes("Разрешить вход по SSH с паролем для root?"):
            return False
    for name in selected:
        if option == 2:
            status = out("passwd", "-S", name).split()
            check(len(status) > 1 and status[1] == "P",
                  f"{name}: нет действующего пароля. Проверьте учётную запись в разделе 2.")
        if option == 3 and s.get("password_off"):
            s.get("password_users", {}).pop(name, None)
        else:
            s.setdefault("password_users", {})[name] = option == 2
    if selected and option == 2:
        print("У остальных пользователей правила пароля сохраняются.")
        print("Разрешение останется в силе до ручного отключения через раздел 5.")
    if not s.get("password_users"):
        s.pop("password_users", None)
    return True


def password_plan(old, s, row):
    if legacy_rules(old) and not legacy_rules(s):
        row("Ограничения прежней версии", "действуют", "снять")
    if s.get("password_off") and not old.get("password_off"):
        row("Пароль SSH по умолчанию", password_access(effective()), "запретить")
    previous, current = (v.get("password_users", {}) for v in (old, s))
    for name in sorted(previous.keys() | current.keys()):
        if previous.get(name) != current.get(name):
            row(f"Пароль SSH · {name}", password_status(name, effective(name)),
                "разрешить" if current.get(name) else "запретить")


def password_action(option, names):
    old = load(STATE)
    s = copy.deepcopy(old)
    if not change_password_rules(s, option, names):
        return False
    if s == old:
        validate_passwords(s, ssh_ports())
        print("Изменения не требуются.")
        return
    rows = [("Параметр", "Сейчас", "После")]
    password_plan(old, s, lambda *r: rows.append(r))
    table(rows, changes=True)
    print("Изменения вступят в силу на всех портах SSH. Не закрывайте текущий сеанс.")
    if not yes("Применить настройки входа по SSH с паролем?"):
        return False
    apply_plan(s)


PASSWORD_OPTIONS = ["Запретить вход по паролю для всех", "Разрешить вход по паролю выбранным пользователям",
                    "Запретить вход по паролю выбранным пользователям"]


def password_menu():
    while True:
        s = load(STATE)
        names = password_table(s)
        options = PASSWORD_OPTIONS.copy()
        if legacy_rules(s):
            options.append("Снять ограничения прежней версии и сохранить запрет паролей")
        option = choose("Вход по SSH с паролем", options)
        if not option:
            return
        menu_action("Вход по SSH с паролем", password_action, option, names)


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


def plan_table(s, keys, fw, ping, ban, selected):
    old = load(STATE)
    ports = ssh_ports()
    planned = s["ssh_ports"] if s.get("ssh_ports") != old.get("ssh_ports") else ports
    port_change = planned != ports
    rows = [("Параметр", "Сейчас", "После")]

    def row(label, current, target=None):
        rows.append((label, current, target if target is not None and target != current else UNCHANGED))

    access_change = login_policy(old) != login_policy(s)
    if not access_change and not port_change and not keys and (legacy_rules(s) or s.get("password_off")
                                                              or s.get("password_users")):
        validate_access(s, ports)
    for name in selected or []:
        lines = lines_for(name)
        if keys.get(name) == lines:
            keys.pop(name)
        row(f"Ключи · {name}", str(len(key_list(lines))), str(len(key_list(keys.get(name, lines)))))
    row("Порты SSH", ", ".join(map(str, ports)), ", ".join(map(str, planned)))
    if s.get("pending") != old.get("pending"):
        row("Переход SSH", str(old.get("pending", "—")), str(s.get("pending", "—")))

    password_plan(old, s, row)
    state, status = ufw_view()
    active_fw = bool(status)
    check(state != UNKNOWN or not (fw or port_change or ping is not None),
          "Не удалось определить состояние UFW. Проверьте раздел 6 перед изменением правил.")
    row("UFW", state, "включён" if fw else None)
    if active_fw:
        field("Сейчас разрешено в UFW", ufw_inbound(status))
        divider()
    if s.get("rules") != old.get("rules"):
        row("Список утилиты", rule_list(old.get("rules", [])), rule_list(s.get("rules", [])))
    if fw and active_fw:
        defaults_ok = "deny (incoming)" in status and "allow (outgoing)" in status
        if not defaults_ok:
            row("Входящие UFW", ufw_policy(status, "incoming"), "запрещены")
            row("Исходящие UFW", ufw_policy(status, "outgoing"), "разрешены")
        wanted = set(s.get("rules", [])) | {f"{p}/tcp" for p in planned}
        missing = missing_ufw_rules(wanted, status)
        if missing:
            row("Открыть в UFW", "нет полного разрешения", rule_list(missing))
        if defaults_ok and not missing and s.get("rules") == old.get("rules"):
            fw = None
    elif fw:
        row("Открыть в UFW", "—", rule_list(set(s.get("rules", [])) | {f"{p}/tcp" for p in planned}))
    current_ping = ping_status() if ping is not None else None
    next_ping = {None: None, True: "разрешён", False: "заблокирован"}[ping]
    if next_ping is not None and next_ping == current_ping:
        ping = None

    status, _ = ban_status()
    running = status == "активен"
    row("Fail2ban · SSH", status, "активен" if ban else None)
    live = ban_values() if running else {}
    matches = running
    for key, label, *_ in BAN_FIELDS:
        factor = 1 if key == "tries" else 60
        current = ban_value(key, live.get(key)) if running else "—"
        if ban:
            target = s["ban"][key] * factor
            matches = matches and live.get(key) == target
            row(label, current, ban_value(key, target))
        elif running:
            row(label, current)
    if ban:
        settings = s["ban"]
        configured = (settings == old.get("ban") and JAIL.exists()
                      and JAIL.read_text() == ban_config(planned, settings))
        enabled = running and prop("fail2ban.service", "UnitFileState") == "enabled"
        if running and not enabled:
            row("Автозапуск Fail2ban", "не включён", "включён")
        if running and not configured:
            row("Файл Fail2ban", "другая конфигурация", "обновить")
        if configured and enabled and matches:
            ban = False

    if active_fw or fw:
        for version, value in ping_values(active_fw):
            label = "Ping " if active_fw else "В файле Ping "
            row(label + version, value, next_ping if ping is not None else None)
            if ping is None and next_ping and active_fw and value != next_ping:
                print(f"{version}: в файле UFW уже задано выбранное значение. Проверьте действующие правила.")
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
        print("Правила входа по паролю изменятся сразу на всех портах SSH.")
    return fw, ping, ban, bool(access_change or port_change or keys)


SETUP_TITLES = ("Пользователи и sudo", "SSH-ключи", "Порт SSH", "Вход по SSH с паролем",
                "UFW и порты", "Fail2ban", "Ping")


def full():
    initial = load(STATE)
    titles = (*SETUP_TITLES, "План изменений")
    print("Enter — предложенное значение, < — предыдущий шаг, ! — отменить мастер.")
    selected = []
    keys = {}
    fw = ping = ban = None
    history = []
    step = 0
    while True:
        gold_heading(f"Шаг {step + 1} из {len(titles)} · {titles[step]}")
        try:
            if step == 0:
                show_users()
                divider()
                if yes("Создать нового пользователя с правами sudo?"):
                    create_account()
            elif step == 1:
                keys.clear()
                names = key_table()
                divider()
                print("Выберите пользователей для проверки или добавления SSH-ключей.")
                selected = pick_users(names, wizard=True)
                try:
                    collect_keys(selected, keys)
                except Back:
                    continue
            elif step == 2:
                ports_plan = copy.deepcopy(initial)
                enter_port(ports_plan)
            elif step == 3:
                connection = copy.deepcopy(ports_plan)
                names = password_table(initial)
                print("Перед отключением пароля проверьте вход по SSH-ключу.")
                option = choose("Вход по SSH с паролем", PASSWORD_OPTIONS + ["Оставить текущие настройки"], "4")
                if not option:
                    raise Back
                if option != 4:
                    try:
                        if not change_password_rules(connection, option, names):
                            continue
                    except Back:
                        continue
            elif step == 4:
                firewall = copy.deepcopy(connection)
                show_firewall()
                divider()
                print("При настройке UFW входящие по умолчанию запрещаются, исходящие разрешаются.")
                fw = "enable" if yes("Настроить UFW?", True) else None
                if fw:
                    if firewall.get("rules"):
                        field("Сохранено в утилите", rule_list(firewall["rules"]))
                    ports = firewall.get("ssh_ports") or ssh_ports()
                    rules = parse_rules(ports)
                    if rules:
                        firewall["rules"] = sorted(set(firewall.get("rules", [])) | set(rules))
                ping = None
            elif step == 5:
                plan = copy.deepcopy(firewall)
                show_ban()
                divider()
                ban = yes("Настроить Fail2ban для SSH?", True)
                if ban:
                    plan["ban"] = ban_prompt()
            elif step == 6:
                ping = ping_prompt()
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
        if step == 6 and not (fw or ufw_on()):
            step = 7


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
    heading("Версии утилит")
    table([("Утилита", "Установлено", "На GitHub"),
           ("VPS Security", security, release["vps-security"]["version"]),
           ("VPS Updates", updates or "не установлен", release["vps-updates"]["version"])])
    field("VPS Updates в комплекте", bundled or "нет файла")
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
                options[number] = label + " · " + color(journal_time(archive[key].get("date")), "1")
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
    zone_name = None
    if UPDATES.is_file() and UPD_SCHEDULE.is_file():
        with contextlib.suppress(Problem, OSError, ValueError):
            zone_name = updates_api("load_schedule").get("timezone")
    if zone_name:
        value = out("env", "TZ=" + zone_name, "systemctl", "show", timer, "-p",
                    "NextElapseUSecRealtime", "--value", optional=True)
    else:
        value = prop(timer, "NextElapseUSecRealtime")
    match = re.search(r"(\d{4})-(\d{2})-(\d{2}) (\d{2}:\d{2}):\d{2}(?: (\S+))?", value)
    if not match:
        return "время не назначено"
    year, month, day, hm, zone = match.groups()
    return f"{day}.{month}.{year} {hm} {zone or ''}".rstrip()


def field(label, value, *, indent=0, tone="1"):
    name = " " * indent + label + ":"
    value = str(value)
    size = width()
    if len(name) + 1 + len(value) <= size:
        pad = 25 if not indent and len(value) + 26 <= size else 0
        print(name.ljust(pad), color(value, tone))
    else:
        print(textwrap.fill(name, size, break_on_hyphens=False))
        for line in textwrap.wrap(value, size - 2, break_on_hyphens=False):
            print("  " + color(line, tone))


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
        field("Пароль SSH по умолчанию", password_access(e))
        s = load(STATE)
        if s.get("password_users"):
            field("Личные правила пароля", "см. раздел 5")
        if legacy_rules(s):
            field("Прежние правила SSH", "сохранены · раздел 5")
    except (OSError, Problem, ValueError) as exc:
        print(color(f"Проверка SSH. {exc}", "33"))
    try:
        fw = show_firewall(compact=True)
        if fw == "включён":
            show_ping()
        field("Fail2ban для SSH", ban_status()[0])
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
    password_table(load(STATE))
    heading("Правила UFW")
    if shutil.which("ufw"):
        print(out("ufw", "status", "verbose"))
        heading("Сохранённые команды UFW")
        print(out("ufw", "show", "added"))
    else:
        print("UFW не установлен.")
    print("Очереди интерфейсов")
    show_queues()
    print("Активные порты TCP/UDP")
    print(out("ss", "-lntup"))
    show_ban()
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
        for name in s.get("password_users", {}):
            permitted = [str(p) for p in ports if password_status(name, effective(name, p)) == "разрешён"]
            if permitted:
                findings.append(f"Разрешён вход по SSH с паролем для {name}, порты " + ", ".join(permitted))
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
    status, _ = ban_status()
    if status != "активен":
        findings.append("Fail2ban для SSH: " + status)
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
    desired = "разрешён" if ping else "заблокирован"
    if ufw_on() and ping_status() == desired:
        if all(value == desired for _, value in ping_values(True)):
            print("Изменения не требуются.")
        else:
            print("В файлах UFW уже задано выбранное значение. Проверьте действующие правила IPv4 и IPv6.")
    else:
        apply_plan(load(STATE), ping=ping)


# Versioned deployment profiles. Keep secrets in memory, separate from settings.json.
PROFILE_LIMIT = 256 * 1024
PROFILE_FAILURES = MENU_ERRORS + (KeyboardInterrupt,)
PROFILE_DIR = Path("/etc/vps-security/configs")
EXTRA_NAMES = {"x11_forwarding": "x11", "icmp_redirect": "accept_redirects",
               "source_routing": "accept_source_route", "syn_cookies": "tcp_syncookies"}
BAN_NAMES = {"attempts": "tries", "interval_minutes": "window", "ban_minutes": "minutes"}
PROFILE_FIELDS = {
    "ssh": {"port": int, "close_old_ports": bool, "password_login": bool,
            "password_exceptions": list, "keys": list},
    "ufw": {"enabled": bool, "ports": list},
    "ping": {"ipv4": bool, "ipv6": bool},
    "fail2ban": {"enabled": bool, **dict.fromkeys(BAN_NAMES, int)},
    "extra_security": dict.fromkeys(EXTRA_NAMES, bool),
    "bbr": {"enabled": bool, "fq": bool},
    "updates": {"enabled": bool, "timezone": str, "check": str, "refresh": str,
                "upgrade": str, "reboot": str, "boot_minutes": int},
}


def updates_api(method, *args):
    # Reuse the same schedule parser, lock and rollback code as section 15.
    trusted_program(UPD_SOURCE)
    api = runpy.run_path(str(UPD_SOURCE))
    check(method in api, "Обновите комплект VPS Updates в разделе 16.")
    try:
        return api[method](*args)
    except (RuntimeError, ValueError) as error:
        raise Problem(str(error)) from None


def profile_json(data):
    def unique(pairs):
        obj = dict(pairs)
        check(len(obj) == len(pairs), "В JSON повторяется имя поля.")
        return obj

    check(len(data) <= PROFILE_LIMIT, "Максимальный размер конфигурации — 256 КиБ.")
    try:
        return json.loads(data.decode("utf-8-sig"), object_pairs_hook=unique)
    except json.JSONDecodeError as error:
        raise Problem(f"Ошибка JSON, строка {error.lineno}, столбец {error.colno}.") from None
    except (UnicodeError, RecursionError, ValueError):
        raise Problem("Неверная кодировка UTF-8 или слишком сложный JSON.") from None


def profile_fields(obj, schema, label):
    check(type(obj) is dict, f"{label} должен быть объектом JSON.")
    result = {}
    for key, value in obj.items():
        check(key in schema, f"{label}: неизвестное поле {ascii(key)[:70]}.")
        if value is None:
            continue
        check(type(value) is schema[key], f"{label}.{key}: неверный тип значения.")
        if isinstance(value, str):
            check(value and value.isprintable(), f"{label}.{key}: нужна непустая строка без управляющих символов.")
        if isinstance(value, list):
            check(len(value) <= 256, f"{label}.{key}: слишком много элементов.")
        result[key] = value
    return result


def profile_names(items):
    check(all(type(n) is str for n in items) and len(items) == len(set(items)),
          "Нужны имена пользователей без повторений.")
    return [username(n) for n in items]


def validate_profile(obj):
    profile = profile_fields(obj, {"config_version": int, "name": str, "users": list,
                                   **dict.fromkeys(PROFILE_FIELDS, dict)}, "Конфигурация")
    check(profile.get("config_version") == 1, "Требуется config_version со значением 1.")
    check(len(profile.get("name", "")) <= 100, "Слишком длинное название конфигурации.")
    for key, schema in PROFILE_FIELDS.items():
        profile[key] = profile_fields(profile.get(key, {}), schema, key)
    entries = []
    for item in profile.get("users", []):
        user = profile_fields(item, {"name": str, "sudo": bool, "password_hash": str,
                                     "change_password": bool}, "users")
        name = username(user.get("name", ""))
        check(name != "root", "Ключ root задаётся через ssh.keys. Для смены пароля root используйте 2 → 3.")
        check(not user.get("change_password") or user.get("password_hash"),
              f"{name}: change_password требует password_hash.")
        if "password_hash" in user:
            check(re.fullmatch(r"\$(?:6\$(?:rounds=[1-9][0-9]{3,5}\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}"
                               r"|y\$[./A-Za-z0-9]{3,11}\$[./A-Za-z0-9]{1,86}\$[./A-Za-z0-9]{43})",
                               user["password_hash"]), f"{name}: нужен хеш SHA-512 crypt ($6$) или yescrypt ($y$).")
        entries.append(user)
    profile_names([item["name"] for item in entries])
    profile["users"] = entries
    ssh = profile["ssh"]
    check("close_old_ports" not in ssh or "port" in ssh, "Для close_old_ports укажите ssh.port.")
    if "port" in ssh:
        number(str(ssh["port"]))
    if "password_exceptions" in ssh:
        check("password_login" in ssh, "Для исключений укажите общее правило password_login.")
        profile_names(ssh["password_exceptions"])
    assignments = []
    for item in ssh.get("keys", []):
        entry = profile_fields(item, {"users": list, "key": str}, "ssh.keys")
        check(entry.get("users") and entry.get("key"), "Для ключа укажите users и key.")
        profile_names(entry["users"])
        check_key(entry["key"])
        assignments.append(entry)
    ssh["keys"] = assignments
    fw = profile["ufw"]
    if "ports" in fw:
        check(all(type(v) is str and re.fullmatch(r"[0-9]+(?:[:-][0-9]+)?(?:/tcp|/udp)?", v)
                  for v in fw["ports"]), "Укажите порты строками, например 443/tcp.")
        fw["ports"] = port_rules(",".join(fw["ports"]))
    check(fw.get("enabled") is not False or not (profile["ping"] or fw.get("ports")),
          "Отключение UFW несовместимо с настройкой Ping или добавлением портов.")
    for field_name, (_, _, _, _, _, maximum) in zip(BAN_NAMES, BAN_FIELDS):
        if field_name in profile["fail2ban"]:
            number(str(profile["fail2ban"][field_name]), upper=maximum)
    bbr = profile["bbr"]
    check("fq" not in bbr or bbr.get("enabled") is True or bbr == {"enabled": False, "fq": False},
          "Для выбора очереди fq включите BBR.")
    return profile


def plan_accounts(entries, existing):
    accounts = []
    for item in entries:
        name = item["name"]
        new = name not in existing
        if new:
            available_name(name)
            check(item.get("password_hash"), f"{name}: для создания нужен password_hash. Добавьте его локально.")
        else:
            account(name)
        role_change = item.get("sudo")
        if role_change == (not new and admin(name)):
            role_change = None
        if role_change is False:
            check(account(name).pw_gid != grp.getgrnam("sudo").gr_gid, "sudo — основная группа.")
        change = new or item.get("change_password", False)
        accounts.append((name, new, role_change, item.get("password_hash") if change else None))
    return accounts


def plan_keys(assignments, names, existing):
    original, targets = {}, {}
    for item in assignments:
        for name in item["users"]:
            check(name in names, f"{name}: получатель SSH-ключа не указан в users и не существует.")
            if name not in original:
                original[name] = lines_for(name) if name in existing else []
                targets[name] = original[name]
            targets[name] = add_key(targets[name], item["key"])
    return original, targets


def plan_connection(s, ssh, accounts, names, current):
    ports = current
    if "port" in ssh:
        port = ssh["port"]
        ports = [port] if ssh.get("close_old_ports") else sorted(set(current + [port]))
        if ports != current:
            check_switch(ports, current)
            s["ssh_ports"] = ports
        if len(ports) > 1:
            s["ssh_ports"] = ports
            s["pending"] = port
        else:
            s.pop("pending", None)
    if "password_login" in ssh:
        check(not legacy_rules(s), "Сначала проверьте прежние ограничения в разделе 5.")
        allow = ssh["password_login"]
        s.pop("password_off" if allow else "password_on", None)
        s["password_on" if allow else "password_off"] = True
        if "password_exceptions" in ssh:
            overrides = {name: not allow for name in ssh["password_exceptions"]}
            check(set(overrides) <= names, "Неизвестный пользователь в password_exceptions.")
            if overrides:
                s["password_users"] = overrides
            else:
                s.pop("password_users", None)
        for name, enabled in s.get("password_users", {}).items():
            if enabled:
                if not any(n == name and h for n, _, _, h in accounts):
                    check(out("passwd", "-S", name).split()[1:2] == ["P"], f"{name}: нет действующего пароля.")
                if name == "root":
                    check(SSH_RUNTIME.is_dir(), "Не удалось проверить ограничения root. Проверьте ssh.service.")
                    check(all(login_permitted(name, effective(name, p)) for p in current),
                          "Вход root ограничен действующими правилами.")
    return ports


def plan_firewall(s, options, ping, ports):
    if not options and not ping:
        return None, None
    state, status = ufw_view()
    check(state != UNKNOWN, "Не удалось проверить UFW.")
    if options.get("enabled") is False:
        return ("disable" if status else None), None
    mode = "enable" if options.get("enabled") else None
    check(mode or status or not (ping or options.get("ports")), "Для новых правил и Ping включите UFW.")
    port_set = set(s.get("rules", [])) | set(options.get("ports", []))
    check(not any(overlaps(r, p) for r in port_set for p in ports), "Порт SSH указывается отдельно от UFW.")
    if port_set:
        s["rules"] = sorted(port_set)
    if options.get("ports") and not mode:
        mode = "rules"
    if mode and state != "не установлен":
        rows = ufw_rules()
        for rule in port_set | {f"{p}/tcp" for p in ports}:
            check_foreign_rules(rule, rows)
            check(not any(len(r) >= 3 and r[2] in (rule, rule.split("/")[0]) and r[1] != "allow"
                          for r in rows), f"Конфликт UFW для {rule}")
    if mode and status:
        wanted = port_set | {f"{p}/tcp" for p in ports}
        if (not missing_ufw_rules(wanted, status) and
                (mode == "rules" or "deny (incoming)" in status and "allow (outgoing)" in status)):
            mode = None
    edits = {}
    for i, family in enumerate(("ipv4", "ipv6")):
        if family in ping:
            value, match = ping_rule(PING_FILES[i], bool(i))
            check(match or state == "не установлен", f"Ping {family}: {value}. Проверьте раздел 8.")
            if value != ("разрешён" if ping[family] else "заблокирован"):
                edits[family] = ping[family]
    return mode, edits or None


def plan_ban(s, options, ports):
    if not options:
        return False
    old = s.get("ban", {})
    running = ban_status()[0] == "активен"
    if not old and not options.get("enabled") and not running:
        check(options == {"enabled": False}, "Для установки Fail2ban укажите enabled = true.")
        return False
    live = ban_values() if running else {}
    settings = {"enabled": options.get("enabled", old.get("enabled", running))}
    for key, (internal, _, _, _, default, maximum) in zip(BAN_NAMES, BAN_FIELDS):
        factor = 1 if internal == "tries" else 60
        if internal in live and key not in options:
            check(live[internal] % factor == 0, f"Укажите целое число минут в {key}.")
            settings[internal] = number(str(live[internal] // factor), upper=maximum)
        else:
            settings[internal] = options.get(key, old.get(internal, default))
    s["ban"] = settings
    return not (old == settings and JAIL.exists() and JAIL.read_text() == ban_config(ports, settings)
                and running == settings["enabled"] and (not running or (
                    prop("fail2ban.service", "UnitFileState") == "enabled"
                    and all(live.get(k) == settings[k] * (1 if k == "tries" else 60) for k in BAN_NAMES.values()))))


def plan_extras(s, extras):
    changeset = {}
    live = net_current() if any(k != "x11_forwarding" for k in extras) else {}
    for name, value in extras.items():
        group = EXTRA_NAMES[name]
        if group == "x11":
            s["x11"] = value
        else:
            status = extra_status(group, live)
            check(status not in ("нет данных", "недоступно"), f"Не удалось прочитать {name}.")
            if group not in s.get("network_original", {}) or status != ("включено" if value else "выключено"):
                changeset[group] = value
    return changeset


def plan_tcp(s, options):
    if "enabled" not in options:
        return None
    live = tcp_defaults()
    check(CC in live, "Настройки TCP недоступны.")
    if not options["enabled"]:
        if live[CC] == "bbr" or s.get("tcp", {}).get("targets", {}).get(CC) == "bbr":
            return "disable"
        return None
    check(live[CC] == "bbr" or "bbr" in kernel_value(AVAILABLE).split() or can_load("tcp_bbr"),
          "BBR недоступен на этом сервере.")
    fq = options.get("fq")
    if fq:
        check(live.get(QDISC) in ("fq", "fq_codel", "pfifo_fast"), "Проверьте доступность fq.")
    if live[CC] != "bbr" or fq and live.get(QDISC) != "fq":
        return "enable-fq" if fq else "enable"
    return None


def profile_plan(profile):
    check(not PENDING.exists(), "Сначала завершите восстановление в разделе 14.")
    before = load(STATE)
    s = copy.deepcopy(before)
    existing = set(users())
    accounts = plan_accounts(profile["users"], existing)
    names = existing | {entry[0] for entry in accounts}
    ssh = profile["ssh"]
    original, keys = plan_keys(ssh["keys"], names, existing)
    current = ssh_ports() if (any(ssh.values()) or "password_login" in ssh or profile["ufw"]
                              or profile["fail2ban"] or "x11_forwarding" in profile["extra_security"]
                              or any(role is False for _, _, role, _ in accounts)) else []
    ports = plan_connection(s, ssh, accounts, names, current)
    fw, ping = plan_firewall(s, profile["ufw"], profile["ping"], ports)
    ban = plan_ban(s, profile["fail2ban"], ports)
    net = plan_extras(s, profile["extra_security"])
    bbr = plan_tcp(s, profile["bbr"])
    if not before and not ARCHIVE.exists() and (current or net or bbr):
        check(not any(p.exists() or p.is_symlink() for p in (SSHD, SOCKET, SYSCTL, JAIL)),
              "Есть одноимённые конфигурации без истории. Проверьте их перед первой настройкой.")
    if current and before.get("ssh_ports"):
        check(current == sorted(before["ssh_ports"]), "Порты изменены вне утилиты. Проверьте пункт 4.")
    if current != ports:
        if "ban" not in s and shutil.which("fail2ban-client") and active("fail2ban.service"):
            check(cmd("fail2ban-client", "status", "sshd", optional=True).returncode,
                  "Сторонняя защита sshd. Проверьте раздел 7.")
        check(not any(overlaps(r, p) for r in s.get("rules", []) for p in ports),
              "Конфликт SSH и дополнительных портов UFW.")
    if ssh_text(s) != ssh_text(before) or (current and ssh_text(s).strip()):
        check(not SSHD.is_symlink() and (SSHD.read_text() == ssh_text(before) if SSHD.exists()
                                        else not ssh_text(before).strip()), "Проверьте файл настроек SSH.")
    if current and SSH_RUNTIME.is_dir():
        sshd_test("-t")
        for name in keys:
            check(all(accepts_key(name, effective(name, p)) for p in ports),
                  f"{name}: правила OpenSSH не разрешают вход по ключу на выбранных портах.")
        if ssh_text(s) == ssh_text(before) and "password_login" in ssh:
            validate_passwords(s, ports)
    demote = {n for n, _, role, _ in accounts if role is False}
    if demote or needs_admin_key(before, s) or (s.get("password_off") and ("password_login" in ssh or ports != current)):
        admins = {n for n in existing if admin(n)} - demote
        admins.update(n for n, _, role, _ in accounts if role)
        def usable(name):
            if name in existing:
                shell = account(name).pw_shell
                if Path(shell).name in ("false", "nologin") or not os.access(shell, os.X_OK):
                    return False
            if not key_list(keys[name] if name in keys else lines_for(name)):
                return False
            return not SSH_RUNTIME.is_dir() or all(accepts_key(name, effective(name, p)) for p in ports)

        check(any(usable(n) for n in sorted(admins, key=lambda n: n not in keys)),
              "Нужен SSH-ключ у root или пользователя с правами sudo.")
    updates = updates_api("profile_plan", profile["updates"]) if profile["updates"] else None
    return dict(before=before, state=s, accounts=accounts, original=original, keys=keys, current=current,
                ports=ports, fw=fw, ping=ping, ban=ban, net=net, bbr=bbr, updates=updates)


def preview_profile(profile, plan):
    heading("План изменений · " + profile.get("name", "Конфигурация сервера"))
    state = plan["state"]
    for name, new, role_change, password in plan["accounts"]:
        values = ["создать" if new else "существует"]
        if role_change is not None:
            values.append("добавить в sudo" if role_change else "убрать из sudo")
        if password:
            values.append("установить пароль" if new else "сменить пароль")
        else:
            values.append("пароль не менять")
        field(name, ", ".join(values))
    for entry in profile["ssh"]["keys"]:
        fp = check_key(entry["key"])
        for name in entry["users"]:
            action = "уже есть" if fp in key_list(plan["original"][name]).values() else "добавить"
            field("SSH-ключ · " + name, action + " " + fp)
    if plan["ports"]:
        field("Порты SSH", ", ".join(map(str, plan["current"])) + " → " + ", ".join(map(str, plan["ports"])))
    if plan["ports"] != plan["current"]:
        print(color("Проверьте доступность нового порта в панели хостинга. Внешний доступ не проверяется.", "33"))
        if state.get("pending"):
            field("Подтверждение порта", state["pending"])
    if "password_login" in profile["ssh"]:
        field("Пароль SSH", "разрешить" if profile["ssh"]["password_login"] else "запретить")
        if "password_exceptions" in profile["ssh"]:
            for name in sorted(plan["before"].get("password_users", {}).keys() - state.get("password_users", {}).keys()):
                field("Исключение · " + name, "снять")
        for name, allow in state.get("password_users", {}).items():
            field("Исключение · " + name, "разрешить" if allow else "запретить")
    if profile["ufw"]:
        field("UFW", {"enable": "включить, входящие запретить, исходящие разрешить",
                      "rules": "добавить правила", "disable": "отключить", None: UNCHANGED}[plan["fw"]])
        field("Дополнительные порты", rule_list(state.get("rules", [])))
    for family, allowed in profile["ping"].items():
        field("Ping " + family.replace("ip", "IP"), "разрешить" if allowed else "запретить")
    if profile["fail2ban"]:
        ban = state.get("ban", {})
        field("Fail2ban", (f'{ban["tries"]} за {ban["window"]} мин, блокировка {ban["minutes"]} мин'
                            if ban.get("enabled") else "отключить защиту SSH"))
    if not profile["extra_security"]:
        field("Дополнительная защита", UNCHANGED)
    for name, value in profile["extra_security"].items():
        field(EXTRAS[EXTRA_NAMES[name]][0], "включить" if value else "выключить")
    if profile["bbr"]:
        field("BBR", {"enable": "включить", "enable-fq": "включить с fq",
                      "disable": "отключить", None: UNCHANGED}[plan["bbr"]])
    if plan["updates"]:
        action, schedule = plan["updates"]
        if schedule:
            heading("Автообновления Ubuntu")
            if UPDATES.is_file():
                old_plan = updates_api("load_schedule")
                if old_plan != schedule:
                    print("Текущее расписание")
                    updates_api("show_schedule", old_plan)
                    print("Новое расписание")
            updates_api("show_schedule", schedule)
            print("После успешного цикла возможна перезагрузка по расписанию.")
        elif action == "original":
            field("VPS Updates", "снять настройки модуля и вернуть исходные таймеры Ubuntu")
        else:
            field("VPS Updates", UNCHANGED)
    print(color("Проверка конфигурации пройдена.", "32"))


def apply_accounts(accounts):
    for name, new, role_change, password in accounts:
        if new:
            available_name(name)
            cmd("useradd", "-m", "-U", "-s", "/bin/bash", name)
            log(f"Создан пользователь {name}")
        account(name)
        if password:
            result = cmd("chpasswd", "-e", data=f"{name}:{password}\n", optional=True)
            check(not result.returncode, f"{name}: не удалось установить пароль.")
        if role_change:
            cmd("gpasswd", "-a", name, "sudo")
            check(admin(name), f"{name}: не удалось добавить в sudo.")
        if new or role_change or password:
            print(color("[OK] Учётная запись " + name, "32"))


def apply_profile(profile, plan):
    check(not PENDING.exists() and load(STATE) == plan["before"], "Настройки изменились. Повторите проверку.")
    for name, new, _, _ in plan["accounts"]:
        if new:
            available_name(name)
        else:
            account(name)
    if plan["current"]:
        check(ssh_ports() == plan["current"], "Порты SSH изменились. Повторите проверку.")
    required = []
    if plan["fw"] or plan["ping"]:
        required.append("ufw")
    if plan["ban"]:
        required.extend(("fail2ban", "python3-systemd", "nftables"))
    if any(role for _, _, role, _ in plan["accounts"]):
        required.append("sudo")
    if required:
        packages(required)
    apply_accounts(plan["accounts"])
    for name, lines in plan["original"].items():
        check(lines_for(name) == lines, f"{name}: список ключей изменился. Повторите проверку.")
    if any((plan["state"] != plan["before"], plan["keys"], plan["fw"], plan["ping"],
            plan["ban"], plan["net"], plan["bbr"])):
        apply_plan(plan["state"], plan["keys"], plan["fw"], plan["ping"], plan["ban"],
                   net=plan["net"], bbr=plan["bbr"], automated=True)
    for name, _, role_change, _ in plan["accounts"]:
        if role_change is False:
            require_admin_key(plan["ports"], exclude=name)
            cmd("gpasswd", "-d", name, "sudo")
            check(not admin(name), f"{name}: проверьте группу sudo.")
    if plan["keys"]:
        for name in plan["keys"]:
            print(color("[OK] SSH-ключи · " + name, "32"))
    for title, requested in (("UFW", plan["fw"]), ("Fail2ban", plan["ban"]), ("Ping", plan["ping"]),
                             ("Дополнительная защита", profile["extra_security"]), ("BBR", plan["bbr"])):
        if requested:
            print(color("[OK] " + title, "32"))
    if plan["ports"]:
        field("Порты SSH", ", ".join(map(str, plan["ports"])))
        print("Проверьте вход в новом сеансе. Доступ извне не проверялся.")
    if plan["updates"]:
        updates_api("apply_profile", profile["updates"], plan["updates"])
        if plan["updates"][0] == "install":
            print(color("[OK] Автообновления Ubuntu · 4 таймера", "32"))
    print(color("Настройка завершена.", "32"))


def run_profile(data, *, dry=False, assume_yes=False):
    profile = validate_profile(profile_json(data))
    plan = profile_plan(profile)
    preview_profile(profile, plan)
    if dry:
        print("Только проверка. Изменений нет.")
        return
    if not assume_yes and not yes("Применить конфигурацию?"):
        print("Отменено. Изменений нет.")
        return
    try:
        apply_profile(profile, plan)
    except PROFILE_FAILURES:
        print(color("Настройка не завершена. Проверьте уже выполненные шаги, учётные записи и разделы 14 и 15.", "31"))
        raise


def export_keys(names):
    by_key = {}
    for name in names:
        lines = lines_for(name)
        for i in key_list(lines):
            # Do not publish comments, forced commands or other authorized_keys options.
            key = " ".join(lines[i].split()[:2])
            recipients = by_key.setdefault(key, [])
            if name not in recipients:
                recipients.append(name)
    return [{"users": names, "key": key} for key, names in by_key.items()]


def exported_rules(s, ports):
    rules = set(s.get("rules", []))
    if shutil.which("ufw"):
        for row in ufw_rules():
            if (len(row) == 3 or len(row) == 5 and row[3] == "comment") and row[:2] == ["ufw", "allow"]:
                if re.fullmatch(r"[0-9]+(?::[0-9]+)?/(tcp|udp)", row[2]):
                    rules.update(port_rules(row[2]))
    return sorted(r for r in rules if not any(overlaps(r, p) for p in ports))


def export_profile():
    check(not PENDING.exists(), "Сначала завершите восстановление в разделе 14.")
    s = load(STATE)
    names = users()
    ports = ssh_ports()
    check(SSH_RUNTIME.is_dir(), "Не запущен SSH. Проверьте состояние ssh.service.")
    default = {effective(port=p).get("passwordauthentication") for p in ports}
    login = default == {"yes"} if default in ({"yes"}, {"no"}) else None
    exceptions = s.get("password_users", {})
    if legacy_rules(s) or any(v == login for v in exceptions.values()):
        login = None
    ssh = {"port": ports[0] if len(ports) == 1 else None,
           "close_old_ports": True if len(ports) == 1 else None, "password_login": login,
           "password_exceptions": sorted(exceptions) if login is not None else None, "keys": export_keys(names)}
    firewall = ufw_on()
    ping = {k.lower(): {"разрешён": True, "заблокирован": False}.get(v) if firewall else None
            for k, v in ping_values(firewall)}
    extra = {}
    for name, group in EXTRA_NAMES.items():
        value = None
        if group == "x11" and "x11" in s:
            value = {"разрешено": True, "запрещено": False}.get(extra_status(group, {}))
        elif group in s.get("network_original", {}):
            value = {"включено": True, "выключено": False}.get(extra_status(group, net_current()))
        extra[name] = value
    status = ban_status()[0]
    ban = {"enabled": {"активен": True, "не активен": False}.get(status)}
    if ban["enabled"]:
        live = ban_values()
        for key, param in BAN_NAMES.items():
            factor = 1 if param == "tries" else 60
            value = live.get(param, 0)
            ban[key] = value // factor if value > 0 and not value % factor else None
    tcp = tcp_defaults()
    updates = {"enabled": None}
    if UPDATES.is_file() and UPD_SCHEDULE.is_file():
        raw = updates_api("encode_schedule", updates_api("load_schedule"))
        updates = {"enabled": True, "check": raw.pop("guard"), **raw}
    return {"config_version": 1, "name": "VPS",
            "users": [{"name": n, "sudo": admin(n), "change_password": False} for n in names if n != "root"],
            "ssh": ssh, "ufw": {"enabled": firewall if shutil.which("ufw") else None,
                               "ports": exported_rules(s, ports) if firewall else []},
            "fail2ban": ban, "ping": ping, "extra_security": extra,
            "bbr": {"enabled": tcp[CC] == "bbr" if CC in tcp else None,
                    "fq": tcp.get(QDISC) == "fq" if tcp.get(CC) == "bbr" else None},
            "updates": updates}


def snippet(text):
    return ('installer=$(curl -fsSL ' + RELEASE_URL + 'install.sh) &&\n'
            'bash -c "$installer" install.sh --config - --yes <<\'VPS_CONFIG\'\n'
            + text + '\nVPS_CONFIG')


def export_text(as_snippet=False):
    text = json.dumps(export_profile(), ensure_ascii=False, indent=2)
    return snippet(text) if as_snippet else text


def export_menu():
    choice = choose("Экспорт конфигурации", ["Показать JSON для копирования", "Сохранить JSON в файл",
                                             "Показать готовый сниппет Termius"])
    if not choice:
        return False
    print("Экспорт содержит имена и открытые ключи. Для создания новых пользователей добавьте password_hash.")
    print("Проверьте получателей ключей и политики доступа перед переносом на другой сервер.")
    text = export_text(choice == 3)
    if choice != 2:
        print(text)
        return
    check_program_parents(PROFILE_DIR / "export.json")
    secure_dir(PROFILE_DIR)
    name = ask("Имя файла в " + str(PROFILE_DIR), "config.json")
    check(re.fullmatch(r"[\w.-]{1,120}\.json", name), "Нужно имя файла с расширением .json")
    path = PROFILE_DIR / name
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as file:
        file.write(text + "\n")
    print("Сохранено", path)


def read_profile_file(path):
    check(path.name.endswith(".json"), "Нужен файл .json.")
    check(path.is_file() and not path.is_symlink(), "Нужен обычный файл JSON.")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        info = os.fstat(f.fileno())
        check(stat.S_ISREG(info.st_mode) and not info.st_mode & 0o022,
              "Запретите другим пользователям изменять файл конфигурации.")
        return f.read(PROFILE_LIMIT + 1)


def choose_profile_file():
    homes = [Path.home(), PROFILE_DIR]
    if os.getenv("SUDO_USER"):
        homes.append(Path(pwd.getpwnam(os.environ["SUDO_USER"]).pw_dir))
    files = sorted({p for home in homes for p in home.glob("*.json")
                    if p.is_file() and not p.is_symlink() and str(p).isprintable()})
    index = choose("Конфигурации", [*map(str, files), "Указать путь вручную"])
    if not index:
        raise Back
    if index > len(files):
        path = ask("Путь к файлу")
        check(path, "Не указан путь.")
        return read_profile_file(Path(path).expanduser())
    return read_profile_file(files[index-1])


def paste_profile():
    # Keep pasted hashes off screen and out of Readline's history. A complete
    # bracketed paste is consumed as one unit, never as a confirmation.
    print("Вставьте JSON целиком. Ввод скрыт. Отмена — Ctrl+C.", flush=True)
    fd = sys.stdin.fileno()
    saved = termios.tcgetattr(fd)
    mode = termios.tcgetattr(fd)
    mode[3] &= ~(termios.ECHO | termios.ICANON)
    mode[6][termios.VMIN] = 1
    mode[6][termios.VTIME] = 0
    data = bytearray()
    start, end = b"\x1b[200~", b"\x1b[201~"
    try:
        termios.tcsetattr(fd, termios.TCSANOW, mode)
        print("\x1b[?2004h", end="", flush=True)
        while len(data) <= PROFILE_LIMIT + len(start) + len(end):
            block = os.read(fd, 4096)
            if not block:
                raise EOFError
            data.extend(block)
            if data.startswith(start):
                if end in data:
                    return bytes(data[len(start):]).replace(end, b"", 1)
            elif data.strip() in (b"!", b"<"):
                raise Back
            elif data.rstrip().endswith(b"}") or data.endswith(b"\n"):
                if not select.select([fd], [], [], .35)[0]:
                    return bytes(data)
        raise Problem("Слишком большой JSON.")
    finally:
        termios.tcsetattr(fd, termios.TCSAFLUSH, saved)
        print("\x1b[?2004l", flush=True)


def config_action(choice):
    if choice == 3:
        return export_menu()
    source = choice
    if choice == 4:
        source = choose("Только проверка", ["Вставить из буфера обмена", "Выбрать файл"])
        if not source:
            return False
    data = paste_profile() if source == 1 else choose_profile_file()
    run_profile(data, dry=choice == 4)


def config_menu():
    while True:
        choice = choose("Конфигурация сервера", ["Вставить конфигурацию из буфера обмена",
                        "Применить конфигурацию из файла", "Экспортировать текущую конфигурацию",
                        "Проверить конфигурацию без применения"])
        if not choice:
            return
        menu_action("Конфигурация сервера", config_action, choice)


def profile_cli(args):
    stdin = args.stdin or args.file == "-"
    dry = args.action == "check"
    if not dry and not args.yes:
        check(not stdin and sys.stdin.isatty(), "Для автоматического применения явно укажите --yes.")
    data = sys.stdin.buffer.read(PROFILE_LIMIT + 1) if stdin else read_profile_file(Path(args.file))
    run_profile(data, dry=dry, assume_yes=args.yes)


def menu():
    items = ("Первоначальная настройка", *SETUP_TITLES, "Дополнительная защита", "BBR и очередь TCP",
             "Журнал и перезагрузки", "Аудит без изменений", "Подробные настройки",
             "Резервные копии и восстановление", "Автообновления Ubuntu", "Обновление утилит",
             "Конфигурация сервера")
    actions = {1: full, 4: port_action, 11: events, 12: audit, 13: details, 14: backups,
               16: utilities_menu}
    submenus = {2: users_menu, 3: keys_menu, 5: password_menu, 6: firewall_menu, 7: f2b_menu,
                8: ping_menu, 9: extras_menu, 10: bbr_menu, 15: updates_menu, 17: config_menu}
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
    parser.add_argument("action", choices=("menu", "install", "audit", "status", "recover", "apply", "check", "export"), nargs="?", default="menu")
    parser.add_argument("file", nargs="?", help="путь к JSON или - для стандартного ввода")
    parser.add_argument("--stdin", action="store_true", help="прочитать JSON из стандартного ввода")
    parser.add_argument("--yes", action="store_true", help="применить проверенный план без вопроса")
    parser.add_argument("--snippet", action="store_true", help="экспортировать сниппет Termius")
    args = parser.parse_args()
    if args.action in ("apply", "check"):
        if args.stdin == bool(args.file):
            parser.error("Укажите файл или --stdin.")
    elif args.file or args.stdin:
        parser.error("JSON допустим только для apply и check.")
    if args.yes and args.action != "apply" or args.snippet and args.action != "export":
        parser.error("Проверьте параметры команды.")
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
    if args.action in ("check", "export"):
        check(not PENDING.exists(), "Сначала завершите восстановление в разделе 14.")
        if args.action == "export":
            print(export_text(args.snippet))
        else:
            profile_cli(args)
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
        if args.action == "apply":
            profile_cli(args)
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
