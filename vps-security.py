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
import ipaddress
import json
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
import time
import zlib

VERSION = "1.2"
APP = Path("/usr/local/sbin/vps-security")
UPDATES = Path("/usr/local/sbin/vps-updates")
UPD_SOURCE = Path("/usr/local/lib/vps-security/vps-updates.py")
APT_LOGS = Path("/var/log/apt")
LAST_CHECK = Path("/var/lib/vps-updates/last-success")
REBOOT_REQUIRED = Path("/run/reboot-required")
BASE = Path("/var/lib/vps-security")
STATE = BASE / "settings.json"
ARCHIVE = BASE / "backups.json"
PENDING = BASE / "transaction.json"
LOG = BASE / "events.log"
SSHD = Path("/etc/ssh/sshd_config.d/00-vps-security.conf")
SOCKET = Path("/etc/systemd/system/ssh.socket.d/zz-vps-security.conf")
JAIL = Path("/etc/fail2ban/jail.d/zz-vps-security.local")
SYSCTL = Path("/etc/sysctl.d/99-zz-vps-security.conf")
BBR_CONF = Path("/etc/sysctl.d/99-zz-vps-security-bbr.conf")
BBR_MODULES = Path("/etc/modules-load.d/vps-security-bbr.conf")
CC = "net.ipv4.tcp_congestion_control"
AVAILABLE = "net.ipv4.tcp_available_congestion_control"
QDISC = "net.core.default_qdisc"
PING_FILES = [Path("/etc/ufw/before.rules"), Path("/etc/ufw/before6.rules")]
FIRE_FILES = [Path("/etc/default/ufw"), Path("/etc/ufw/ufw.conf"),
              Path("/etc/ufw/user.rules"), Path("/etc/ufw/user6.rules"), *PING_FILES]
SCOPES = {"ssh": [SSHD, SOCKET], "ufw": FIRE_FILES, "ban": [JAIL], "net": [SYSCTL],
          "bbr": [BBR_CONF, BBR_MODULES]}
SSH_KEYS = ("permitrootlogin", "passwordauthentication", "kbdinteractiveauthentication",
            "pubkeyauthentication", "authenticationmethods", "allowusers", "denyusers",
            "maxauthtries", "logingracetime", "x11forwarding")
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
        raise Problem(f"{args[0]} ({p.returncode}) — {(p.stderr or p.stdout or '').strip()[-600:]}")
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


def ask(prompt, default=""):
    ans = input(prompt + (f" [{default}]" if default else "") + " > ").strip()
    if ans == "!":
        raise Problem("Отменено")
    return ans or default


def yes(prompt, default=False):
    while True:
        val = ask(prompt + (" (Д/н)" if default else " (д/Н)")).lower()
        if not val:
            return default
        if val in ("д", "да", "y", "yes", "1"):
            return True
        if val in ("н", "нет", "n", "no", "0"):
            return False


def choose(title, items, default="0"):
    print("\n" + title)
    for i, item in enumerate(items, 1):
        print(f" {i:2}. {item}")
    print("  0. Назад" if title != "Главное меню" else "  0. Выход")
    while True:
        v = ask("Пункт", default)
        if v in map(str, range(len(items) + 1)):
            return int(v)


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
    return [p.pw_name for p in pwd.getpwall() if p.pw_name == "root" or 1000 <= p.pw_uid < 65534]


def show_users():
    for name in users():
        p = account(name)
        print(f"  {name}   UID {p.pw_uid}   {p.pw_dir}   " + ("администратор" if admin(name) else "пользователь"))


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
    result = out("ssh-keygen", "-lf", "-", data=" ".join(fields[:2]) + "\n")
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
    print("Отпечаток", fp)
    if fp in key_list(lines).values():
        print("Такой ключ уже есть")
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


def effective(name=None, port=None):
    args = ["/usr/sbin/sshd", "-T"]
    if name:
        fields = os.getenv("SSH_CONNECTION", "").split()
        try:
            ip, local = str(ipaddress.ip_address(fields[0])), str(ipaddress.ip_address(fields[2]))
        except (ValueError, IndexError):
            ip = local = "127.0.0.1"
        args += ["-C", f"user={name},host={ip},addr={ip},laddr={local},lport={port}"]
    result = {}
    for line in out(*args).splitlines():
        key, _, val = line.partition(" ")
        result[key] = (result.get(key, "") + " " + val).strip()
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
    if s.get("hard"):
        lines += ["MaxAuthTries 4", "LoginGraceTime 45", "PermitEmptyPasswords no",
                  "X11Forwarding no", "HostbasedAuthentication no", "PermitUserEnvironment no"]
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
        if s.get("hard"):
            check(e.get("maxauthtries") == "4" and e.get("x11forwarding") == "no", "Конфликт усиления SSH")
        check(set(blocked) <= set(e.get("denyusers", "").split()), "Не применилось правило DenyUsers")


def reload_ssh(port_change):
    ssh_runtime()
    cmd("/usr/sbin/sshd", "-t")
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


def ping_status():
    values = []
    for path in PING_FILES:
        if path.exists():
            values += re.findall(r"^-A ufw6?-before-input .*--icmp(?:v6)?-type echo-request -j (ACCEPT|DROP)\s*$",
                                 path.read_text(), re.M)
    return {("ACCEPT", "ACCEPT"): "разрешён", ("DROP", "DROP"): "заблокирован"}.get(tuple(values), "проверить")


def edit_ping(allow):
    for path in PING_FILES:
        text, count = re.subn(r"^(-A ufw6?-before-input [^\n]*--icmp(?:v6)?-type echo-request -j )(ACCEPT|DROP)[ \t]*$",
                              r"\g<1>" + ("ACCEPT" if allow else "DROP"), path.read_text(), flags=re.M)
        check(count == 1, f"Нестандартные правила ICMP в {path}")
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
    print("TCP", values.get(CC, "—"), "· BBR", bbr_status(),
          "· очередь по умолчанию", values.get(QDISC, "—"))


def bbr_prompt():
    tcp_summary()
    if kernel_value(CC) == "bbr":
        print("BBR уже активен. Для изменения очереди или сохранения настройки используйте пункт 16.")
        return None
    if not kernel_value(CC) or ("bbr" not in kernel_value(AVAILABLE).split() and not can_load("tcp_bbr")):
        print("Пропускаю BBR. Ядро и пакеты не меняются.")
        return None
    if yes("Включить BBR для новых TCP-соединений и сохранить после перезагрузки?"):
        return fq_prompt()
    return None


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
    s = load(STATE)
    tcp_summary()
    print("Алгоритмы ядра:", kernel_value(AVAILABLE) or "нет данных")
    print("Изменения затрагивают новые TCP-соединения. Ядро не заменяется.")
    choice = choose("BBR и очередь TCP", ["Включить / закрепить BBR", "Отключить BBR",
                                         "Вернуть исходные параметры TCP", "Показать очереди интерфейсов"])
    if choice == 4:
        show_queues()
        return
    if not choice:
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
    return {key: out("sysctl", "-n", key) for key in net_values()}


def net_write(values):
    for k, v in values.items():
        if (Path("/proc/sys") / k.replace(".", "/")).exists():
            if out("sysctl", "-n", k) == v:
                continue
            cmd("sysctl", "-q", "-w", f"{k}={v}")
            check(out("sysctl", "-n", k) == v, f"Не применилось {k}")


def net_apply():
    values = net_values()
    # Persist both the defaults for new interfaces and the existing interface policy.
    lines = []
    for key, val in NET.items():
        if key in values:
            lines.append(f"{key} = {val}")
            if ".default." in key:
                lines.append(f"{key.replace('.default.', '.*.')} = {val}")
    write(SYSCTL, "\n".join(lines) + "\n")
    net_write(values)


def snapshot(scopes, key_users=()):
    paths = {STATE}
    for scope in scopes:
        paths.update(SCOPES[scope])
    data = {"date": stamp(), "files": {str(p): read_record(p) for p in paths},
            "scopes": sorted(scopes), "keys": {}, "services": {}, "net": {}}
    for name in key_users:
        p = account(name)
        with as_user(p):
            data["keys"][name] = [p.pw_uid, p.pw_dir, read_record(key_path(name))]
    if "net" in scopes:
        data["net"] = net_current()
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
def changes(scopes, key_users=(), rename=None):
    check(not PENDING.exists(), "Сначала завершите откат через раздел резервных копий")
    before = snapshot(scopes, key_users)
    if ARCHIVE.exists():
        # Refuse to alter the server when its rollback archive is unreadable.
        for data in load(ARCHIVE).values():
            check("files" in data and "scopes" in data, "Повреждён архив настроек")
    save(PENDING, before)
    # Keep a disconnected terminal from interrupting a partially applied change.
    old_hup = signal.signal(signal.SIGHUP, signal.SIG_IGN)
    try:
        yield
        after = snapshot(scopes, key_users)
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
    db = load(ARCHIVE)
    if PENDING.exists():
        print("Осталась незавершённая операция")
        if yes("Восстановить состояние до неё?"):
            recover(load(PENDING))
            PENDING.unlink()
            log("Завершён аварийный откат")
        return
    if not db:
        print("Резервных копий пока нет")
        return
    names = list(db)
    i = choose("Восстановить настройки", [("Исходные" if k == "original" else "Предыдущие") +
                                       " · " + db[k]["date"] for k in names])
    if not i:
        return
    data = db[names[i-1]]
    validate_snapshot(data)
    print("Разделы:", ", ".join(data["scopes"]), "Ключи:", ", ".join(data["keys"]) or "—")
    print("Это заменит файлы разделов, включая внесённые вручную изменения. SSH-доступ может измениться.")
    if yes("Восстановить выбранную копию?"):
        with changes(data["scopes"], data["keys"]):
            recover(data)
        print("Копия восстановлена")


def packages(names):
    missing = [n for n in names if out("dpkg-query", "-W", "-f=${Status}", n, optional=True)
               != "install ok installed"]
    if missing:
        print("Установка зависимостей:", ", ".join(missing))
        cmd("apt-get", "-o", "Acquire::Retries=2", "update", timeout=600, interactive=True)
        cmd("apt-get", "install", "-y", "--no-remove", "--no-install-recommends", *missing,
            interactive=True, timeout=None)


def ssh_runtime():
    if not Path("/run/sshd").exists():
        cmd("install", "-d", "-m", "0755", "/run/sshd")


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


def apply_plan(s, keys=None, fw=None, ping=None, ban=False, net=False, rename=None, bbr=None):
    before = load(STATE)
    keys = {u: lines for u, lines in (keys or {}).items() if lines != lines_for(u)}
    ports_changed = before.get("ssh_ports") != s.get("ssh_ports")
    ssh = ssh_text(s) != ssh_text(before) or ports_changed
    old = ssh_ports() if ssh or fw or ban or keys else []
    ports = s["ssh_ports"] if ports_changed else old
    requires_ufw = bool(fw or ping is not None or (ports_changed and shutil.which("ufw") and ufw_on()))
    if old and before.get("ssh_ports") and sorted(before["ssh_ports"]) != old and not ports_changed:
        check(not ssh, "SSH-порты изменены вне утилиты. Сначала согласуйте их в пункте 5.")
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
        ssh_runtime()
        cmd("/usr/sbin/sshd", "-t")
        if before.get("allow") != s.get("allow") and s.get("allow"):
            for name in s["allow"]:
                check(key_list(keys[name] if name in keys else lines_for(name)), f"Нет ключа для {name}")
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
    with changes(scopes, keys, rename):
        for name, lines in keys.items():
            store_keys(name, lines)
        if ssh:
            write(SSHD, ssh_text(s))
            if ports_changed and (socket_mode() or SOCKET.exists()):
                write(SOCKET, socket_text(ports))
            cmd("/usr/sbin/sshd", "-t")
            if ports_changed:
                check(sorted(map(int, effective()["port"].split())) == sorted(ports),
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
        if net:
            net_apply()
        if bbr:
            bbr_apply(s, bbr)
        if s != before:
            save(STATE, s)
    print("Настройки применены")


def enter_port(s):
    current = ssh_ports()
    print("Фактические SSH-порты:", ", ".join(map(str, current)))
    if s.get("pending"):
        print("Есть незавершённый переход. Введите новый порт или оставьте текущую схему.")
    value = ask("Новый порт SSH, Enter — оставить")
    if not value:
        return
    port = number(value)
    if current == [port]:
        return
    print("Заранее разрешите новый TCP-порт в панели хостинга. Смена действует на все адреса SSH.")
    if ufw_on():
        print("Новый порт будет разрешён в UFW для всех адресов. Если нужен фильтр по IP, отмените через !.")
    variant = choose("Способ смены", ["Оставить только выбранный порт сразу",
                                     "Сохранить старые порты до входа через новый"], "2")
    if variant == 1:
        s["ssh_ports"] = [port]
        s.pop("pending", None)
    if variant == 2:
        s["ssh_ports"] = sorted(set(current + [port]))
        s["pending"] = port


def finish_pending(s):
    new = s.get("pending")
    if not new:
        return
    old = sorted(set(s["ssh_ports"]) - {new})
    print(f"Ожидает подтверждения переход на {new}. Прежние порты: {old}")
    if connection_port() == new and new in ssh_ports():
        if yes(f"Текущий SSH-сеанс использует {new}. Закрыть прежние порты {old}?"):
            s["ssh_ports"] = [new]
            s.pop("pending")
            apply_plan(s)
    else:
        print(f"Для подтверждения войдите через {new} и откройте меню. Для ручной смены — пункт 5.")


def choose_access(s, keys, preferred=""):
    print("Вход по SSH сейчас:", ", ".join(s.get("allow", [])) or "по системным правилам")
    print("Если исключить root, прямой вход Codex под root также отключится.")
    print("Выбор режима 1–4 разрешает вход только по ключам. Локальный пароль для sudo остаётся.")
    mode = choose("Кого допускать по SSH?", ["Только root", "Только пользователь",
                  "Root и пользователь", "Указанный список", "Оставить как есть"], "5" if s.get("allow") else "")
    if mode in (0, 5):
        return
    if mode == 1:
        selected = ["root"]
    elif mode in (2, 3):
        name = username(ask("Имя пользователя", preferred))
        check(name != "root", "Нужен обычный пользователь")
        selected = (["root"] if mode == 3 else []) + [name]
    else:
        selected = sorted({username(n.strip()) for n in ask("Имена через запятую").split(",")})
    for n in selected:
        account(n)
    check(any(admin(n) for n in selected), "Оставьте минимум одного администратора")
    check(not set(selected) & set(s.get("blocked", [])), "Сначала разблокируйте пользователя в пункте 2")
    common = ""
    if len(selected) > 1 and yes("Добавить один общий публичный ключ всем выбранным?"):
        common = ask("Вставьте публичный ключ")
        check_key(common)
    for n in selected:
        lines = keys.get(n, lines_for(n))
        known = key_list(lines)
        print(f"{n} · обычных ключей {len(known)}")
        for fp in known.values():
            print("  " + fp)
        new = common or ask("Добавить публичный ключ" + (" (Enter — оставить)" if known else " (обязательно)"))
        if new:
            keys[n] = add_key(lines, new)
        else:
            check(known, "Нужен открытый ключ")
    s["allow"] = selected
    print("SSH только по ключу:", ", ".join(selected))


def keys_menu():
    name = username(ask("Имя пользователя", "root"))
    lines = lines_for(name)
    known = key_list(lines)
    for idx, fp in known.items():
        print(f"  {idx+1}. {fp}")
    print("Строки с опциями или ограничениями не изменяются.")
    option = choose("Управление ключами", ["Добавить", "Заменить один", "Удалить один"])
    if not option:
        return
    if option in (2, 3):
        idx = number(ask("Номер строки"), 1, len(lines)) - 1
        check(idx in known, "Выберите обычный ключ из списка")
        lines.pop(idx)
    if option in (1, 2):
        lines = add_key(lines, ask("Открытый ключ (приватный не нужен)"))
    check(key_list(lines), "Нельзя удалить последний обычный ключ. Используйте замену.")
    if yes("Применить изменения для " + name + "?"):
        apply_plan(load(STATE), {name: lines})


def parse_rules():
    print("Пример 80,443,8080,51820/udp,8000-8100/tcp · без /udp используется TCP.")
    print("Порты SSH добавляются автоматически. Enter — без изменений.")
    return port_rules(ask("Дополнительные порты"))


def ban_prompt(s):
    b = s.get("ban", {"tries": 7, "minutes": 30, "window": 10})
    return {"enabled": True,
            "tries": number(ask("Число попыток", str(b["tries"])), 1, 100),
            "minutes": number(ask("Блокировка, минут", str(b["minutes"])), 1, 525600),
            "window": number(ask("Период подсчёта, минут", str(b["window"])), 1, 10080)}


def f2b_menu():
    s = load(STATE)
    if shutil.which("fail2ban-client"):
        print(out("fail2ban-client", "status", "sshd", optional=True) or "Защита sshd сейчас не активна")
    opt = choose("Fail2ban", ["Включить / настроить защиту SSH", "Отключить только защиту SSH",
                            "Снять блокировку с IP", "Проверить конфигурацию и статус"])
    if opt in (1, 2):
        if opt == 1:
            s["ban"] = ban_prompt(s)
        else:
            check("ban" in s, "Утилита пока не управляет защитой sshd")
            s["ban"]["enabled"] = False
        if yes("Применить параметры Fail2ban?"):
            apply_plan(s, ban=True)
    elif opt == 3:
        ip = str(ipaddress.ip_address(ask("IP")))
        if yes("Разблокировать " + ip + "?"):
            print(out("fail2ban-client", "set", "sshd", "unbanip", ip))
    elif opt == 4:
        print(out("fail2ban-client", "-t"))
        print(out("fail2ban-client", "status"))


def firewall_menu():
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
    if i != 4:
        rules = parse_rules() if i != 3 else None
        if rules is None:
            print("Пример 80,443,51820/udp,8000-8100/tcp · без протокола TCP")
            raw = ask("Новый список, - для очистки, Enter — назад")
            if not raw:
                return
            rules = port_rules(raw)
        elif not rules:
            return
        if i == 2:
            check(set(rules) <= existing, "Можно удалять только свои правила. Для диапазона укажите его целиком.")
        wanted = (existing | set(rules)) if i == 1 else (existing - set(rules)) if i == 2 else set(rules)
        s["rules"] = sorted(wanted)
    check(not any(overlaps(r, p) for r in s.get("rules", []) for p in ssh_ports()), "Порты SSH меняются отдельно")
    mode = "enable" if i == 4 or not ufw_on() else "rules"
    print("Итоговые дополнительные порты:", ", ".join(s.get("rules", [])) or "—")
    if mode == "enable":
        print("UFW будет включён. Входящие по умолчанию запрещены, исходящие разрешены.")
    if yes("Применить?"):
        apply_plan(s, fw=mode)


def ping_prompt():
    i = choose("Входящий ping IPv4 и IPv6", ["Разрешить", "Блокировать", "Оставить как есть"], "3")
    return {1: True, 2: False}.get(i)


def create_account():
    name = username(ask("Имя нового администратора"))
    check(name != "root" and not out("getent", "passwd", name, optional=True)
          and not out("getent", "group", name, optional=True), "Это имя уже занято")
    check(not os.path.lexists("/home/" + name), "Домашний каталог уже существует")
    print("Учётная запись создаётся отдельно. Её пароль нужен для sudo. Вход по SSH настраивается далее.")
    check(yes(f"Создать {name} с правами sudo сейчас?"), "Создание отменено")
    packages(["sudo"])
    cmd("useradd", "-m", "-U", "-s", "/bin/bash", "-G", "sudo", name)
    try:
        cmd("passwd", name, interactive=True, timeout=None)
    except BaseException:
        cmd("gpasswd", "-d", name, "sudo", optional=True)
        print("Пользователь создан без завершённой настройки пароля. Проверьте права sudo.")
        raise
    log(f"Создан пользователь {name}")
    return name


def password():
    name = username(ask("Имя для смены локального пароля"))
    account(name)
    if yes(f"Изменить пароль {name}? Вход по SSH не меняется."):
        cmd("passwd", name, interactive=True, timeout=None)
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


def rename_user(name):
    old = account(name)
    new = username(ask("Новое имя"))
    check(not out("getent", "passwd", new, optional=True) and not out("getent", "group", new, optional=True),
          "Это имя занято")
    check(cmd("pgrep", "-u", old.pw_uid, optional=True).returncode == 1,
          "Есть активные процессы. Завершите сеансы этого пользователя и войдите под другим администратором.")
    print("UID, домашний каталог и имя группы останутся прежними.")
    print("Ссылки на имя в сторонних службах, cron, пути и sudoers нужно проверить отдельно.")
    if not yes(f"Изменить логин {name} на {new}?"):
        return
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


def users_menu():
    show_users()
    i = choose("Пользователи", ["Создать администратора", "Переименовать", "Изменить пароль",
                               "Добавить в sudo", "Исключить из sudo", "Закрыть вход по SSH", "Снять блокировку SSH"])
    if not i:
        return
    if i == 1:
        name = create_account()
        if yes("Сразу настроить доступ по ключам?", True):
            access_menu(name)
        return
    if i == 3:
        password()
        return
    name = username(ask("Логин"))
    check(name != "root", "Доступ root настраивается в пункте 6")
    account(name)
    if i == 2:
        rename_user(name)
    elif i in (4, 5):
        if i == 5:
            check(any(n != name and admin(n) for n in load(STATE).get("allow", [])),
                  "Сначала настройте вход другого администратора через пункт 6")
            check(account(name).pw_gid != grp.getgrnam("sudo").gr_gid, "sudo — основная группа")
        if yes(f"Изменить членство {name} в sudo?"):
            cmd("gpasswd", "-a" if i == 4 else "-d", name, "sudo")
            log(f"sudo {name}: {admin(name)}")
            print("Изменения вступят в силу в новых сеансах. Собственные правила sudoers не меняются.")
    else:
        s = load(STATE)
        blocked = set(s.get("blocked", []))
        if i == 6:
            check(s.get("allow") and any(n != name and admin(n) for n in s["allow"]),
                  "Сначала задайте доступ другого администратора в пункте 6")
            s["allow"] = [n for n in s["allow"] if n != name]
            blocked.add(name)
        else:
            blocked.discard(name)
            print("Для допуска к SSH добавьте пользователя в список разрешённых через пункт 6.")
        s["blocked"] = sorted(blocked)
        if yes("Применить?"):
            apply_plan(s)


def access_menu(preferred=""):
    s = load(STATE)
    keys = {}
    show_users()
    choose_access(s, keys, preferred)
    if (keys or s != load(STATE)) and yes("Применить правила доступа SSH?"):
        apply_plan(s, keys)


def hard_menu():
    s = load(STATE)
    print("Профиль SSH ограничивает число попыток до 4, время входа до 45 с, запрещает пустые пароли,")
    print("X11, HostbasedAuthentication и PermitUserEnvironment. SSH-туннели сохраняются.")
    print("Аутентификация по ключу настраивается отдельно в пункте 6.")
    i = choose("Профиль SSH", ["Включить", "Вернуть системные значения этих параметров"])
    if i:
        s["hard"] = i == 1
        apply_plan(s)


def full():
    s = load(STATE)
    keys = {}
    print("Enter оставляет предложенный вариант. ! — отменить. Пользователи создаются отдельным шагом.")
    show_users()
    preferred = create_account() if yes("Создать нового администратора?") else ""
    choose_access(s, keys, preferred)
    enter_port(s)
    if yes("Включить профиль SSH (4 попытки, 45 с на вход, отключить X11)?", True):
        s["hard"] = True
    fw = None
    if yes("Настроить UFW? По умолчанию запретить входящие и разрешить исходящие.", True):
        fw = "enable"
        print("Сейчас в управляемом списке:", ", ".join(s.get("rules", [])) or "—")
        rules = parse_rules()
        if rules:
            s["rules"] = sorted(set(s.get("rules", [])) | set(rules))
        check(not any(overlaps(r, p) for r in s.get("rules", []) for p in s.get("ssh_ports", ssh_ports())),
              "Дополнительные порты пересекаются с SSH")
    ping = ping_prompt() if fw or ufw_on() else None
    ban = yes("Настроить защиту SSH в Fail2ban?", True)
    if ban:
        s["ban"] = ban_prompt(s)
    net = yes("Включить SYN cookies и запретить входящие ICMP Redirect и Source Routing?", True)
    bbr = bbr_prompt()
    print("\nПлан изменений")
    print("  SSH-порты", s.get("ssh_ports", ssh_ports()), "· вход", s.get("allow", "по системным правилам"))
    print("  Новые ключи для", ", ".join(keys) or "—", "· профиль SSH", "да" if s.get("hard") else "нет")
    print("  UFW", "включить" if fw else "оставить", "· дополнительные порты", s.get("rules", []))
    print("  Ping", {None: "оставить", True: "разрешить", False: "блокировать"}[ping])
    print("  Fail2ban", s.get("ban", "оставить"), "· сетевой профиль", "включить" if net else "оставить")
    print("  TCP", {"enable":"включить BBR", "enable-fq":"включить BBR и fq", None:"без изменений"}[bbr])
    print("Сохраните доступ к консоли хостинга. Правила входа действуют сразу на всех SSH-портах.")
    if yes("Применить план?"):
        apply_plan(s, keys, fw, ping, ban, net)
        if bbr:
            try:
                apply_plan(load(STATE), bbr=bbr)
            except (Problem, OSError, subprocess.SubprocessError) as exc:
                print("BBR не применён. Основные настройки уже сохранены.", exc)
        print("Сохраните открытый сеанс, пока не убедитесь, что новый вход и sudo работают.")


def trusted_program(path):
    check(path.is_absolute() and path.resolve() == path, "Укажите прямой абсолютный путь к файлу")
    for p in [path, *path.parents]:
        meta = p.lstat()
        check(not meta.st_uid and not meta.st_mode & 0o022, f"Нужен безопасный путь root без чужой записи: {p}")
    check(path.is_file(), "Нужен обычный файл")


def schedule_api(program):
    return b"SCHEDULE_API = 1" in program.read_bytes().splitlines()


def updates_menu():
    while True:
        print("\nvps-updates", "установлен" if UPDATES.is_file() else "не установлен")
        supported = False
        if UPDATES.is_file():
            trusted_program(UPDATES)
            supported = schedule_api(UPDATES)
            if supported:
                cmd("/usr/bin/python3", "-I", UPDATES, "show-schedule", interactive=True, optional=True)
            else:
                print("Установлена прежняя версия. Для настройки времени обновите её через пункт 3.")
        i = choose("Автообновления Ubuntu", ["Проверить настройки", "Статус и таймеры",
                   "Установить / обновить из локального файла", "Восстановить работу таймеров",
                   "Журнал", "Откат к предыдущим настройкам", "Вернуть исходные настройки и убрать программу",
                   "Восстановить прерванную операцию", "Изменить расписание на этом VPS"])
        if not i:
            return
        if i == 9:
            if supported:
                cmd("/usr/bin/python3", "-I", UPDATES, "schedule", interactive=True, timeout=None)
            else:
                print("Сначала установите новый vps-updates.py через пункт 3.")
            continue
        if i == 5:
            cmd("journalctl", "--no-pager", "-n", "30", "-u", "apt-daily.service",
                "-u", "apt-daily-upgrade.service", "-u", "vps-updates-guard.service",
                "-u", "vps-updates-reboot.service", interactive=True)
            continue
        program = UPDATES if UPDATES.exists() else UPD_SOURCE
        if i == 3 or not program.exists():
            default = Path("/root/vps-updates.py")
            if not default.exists() and UPD_SOURCE.exists():
                default = UPD_SOURCE
            program = Path(ask("Абсолютный путь к доверенному скрипту vps-updates.py от root",
                               str(default)))
        trusted_program(program)
        if program != UPDATES and program != UPD_SOURCE:
            digest = hashlib.sha256(program.read_bytes()).hexdigest()
            print("SHA256", digest)
            check(yes("Выполнить этот файл от root?"), "Отменено")
        args = {1:["check"], 2:["status"], 3:["install"], 4:["install"], 6:["restore","previous"],
                7:["restore","original"], 8:["recover"]}[i]
        if i == 4 and schedule_api(program):
            args.append("--keep-schedule")
        if i in (3, 4):
            print("Установщик включит расписание обновлений и автоматическую перезагрузку по необходимости.")
        if i in (3, 4, 6, 7, 8) and not yes("Выполнить vps-updates " + " ".join(args) + "?"):
            continue
        if i == 7 and program == UPDATES and not UPD_SOURCE.exists():
            atomic(UPD_SOURCE, program.read_bytes(), 0o700)
        cmd("/usr/bin/python3", "-I", program, *args, interactive=True, timeout=None)
        if i == 3 and program != UPD_SOURCE and UPDATES.is_file() and UPDATES.read_bytes() == program.read_bytes():
            atomic(UPD_SOURCE, program.read_bytes(), 0o700)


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


def system_summary():
    tcp_summary()
    if UPDATES.is_file():
        timers = ("apt-daily.timer", "apt-daily-upgrade.timer", "vps-updates-guard.timer", "vps-updates-reboot.timer")
        status = "таймеры активны" if all(active(t) for t in timers) else "проверить таймеры"
        print(f"vps-updates · {status}")
        print("Последний успешный цикл проверки     ", last_check_time())
    else:
        print("vps-updates не установлен")
    print("Последнее обновление пакетов (APT)   ", apt_upgrade_time())
    print("Следующий запуск обновлений          ", next_upgrade_time())
    print("Требуется перезагрузка               ", "да" if REBOOT_REQUIRED.exists() else "нет")
    try:
        usage = shutil.disk_usage("/")
        print(f"Свободно на диске (/)                 {usage.free / 2**30:.2f} из {usage.total / 2**30:.2f} ГиБ")
    except OSError:
        print("Свободно на диске (/)                 нет данных")


def summary():
    print(f"\n══ VPS SECURITY {VERSION} · Ubuntu {platform.freedesktop_os_release().get('VERSION_ID')} ══")
    try:
        ports = ssh_ports()
        print("SSH", ", ".join(map(str, ports)), "· текущий сеанс", connection_port() or "локальный / неизвестно")
        e = effective()
        root = {"no":"запрещён", "yes":"разрешён", "prohibit-password":"без входа по паролю",
                "without-password":"без входа по паролю", "forced-commands-only":"только заданные команды"}
        print("Root", root.get(e.get("permitrootlogin"), "проверить"),
              "· пароль SSH", "выключен" if e.get("passwordauthentication") == "no" else "включён",
              "· разрешены", e.get("allowusers", "по системным правилам"))
    except (OSError, Problem) as exc:
        print("SSH:", exc)
    try:
        fw = ufw_on()
    except Problem as exc:
        print("Ошибка проверки UFW:", exc)
        fw = None
    print("UFW", {True:"включён", False:"выключен", None:"ошибка"}[fw],
          "· ping по правилам UFW", ping_status() if fw else "—")
    print("Доп. порты утилиты:", ", ".join(load(STATE).get("rules", [])) or "—")
    protected = (shutil.which("fail2ban-client") and active("fail2ban.service") and
                 not cmd("fail2ban-client", "status", "sshd", optional=True).returncode)
    print("IPv6", "доступен" if Path("/proc/net/if_inet6").exists() else "проверьте ОС",
          "· Fail2ban для SSH", "активен" if protected else "не активен")
    system_summary()
    if PENDING.exists():
        print("Есть незавершённое изменение. Откройте пункт 14.")


def details():
    print("\nФактические настройки SSH")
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
    print("\nАудит без изменения настроек")
    findings = []
    try:
        cmd("/usr/sbin/sshd", "-t")
        ports = ssh_ports()
        s = load(STATE)
        e = effective()
        if s.get("ssh_ports") and ports != sorted(s["ssh_ports"]):
            findings.append("Порты SSH отличаются от сохранённой конфигурации")
        if s.get("pending"):
            findings.append("Переход SSH ещё не подтверждён")
        if e.get("passwordauthentication") == "yes" or e.get("kbdinteractiveauthentication") == "yes":
            findings.append("Проверьте парольный или интерактивный вход SSH")
        if e.get("permitrootlogin") == "yes":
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
            findings.append(f"TCP: ожидается {key} = {expected}. Проверьте пункт 16 и файлы sysctl.")
    current = net_current()
    for k, v in net_values().items():
        if current.get(k) != v:
            findings.append(f"{k} = {current.get(k)} · рекомендовано {v}")
    if shutil.which("docker") and Path("/var/run/docker.sock").exists():
        # Restrict inspection to the server's own daemon.
        docker = cmd("docker", "--host=unix:///var/run/docker.sock", "ps", "--format",
                     "{{.Names}} {{.Ports}}", optional=True, timeout=15)
        if docker.returncode:
            findings.append("Не удалось проверить Docker")
        for line in docker.stdout.splitlines():
            if "->" in line:
                findings.append("Проверьте публикации Docker, они могут обходить UFW: " + line)
    print("Результаты проверки")
    for item in findings:
        print("  •", item)
    if not findings:
        print("По выполненным проверкам замечаний нет")
    print("Внешняя доступность портов и облачный файрвол не проверяются.")


def menu():
    first = True
    while True:
        try:
            summary()
            if first and not PENDING.exists():
                first = False
                finish_pending(load(STATE))
            i = choose("Главное меню", ["Полная настройка безопасности", "Пользователи и sudo",
                       "Изменить локальный пароль", "SSH-ключи", "Сменить SSH-порт",
                       "Доступ SSH для root и пользователей", "Профиль защиты SSH", "UFW и порты",
                       "Ping", "Fail2ban", "Сетевые параметры ядра", "Аудит без изменений",
                       "Подробные настройки", "Резервные копии и восстановление", "Автообновления Ubuntu",
                       "BBR и очередь TCP"])
            if not i:
                return
            check(not PENDING.exists() or i in (12, 13, 14), "Сначала восстановите настройки в пункте 14")
            if i == 5:
                s = load(STATE)
                if s.get("pending") and s["pending"] == connection_port():
                    finish_pending(s)
                else:
                    enter_port(s)
                    if s != load(STATE) and yes(f"Применить порты SSH {s['ssh_ports']}?"):
                        apply_plan(s)
            elif i == 9:
                ping = ping_prompt()
                if ping is not None:
                    apply_plan(load(STATE), ping=ping)
            elif i == 11:
                print("IPv6 и маршрутизация сохраняются. Меняются только следующие параметры:")
                for k, v in net_values().items():
                    print(k, "→", v)
                if yes("Применить сетевой профиль?"):
                    apply_plan(load(STATE), net=True)
            else:
                {1:full, 2:users_menu, 3:password, 4:keys_menu, 6:access_menu, 7:hard_menu, 8:firewall_menu,
                 10:f2b_menu, 12:audit, 13:details, 14:backups, 15:updates_menu, 16:bbr_menu}[i]()
        except (Problem, ValueError, OSError, subprocess.SubprocessError) as exc:
            print("Остановлено:", exc)
        except KeyboardInterrupt:
            print("\nОтменено")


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
        if args.action == "recover":
            check(PENDING.exists(), "Нет незавершённой операции")
            backups()
            return
        print("Enter — предложенное значение. ! — отменить текущую настройку.")
        menu()


if __name__ == "__main__":
    try:
        main()
    except (Problem, ValueError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f"Ошибка: {error}")
    except (KeyboardInterrupt, EOFError):
        sys.exit("\nВыход")
