#!/usr/bin/python3 -I
"""Autonomous Ubuntu LTS updates. Run with 'check' before 'install'."""
import argparse
import base64
import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import locale
import os
from pathlib import Path
import platform
import re
import stat
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

VERSION = "1.4.0"
MENU_API = 2
PREVIOUS_MODULES = {
    "4eacbe279c20429bffdf810074435f3b7850b94725b73f052f786d27344e69e8",  # 1.3.2
    "b3de83d2cf113da4f75d1dbe5c360bb5785341e9c70b5b5b6511ddbc9d551a3d",  # 1.3.1
    "437c671867ffc85ca3373f0644f6e01429047c2a12dc01253a0df494e455a6c0",  # 1.3.0
    "6e97154926aa2c4026642f9658e5028d1eb918e4d5acf2a26b35f4bebc7364b5",  # 1.2.0
    "d859e9dab1819ae5b312e9247d994f6184a4163abbf64ea20f64969089a9e66d",  # 1.2.1
}
SCHEDULE_API = 1
MENU_CANCEL = 20
APP = Path("/usr/local/sbin/vps-updates")
STATE = Path("/var/lib/vps-updates")
SECURITY = Path("/var/lib/vps-security")
RUNTIME = Path("/run/vps-updates")
LOG = Path("/var/log/vps-updates")
SYSTEM = Path("/etc/systemd/system")
CONF = Path("/etc/apt/apt.conf.d/zz-vps-updates")
WEEKLY = Path("/etc/vps-updates/weekly.conf")
TIMERS = ("apt-daily.timer", "apt-daily-upgrade.timer",
          "vps-updates-guard.timer", "vps-updates-reboot.timer")
SERVICES = tuple(t.removesuffix(".timer") + ".service" for t in TIMERS)
ACTIONS = ("refresh", "upgrade", "guard", "reboot")
ORDER = ("guard", "refresh", "upgrade", "reboot")
LABELS = ("Проверка таймеров", "Загрузка списков пакетов", "Установка обновлений", "Перезагрузка при необходимости")
SCHEDULE = Path("/etc/vps-updates/schedule.json")
DEFAULTS = {"guard": "00:30", "refresh": "01:00", "upgrade": "03:00", "reboot": "04:00", "boot_minutes": 3}
ADVISORY_GAPS = (5, 15, 30)
DAY = 24 * 60
REBOOT_WINDOW = 5
RELEASES = {"22.04": "jammy", "24.04": "noble", "26.04": "resolute"}
BACKUPS = STATE / "backups.json"
PENDING = STATE / "transaction.json"
LOG_LIMIT = 256 * 1024
APT_SETTINGS = {
    "APT::Periodic::Enable": "1",
    "APT::Periodic::Update-Package-Lists": "1",
    "APT::Periodic::Unattended-Upgrade": "1",
    "Unattended-Upgrade::Automatic-Reboot": "false",
    "Unattended-Upgrade::InstallOnShutdown": "false",
    "Unattended-Upgrade::Mail": "",
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def command(*args, capture=False, check=True, weekly=False, zone=None):
    env = os.environ.copy()
    if zone:
        env["TZ"] = zone
    if weekly:
        env["APT_CONFIG"] = str(WEEKLY)
    result = subprocess.run(args, env=env, text=True, stdout=subprocess.PIPE if capture else None,
                            errors="replace", check=False)
    if check and result.returncode:
        raise RuntimeError(f"Ошибка {result.returncode} при выполнении {' '.join(map(str, args))}")
    return result


def output(*args, **kwargs):
    return command(*args, capture=True, **kwargs).stdout.strip()


def private_dir(path):
    path.mkdir(mode=0o700, exist_ok=True)
    s = path.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o077,
            f"Нужен каталог root с правами 0700: {path}")


def atomic(path, data, mode=0o600, uid=0, gid=0):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, prefix=".vps-") as f:
        tmp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fchown(f.fileno(), uid, gid)
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_json(path, data):
    atomic(path, (json.dumps(data, sort_keys=True) + "\n").encode())


def log(message):
    line = f"{dt.datetime.now().astimezone().isoformat(timespec='seconds')} {message}"
    with contextlib.suppress(OSError):
        print(line, flush=True)
    try:
        private_dir(LOG)
        path = LOG / "events.log"
        data = (line[:2000] + "\n").encode()
        if path.exists() and path.stat().st_size + len(data) > LOG_LIMIT:
            path.replace(LOG / "events.log.1")
        with path.open("ab") as f:
            f.write(data)
    except (OSError, RuntimeError) as error:
        with contextlib.suppress(OSError):
            print(f"Журнал недоступен: {error}", file=sys.stderr)


def os_check():
    info = platform.freedesktop_os_release()
    version = info.get("VERSION_ID")
    require(info.get("ID") == "ubuntu" and version in RELEASES
            and info.get("VERSION_CODENAME") == RELEASES[version],
            "Поддерживаются Ubuntu Server 22.04, 24.04 и 26.04 LTS.")
    require(Path("/proc/1/comm").read_text().strip() == "systemd" and Path("/run/systemd/system").is_dir(),
            "Для работы нужна загруженная Ubuntu с systemd.")
    return RELEASES[version]


def clock_label(minutes):
    return f"{minutes % DAY // 60:02d}:{minutes % 60:02d}"


def entry_label(minutes):
    return ("+" if minutes >= DAY else "") + clock_label(minutes)


def latest_start(guard, index):
    # Leave space for remaining tasks plus the complete five-minute reboot window.
    return guard + DAY - REBOOT_WINDOW - (len(ORDER) - 1 - index)


def parse_clock(text, index, done):
    """Use minutes since midnight of the day the guard starts the cycle."""
    match = re.fullmatch(r"(\+?)([0-9]{1,2})(?::([0-9]{2}))?", text.strip())
    require(match and int(match[2]) < 24 and int(match[3] or 0) < 60,
            "Введите время от 00:00 до 23:59, например 03:15.")
    minute = int(match[2]) * 60 + int(match[3] or 0)
    if not index:
        require(not match[1], "Проверка таймеров начинает цикл. Укажите её время без +.")
        return minute
    prev = done[-1]
    if match[1] or prev >= DAY:
        minute += DAY
    if minute <= prev:
        hint = ""
        if prev < DAY and minute + DAY <= latest_start(done[0], index):
            hint = f" Для перехода через полночь введите +{clock_label(minute)}."
        raise ValueError(f"{LABELS[index]} ({entry_label(minute)}) должна быть позже этапа "
                         f"«{LABELS[index-1]}» ({entry_label(prev)}). "
                         f"Выберите более позднее время или < для возврата.{hint}")
    latest = latest_start(done[0], index)
    require(minute <= latest,
            f"Следующая проверка таймеров в {clock_label(done[0])}. "
            f"Для оставшихся этапов и окна перезагрузки выберите время не позже {entry_label(latest)} "
            "или вернитесь к предыдущему этапу через <.")
    return minute


def schedule_zone(name):
    if name is None:
        return None
    require(isinstance(name, str) and len(name) <= 100 and
            re.fullmatch(r"(?:[a-zA-Z0-9_+-]+/)*[a-zA-Z0-9_+-]+", name)
            and not name.startswith(("posix/", "right/")) and name not in ("localtime", "posixrules"),
            "Укажите часовой пояс, например Europe/Moscow.")
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        raise RuntimeError("Часовой пояс отсутствует в базе tzdata.") from None


def schedule_now(plan):
    return dt.datetime.now(schedule_zone(plan.get("timezone")))


def calendar(plan, hour):
    return f"*-*-* {hour}:00" + (" " + plan["timezone"] if plan.get("timezone") else "")


def decode_schedule(raw):
    require(isinstance(raw, dict) and set(raw) - {"timezone"} == set(DEFAULTS), "Неверный набор параметров расписания.")
    minutes = []
    for i, key in enumerate(ORDER):
        require(isinstance(raw[key], str), f"Неверное время: {key}")
        minutes.append(parse_clock(raw[key], i, minutes))
    delay = raw["boot_minutes"]
    require(type(delay) is int and 1 <= delay < DAY, "Для проверки после загрузки введите от 1 до 1439 минут.")
    plan = dict(zip(ORDER, minutes), boot_minutes=delay)
    if raw.get("timezone") is not None:
        schedule_zone(raw["timezone"])
        plan["timezone"] = raw["timezone"]
    return plan


def encode_schedule(plan):
    return {**plan, **{k: entry_label(plan[k]) for k in ORDER}}


def load_schedule():
    if not SCHEDULE.exists():
        return decode_schedule(DEFAULTS)
    return decode_schedule(json.loads(SCHEDULE.read_text()))


def jobs(plan):
    return [(clock_label(plan[action]), action) for action in ACTIONS]


def show_schedule(plan, states=None):
    zone = output("timedatectl", "show", "-p", "Timezone", "--value", check=False)
    print(f"Время VPS · {zone or Path('/etc/localtime').resolve()} · {dt.datetime.now().astimezone():%d.%m.%Y %H:%M %Z %z}")
    if plan.get("timezone"):
        print(f"Время расписания · {plan['timezone']} · {schedule_now(plan):%d.%m.%Y %H:%M %Z %z}")
    for key, label in zip(ORDER, LABELS):
        suffix = " (следующий день)" if plan[key] >= DAY else ""
        saved = clock_label(plan[key]) + suffix
        if states is None:
            print("  " + color(saved, "1") + "  " + label)
            continue
        timer = TIMERS[ACTIONS.index(key)]
        if states[timer][1] == "active":
            try:
                when = next_timer_time(timer, plan.get("timezone"))
            except (OSError, RuntimeError):
                when = None
            value = when or "не удалось определить"
        else:
            value = timer_label(*states[timer]).lower()
        report_field(label, saved + " → " + value)
    print("  Через " + color(str(plan["boot_minutes"]), "1") + " мин после загрузки — дополнительная проверка таймеров.")


def color(text, code):
    if sys.stdout.isatty() and os.getenv("TERM") != "dumb" and "NO_COLOR" not in os.environ:
        return f"\033[{code}m{text}\033[0m"
    return text


def width():
    return max(20, min(88, shutil.get_terminal_size().columns - 1))


def heading(title):
    print("\n" + color(title, "1;36"))
    print(color("─" * min(width(), 60), "36"))


def setup_terminal():
    if not sys.stdin.isatty():
        return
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
        import termios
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


def edit_schedule(current):
    heading("Сохранённое расписание" if SCHEDULE.exists() else "Предложенное расписание")
    show_schedule(current)
    print("ЧЧ:ММ или целый час. Enter — оставить, < — назад, ! — отменить.")
    print("Для перехода через полночь укажите + перед первым временем нового дня, например +00:15.")
    zone = current.get("timezone")
    print("На первом шаге введите z для смены пояса расписания. Время Ubuntu не изменится.")
    times = [entry_label(current[k]) for k in ORDER]
    delay = current["boot_minutes"]
    done = []
    while True:
        i = len(done)
        is_boot = i == len(ORDER)
        title = "Через сколько минут после загрузки проверить таймеры" if is_boot else LABELS[i]
        default = str(delay) if is_boot else times[i]
        value = read_answer(f"{title} [{default}]") or default
        if value == "!":
            return None
        if not i and value.lower() == "z":
            new = read_answer(f"Пояс расписания, например Europe/Moscow, 0 — время VPS [{zone or 'VPS'}]")
            if new == "!":
                return None
            if new and new != "<":
                try:
                    schedule_zone(None if new == "0" else new)
                    zone = None if new == "0" else new
                    print("Время расписания ·", zone or "VPS")
                except RuntimeError as error:
                    print(error)
            continue
        if value == "<":
            if done:
                done.pop()
            else:
                return None
            continue
        try:
            if not is_boot:
                minute = parse_clock(value, i, done)
                if i and minute - done[-1] < ADVISORY_GAPS[i-1]:
                    print(f"Внимание: между этапами всего {minute - done[-1]} мин. "
                          "Если предыдущая задача не завершится, следующий запуск может быть пропущен.")
                done.append(minute)
                times[i] = entry_label(minute)
                if i + 1 < len(ORDER):
                    try:
                        parse_clock(times[i + 1], i + 1, done)
                    except (ValueError, RuntimeError):
                        example = min(minute + ADVISORY_GAPS[i], latest_start(done[0], i + 1))
                        print(f"«{LABELS[i+1]}» в {times[i+1]} уже не подходит. "
                              f"Укажите другое время, например {entry_label(example)}, или нажмите <.")
                continue
            require(re.fullmatch(r"[0-9]{1,4}", value), "Нужна задержка в целых минутах.")
            plan = decode_schedule(dict(zip(ORDER, times), boot_minutes=int(value), timezone=zone))
            delay = plan["boot_minutes"]
        except (ValueError, RuntimeError) as error:
            print("Исправьте ввод:", error)
            continue
        heading("Итоговое расписание")
        show_schedule(plan)
        print("Перезагрузка возможна только при необходимости после успешной установки. "
              "Изменение расписания сбросит разрешение на перезагрузку до следующего успешного цикла.")
        while True:
            choice = read_answer("Применить расписание? [y/N]  < — изменить").lower()
            if choice in ("y", "yes"):
                return plan
            if choice == "<":
                done.clear()
                break
            if choice in ("", "!", "n", "no"):
                return None
            print("Введите y, n или <.")


def minute_of_day(now):
    return now.hour * 60 + now.minute


def cycle_date(plan, now):
    return now.date() - dt.timedelta(days=int(minute_of_day(now) < plan["guard"]))


def upgrade_window(plan, now):
    elapsed = (minute_of_day(now) - plan["upgrade"]) % DAY
    return elapsed < min(60, plan["reboot"] - plan["upgrade"])


def files(plan=None):
    if plan is None:
        plan = load_schedule()
    data = {
        SCHEDULE: ((json.dumps(encode_schedule(plan), sort_keys=True) + "\n").encode(), 0o600),
        APP: (Path(__file__).read_bytes(), 0o755),
        CONF: ("// Managed by vps-updates\n#clear Unattended-Upgrade::Update-Days;\n"
               + "".join(f'{key} "{value}";\n' for key, value in APT_SETTINGS.items())),
        WEEKLY: 'Unattended-Upgrade::Allowed-Origins:: "Ubuntu:${distro_codename}-updates";\n',
    }
    for i, (hour, action) in enumerate(jobs(plan)):
        custom = i >= 2
        guard = action == "guard"
        timer = SYSTEM / TIMERS[i]
        service = SYSTEM / SERVICES[i]
        if not custom:
            timer = SYSTEM / (TIMERS[i] + ".d") / "zz-vps-updates.conf"
            service = SYSTEM / (SERVICES[i] + ".d") / "zz-vps-updates.conf"
        description = f"[Unit]\nDescription=VPS updates - {action}\n" if custom else ""
        data[timer] = (description + "[Timer]\nOnCalendar=\n"
                       + f"OnCalendar={calendar(plan, hour)}\nRandomizedDelaySec=0\nAccuracySec=1s\n"
                       + (f"OnBootSec={plan['boot_minutes']}min\nPersistent=true\n" if guard else "Persistent=false\n")
                       + ("\n[Install]\nWantedBy=timers.target\n" if custom else ""))
        data[service] = (description + "[Service]\nType=oneshot\nExecStart=\n"
                         + f"ExecStart={APP} _{action}\nTimeoutStartSec=infinity\n")
    return {path: (value.encode(), 0o644) if isinstance(value, str) else value
            for path, value in data.items()}


def snapshot_file(path):
    if not path.exists() and not path.is_symlink():
        return None
    s = path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_size <= 1024 * 1024, f"Нестандартный файл: {path}")
    return [base64.b64encode(path.read_bytes()).decode(), stat.S_IMODE(s.st_mode), s.st_uid, s.st_gid]


def timer_state(timer):
    enabled = output("systemctl", "is-enabled", timer, check=False)
    active = output("systemctl", "is-active", timer, check=False)
    return [enabled, active]


def snapshot(paths):
    states = {t: timer_state(t) for t in TIMERS}
    for t, (enabled, active) in states.items():
        absent = t in TIMERS[2:] and not (SYSTEM / t).exists()
        require(enabled in ("enabled", "disabled") or (absent and enabled in ("", "not-found")),
                f"{t}: нестандартное состояние {enabled}. Проверьте маскировку таймера.")
        require(active in ("active", "inactive", "failed", "unknown"), f"{t}: переходное состояние {active}")
    return {"files": {str(p): snapshot_file(p) for p in paths}, "timers": states,
            "date": dt.datetime.now().astimezone().isoformat(timespec="seconds")}


def differences(desired):
    return [p for p, (content, mode) in desired.items()
            if snapshot_file(p) != [base64.b64encode(content).decode(), mode, 0, 0]]


def apt_policy(weekly, codename):
    dump = output("apt-config", "dump", weekly=weekly)
    for k, v in APT_SETTINGS.items():
        require(f'{k} "{v}";' in dump.splitlines(), f"APT переопределяет параметр {k}")
    origins = set()
    for line in dump.splitlines():
        match = re.fullmatch(r'Unattended-Upgrade::(Allowed-Origins|Origins-Pattern):: "(.*)";',
                             line, flags=re.I)
        if match:
            origins.add(match[2].replace("${distro_id}", "Ubuntu").replace("${distro_codename}", codename))
    allowed = {f"Ubuntu:{codename}", f"Ubuntu:{codename}-security",
               f"UbuntuESMApps:{codename}-apps-security", f"UbuntuESM:{codename}-infra-security"}
    if weekly:
        allowed.add(f"Ubuntu:{codename}-updates")
    require(f"Ubuntu:{codename}-security" in origins and origins <= allowed and
            (not weekly or f"Ubuntu:{codename}-updates" in origins),
            "Нестандартные источники unattended-upgrades. Проверьте Allowed-Origins и Origins-Pattern.")


def verify_config(codename):
    apt_policy(False, codename)
    apt_policy(True, codename)
    command("systemd-analyze", "verify", *TIMERS, *SERVICES)


def verify_loaded(plan):
    # Check what PID 1 actually loaded, including any later drop-ins.
    for timer, service, (hour, action) in zip(TIMERS, SERVICES, jobs(plan)):
        settings = output("systemctl", "show", "-p", "TimersCalendar", "-p", "Persistent",
                          "-p", "RandomizedDelayUSec", timer)
        expected = "yes" if action == "guard" else "no"
        require(settings.count("OnCalendar=") == 1 and re.search(
                    r"OnCalendar=" + re.escape(calendar(plan, hour)) + r"(?=\s*[;}\n]|\s*$)", settings)
                and f"Persistent={expected}" in settings and "RandomizedDelayUSec=0" in settings,
                f"Расписание {timer} переопределено. Проверьте systemctl cat {timer}")
        start = output("systemctl", "show", "-p", "ExecStart", "--value", service)
        require(start.count("argv[]=") == 1 and f"argv[]={APP} _{action} " in start,
                f"Другое задание в {service}")


def running(unit):
    return command("systemctl", "is-active", "--quiet", unit, check=False).returncode == 0


def ensure_timers(restart=False):
    errors = []
    for t in TIMERS:
        try:
            enabled, active = timer_state(t)
            if enabled != "enabled":
                require(enabled == "disabled", f"{t}: состояние {enabled}, маскировка не снимается")
                command("systemctl", "enable", t)
                log(f"Включён автозапуск {t}")
            if restart or active != "active":
                command("systemctl", "restart" if restart else "start", t)
                log(f"Запущен {t}")
            require(timer_state(t) == ["enabled", "active"], f"{t} не работает")
            # On an older boot OnBootSec fires immediately. While the guard
            # waits for the installer lock, systemd has no next time yet.
            if restart or t != "vps-updates-guard.timer":
                nxt = output("systemctl", "show", "-p", "NextElapseUSecRealtime", "--value", t)
                if nxt in ("", "n/a", "0"):
                    require(t == "vps-updates-guard.timer" and
                            output("systemctl", "show", "-p", "SubState", "--value", t) == "running",
                            f"Нет следующего запуска {t}")
        except RuntimeError as error:
            errors.append(str(error))
    require(not errors, " | ".join(errors))


def stop_timers():
    for t in TIMERS:
        if running(t):
            command("systemctl", "stop", t)


def restore(data, paths):
    # Backups made by 1.0.x predate the schedule file.
    if set(data["files"]) == set(map(str, paths)) - {str(SCHEDULE)}:
        data["files"][str(SCHEDULE)] = None
    require(set(data["files"]) == set(map(str, paths)) and set(data["timers"]) == set(TIMERS),
            "Копия несовместима с этой версией.")
    stop_timers()
    for t in TIMERS:
        if timer_state(t)[0] == "enabled" and data["timers"][t][0] != "enabled":
            command("systemctl", "disable", t)
    for p in paths:
        item = data["files"][str(p)]
        if item is None:
            p.unlink(missing_ok=True)
        else:
            atomic(p, base64.b64decode(item[0], validate=True), *item[1:])
    command("systemctl", "daemon-reload")
    for t, (enabled, active) in data["timers"].items():
        if enabled == "enabled":
            command("systemctl", "enable", t)
        if active == "active":
            command("systemctl", "start", t)
    reset_markers()


def reset_markers():
    for name in ("success", "refresh"):
        (RUNTIME / name).unlink(missing_ok=True)


APT_LOCKS = ("/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock",
             "/var/lib/apt/lists/lock", "/var/cache/apt/archives/lock")


def apt_busy():
    for unit in SERVICES[:2]:
        if output("systemctl", "show", "-p", "ActiveState", "--value", unit,
                  check=False) not in ("inactive", "failed", ""):
            return unit
    for name in APT_LOCKS:
        try:
            with open(name, "rb") as f:
                fcntl.lockf(f, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except FileNotFoundError:
            continue
        except BlockingIOError:
            return name
    return None


def wait_apt():
    deadline = time.monotonic() + 600
    while busy := apt_busy():
        remaining = int(deadline - time.monotonic() + .999)
        require(remaining > 0, f"APT занят более 10 минут ({busy}). Повторите позже.")
        print(f"Ожидание APT ({busy}) · осталось {remaining//60:02}:{remaining%60:02}", flush=True)
        time.sleep(min(5, remaining))


def idle():
    wait_apt()
    for service in SERVICES[2:]:
        state = output("systemctl", "show", "-p", "ActiveState", "--value", service, check=False)
        require(state in ("inactive", "failed", ""), f"Занята служба {service}")
    require(not Path("/run/systemd/shutdown/scheduled").exists(), "Уже назначена перезагрузка или остановка.")


def configure(action, codename, plan=None):
    # Once confirmed, complete the transaction even if the SSH terminal closes.
    old_hup = signal.signal(signal.SIGHUP, signal.SIG_IGN)
    try:
        configure_locked(action, codename, plan)
    finally:
        signal.signal(signal.SIGHUP, old_hup)


def configure_locked(action, codename, plan):
    private_dir(STATE)
    if plan is None:
        plan = load_schedule() if action == "install" else decode_schedule(DEFAULTS)
    desired = files(plan)
    idle()
    if PENDING.exists():
        require(action == "recover", "Незавершённая установка. Запустите recover.")
        restore(json.loads(PENDING.read_text()), desired)
        PENDING.unlink()
        log("Восстановлено состояние до прерванной операции")
        return
    require(action != "recover", "Нет незавершённой операции.")
    archive = json.loads(BACKUPS.read_text()) if BACKUPS.exists() else {}
    before = snapshot(desired)
    changed = differences(desired)
    if action == "install":
        if not archive:
            require(all(before["files"][str(p)] is None for p in desired),
                    "Есть одноимённые файлы без исходной копии. Установка остановлена.")
        if not changed and all(s == ["enabled", "active"] for s in before["timers"].values()):
            verify_config(codename)
            verify_loaded(plan)
            ensure_timers()
            print("Изменения не нужны. Резервные копии сохранены без изменений.")
            return
    else:
        require(action in archive, "Такой резервной копии нет.")
    write_json(PENDING, before)
    try:
        if action == "install":
            stop_timers()
            if not Path("/usr/bin/unattended-upgrade").exists():
                refresh()
                command("apt-get", "-y", "--no-remove", "--no-install-recommends", "install", "unattended-upgrades")
                stop_timers()
            for p in changed:
                atomic(p, *desired[p])
            verify_config(codename)
            command("systemctl", "daemon-reload")
            verify_loaded(plan)
            ensure_timers(restart=True)
            reset_markers()
        else:
            restore(archive[action], desired)
        if archive:
            archive["previous"] = before
        else:
            archive["original"] = before
        write_json(BACKUPS, archive)
    except BaseException:
        log("Ошибка изменения конфигурации. Возвращаю прежнее состояние")
        restore(before, desired)
        PENDING.unlink()
        raise
    PENDING.unlink()
    messages = {"install": "Настройки автообновлений применены",
                "previous": "Восстановлены предыдущие настройки автообновлений",
                "original": "Восстановлены исходные настройки автообновлений"}
    log(messages[action])


def marker(path):
    return path.read_text().strip() if path.exists() else ""


def refresh(plan=None):
    if plan is None:
        plan = load_schedule()
    cycle = cycle_date(plan, schedule_now(plan))
    stamp = RUNTIME / "refresh"
    stamp.unlink(missing_ok=True)
    command("apt-get", "-o", "APT::Update::Error-Mode=any", "-o", "Acquire::Retries=3", "update")
    atomic(stamp, cycle.isoformat().encode())
    log("Списки APT обновлены")


def audit_dpkg():
    require(not output("dpkg", "--audit"), "dpkg --audit обнаружил незавершённые операции")


def clean_cache():
    # A busy cache must not invalidate an otherwise successful upgrade.
    try:
        command("apt-get", "clean")
    except (OSError, RuntimeError) as error:
        log(f"Кеш APT не очищен: {error}")
    else:
        log("Кеш APT очищен")


def upgrade(codename):
    (RUNTIME / "success").unlink(missing_ok=True)
    plan = load_schedule()
    now = schedule_now(plan)
    cycle = cycle_date(plan, now)
    require(upgrade_window(plan, now), f"Вне окна установки. Начало в {clock_label(plan['upgrade'])}.")
    if marker(RUNTIME / "refresh") != cycle.isoformat():
        refresh(plan)
    audit_dpkg()
    scheduled = cycle + dt.timedelta(days=plan["upgrade"] // DAY)
    week = (scheduled - dt.timedelta(days=scheduled.weekday())).isoformat()
    last = STATE / "week"
    weekly = marker(last) != week
    apt_policy(weekly, codename)
    current = schedule_now(plan)
    require(cycle_date(plan, current) == cycle and upgrade_window(plan, current), "Окно установки закончилось")
    log("Запуск unattended-upgrade" + (" с обычными обновлениями Ubuntu" if weekly else " для безопасности"))
    command("/usr/bin/unattended-upgrade", weekly=weekly)
    audit_dpkg()
    if weekly:
        atomic(last, week.encode())
        clean_cache()
    atomic(RUNTIME / "success", cycle.isoformat().encode())
    # This is informational only. Reboot authorization always stays in /run.
    try:
        finished = schedule_now(plan)
        if finished.tzinfo is None:
            finished = finished.astimezone()
        completed = finished.isoformat(timespec="seconds")
        atomic(STATE / "last-success", completed.encode())
    except OSError as error:
        log(f"Не удалось сохранить время успешного цикла: {error}")
    log("Проверка обновлений завершена успешно")


def guard(codename):
    ensure_timers()
    plan = load_schedule()
    verify = differences(files(plan))
    require(not verify, f"Изменены управляемые файлы: {', '.join(map(str, verify))}")
    verify_loaded(plan)
    apt_policy(False, codename)
    failed = output("systemctl", "list-units", "--type=service", "--state=failed",
                    "--plain", "--no-legend", "--no-pager")
    if failed:
        log("Ошибки служб: " + ", ".join(s.split()[0] for s in failed.splitlines() if s.strip()))
    enabled = output("systemctl", "list-unit-files", "--type=service", "--state=enabled",
                     "--no-legend", "--no-pager")
    enabled = {line.split()[0] for line in enabled.splitlines() if line.strip()}
    for name in ("ssh", "nginx", "apache2", "docker", "containerd", "xray", "postgresql", "mysql"):
        unit = name + ".service"
        if unit in enabled and not running(unit):
            if name != "ssh" or not running("ssh.socket"):
                log(f"Не запущена включённая служба {unit}")
    log(f"Таймеры проверены. Ядро {platform.release()}")


def reboot_allowed(plan, now):
    elapsed = (minute_of_day(now) - plan["reboot"]) % DAY
    return elapsed < REBOOT_WINDOW and marker(RUNTIME / "success") == cycle_date(plan, now).isoformat()


def reboot():
    if not Path("/run/reboot-required").exists():
        log("Перезагрузка не нужна")
        return
    plan = load_schedule()
    if not reboot_allowed(plan, schedule_now(plan)):
        log("Перезагрузка отложена: нет успешной проверки в текущем цикле или время вне окна")
        return
    require(not Path("/run/systemd/shutdown/scheduled").exists(), "Остановка уже назначена")
    for service in SERVICES[:2]:
        require(output("systemctl", "show", "-p", "ActiveState", "--value", service)
                == "inactive", f"Служба {service} не завершилась штатно")
    audit_dpkg()
    with contextlib.ExitStack() as stack:
        # Do not interrupt an interactive security session or a pending recovery.
        if (SECURITY / "lock").exists():
            security_lock = stack.enter_context((SECURITY / "lock").open("rb"))
            try:
                fcntl.flock(security_lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                log("Перезагрузка пропущена. Открыта программа настройки сервера.")
                return
        if (SECURITY / "transaction.json").exists():
            log("Перезагрузка пропущена. Не завершён откат настроек безопасности.")
            return
        # POSIX locks, not flock: APT and dpkg use fcntl. Never delete their lock files.
        for path in APT_LOCKS:
            f = stack.enter_context(open(path, "a+b"))
            fcntl.lockf(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(reboot_allowed(plan, schedule_now(plan)) and Path("/run/reboot-required").exists(),
                "Условия изменились")
        log("Ubuntu запрашивает перезагрузку. Передаю запрос systemd")
        command("systemctl", "--no-block", "reboot")
        (RUNTIME / "success").unlink(missing_ok=True)


def report_field(label, value):
    name = label + ":"
    line = name.ljust(24) + " " + str(value)
    if len(line) <= width():
        print(name.ljust(24), color(str(value), "1"))
    else:
        print(name)
        print("  " + color(str(value), "1"))


def overview():
    installed = APP.is_file()
    heading("Текущие настройки")
    report_field("Модуль", "установлен" if installed else "не установлен")
    if not installed:
        if not PENDING.exists():
            print("Для установки выберите пункт 1.")
        return
    match = re.search(rb'^VERSION = "([0-9.]+)"$', APP.read_bytes(), re.M)
    version = match[1].decode() if match else "не определена"
    report_field("Версия", version + (f" (в комплекте {VERSION})" if version != VERSION else ""))
    if match and len(version.split(".")) == 3 and all(n.isdigit() for n in version.split(".")):
        if tuple(map(int, VERSION.split("."))) > tuple(map(int, version.split("."))):
            print(color("Доступна более новая версия VPS Updates. Откройте раздел 16 главного меню.", "1;38;5;221"))
    states = {t: timer_state(t) for t in TIMERS}
    ready = sum(state == ["enabled", "active"] for state in states.values())
    report_field("Таймеры", f"{ready} из 4 активны с автозапуском")
    if SCHEDULE.is_file():
        heading("Сохранённое время → ближайший запуск systemd")
        show_schedule(load_schedule(), states)
    else:
        print(color("Нет сохранённого расписания. Проверьте настройки в пункте 2.", "33"))


def local_date(value):
    if not value:
        return "—"
    date = dt.datetime.fromisoformat(value)
    return date.strftime("%d.%m.%Y %H:%M" if "T" in value else "%d.%m.%Y")


def timer_label(enabled, active):
    if enabled.startswith("masked"):
        state = "Замаскирован"
    elif active == "failed":
        state = "Сбой"
    elif enabled == "disabled":
        state = "Без автозапуска" if active == "active" else "Отключён"
    elif enabled != "enabled":
        state = "Не определён"
    elif active == "active":
        state = "Активен"
    elif active == "inactive":
        state = "Остановлен"
    else:
        state = "Не активен"
    return state


def next_timer_time(timer, zone=None):
    raw = output("systemctl", "show", "-p", "NextElapseUSecRealtime", "--value", timer, zone=zone)
    match = re.search(r"\d{4}-(\d\d)-(\d\d) (\d\d:\d\d):\d\d", raw)
    return f"{match[2]}.{match[1]} {match[3]}" if match else None


def timer_report(timer, service, zone=None):
    state = timer_label(*timer_state(timer))
    when = next_timer_time(timer, zone)
    result = output("systemctl", "show", "-p", "Result", "--value", service)
    issues = []
    if state != "Активен":
        issues.append(f"{timer}: {state.lower()}.")
    elif not when:
        issues.append(f"{timer}: не удалось определить следующий запуск.")
    if result != "success":
        issues.append(f"{service}: служба завершилась с ошибкой ({result})." if result
                      else f"{service}: нет данных о результате запуска.")
    return state, when or "—", issues


def report(codename):
    heading("Статус и диагностика автообновлений")
    if not APP.is_file():
        print("Модуль не установлен.")
        if PENDING.exists():
            print(color("Обнаружена прерванная операция. Сначала выполните восстановление.", "33"))
        return
    errors = []
    if PENDING.exists():
        errors.append("Обнаружена незавершённая операция автообновлений.")
    installed = os.access("/usr/bin/unattended-upgrade", os.X_OK)
    if not installed:
        errors.append("Не найдена программа unattended-upgrade.")
    print("Пакет unattended-upgrades:", "установлен" if installed else "не найден")
    heading("Таймеры и ближайшие запуски")
    zone = None
    with contextlib.suppress(ValueError, OSError, RuntimeError):
        zone = load_schedule().get("timezone")
    if zone:
        report_field("Часовой пояс расписания", zone)
    count = 0
    labels = ("Проверка таймеров", "Обновление списков", "Установка обновлений", "Перезагрузка")
    for key, label in zip(ORDER, labels):
        index = ACTIONS.index(key)
        try:
            state, when, issues = timer_report(TIMERS[index], SERVICES[index], zone)
            errors.extend(issues)
            count += state == "Активен"
        except (OSError, RuntimeError) as error:
            errors.append(f"{TIMERS[index]}: {error}")
            state, when = "Нет данных", "—"
        row = f"{label:<21} {state:<15} {when}"
        if len(row) <= width():
            print(row)
        else:
            print(label)
            print(f"  {state} · {when}" if len(state + when) + 5 <= width() else f"  {state}\n  {when}")

    heading("Резервные копии")
    try:
        archive = json.loads(BACKUPS.read_text()) if BACKUPS.is_file() else {}
        require(isinstance(archive, dict), "Неверный формат архива.")
        for key, label in (("original", "Исходная"), ("previous", "Предыдущая")):
            print(f"{label + ':':<14}", local_date(archive[key]["date"]) if key in archive else "—")
        if "original" not in archive:
            errors.append("Нет исходной резервной копии.")
    except (OSError, RuntimeError, ValueError, TypeError, KeyError) as error:
        errors.append(f"Не удалось прочитать резервные копии: {error}")

    heading("Результат диагностики")
    config_errors = []
    try:
        require(SCHEDULE.is_file(), "Файл расписания отсутствует.")
        plan = load_schedule()
        expected = files(plan)
        if Path(__file__).resolve() != APP:
            # The bundled reader may be newer than the running module.
            current = APP.read_bytes()
            if hashlib.sha256(current).hexdigest() in PREVIOUS_MODULES:
                print("Установлена предыдущая версия модуля. Для обновления откройте раздел 16 главного меню.")
                expected[APP] = (current, 0o755)
        changed = differences(expected)
        if changed:
            config_errors.append("Отличаются управляемые файлы: " + ", ".join(map(str, changed)))
        verify_loaded(plan)
    except (OSError, RuntimeError, ValueError) as error:
        config_errors.append(str(error))
    errors.extend(config_errors)
    report_field("Конфигурация", "требует проверки" if config_errors else "соответствует")
    report_field("Таймеры", f"{count} из 4 активны с автозапуском")
    apt_errors = []
    for weekly, label in ((False, "ежедневная"), (True, "еженедельная")):
        try:
            apt_policy(weekly, codename)
        except (OSError, RuntimeError) as error:
            apt_errors.append(f"Политика APT ({label}): {error}")
    errors.extend(apt_errors)
    report_field("Настройки APT", "требуют проверки" if apt_errors else "в норме")
    for title, path in (("Последняя успешная проверка", STATE / "last-success"),
                        ("Начало недели обычных обновлений", STATE / "week"),
                        ("Цикл после загрузки", RUNTIME / "success")):
        try:
            report_field(title, local_date(marker(path)))
        except (OSError, ValueError) as error:
            errors.append(f"{title}: {error}")
    report_field("Требуется перезагрузка", "да" if Path("/run/reboot-required").exists() else "нет")
    if errors:
        print(color("\nОбнаружены проблемы:", "1;33"))
        for issue in errors:
            print("  •", issue)
        return False
    print(color("\nОшибок не обнаружено.", "1;32"))
    return True


def acquire_lock(lock, action):
    # OnBootSec may start the guard immediately after an installation.
    if action == "_guard":
        fcntl.flock(lock, fcntl.LOCK_EX)
        return
    timeout = 600 if action in ("install", "schedule") else 30
    deadline = time.monotonic() + (0 if action.startswith("_") else timeout)
    warned = False
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            require(time.monotonic() < deadline,
                    "Выполняется другое задание автообновлений. Повторите после его завершения.")
            if not warned:
                print(f"Жду завершения фоновой задачи до {timeout} секунд…", flush=True)
                warned = True
            time.sleep(0.25)


def profile_plan(options):
    require(not PENDING.exists(), "Незавершённая операция автообновлений. Откройте 15 → 7.")
    installed = APP.is_file()
    if installed:
        require(SCHEDULE.is_file() and BACKUPS.is_file(), "Проверьте установку модуля в 15 → 2.")
        current = APP.read_bytes()
        require(current == Path(__file__).read_bytes() or hashlib.sha256(current).hexdigest() in PREVIOUS_MODULES,
                "Неизвестная версия VPS Updates. Проверьте раздел 16.")
    if options.get("enabled") is False:
        require(set(options) == {"enabled"}, "При отключении модуля уберите параметры расписания.")
        return "original" if installed else "skip", None
    require(installed or options.get("enabled"), "Для установки укажите updates.enabled = true.")
    raw = encode_schedule(load_schedule())
    for key, value in options.items():
        if key != "enabled":
            raw["guard" if key == "check" else key] = value
    return "install", decode_schedule(raw)


def apply_profile(options, expected):
    codename = os_check()
    private_dir(RUNTIME)
    with (RUNTIME / "lock").open("a") as lock:
        acquire_lock(lock, "install")
        action, plan = profile_plan(options)
        require((action, plan) == expected, "Расписание изменилось. Повторите проверку.")
        if action != "skip":
            configure(action, codename, plan)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["check", "install", "status", "schedule", "show-schedule", "overview", "restore", "recover",
                                           "_guard", "_refresh", "_upgrade", "_reboot"],
                        metavar="{check,install,status,schedule,show-schedule,overview,restore,recover}")
    parser.add_argument("--keep-schedule", action="store_true",
                        help="Для install: использовать сохранённые часы или исходные при первой установке.")
    parser.add_argument("--report-cancel", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("copy", choices=["original", "previous"], nargs="?")
    args = parser.parse_args()
    require(not args.keep_schedule or args.action == "install", "--keep-schedule доступен только с install")
    require((args.action == "restore") == bool(args.copy), "Для restore нужен original или previous")
    require(os.geteuid() == 0, "Запустите от root через sudo.")
    os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C.UTF-8",
                      SYSTEMD_COLORS="0", DEBIAN_FRONTEND="noninteractive", NEEDRESTART_MODE="a")
    for name in ("APT_CONFIG", "TZ", "SYSTEMD_UNIT_PATH"):
        os.environ.pop(name, None)
    time.tzset()
    os.umask(0o022)
    codename = os_check()
    if args.action in ("status", "check"):
        if report(codename) is False:
            sys.exit(3)
        return
    if args.action == "overview":
        overview()
        return
    if args.action == "show-schedule":
        show_schedule(load_schedule())
        return
    # Do not hold the service lock while an administrator answers questions.
    plan = None
    if args.action in ("install", "schedule"):
        require(not PENDING.exists(), "Незавершённая операция. Сначала выполните recover.")
        if args.action == "schedule":
            require(APP.is_file() and APP.read_bytes() == Path(__file__).read_bytes(),
                    "Сначала установите эту версию командой install.")
        if not args.keep_schedule:
            setup_terminal()
        previous = load_schedule()
        plan = previous if args.keep_schedule else edit_schedule(previous)
        if plan is None:
            print("Отменено. Настройки не изменены.")
            if args.report_cancel:
                sys.exit(MENU_CANCEL)
            return
    private_dir(RUNTIME)
    with (RUNTIME / "lock").open("a") as lock:
        acquire_lock(lock, args.action)
        if args.action.startswith("_"):
            require(Path(__file__).resolve() == APP and BACKUPS.is_file() and not PENDING.exists(),
                    "Задание недоступно без завершённой установки.")
            require(SCHEDULE.is_file(), "Нет файла расписания. Восстановите его через install.")
            if args.action == "_guard":
                guard(codename)
            elif args.action == "_refresh":
                refresh()
            elif args.action == "_upgrade":
                upgrade(codename)
            else:
                reboot()
        elif plan is not None:
            require(previous == load_schedule(), "Расписание уже изменено другим процессом. Откройте настройки заново.")
            configure("install", codename, plan)
            show_schedule(plan)
        else:
            configure(args.copy or args.action, codename)


if __name__ == "__main__":
    try:
        main()
    except (EOFError, KeyboardInterrupt):
        sys.exit("Ввод прерван.")
    except (RuntimeError, OSError, ValueError, KeyError) as exc:
        message = f"Ошибка: {exc}"
        if len(sys.argv) > 1 and sys.argv[1].startswith("_") and os.geteuid() == 0:
            log(message)
        else:
            print(message, file=sys.stderr)
        sys.exit(1)
