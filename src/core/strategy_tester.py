"""Подбор рабочей стратегии nfqws2 тестом на роутере (этап B).

Механика (по мотивам zapret2 blockcheck и открытого zemidala/nfqws2-ui, MIT):
отдельный тестовый процесс nfqws2 на очереди 301; iptables в таблице mangle
отправляет в неё только проверочные соединения самого роутера (curl с портов
40000-40999). Основной nfqws2 и трафик устройств не затрагиваются: после
очереди стоит ACCEPT, завершающий обход mangle до основного nfqws2.
Приложение ничего не применяет само — только показывает, какая стратегия
работает, и даёт готовую строку для конфига.

Безопасность: dry-run по умолчанию в UI; уборка (kill тестовых процессов по
--qnum=301 + удаление цепочек nfqws_test_*) выполняется в finally и при
любой ошибке; перед тестом фиксируются PID основного nfqws2, после —
проверяется, что они живы, а тестовых процессов/цепочек не осталось.
Тестовые процессы ищутся по имени (comm = nfqws2), а не по подстроке в
cmdline — иначе собственная SSH-команда с маркером «--qnum=301» находит сама
себя и убивает родительский sh. Фоновый запуск — обычный & со stdin из
/dev/null: nohup/setsid на Keenetic Entware отсутствуют.
"""

from __future__ import annotations

import re
import shlex
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from ..config import ROUTER_PATHS

TEST_QNUM = 301
# Диапазон локальных портов проверочного curl. Широкий диапазон
# (40000:40999) curl на Keenetic отвергает («option --local-port: is badly
# used here»), поэтому держим короткий — 40000-40099.
TEST_PORTS = "40000:40099"
TEST_CURL_LOCAL_PORT = "40000-40099"
TEST_CHAINS = ("nfqws_test_post", "nfqws_test_pre")
TEST_LOG_PATH = "/tmp/dc_nfqws_test.log"
IPT = "iptables -w -t mangle"

Runner = Callable[..., dict[str, Any]]

# Встроенные TLS-стратегии (подмножество стандартных zapret2: только шаги
# --lua-desync, без payload/filter — фильтры добавляет тест).
# Атрибуция: наборы в духе zemidala/nfqws2-ui STD_TLS (лицензия MIT).
BUILTIN_TLS: list[tuple[str, list[str]]] = [
    ("multisplit pos=1,midsld", ["--lua-desync=multisplit:pos=1,midsld"]),
    ("multisplit pos=2", ["--lua-desync=multisplit:pos=2"]),
    ("multidisorder pos=1,midsld", ["--lua-desync=multidisorder:pos=1,midsld"]),
    ("fake tcp_md5 + multisplit",
     ["--lua-desync=fake:blob=tls_clienthello:tcp_md5",
      "--lua-desync=multisplit:pos=1,midsld"]),
    ("fake badsum + multisplit",
     ["--lua-desync=fake:blob=tls_clienthello:badsum",
      "--lua-desync=multisplit:pos=1,midsld"]),
    ("fakedsplit tcp_md5",
     ["--lua-desync=fakedsplit:pos=midsld:tcp_md5"]),
    ("fakeddisorder tcp_md5",
     ["--lua-desync=fakeddisorder:pos=midsld:tcp_md5"]),
    ("fake autottl + multisplit",
     ["--lua-desync=fake:blob=tls_clienthello:tls_mod=rnd,dupsid,sni=www.google.com:ip_autottl=-2,3-20",
      "--lua-desync=multisplit:pos=1,midsld"]),
]

TLS_FILTER = ["--filter-tcp=443", "--filter-l7=tls", "--payload=tls_client_hello"]


@dataclass(frozen=True)
class Candidate:
    name: str
    source: str
    steps: tuple[str, ...]

    @property
    def profile_text(self) -> str:
        return " ".join(TLS_FILTER + list(self.steps))


@dataclass
class ProbeResult:
    code: int = 0
    ms: float | None = None
    size: int = 0
    exit_code: int = 1
    ok: bool = False


@dataclass
class StrategyResult:
    name: str
    source: str
    steps: tuple[str, ...]
    tries: int = 0
    tries_ok: int = 0
    codes: list[int] = field(default_factory=list)
    avg_ms: float | None = None

    @property
    def ok(self) -> bool:
        return self.tries > 0 and self.tries_ok == self.tries


def builtin_candidates() -> list[Candidate]:
    return [
        Candidate(name=name, source="встроенная", steps=tuple(steps))
        for name, steps in BUILTIN_TLS
    ]


# ---------- разбор nfqws2.conf ----------

_CONF_QUOTED_RE = re.compile(r'(?m)^([A-Za-z_][A-Za-z0-9_]*)="((?:[^"\\]|\\.)*)"', re.DOTALL)
_CONF_PLAIN_RE = re.compile(r'(?m)^([A-Za-z_][A-Za-z0-9_]*)=([^\s#]+)')


def parse_conf(text: str) -> dict[str, str]:
    """Варсинг shell-подобного nfqws2.conf: VAR="многострочное значение" и VAR=токен."""
    values: dict[str, str] = {}
    for name, value in _CONF_QUOTED_RE.findall(text or ""):
        values[name] = value.replace('\\"', '"').replace("\\$", "$")
    plain = _CONF_PLAIN_RE.findall(text or "")
    for name, value in plain:
        values.setdefault(name, value.strip('"\''))
    return values


def conf_tokens(value: str) -> list[str]:
    """Токены значения конфига: строки-комментарии внутри кавычек отбрасываем."""
    cleaned = "\n".join(
        line for line in (value or "").splitlines() if not line.strip().startswith("#")
    )
    try:
        return shlex.split(cleaned, posix=True)
    except ValueError:
        return cleaned.split()


# Токены базовых аргументов, которым в тестовом процессе делать нечего:
# своя очередь/юзер/демон задаются явно, списки режимов не нужны, а
# авто-обучение (zapret-auto) в тесте не должно ничего писать.
_BASE_DROP_PREFIXES = (
    "--qnum", "--daemon", "--pidfile", "--user", "--uid", "--debug",
    "--hostlist", "--ipset",
)
_BASE_DROP_SUBSTRINGS = ("zapret-auto.lua", "zapret-learn", "nfqws-ui.lua")


def filter_base_args(tokens: list[str]) -> list[str]:
    kept: list[str] = []
    for token in tokens:
        if token.startswith(_BASE_DROP_PREFIXES):
            continue
        if any(bad in token for bad in _BASE_DROP_SUBSTRINGS):
            continue
        kept.append(token)
    return kept


_STRATEGY_RE = re.compile(r":strategy=(\d+)")


def own_candidates(conf: dict[str, str]) -> list[Candidate]:
    """Стратегии из NFQWS_ARGS главного конфига: группы --lua-desync по strategy=N."""
    tokens = conf_tokens(conf.get("NFQWS_ARGS", ""))
    groups: dict[int, list[str]] = {}
    order: list[int] = []
    for token in tokens:
        if not token.startswith("--lua-desync="):
            continue
        body = token[len("--lua-desync="):]
        func = body.split(":", 1)[0]
        if func in {"circular", "learn"}:
            continue
        match = _STRATEGY_RE.search(token)
        number = int(match.group(1)) if match else 0
        cleaned = _STRATEGY_RE.sub("", token)
        if number not in groups:
            groups[number] = []
            order.append(number)
        groups[number].append(cleaned)
    candidates: list[Candidate] = []
    for number in order:
        steps = groups[number]
        if not steps:
            continue
        fns = "+".join(s.split("=", 1)[1].split(":", 1)[0] for s in steps)
        label = f"стратегия {number}" if number else "без номера"
        candidates.append(Candidate(
            name=f"Из конфига NFQWS_ARGS ({label}: {fns})",
            source="ваш конфиг",
            steps=tuple(steps),
        ))
    return candidates


# ---------- удалённые команды ----------

def chains_off_script() -> str:
    lines = [
        f"while {IPT} -D POSTROUTING -j {TEST_CHAINS[0]} 2>/dev/null; do :; done",
        f"while {IPT} -D PREROUTING -j {TEST_CHAINS[1]} 2>/dev/null; do :; done",
    ]
    for chain in TEST_CHAINS:
        lines.append(f"{IPT} -F {chain} 2>/dev/null || true")
        lines.append(f"{IPT} -X {chain} 2>/dev/null || true")
    lines.append("true")
    return "\n".join(lines)


def _proc_match(only_test: bool) -> str:
    """Проверка процесса по имени (comm = nfqws2), а не по подстроке в cmdline:
    иначе собственная SSH-команда с маркером --qnum=301 сама себя находит."""
    marker = f"--qnum={TEST_QNUM}"
    if only_test:
        cond = (
            f"[ \"$(cat \"$d/comm\" 2>/dev/null)\" = nfqws2 ] "
            f"&& grep -qa -- '{marker}' \"$d/cmdline\""
        )
    else:
        cond = (
            f"[ \"$(cat \"$d/comm\" 2>/dev/null)\" = nfqws2 ] "
            f"&& ! grep -qa -- '{marker}' \"$d/cmdline\""
        )
    return cond


def kill_test_processes_script() -> str:
    return (
        "for d in /proc/[0-9]*; do "
        f"if [ -f \"$d/cmdline\" ] && {_proc_match(True)} 2>/dev/null; "
        "then kill \"${d#/proc/}\" 2>/dev/null || true; fi; done; true"
    )


def cleanup_script() -> str:
    return kill_test_processes_script() + "\nsleep 1\n" + chains_off_script()


def chains_setup_script(mode: str, iface: str, iface_ip: str | None = None) -> str:
    """mode: 'bypass' (без очереди) или 'queue' (тестовый nfqws2 на 301)."""
    if mode not in {"bypass", "queue"}:
        raise ValueError(f"неизвестный режим цепочек: {mode}")
    lines = ["set -e", chains_off_script(),
             f"{IPT} -N {TEST_CHAINS[0]}", f"{IPT} -N {TEST_CHAINS[1]}",
             f"{IPT} -I POSTROUTING 1 -j {TEST_CHAINS[0]}",
             f"{IPT} -I PREROUTING 1 -j {TEST_CHAINS[1]}"]
    if iface_ip:
        # Только соединения самого роутера (как у zemidala): чужие пакеты
        # с адреса интерфейса на входе сразу выходят из тестовых цепочек.
        for chain in TEST_CHAINS:
            lines.append(
                f"{IPT} -A {chain} -m conntrack ! --ctorigsrc {iface_ip} -j RETURN 2>/dev/null || true")
    if mode == "queue":
        lines.append(
            f"{IPT} -A {TEST_CHAINS[0]} -o {iface} -p tcp -m multiport --sports {TEST_PORTS} "
            f"-m mark ! --mark 0x40000000/0xffffffff -j NFQUEUE "
            f"--queue-num {TEST_QNUM} --queue-bypass")
        lines.append(
            f"{IPT} -A {TEST_CHAINS[1]} -i {iface} -p tcp -m multiport --dports {TEST_PORTS} "
            f"-m connbytes --connbytes-dir=reply --connbytes-mode=packets "
            f"--connbytes 1:15 -j NFQUEUE --queue-num {TEST_QNUM} --queue-bypass")
    lines.append(
        f"{IPT} -A {TEST_CHAINS[0]} -o {iface} -p tcp -m multiport --sports {TEST_PORTS} -j ACCEPT")
    lines.append(
        f"{IPT} -A {TEST_CHAINS[1]} -i {iface} -p tcp -m multiport --dports {TEST_PORTS} -j ACCEPT")
    return "\n".join(lines)


def build_launch_command(argv: list[str]) -> str:
    """Фоновый запуск тестового nfqws2 на роутере без nohup/setsid
    (на Keenetic Entware их нет): обычный & со скриптами в /dev/null."""
    return (" ".join(shlex.quote(a) for a in argv)
            + f" </dev/null >{TEST_LOG_PATH} 2>&1 & echo $!")


def probe_command(host: str, pin_ip: str | None = None) -> str:
    # HEAD вместо GET: нужна только сама возможность TLS+HTTP через DPI,
    # тело не качаем (mistral отдаёт 12 КБ за >12 с — GET упирался в таймаут
    # при уже полученном коде 200). Терпение: connect 10 с, общий лимит 25 с.
    parts = [
        "curl", "-4", "-s", "-I", "-o", "/dev/null",
        "-w", "'%{http_code} %{time_total} %{size_download}'",
        "--connect-timeout", "10", "--max-time", "25",
        "--local-port", TEST_CURL_LOCAL_PORT,
    ]
    if pin_ip:
        parts += ["--resolve", shlex.quote(f"{host}:443:{pin_ip}")]
    parts.append(shlex.quote(f"https://{host}/"))
    return " ".join(parts)


def parse_probe(stdout: str, exit_code: int) -> ProbeResult:
    parts = (stdout or "").strip().split()
    code = ms = size = 0
    if len(parts) >= 3:
        try:
            code = int(parts[0])
            ms = round(float(parts[1]) * 1000)
            size = int(float(parts[2]))
        except ValueError:
            code, ms, size = 0, None, 0
    # Любой HTTP-ответ (включая 403/404) = TLS через DPI прошёл; критерий —
    # curl завершился успешно и код получен. Без -k: подмена сертификата
    # провайдером даст ошибку проверки и не засчитается.
    ok = exit_code == 0 and code >= 200
    return ProbeResult(code=code, ms=ms, size=size, exit_code=exit_code, ok=ok)


def build_test_argv(binary: str, base_tokens: list[str], steps: list[str] | tuple[str, ...]) -> list[str]:
    return [binary, f"--qnum={TEST_QNUM}", "--user=nobody",
            *filter_base_args(base_tokens), *TLS_FILTER, *steps]


def rank_results(results: list[StrategyResult]) -> list[StrategyResult]:
    return sorted(
        results,
        key=lambda r: (0 if r.ok else 1, -(r.tries_ok), r.avg_ms if r.avg_ms is not None else 1e9),
    )


# ---------- оркестратор ----------

_BIN_PROBE = (
    "for b in /opt/usr/bin/nfqws2 /usr/bin/nfqws2 /opt/bin/nfqws2; do "
    "[ -x \"$b\" ] && echo \"$b\" && break; done; true"
)


def _pids_script(only_test: bool) -> str:
    return (
        "for d in /proc/[0-9]*; do "
        f"if [ -f \"$d/cmdline\" ] && {_proc_match(only_test)} 2>/dev/null; "
        "then echo \"${d#/proc/}\"; fi; done; true"
    )


class StrategyTester:
    """runner(cmd, timeout=...) -> dict {ok, stdout, stderr, exit_code?}.

    conf_getter() -> conf text or None (по умолчанию читает nfqws2.conf по SSH).
    """

    def __init__(self, runner: Runner, conf_getter: Callable[[], str | None]) -> None:
        self._run = runner
        self._conf_getter = conf_getter
        self.binary: str | None = None
        self.conf: dict[str, str] = {}
        self.base_tokens: list[str] = []
        self.iface: str | None = None
        self.iface_ip: str | None = None
        self.main_pids: list[str] = []
        self.commands_log: list[str] = []

    # -- низкоуровневый запуск (пишем лог команд для dry-run/отчёта) --
    def _exec(self, command: str, timeout: float | None = None) -> dict[str, Any]:
        self.commands_log.append(command)
        return self._run(command, timeout=timeout)

    def _exec_ok(self, command: str, timeout: float | None = None) -> tuple[bool, str]:
        result = self._exec(command, timeout=timeout)
        return bool(result.get("ok")), str(result.get("stdout") or "")

    # -- подготовка (только чтение) --
    def prepare(self) -> dict[str, Any]:
        info: dict[str, Any] = {"error": None}
        ok, out = self._exec_ok(_BIN_PROBE, timeout=15)
        self.binary = out.strip().splitlines()[0].strip() if out.strip() else None
        if not self.binary:
            info["error"] = ("Бинарь nfqws2 не найден (/opt/usr/bin/nfqws2, /usr/bin/nfqws2, "
                             "/opt/bin/nfqws2) — пакет nfqws2-keenetic на роутере не установлен.")
            return info

        conf_text = self._conf_getter()
        if not conf_text:
            info["error"] = ("nfqws2.conf не найден ни в Entware (/opt/etc/nfqws2/), "
                             "ни в OpenWrt (/etc/nfqws2/).")
            return info
        self.conf = parse_conf(conf_text)
        self.base_tokens = conf_tokens(self.conf.get("NFQWS_BASE_ARGS", ""))

        iface_value = conf_tokens(self.conf.get("ISP_INTERFACE", ""))
        self.iface = iface_value[0] if iface_value else None
        if not self.iface:
            _, out = self._exec_ok(
                "ip route show default 2>/dev/null | awk 'NR==1{print $5}'; true", timeout=15)
            self.iface = out.strip().splitlines()[0].strip() if out.strip() else None
        if not self.iface:
            info["error"] = "Не удалось определить WAN-интерфейс роутера (ISP_INTERFACE)."
            return info

        _, out = self._exec_ok(
            f"ip -4 -o addr show dev {shlex.quote(self.iface)} 2>/dev/null "
            "| awk '{print $4}' | cut -d/ -f1 | head -n1; true", timeout=15)
        self.iface_ip = out.strip().splitlines()[0].strip() if out.strip() else None

        _, out = self._exec_ok(_pids_script(only_test=False), timeout=15)
        self.main_pids = [p.strip() for p in out.splitlines() if p.strip().isdigit()]
        _, out = self._exec_ok(_pids_script(only_test=True), timeout=15)
        test_pids = [p.strip() for p in out.splitlines() if p.strip().isdigit()]

        info.update({
            "binary": self.binary,
            "iface": self.iface,
            "iface_ip": self.iface_ip,
            "main_pids": self.main_pids,
            "test_pids_existing": test_pids,
            "queue_num": int(self.conf.get("NFQUEUE_NUM", "300")) if str(self.conf.get("NFQUEUE_NUM", "")).isdigit() else 300,
        })
        if test_pids:
            info["error"] = (f"На роутере уже есть тестовый nfqws2 (PID {', '.join(test_pids)}, "
                             f"очередь {TEST_QNUM}) — подбор отменён. Если это остаток прошлого "
                             "теста, он будет убран при следующем запуске уборки.")
        elif not self.main_pids:
            info["error"] = ("Основной nfqws2 на роутере не запущен — сначала запустите его "
                             "(стратегию тестировать не на чем, а трогать роутер без основного сервиса опасно).")
        return info

    def own_candidates(self) -> list[Candidate]:
        return own_candidates(self.conf) if self.conf else []

    # -- уборка и проверки --
    def cleanup(self) -> dict[str, Any]:
        self._exec(cleanup_script(), timeout=30)
        _, out_post = self._exec_ok(
            f"{IPT} -C POSTROUTING -j {TEST_CHAINS[0]} 2>/dev/null; echo rc=$?", timeout=15)
        chains_present = "rc=0" in out_post
        _, out_test = self._exec_ok(_pids_script(only_test=True), timeout=15)
        test_left = [p.strip() for p in out_test.splitlines() if p.strip().isdigit()]
        _, out_main = self._exec_ok(_pids_script(only_test=False), timeout=15)
        main_now = [p.strip() for p in out_main.splitlines() if p.strip().isdigit()]
        main_alive = bool(self.main_pids) and all(p in main_now for p in self.main_pids)
        return {
            "chains_gone": not chains_present,
            "test_processes_gone": not test_left,
            "main_alive": main_alive,
            "main_pids_now": main_now,
        }

    # -- старт/стоп тестового процесса --
    def _start_test(self, candidate: Candidate) -> str | None:
        argv = build_test_argv(self.binary or "", self.base_tokens, candidate.steps)
        command = build_launch_command(argv)
        ok, out = self._exec_ok(command, timeout=15)
        pid = out.strip().splitlines()[-1].strip() if out.strip() else ""
        if not ok or not pid.isdigit():
            return None
        return pid

    def _stop_test(self, pid: str | None) -> None:
        if pid:
            self._exec(f"kill {shlex.quote(pid)} 2>/dev/null; true", timeout=15)
        self._exec(kill_test_processes_script(), timeout=15)

    def _probe(self, host: str, pin_ip: str | None) -> ProbeResult:
        result = self._exec(probe_command(host, pin_ip), timeout=30)
        exit_code = result.get("exit_code")
        if exit_code is None:
            exit_code = 0 if result.get("ok") else 1
        return parse_probe(str(result.get("stdout") or ""), int(exit_code))

    # -- главный прогон --
    def run(self, host: str, candidates: list[Candidate], pin_ip: str | None = None,
            repeats: int = 2, dry_run: bool = False,
            progress: Callable[[str], None] | None = None,
            sleeper: Callable[[float], None] = time.sleep,
            should_stop: Callable[[], bool] | None = None) -> dict[str, Any]:
        def say(text: str) -> None:
            if progress:
                progress(text)

        outcome: dict[str, Any] = {
            "host": host, "results": [], "baseline": None, "dry_run": dry_run,
            "commands": [], "error": None, "cleanup": None,
        }
        if not self.binary or not self.iface:
            outcome["error"] = "Сначала выполните подготовку (prepare)."
            return outcome
        repeats = max(1, min(5, int(repeats)))

        if dry_run:
            planned: list[str] = [chains_setup_script("bypass", self.iface, self.iface_ip),
                                  probe_command(host, pin_ip),
                                  chains_setup_script("queue", self.iface, self.iface_ip)]
            for candidate in candidates:
                argv = build_test_argv(self.binary, self.base_tokens, candidate.steps)
                planned.append(build_launch_command(argv))
                planned.append(probe_command(host, pin_ip))
                planned.append(kill_test_processes_script())
            planned.append(cleanup_script())
            outcome["commands"] = planned
            return outcome

        results: list[StrategyResult] = []
        try:
            if should_stop is not None and should_stop():
                say("Остановлено пользователем до старта — убираю временные правила.")
                outcome["cancelled"] = True
                return outcome
            say("Ставлю временные правила: проверка без обхода…")
            ok, _ = self._exec_ok(chains_setup_script("bypass", self.iface, self.iface_ip), timeout=30)
            if not ok:
                raise RuntimeError("Не удалось поставить временные правила iptables (нужны права root и iptables на роутере).")
            baseline = self._probe(host, pin_ip)
            outcome["baseline"] = baseline
            if baseline.ok:
                say("Сайт открывается без обхода — стратегия не нужна.")
                return outcome

            say("Ставлю временные правила: тестовая очередь…")
            ok, _ = self._exec_ok(chains_setup_script("queue", self.iface, self.iface_ip), timeout=30)
            if not ok:
                raise RuntimeError("Не удалось включить тестовую очередь iptables.")

            for idx, candidate in enumerate(candidates, 1):
                if should_stop is not None and should_stop():
                    say("Остановлено пользователем — убираю временные правила.")
                    outcome["cancelled"] = True
                    break
                say(f"Тестирую {idx}/{len(candidates)}: {candidate.name}")
                result = StrategyResult(name=candidate.name, source=candidate.source,
                                        steps=candidate.steps)
                pid = self._start_test(candidate)
                if pid is None:
                    result.tries = repeats
                    results.append(result)
                    continue
                try:
                    sleeper(1.0)
                    _, alive_out = self._exec_ok(
                        f"kill -0 {shlex.quote(pid)} 2>/dev/null; echo alive=$?", timeout=15)
                    if "alive=0" not in alive_out:
                        # Процесс упал сразу (битая стратегия/конфиг) — попытки засчитаны нулями.
                        result.tries = repeats
                        result.codes = [0] * repeats
                        results.append(result)
                        continue
                    for _ in range(repeats):
                        if should_stop is not None and should_stop():
                            break
                        probe = self._probe(host, pin_ip)
                        result.tries += 1
                        result.codes.append(probe.code)
                        if probe.ok:
                            result.tries_ok += 1
                        if probe.ms is not None:
                            result.avg_ms = probe.ms if result.avg_ms is None else (
                                result.avg_ms * (result.tries - 1) + probe.ms) / result.tries
                finally:
                    self._stop_test(pid)
                results.append(result)
            outcome["results"] = rank_results(results)
        except Exception as exc:  # noqa: BLE001 — уборка обязательна в любом случае
            outcome["error"] = str(exc)
        finally:
            if not dry_run:
                say("Убираю временные правила и тестовый процесс…")
                outcome["cleanup"] = self.cleanup()
                outcome["commands"] = list(self.commands_log)
        return outcome


class RouterClientAdapter:
    """Тонкая обёртка над RouterClient для StrategyTester (exec без кэша + cat)."""

    def __init__(self, client: Any) -> None:
        self._client = client

    def exec_uncached(self, command: str, timeout: float | None = None) -> dict[str, Any]:
        return self._client.exec_uncached(command, timeout=timeout)

    def cat(self, path: str) -> dict[str, Any]:
        return self._client.cat(path)


def make_tester(client: Any) -> StrategyTester:
    """StrategyTester поверх RouterClient (SSH exec без кэша + cat для конфига)."""

    def runner(command: str, timeout: float | None = None) -> dict[str, Any]:
        return client.exec_uncached(command, timeout=timeout)

    def conf_getter() -> str | None:
        for key in ("nfqws2_conf", "nfqws2_conf_openwrt"):
            data = client.cat(ROUTER_PATHS[key])
            if data.get("ok") and (data.get("stdout") or "").strip():
                return str(data["stdout"])
        return None

    return StrategyTester(runner, conf_getter)
