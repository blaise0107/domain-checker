"""Массовая проверка доменов и безопасное добавление SNI/DNS IP-доменов.

Основная проверка остаётся read-only: она собирает план по каждому домену.
Запись на роутер вызывается только отдельной функцией после подтверждения
пользователя и делает бэкап изменяемых файлов, проверяет факт записи и
перезапускает только nfqws2 при изменениях в его списках.
"""

from __future__ import annotations

import ipaddress
import json
import re
import shlex
import time
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any, Callable

from ..config import Config
from .decision import Verdict
from .knowledge import Knowledge
from .normalize import normalize_domain, registrable_domain
from .router import DEFAULT_INCLUDE_PATH, RouterClient

_AUTO_CONFIDENCE = "высокая"
_MAX_DOMAINS = 100
_SAFE_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_FALLBACK_UPSTREAM = "https://1.1.1.1/dns-query"


@dataclass(frozen=True)
class BulkParseResult:
    domains: tuple[str, ...]
    invalid: tuple[str, ...]
    duplicates: int


@dataclass
class BulkItem:
    raw: str
    host: str | None
    verdict: Verdict | None = None
    error: str | None = None
    # "auto": можно предложить в массовом плане; "manual": нужен разбор вручную;
    # "none": действие на роутере не требуется.
    recommended: str = "manual"
    reason: str = ""
    target_domain: str = ""
    # Для SNI: путь в lists_data.include_path. Для DNS: путь к dnsserver.json.
    target_path: str = ""
    upstream: str = ""
    already_present: bool = False


@dataclass
class BulkPlan:
    sni_domains: list[str]
    dns_domains: list[str]
    # domain -> target_path/upstream для точечной записи
    sni_paths: dict[str, str] = field(default_factory=dict)
    dns_upstreams: dict[str, str] = field(default_factory=dict)
    dns_paths: dict[str, str] = field(default_factory=dict)


def parse_domain_list(text: str, limit: int = _MAX_DOMAINS) -> BulkParseResult:
    """Разбирает список доменов: по строкам, разделитель или пробелы/запятые.

    Дедупликация после нормализации; URL и пути отрезаются существующим
    normalize_domain, IP-хосты не принимаем (для них нужен другой сценарий).
    """
    chunks: list[str] = []
    for line in (text or "").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        chunks.extend(part.strip() for part in re.split(r"[\s,;]+", stripped) if part.strip())

    domains: list[str] = []
    seen: set[str] = set()
    invalid: list[str] = []
    duplicates = 0
    for chunk in chunks:
        host = normalize_domain(chunk)
        if host is None or _is_ip(host):
            invalid.append(chunk)
            continue
        if host in seen:
            duplicates += 1
            continue
        seen.add(host)
        domains.append(host)
        if len(domains) >= limit:
            break
    return BulkParseResult(tuple(domains), tuple(invalid), duplicates)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _relay_upstream(host: str) -> str | None:
    if any(token in host for token in ("openai", "chatgpt", "grok", "x.ai", "openrouter")):
        return "https://sync.bezmezhau.com/dns-query"
    return None


def _last_action(verdict: Verdict, kind: str) -> Any | None:
    for action in reversed(verdict.actions):
        if action.kind == kind:
            return action
    return None


def classify_verdict(verdict: Verdict) -> BulkItem:
    """Определяет, можно ли домен включить в автоматический план записи."""
    host = verdict.domain
    item = BulkItem(raw=host, host=host, verdict=verdict)

    if verdict.level == "OK" or verdict.level == "NXDOMAIN":
        item.recommended = "none"
        item.reason = "изменения на роутере не нужны"
        return item
    if verdict.level in {"UNKNOWN", "REGION", "IP"}:
        item.recommended = "manual"
        if verdict.level == "IP":
            item.reason = "нужен VPN/WARP-туннель, nfqws2/DNS не помогут"
        elif verdict.level == "REGION":
            item.reason = "геоблок самого сервиса, на роутере не лечится"
        else:
            item.reason = "недостаточно доказательств — проверьте вручную"
        return item

    if verdict.confidence != _AUTO_CONFIDENCE:
        item.recommended = "manual"
        item.reason = f"уверенность «{verdict.confidence}» — нужен ручной разбор"
        return item

    list_status = str(((verdict.raw or {}).get("lists") or {}).get("status", "none"))
    if list_status in {"conflict", "wrong_exclude", "wrong_google", "wrong_doh"}:
        item.recommended = "manual"
        item.reason = "конфликт в списках nfqws2 — сначала разберите записи вручную"
        return item

    if verdict.level == "SNI":
        action = _last_action(verdict, "nfqws2")
        if action is None or not action.path or not action.line:
            item.reason = "нет готовой записи для SNI-списка"
            return item
        item.recommended = "auto"
        item.reason = "SNI/DPI: добавить в основной список nfqws2"
        item.target_domain = action.line
        item.target_path = action.path
        item.already_present = "уже присутствует" in action.note.lower()
        return item

    if verdict.level == "DNS":
        action = _last_action(verdict, "dns")
        if action is None or not action.path or not action.line:
            item.reason = "нет готового DNS-правила"
            return item
        # Если в карточке уже сказано, что правило настроено, массовая запись не нужна.
        if "уже настроено" in action.title:
            item.recommended = "none"
            item.reason = "DNS-правило уже настроено"
            item.target_domain = action.line
            item.target_path = action.path
            item.already_present = True
            return item
        upstream = _relay_upstream(host) or _FALLBACK_UPSTREAM
        item.recommended = "auto"
        item.reason = "DNS-подмена: добавить доменное правило DNS Server"
        item.target_domain = action.line
        item.target_path = action.path
        item.upstream = upstream
        return item

    item.reason = f"неподдерживаемый уровень {verdict.level}"
    return item


def build_plan(items: list[BulkItem]) -> BulkPlan:
    """Собирает план только из auto-доменов, исключая уже присутствующие записи."""
    plan = BulkPlan([], [])
    seen_sni: set[str] = set()
    seen_dns: set[str] = set()
    for item in items:
        if item.recommended != "auto" or item.already_present or not item.target_domain:
            continue
        if item.verdict is None:
            continue
        if item.verdict.level == "SNI" and item.target_domain not in seen_sni:
            seen_sni.add(item.target_domain)
            plan.sni_domains.append(item.target_domain)
            plan.sni_paths[item.target_domain] = item.target_path
        elif item.verdict.level == "DNS" and item.target_domain not in seen_dns:
            seen_dns.add(item.target_domain)
            plan.dns_domains.append(item.target_domain)
            plan.dns_upstreams[item.target_domain] = item.upstream or _FALLBACK_UPSTREAM
            plan.dns_paths[item.target_domain] = item.target_path
    return plan


def plan_as_text(items: list[BulkItem], plan: BulkPlan) -> str:
    lines = [
        "Массовая проверка доменов Domain Checker",
        "=" * 60,
        "",
        f"Всего проверено: {len(items)}",
        f"Автоматически в план: SNI — {len(plan.sni_domains)}, DNS — {len(plan.dns_domains)}",
        "",
    ]
    if plan.sni_domains:
        lines.append("SNI -> основной список nfqws2:")
        for domain in plan.sni_domains:
            lines.append(f"  {domain}  ({plan.sni_paths.get(domain, DEFAULT_INCLUDE_PATH)})")
        lines.append("")
    if plan.dns_domains:
        lines.append("DNS -> доменные правила DNS Server:")
        for domain in plan.dns_domains:
            lines.append(f"  {domain}  upstream={plan.dns_upstreams.get(domain, _FALLBACK_UPSTREAM)}")
        lines.append("")

    manual = [item for item in items if item.recommended == "manual"]
    none_items = [item for item in items if item.recommended == "none"]
    if manual:
        lines.append("Требуют ручного разбора:")
        for item in manual:
            level = item.verdict.level if item.verdict else "ОШИБКА"
            lines.append(f"  {item.host or item.raw}: {level} — {item.reason or item.error or ''}")
        lines.append("")
    if none_items:
        lines.append("Изменения не нужны:")
        for item in none_items:
            lines.append(f"  {item.host or item.raw}: {item.reason}")
        lines.append("")

    invalid = [item for item in items if item.error and not item.verdict]
    if invalid:
        lines.append("Некорректный ввод:")
        for item in invalid:
            lines.append(f"  {item.raw}: {item.error}")
    return "\n".join(lines).rstrip() + "\n"


def build_write_commands(plan: BulkPlan, cfg: Config) -> list[str]:
    """Команды записи: сначала бэкап, затем точечные добавления и один рестарт."""
    groups_sni: dict[str, list[str]] = {}
    for domain in plan.sni_domains:
        path = plan.sni_paths.get(domain, DEFAULT_INCLUDE_PATH)
        groups_sni.setdefault(path, []).append(domain)

    commands: list[str] = []
    ts = "$(date +%Y%m%d-%H%M%S)"
    for path, domains in groups_sni.items():
        qpath = shlex.quote(path)
        commands.append(f"cp -a {qpath} {qpath}.bak-{ts} 2>/dev/null || true")
        # touch создаёт файл на свежей установке; присутствие проверяется прямо перед записью.
        commands.append(f"touch {qpath}")
        for domain in domains:
            quoted = shlex.quote(domain)
            commands.append(f"grep -qx {quoted} {qpath} || echo {quoted} >> {qpath}")
        commands.append(f"sort -u {qpath} -o {qpath}.tmp && mv {qpath}.tmp {qpath}")

    dns_groups: dict[str, list[str]] = {}
    for domain in plan.dns_domains:
        path = plan.dns_paths.get(domain, "/opt/etc/nfqws2-strategy/dnsserver.json")
        dns_groups.setdefault(path, []).append(domain)
    for path, domains in dns_groups.items():
        qpath = shlex.quote(path)
        commands.append(f"cp -a {qpath} {qpath}.bak-{ts} 2>/dev/null || true")
        for domain in domains:
            upstream = plan.dns_upstreams.get(domain, _FALLBACK_UPSTREAM)
            commands.append(_dns_rule_command(qpath, domain, upstream))

    if groups_sni:
        commands.append(_init_restart_for_path(next(iter(groups_sni))))
    if dns_groups:
        commands.append(_reload_dnsserver_command(next(iter(dns_groups))))
    return commands


def _init_restart_for_path(path: str) -> str:
    return ("/etc/init.d/nfqws2-keenetic restart" if path.startswith("/etc/")
            else "/opt/etc/init.d/S51nfqws2 restart")


def _reload_dnsserver_command(path: str) -> str:
    base = "/etc/nfqws2-strategy" if path.startswith("/etc/") else "/opt/etc/nfqws2-strategy"
    return (
        f"[ -x {base}/dnsserver ] && {base}/dnsserver reload 2>/dev/null "
        f"|| [ -x {base}/dnsctl ] && {base}/dnsctl reload 2>/dev/null "
        f"|| [ -x /opt/etc/init.d/S51nfqws2 ] && /opt/etc/init.d/S51nfqws2 restart 2>/dev/null "
        "|| true"
    )


def _dns_rule_command(path: str, domain: str, upstream: str) -> str:
    """Добавляет/обновляет одно включённое правило через python3/router или jq fallback.

    Команда идемпотентна по domain: существующее включённое правило не дублируется.
    Если python3 недоступен, используется jq; при отсутствии обоих возвращает
    ненулевой статус, чтобы вызывающий код мог это показать пользователю.
    """
    qpath = shlex.quote(path)
    qdomain = shlex.quote(domain)
    qupstream = shlex.quote(upstream)
    py = (
        "python3 - <<'PY'\n"
        f"import json,sys\n"
        f"path={path!r}; domain={domain!r}; upstream={upstream!r}\n"
        "try:\n"
        "    data=json.load(open(path))\n"
        "except Exception:\n"
        "    data={}\n"
        "cfg=data.get('config', data) if isinstance(data, dict) else {}\n"
        "rules=cfg.get('rules') if isinstance(cfg, dict) else None\n"
        "if not isinstance(rules, list):\n"
        "    rules=[]\n"
        "    if isinstance(cfg, dict): cfg['rules']=rules\n"
        "for rule in rules:\n"
        "    if isinstance(rule, dict) and str(rule.get('domain') or rule.get('name') or '').lower() == domain:\n"
        "        rule['enabled']=True\n"
        "        rule['include_subdomains']=True\n"
        "        up=rule.get('upstream') if isinstance(rule.get('upstream'), dict) else {}\n"
        "        up['address']=upstream\n"
        "        rule['upstream']=up\n"
        "        break\n"
        "else:\n"
        "    rules.append({'domain':domain,'enabled':True,'include_subdomains':True,'upstream':{'address':upstream}})\n"
        "json.dump(data, open(path,'w'), ensure_ascii=False, indent=2)\n"
        "PY"
    )
    jq_script = (
        "{config, rules: ((.config.rules // .rules // []) "
        "| map(if ((.domain // .name // \"\" )|ascii_downcase) == $d "
        "then . + {enabled:true, include_subdomains:true, upstream: ((.upstream // {}) + {address:$u})} else . end) "
        "+ (if any((.config.rules // .rules // [])[]?; ((.domain // .name // \"\")|ascii_downcase)==$d) "
        "then [] else [{domain:$d, enabled:true, include_subdomains:true, upstream:{address:$u}}] end))}"
    )
    jq = (
        f"jq --arg d {qdomain} --arg u {qupstream} '{jq_script}' {qpath} > {qpath}.tmp "
        f"&& mv {qpath}.tmp {qpath}"
    )
    # Если файла нет, jq/python создадут минимальный объект; вызывающий код
    # перед запуском проверит существование и при необходимости init файл пустым объектом.
    return f"if command -v python3 >/dev/null 2>&1; then {py}; elif command -v jq >/dev/null 2>&1; then {jq}; else echo 'no python3/jq for dnsserver.json' >&2; exit 127; fi"


def _safe_list_file_commands(path: str) -> dict[str, str]:
    """Проверка факта записи для SNI-списка: файл существует и домен найден дословно."""
    qpath = shlex.quote(path)
    return {
        "exists": f"test -f {qpath} && echo exists || echo missing",
        "contains": f"grep -Fxq -- '{{domain}}' {qpath} && echo yes || echo no",
    }


def verify_written_domains(client: RouterClient, plan: BulkPlan) -> dict[str, Any]:
    """Проверяет после записи только файлы, без перечитывания панели."""
    sni_ok: dict[str, bool] = {}
    groups: dict[str, list[str]] = {}
    for domain in plan.sni_domains:
        groups.setdefault(plan.sni_paths.get(domain, DEFAULT_INCLUDE_PATH), []).append(domain)
    for path, domains in groups.items():
        data = client.cat(path)
        lines = {line.strip() for line in (data.get("stdout") or "").splitlines()}
        for domain in domains:
            sni_ok[domain] = domain in lines

    dns_ok: dict[str, bool] = {}
    dns_groups: dict[str, list[str]] = {}
    for domain in plan.dns_domains:
        dns_groups.setdefault(plan.dns_paths.get(domain, "/opt/etc/nfqws2-strategy/dnsserver.json"), []).append(domain)
    for path, domains in dns_groups.items():
        data = client.cat(path)
        rules: list[dict[str, Any]] = []
        try:
            parsed = json.loads(data.get("stdout") or "{}")
            cfg = parsed.get("config", parsed) if isinstance(parsed, dict) else {}
            raw_rules = cfg.get("rules", []) if isinstance(cfg, dict) else []
            rules = [r for r in raw_rules if isinstance(r, dict)] if isinstance(raw_rules, list) else []
        except ValueError:
            rules = []
        for domain in domains:
            dns_ok[domain] = any(
                str(rule.get("domain") or rule.get("name") or "").lower() == domain
                and rule.get("enabled") is not False
                for rule in rules
            )
    return {"sni": sni_ok, "dns": dns_ok}


def apply_plan(client: RouterClient, plan: BulkPlan,
               progress: Callable[[str], None] | None = None) -> dict[str, Any]:
    """Выполняет подтверждённую запись; вызывающий код обязан показать подтверждение до вызова."""
    def say(text: str) -> None:
        if progress:
            progress(text)

    commands = build_write_commands(plan, client.cfg)
    executed: list[str] = []
    errors: list[str] = []
    for command in commands:
        say("Выполняю шаг записи…")
        result = client.exec_uncached(command, timeout=60)
        executed.append(command)
        if not result.get("ok"):
            errors.append(f"{command[:120]}: {result.get('error') or result.get('stderr') or 'ошибка'}")
            # DNS-релоад может отсутствовать как отдельная утилита; остальные ошибки критичны.
            if "dnsserver" in command or "dnsctl" in command:
                continue
            break
    verification = verify_written_domains(client, plan) if not errors else {"sni": {}, "dns": {}}
    return {"commands": executed, "errors": errors, "verification": verification}


def check_bulk_domains(raw_domains: list[str], cfg: Config, knowledge: Knowledge,
                       progress: Callable[[str], None] | None = None,
                       cancelled: Callable[[], bool] | None = None) -> list[BulkItem]:
    """Последовательно проверяет домены существующим read-only путём analyze()."""
    def say(text: str) -> None:
        if progress:
            progress(text)

    items: list[BulkItem] = []
    for raw in raw_domains:
        if cancelled and cancelled():
            break
        host = normalize_domain(raw)
        if host is None or _is_ip(host):
            items.append(BulkItem(raw=raw, host=None, error="некорректный домен"))
            continue
        say(f"Проверяю {host}…")
        client = RouterClient(cfg)
        try:
            redirect = client.probe_redirect(host)
            candidates = candidate_hosts(host, redirect)
            data = client.collect(candidates, redirect)
            verdict = analyze(host, data, knowledge, cfg)
            items.append(classify_verdict(verdict))
        except Exception as exc:  # noqa: BLE001 — один домен не должен ломать пакет
            items.append(BulkItem(raw=raw, host=host, error=str(exc)))
        finally:
            client.close()
    return items


def result_as_text(items: list[BulkItem], plan: BulkPlan, apply_result: dict[str, Any] | None = None) -> str:
    text = plan_as_text(items, plan)
    if apply_result is not None:
        text += "\nИтог записи:\n"
        if apply_result.get("errors"):
            text += "Ошибки:\n" + "\n".join(f"  - {error}" for error in apply_result["errors"]) + "\n"
        else:
            text += "  команды выполнены без ошибок.\n"
        verification = apply_result.get("verification") or {}
        for section, label in (("sni", "SNI"), ("dns", "DNS")):
            values = verification.get(section) or {}
            for domain, ok in values.items():
                text += f"  {label} {domain}: {'найден' if ok else 'НЕ найден'}\n"
    return text
