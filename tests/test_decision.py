import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.config import Config  # noqa: E402
from src.core.decision import analyze  # noqa: E402
from src.core.knowledge import Knowledge  # noqa: E402
from src.core.router import RouterClient  # noqa: E402


def base_data(**overrides):
    data = {
        "panel_ok": True,
        "panel_message": "панель отвечает",
        "hosts": ["example.com", "www.example.com"],
        "redirect_target": None,
        "blockcheck": {"ok": True, "error": None, "targets": {
            "example.com": {"blocked": False, "verdict": "ok", "code": 200, "ttfb_ms": 40, "connect_ms": 10}}},
        "dns": {"example.com": {"ok": True, "ips": ["1.1.1.1"]}},
        "ip_addresses": ["1.1.1.1"],
        "connections": {"ok": True, "items": []},
        "lists": {"ok": True, "contents": {}, "matches": []},
        "dnsserver": {"ok": True, "error": None, "rules_count": 0, "matches": []},
    }
    data.update(overrides)
    return data


class DecisionTests(unittest.TestCase):
    def setUp(self):
        self.knowledge = Knowledge()
        self.cfg = Config()

    def test_ok_when_not_blocked(self):
        v = analyze("example.com", base_data(), self.knowledge, self.cfg)
        self.assertEqual(v.level, "OK")
        self.assertTrue(any(a.kind == "none" for a in v.actions))

    def test_sni_when_blocked_with_tls_timeout(self):
        data = base_data(blockcheck={"ok": True, "targets": {
            "example.com": {"blocked": True, "verdict": "timeout", "code": None, "ttfb_ms": 0, "connect_ms": 12}}})
        v = analyze("example.com", data, self.knowledge, self.cfg)
        self.assertEqual(v.level, "SNI")
        self.assertTrue(any(a.kind == "nfqws2" for a in v.actions))

    def test_ip_when_conntrack_proves_syn_drop(self):
        data = base_data(
            blockcheck={"ok": True, "targets": {
                "example.com": {"blocked": True, "verdict": "timeout", "code": None, "ttfb_ms": 0, "connect_ms": 0}}},
            connections={"ok": True, "items": [{"dst": "1.1.1.1", "dport": "443", "state": "SYN_SENT",
                                                "unreplied": True, "reply_bytes": 0}]},
        )
        v = analyze("example.com", data, self.knowledge, self.cfg)
        self.assertEqual(v.level, "IP")
        self.assertTrue(any(a.kind == "tunnel" for a in v.actions))

    def test_knowledge_override_for_telegram(self):
        data = base_data(hosts=["api.telegram.org"],
                         blockcheck={"ok": True, "targets": {
                             "api.telegram.org": {"blocked": False, "verdict": "ok", "ttfb_ms": 20}}},
                         dns={"api.telegram.org": {"ok": True, "ips": ["149.154.166.110"]}},
                         ip_addresses=["149.154.166.110"])
        v = analyze("api.telegram.org", data, self.knowledge, self.cfg)
        self.assertEqual(v.level, "IP")
        self.assertTrue(v.knowledge)

    def test_panel_down_falls_back_to_knowledge(self):
        data = base_data(panel_ok=False, panel_message="недоступна", hosts=["mistral.ai"])
        v = analyze("mistral.ai", data, self.knowledge, self.cfg)
        self.assertEqual(v.level, "SNI")  # вердикт из базы знаний при недоступной панели
        self.assertEqual(v.confidence, "низкая")
        self.assertTrue(any("недоступна" in w for w in v.warnings))

    def test_chatgpt_dns_relay_not_ip(self):
        """BlockCheck без блока + SYN_SENT на IP DNS-релея — это НЕ блок провайдера."""
        data = base_data(
            hosts=["chatgpt.com", "www.chatgpt.com"],
            blockcheck={"ok": True, "targets": {
                "chatgpt.com": {"blocked": False, "verdict": "ok", "code": 200, "ttfb_ms": 3636}}},
            dns={"chatgpt.com": {"ok": True, "ips": ["206.223.242.221"],
                                 "upstream": "https://sync.bezmezhau.com/dns-query"}},
            ip_addresses=["206.223.242.221"],
            connections={"ok": True, "items": [
                {"dst": "206.223.250.253", "dport": "443", "state": "SYN_SENT",
                 "unreplied": True, "reply_bytes": 0}]},
            dnsserver={"ok": True, "rules_count": 96, "matches": [
                {"host": "chatgpt.com", "rule": {"domain": "chatgpt.com"}}]},
        )
        v = analyze("chatgpt.com", data, self.knowledge, self.cfg)
        self.assertEqual(v.level, "DNS")
        self.assertFalse(any(a.kind in {"tunnel", "client"} for a in v.actions))
        self.assertTrue(any("Туннель не нужен" in w for w in v.warnings))

    def test_nonexistent_domain_is_nxdomain(self):
        """'no such host' от BlockCheck — это NXDOMAIN, а не подмена DNS."""
        data = base_data(
            hosts=["www.1tvrrr.ru"],
            blockcheck={"ok": True, "targets": {
                "www.1tvrrr.ru": {"blocked": True, "verdict": "dns", "code": 0,
                                  "err": 'Get "https://www.1tvrrr.ru/": dial tcp4: '
                                         'lookup www.1tvrrr.ru on 8.8.8.8:53: no such host'}}},
            dns={"www.1tvrrr.ru": {"ok": True, "ips": [], "route": "nfqws"}},
            ip_addresses=[],
        )
        v = analyze("www.1tvrrr.ru", data, self.knowledge, self.cfg)
        self.assertEqual(v.level, "NXDOMAIN")
        self.assertFalse(any(a.kind in {"dns", "nfqws2", "tunnel"} for a in v.actions))
        self.assertTrue(any("опечат" in w for w in v.warnings))

    def test_ozon_redirect_loop_not_block(self):
        """'stopped after 10 redirects' у Ozon — ошибка BlockCheck, не блок провайдера."""
        data = base_data(
            hosts=["ozon.ru", "www.ozon.ru"],
            blockcheck={"ok": True, "targets": {
                "ozon.ru": {"blocked": True, "verdict": "error", "code": 0,
                            "err": 'Get "https://ozon.ru/?__rr=1": stopped after 10 redirects'}}},
            dns={"ozon.ru": {"ok": True, "ips": ["185.73.193.68"]}},
            ip_addresses=["185.73.193.68"],
        )
        v = analyze("ozon.ru", data, self.knowledge, self.cfg)
        self.assertEqual(v.level, "OK")
        self.assertTrue(any(a.kind == "none" for a in v.actions))
        self.assertTrue(any("циклического редиректа" in w for w in v.warnings))

    def test_forum_is_not_nxdomain(self):
        """'no such host' через 1.1.1.1, но DNS роутера дал IP — не NXDOMAIN."""
        data = base_data(
            hosts=["forum.ru-board.com", "www.forum.ru-board.com", "ru-board.com"],
            blockcheck={"ok": True, "targets": {
                "forum.ru-board.com": {"blocked": True, "verdict": "dns", "code": 0,
                                       "err": 'lookup forum.ru-board.com on 1.1.1.1:53: no such host'},
                "ru-board.com": {"blocked": False, "verdict": "ok", "code": 200}}},
            dns={"forum.ru-board.com": {"ok": True, "ips": ["94.156.128.52"]}},
            ip_addresses=["94.156.128.52"],
            lists={"ok": True, "contents": {}, "matches": [
                {"file": "/opt/etc/nfqws2/lists/list-general.list",
                 "line": "forum.ru-board.com", "host": "forum.ru-board.com", "short": "list_general"}]},
        )
        v = analyze("forum.ru-board.com", data, self.knowledge, self.cfg)
        self.assertNotEqual(v.level, "NXDOMAIN")
        self.assertEqual(v.level, "DNS")
        self.assertFalse(any(a.kind == "info" and "не существует" in a.title for a in v.actions))
        self.assertTrue(any("домен существует" in w for w in v.warnings))

    def test_no_foreign_blockcheck_fallback(self):
        """Результат BlockCheck другого кандидата не должен определять вердикт основного домена."""
        data = base_data(
            hosts=["example.com", "www.example.com"],
            blockcheck={"ok": True, "targets": {
                "www.example.com": {"blocked": True, "verdict": "timeout", "ttfb_ms": 0}}},
        )
        v = analyze("example.com", data, self.knowledge, self.cfg)
        self.assertEqual(v.level, "OK")

    def test_ip_proof_uses_only_target_host_ips(self):
        """SYN_SENT на IP другого кандидата не должен давать IP-вердикт целевому хосту."""
        data = base_data(
            hosts=["example.com", "www.example.com"],
            blockcheck={"ok": True, "targets": {
                "example.com": {"blocked": True, "verdict": "timeout", "ttfb_ms": 0, "connect_ms": 12}}},
            dns={"example.com": {"ok": True, "ips": ["1.1.1.1"]},
                 "www.example.com": {"ok": True, "ips": ["9.9.9.9"]}},
            ip_addresses=["1.1.1.1", "9.9.9.9"],
            connections={"ok": True, "items": [
                {"dst": "9.9.9.9", "dport": "443", "state": "SYN_SENT",
                 "unreplied": True, "reply_bytes": 0}]},
        )
        v = analyze("example.com", data, self.knowledge, self.cfg)
        self.assertEqual(v.level, "SNI")  # не IP: proof относится к www

    def test_known_level_no_foreign_inheritance(self):
        """Без точного совпадения в базе знаний не наследуем чужой вердикт."""
        from src.core.decision import _known_level
        entries = self.knowledge.lookup(["api.telegram.org"])
        self.assertIsNone(_known_level(entries, "unknown.example.com"))

    def test_dns_of_other_candidate_not_used(self):
        """DNS/IP другого кандидата не должен давать доказательства целевому хосту."""
        data = base_data(
            hosts=["example.com", "www.example.com"],
            blockcheck={"ok": True, "targets": {
                "example.com": {"blocked": True, "verdict": "timeout", "ttfb_ms": 0, "connect_ms": 12}}},
            dns={"www.example.com": {"ok": True, "ips": ["9.9.9.9"]}},
            ip_addresses=["9.9.9.9"],
            connections={"ok": True, "items": [
                {"dst": "9.9.9.9", "dport": "443", "state": "SYN_SENT",
                 "unreplied": True, "reply_bytes": 0}]},
        )
        v = analyze("example.com", data, self.knowledge, self.cfg)
        self.assertEqual(v.level, "SNI")

    def test_tunnel_action_for_ip_block(self):
        """IP-блок всегда даёт нейтральную рекомендацию VPN/WARP без привязки к панели."""
        data = base_data(
            hosts=["example.com", "www.example.com"],
            blockcheck={"ok": True, "targets": {
                "example.com": {"blocked": True, "verdict": "timeout", "ttfb_ms": 0,
                                "connect_ms": 0}}},
            dns={"example.com": {"ok": True, "ips": ["1.1.1.1"]}},
            ip_addresses=["1.1.1.1"],
            connections={"ok": True, "items": [
                {"dst": "1.1.1.1", "dport": "443", "state": "SYN_SENT",
                 "unreplied": True, "reply_bytes": 0}]},
        )
        v = analyze("example.com", data, self.knowledge, self.cfg)
        action = next(a for a in v.actions if a.kind == "tunnel")
        self.assertFalse(action.url)
        self.assertFalse(action.commands)

    def test_dns_verdict_beats_ip_proof(self):
        """DNS-подмена (verdict=dns) важнее conntrack SYN_SENT — не IP-блок."""
        data = base_data(
            blockcheck={"ok": True, "targets": {
                "example.com": {"blocked": True, "verdict": "dns", "code": 0,
                                "err": "lookup example.com on 1.1.1.1: no such host"}}},
            dns={"example.com": {"ok": True, "ips": ["94.156.128.52"]}},
            ip_addresses=["94.156.128.52"],
            connections={"ok": True, "items": [
                {"dst": "94.156.128.52", "dport": "443", "state": "SYN_SENT",
                 "unreplied": True, "reply_bytes": 0}]},
        )
        v = analyze("example.com", data, self.knowledge, self.cfg)
        self.assertEqual(v.level, "DNS")

    def test_nxdomain_requires_successful_empty_dns(self):
        """Упавший DNS-тест (ok=False) + 'no such host' — не NXDOMAIN."""
        data = base_data(
            blockcheck={"ok": True, "targets": {
                "example.com": {"blocked": True, "verdict": "dns", "code": 0,
                                "err": "lookup example.com: no such host"}}},
            dns={"example.com": {"ok": False, "error": "timeout", "ips": []}},
            ip_addresses=[],
        )
        v = analyze("example.com", data, self.knowledge, self.cfg)
        self.assertNotEqual(v.level, "NXDOMAIN")

    def test_failed_dns_probe_is_not_suspicious(self):
        """Сетевой провал DNS-теста не должен давать ложный DNS-вердикт."""
        data = base_data(
            blockcheck={"ok": True, "targets": {
                "example.com": {"blocked": False, "verdict": "ok", "code": 200}}},
            dns={"example.com": {"ok": False, "error": "timeout", "ips": []}},
            ip_addresses=[],
        )
        v = analyze("example.com", data, self.knowledge, self.cfg)
        self.assertEqual(v.level, "OK")

    def test_ip_proof_requires_reply_bytes_field(self):
        """SYN_SENT без поля reply_bytes — не доказательство IP-блока."""
        from src.core.router import RouterClient
        items = [{"dst": "1.1.1.1", "dport": "443", "state": "SYN_SENT"}]
        self.assertEqual(RouterClient.ip_block_evidence(items, ["1.1.1.1"]), [])
        items2 = [{"dst": "1.1.1.1", "state": "SYN_SENT", "reply_bytes": 0}]
        self.assertEqual(len(RouterClient.ip_block_evidence(items2, ["1.1.1.1"])), 1)

    def test_zero_connect_and_doh_helpers(self):
        from src.core.decision import _is_doh, _zero_connect
        self.assertTrue(_zero_connect({"connect_ms": "0ms"}))
        self.assertTrue(_zero_connect({"connect": "0.000000s"}))
        self.assertFalse(_is_doh("playdoh.com"))
        self.assertTrue(_is_doh("dns.google"))

    def test_nxdomain_has_single_action(self):
        """NXDOMAIN: ровно одно info-действие, без лишнего UNKNOWN."""
        data = base_data(
            hosts=["www.1tvrrr.ru"],
            blockcheck={"ok": True, "targets": {
                "www.1tvrrr.ru": {"blocked": True, "verdict": "dns", "code": 0,
                                  "err": 'lookup www.1tvrrr.ru on 8.8.8.8:53: no such host'}}},
            dns={"www.1tvrrr.ru": {"ok": True, "ips": [], "route": "nfqws"}},
            ip_addresses=[],
        )
        v = analyze("www.1tvrrr.ru", data, self.knowledge, self.cfg)
        self.assertEqual(v.level, "NXDOMAIN")
        self.assertEqual(len(v.actions), 1)
        self.assertEqual(v.actions[0].kind, "info")
        self.assertNotIn("доступность роутера", v.actions[0].title)

    def test_v19_verdicts_cap16k_reset_refused_local(self):
        """Strategy Selector >= 1.9: cap16k/reset -> SNI, refused -> IP, local_error -> UNKNOWN."""
        syn = {"ok": True, "items": [{"dst": "1.1.1.1", "dport": "443", "state": "SYN_SENT",
                                      "unreplied": True, "reply_bytes": 0}]}
        for word in ("cap16k", "reset"):
            data = base_data(
                blockcheck={"ok": True, "targets": {
                    "example.com": {"blocked": True, "verdict": word, "ttfb_ms": 0}}},
                connections=syn)
            v = analyze("example.com", data, self.knowledge, self.cfg)
            self.assertEqual(v.level, "SNI", word)
        data = base_data(blockcheck={"ok": True, "targets": {
            "example.com": {"blocked": True, "verdict": "refused", "ttfb_ms": 0}}})
        v = analyze("example.com", data, self.knowledge, self.cfg)
        self.assertEqual(v.level, "IP")
        self.assertEqual(v.confidence, "средняя")
        data = base_data(blockcheck={"ok": True, "targets": {
            "example.com": {"blocked": False, "verdict": "local_error", "ttfb_ms": 0}}})
        v = analyze("example.com", data, self.knowledge, self.cfg)
        self.assertEqual(v.level, "UNKNOWN")
        self.assertEqual(v.confidence, "низкая")

    def test_dns_blocked_flag_from_panel(self):
        """DNS blocked=true от панели >= 1.9 -> DNS-вердикт даже при blocked=false."""
        data = base_data(
            blockcheck={"ok": True, "targets": {
                "example.com": {"blocked": False, "verdict": "ok", "code": 200, "ttfb_ms": 20}}},
            dns={"example.com": {"ok": True, "ips": ["1.1.1.1"], "blocked": True,
                                 "block_category": "isp", "block_source": "rkn_list"}})
        v = analyze("example.com", data, self.knowledge, self.cfg)
        self.assertEqual(v.level, "DNS")
        self.assertTrue(any("заблокированный" in value for _, value, _ in v.evidence))

    def test_sni_action_uses_openwrt_include_path(self):
        """OpenWrt: SNI-действие ведёт в /etc/nfqws2/lists/user.list и свой init-скрипт."""
        data = base_data(
            blockcheck={"ok": True, "targets": {
                "example.com": {"blocked": True, "verdict": "timeout", "ttfb_ms": 0, "connect_ms": 12}}},
            lists={"ok": True, "contents": {}, "matches": [], "status": "none",
                   "message": "нет", "include_path": "/etc/nfqws2/lists/user.list"})
        v = analyze("example.com", data, self.knowledge, self.cfg)
        self.assertEqual(v.level, "SNI")
        action = v.actions[0]
        self.assertEqual(action.path, "/etc/nfqws2/lists/user.list")
        self.assertIn("/etc/init.d/nfqws2-keenetic restart", action.commands)
        self.assertEqual(v.title, "Добавить example.com в user.list")

    def test_blockcheck_terminal_states_and_new_fields(self):
        """cancelled/error терминальны; парсятся size/speed_bps/total_ms/remote_ip."""
        self.assertTrue(RouterClient._blockcheck_done(
            {"status": "cancelled", "done": 0, "total": 3}))
        self.assertTrue(RouterClient._blockcheck_done({"status": "error", "done": 0, "total": 3}))
        parsed = RouterClient._parse_blockcheck({"status": "cancelled", "targets": []})
        self.assertFalse(parsed["ok"])
        parsed = RouterClient._parse_blockcheck({"status": "done", "targets": [{
            "host": "example.com", "blocked": True, "verdict": "cap16k", "code": 0,
            "size": 16384, "speed_bps": 1234, "total_ms": 55, "remote_ip": "1.1.1.1"}]})
        self.assertTrue(parsed["ok"])
        target = parsed["targets"]["example.com"]
        self.assertEqual(target["size"], 16384)
        self.assertEqual(target["remote_ip"], "1.1.1.1")
        self.assertIsNone(target["connect_ms"])

    def test_dns_rule_matches_enabled_and_subdomains(self):
        from src.core.router import _dns_rule_matches
        self.assertFalse(_dns_rule_matches(
            {"domain": "example.com", "enabled": False, "include_subdomains": True}, "example.com"))
        self.assertFalse(_dns_rule_matches(
            {"domain": "example.com", "enabled": True, "include_subdomains": False}, "www.example.com"))
        self.assertTrue(_dns_rule_matches(
            {"domain": "example.com", "enabled": True, "include_subdomains": False}, "example.com"))
        self.assertTrue(_dns_rule_matches(
            {"domain": "example.com"}, "www.example.com"))  # legacy: поля нет -> поддомены покрыты

    def test_report_contains_actions(self):
        data = base_data(blockcheck={"ok": True, "targets": {
            "example.com": {"blocked": True, "verdict": "timeout", "ttfb_ms": 0, "connect_ms": 12}}})
        v = analyze("example.com", data, self.knowledge, self.cfg)
        from src.core.report import build_markdown
        md = build_markdown(v)
        self.assertIn("user.list", md)
        self.assertIn("Доказательства", md)


if __name__ == "__main__":
    unittest.main()
