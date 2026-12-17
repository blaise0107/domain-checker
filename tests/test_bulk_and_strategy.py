import os
import sys
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.config import Config  # noqa: E402
from src.core.bulk import (  # noqa: E402
    BulkItem, build_plan, build_write_commands, classify_verdict,
    parse_domain_list, verify_written_domains,
)
from src.core.decision import Action, Verdict  # noqa: E402
from src.core.strategy_tester import (  # noqa: E402
    StrategyTester, build_test_argv, filter_base_args, own_candidates,
    parse_conf, parse_probe,
)
from src.ui.bulk_dialog import BulkDialog  # noqa: E402
from src.ui.main_window import MainWindow  # noqa: E402
from src.ui.strategy_dialog import StrategyDialog  # noqa: E402
from src.core.knowledge import Knowledge  # noqa: E402


def verdict(level="SNI", confidence="высокая", kind="nfqws2", path="/opt/etc/nfqws2/lists/user.list",
            line="example.com", title="Список nfqws2", note="", raw=None):
    return Verdict(
        domain="example.com", candidates=["example.com"], level=level,
        title=title, summary="s", confidence=confidence,
        actions=[Action(kind=kind, title=title, path=path, line=line, note=note)],
        raw=raw or {},
    )


class BulkLogicTests(unittest.TestCase):
    def test_parse_domain_list_normalizes_dedupes_and_rejects_ip(self):
        parsed = parse_domain_list(
            "https://API.Example.com/path\n# comment\nexample.com\n192.168.1.1\nbad_domain\n"
        )
        self.assertEqual(parsed.domains, ("api.example.com", "example.com"))
        self.assertEqual(parsed.duplicates, 0)
        self.assertIn("192.168.1.1", parsed.invalid)
        self.assertIn("bad_domain", parsed.invalid)

    def test_classify_only_confident_sni_and_dns_are_auto(self):
        sni = classify_verdict(verdict())
        self.assertEqual(sni.recommended, "auto")
        self.assertEqual(sni.target_path, "/opt/etc/nfqws2/lists/user.list")

        uncertain = classify_verdict(verdict(confidence="средняя"))
        self.assertEqual(uncertain.recommended, "manual")

        conflict = classify_verdict(verdict(raw={"lists": {"status": "conflict"}}))
        self.assertEqual(conflict.recommended, "manual")

        dns = classify_verdict(verdict(
            level="DNS", kind="dns", path="/opt/etc/nfqws2-strategy/dnsserver.json",
            title="DNS Server → доменное правило"))
        self.assertEqual(dns.recommended, "auto")
        self.assertIn("1.1.1.1", dns.upstream)

        configured = classify_verdict(verdict(
            level="DNS", kind="dns", path="/opt/etc/nfqws2-strategy/dnsserver.json",
            title="DNS-правило уже настроено — проверьте, что всё работает"))
        self.assertEqual(configured.recommended, "none")

        ip = classify_verdict(verdict(level="IP", kind="tunnel", path="", line=""))
        self.assertEqual(ip.recommended, "manual")

    def test_plan_and_write_commands_group_backup_and_restart(self):
        sni = classify_verdict(verdict())
        dns = classify_verdict(verdict(
            level="DNS", kind="dns", path="/opt/etc/nfqws2-strategy/dnsserver.json",
            title="DNS Server → доменное правило"))
        manual = classify_verdict(verdict(level="IP", kind="tunnel", path="", line=""))
        plan = build_plan([sni, dns, manual])
        self.assertEqual(plan.sni_domains, ["example.com"])
        self.assertEqual(plan.dns_domains, ["example.com"])

        commands = build_write_commands(plan, Config())
        joined = "\n".join(commands)
        self.assertIn(".bak-", joined)
        self.assertIn("user.list", joined)
        self.assertIn("python3 - <<'PY'", joined)
        self.assertIn("/opt/etc/init.d/S51nfqws2 restart", joined)
        # Ручной IP-домен не должен попадать в команды записи.
        self.assertNotIn("VPN/WARP", joined)

    def test_verify_written_domains_reads_files(self):
        class FakeClient:
            cfg = Config()

            def cat(self, path):
                if path.endswith("user.list"):
                    return {"ok": True, "stdout": "# comment\nexample.com\n"}
                return {"ok": True, "stdout": '{"rules":[{"domain":"example.com","enabled":true}]}'}

        sni = classify_verdict(verdict())
        dns = classify_verdict(verdict(
            level="DNS", kind="dns", path="/opt/etc/nfqws2-strategy/dnsserver.json",
            title="DNS Server → доменное правило"))
        plan = build_plan([sni, dns])
        checked = verify_written_domains(FakeClient(), plan)
        self.assertTrue(checked["sni"]["example.com"])
        self.assertTrue(checked["dns"]["example.com"])


class StrategyTesterLogicTests(unittest.TestCase):
    def test_parse_conf_and_own_candidates(self):
        conf = parse_conf(
            'ISP_INTERFACE="eth3"\n'
            'NFQWS_BASE_ARGS="--fastpath-workaround=auto --lua-init=@/opt/etc/nfqws2/lua/zapret-lib.lua"\n'
            'NFQWS_ARGS="--payload=all --lua-desync=circular:fails=2 '
            '--lua-desync=fake:blob=x:strategy=1 --lua-desync=multisplit:pos=1:strategy=1"\n'
        )
        self.assertEqual(conf["ISP_INTERFACE"], "eth3")
        candidates = own_candidates(conf)
        self.assertEqual(len(candidates), 1)
        self.assertIn("стратегия 1", candidates[0].name)
        self.assertNotIn("circular", " ".join(candidates[0].steps))

    def test_filter_base_args_and_probe(self):
        self.assertNotIn("--qnum=300", filter_base_args(["--qnum=300", "--lua-init=@x"]))
        self.assertIn("--lua-init=@x", filter_base_args(["--lua-init=@x"]))
        self.assertTrue(parse_probe("200 0.123 42", 0).ok)
        self.assertFalse(parse_probe("403 0.1 10", 0).ok is False)  # 403 = HTTP-ответ, probe ok
        self.assertFalse(parse_probe("200 0.1 10", 35).ok)

    def test_dry_run_does_not_execute_runner(self):
        calls = []

        def runner(command, timeout=None):
            calls.append(command)
            return {"ok": True, "stdout": "", "stderr": ""}

        tester = StrategyTester(runner, lambda: 'ISP_INTERFACE="eth3"\nNFQWS_BASE_ARGS=""')
        tester.binary = "/opt/usr/bin/nfqws2"
        tester.iface = "eth3"
        tester.base_tokens = ["--fastpath-workaround=auto"]
        outcome = tester.run("example.com", [], dry_run=True)
        self.assertEqual(calls, [])
        self.assertTrue(outcome["commands"])
        self.assertTrue(any("--qnum=301" in c for c in outcome["commands"]))

    def test_should_stop_cancels_and_cleans_up(self):
        calls = []

        def runner(command, timeout=None):
            calls.append(command)
            return {"ok": True, "stdout": "", "stderr": "", "exit_code": 0}

        tester = StrategyTester(runner, lambda: 'ISP_INTERFACE="eth3"\nNFQWS_BASE_ARGS=""')
        tester.binary = "/opt/usr/bin/nfqws2"
        tester.iface = "eth3"
        tester.base_tokens = []
        tester.main_pids = ["715"]
        # Всегда «остановлено»: прогон должен завершиться до любых кандидатов,
        # но уборка в finally обязана отработать.
        outcome = tester.run(
            "example.com", [], repeats=1, dry_run=False,
            should_stop=lambda: True, sleeper=lambda _s: None)
        self.assertTrue(outcome.get("cancelled"))
        self.assertEqual(outcome.get("results"), [])
        self.assertTrue(any("nfqws_test_post" in c for c in calls))

    def test_build_test_argv_drops_main_queue(self):
        argv = build_test_argv("/opt/usr/bin/nfqws2", ["--qnum=300", "--hostlist=x"], ["--lua-desync=fake:blob=x"])
        self.assertIn("--qnum=301", argv)
        self.assertNotIn("--qnum=300", argv)
        self.assertFalse(any(a.startswith("--hostlist") for a in argv))


class BulkDialogSmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from PySide6.QtWidgets import QApplication

        cls.app = QApplication.instance() or QApplication([])
        cls.window = MainWindow()
        cls.dialog = BulkDialog(cls.window.cfg, cls.window.knowledge, cls.window)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.dialog.close()
        cls.window.close()

    def test_dialog_controls_exist(self):
        self.assertTrue(hasattr(self.dialog, "input"))
        self.assertTrue(hasattr(self.dialog, "apply_btn"))
        self.assertFalse(self.dialog.apply_btn.isEnabled())

    def test_main_window_has_bulk_and_strategy_buttons(self):
        self.assertEqual(self.window.bulk_btn.text(), "Массовая проверка")
        self.assertEqual(self.window.strategy_btn.text(), "Подбор стратегии")

    def test_strategy_dialog_controls_exist(self):
        dialog = StrategyDialog(self.window.cfg, "example.com", self.window)
        try:
            self.assertEqual(dialog.live_btn.text(), "Запустить живой тест…")
            self.assertFalse(dialog.live_btn.isEnabled())
            self.assertFalse(dialog.copy_btn.isEnabled())
            self.assertTrue(dialog.prepare_btn.isEnabled())
        finally:
            dialog.close()


if __name__ == "__main__":
    unittest.main()
