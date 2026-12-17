"""Диалог подбора nfqws2-стратегии: dry-run план + живой тест (этап B).

Живой тест запускается только после явного подтверждения: отдельный
тестовый nfqws2 на очереди 301, правила только для проверочных соединений
самого роутера (curl с портов 40000-40099). Основной nfqws2 и конфиг не
меняются; уборка выполняется в ядре всегда (finally), результат уборки
показывается пользователю. Ничего не применяется автоматически: диалог
показывает топ рабочих стратегий и готовую строку для конфига.
"""

from __future__ import annotations

import traceback

from PySide6.QtCore import QSettings, Qt, QThread, Signal
from PySide6.QtWidgets import (
    QApplication, QDialog, QHBoxLayout, QLabel, QMessageBox, QPlainTextEdit,
    QPushButton, QVBoxLayout,
)

from ..config import Config
from ..core.router import RouterClient
from ..core.strategy_tester import Candidate, builtin_candidates, make_tester
from .hints import mode_of, tooltip


class _PrepareWorker(QThread):
    done = Signal(object, object)

    def __init__(self, cfg: Config) -> None:
        super().__init__()
        self.cfg = cfg
        self._stop = False

    def stop(self) -> None:
        self._stop = True

    def run(self) -> None:
        client = RouterClient(self.cfg)
        try:
            tester = make_tester(client)
            info = tester.prepare()
            candidates = tester.own_candidates() if not info.get("error") else []
            self.done.emit((tester, info, candidates), None)
        except Exception:  # noqa: BLE001
            self.done.emit(None, traceback.format_exc())
        finally:
            client.close()


class _LiveWorker(QThread):
    progress = Signal(str)
    done = Signal(object, object)

    def __init__(self, cfg: Config, host: str, candidates: list[Candidate],
                 pin_ip: str | None, repeats: int = 2) -> None:
        super().__init__()
        self.cfg = cfg
        self.host = host
        self.candidates = candidates
        self.pin_ip = pin_ip
        self.repeats = repeats
        self._stop = False

    def stop(self) -> None:
        self._stop = True

    def _should_stop(self) -> bool:
        return self._stop

    def run(self) -> None:
        client = RouterClient(self.cfg)
        try:
            tester = make_tester(client)
            info = tester.prepare()
            if info.get("error"):
                self.done.emit({"error": str(info["error"]), "results": [],
                                "baseline": None, "cleanup": None, "cancelled": False,
                                "prepare": info}, None)
                return
            outcome = tester.run(
                self.host, self.candidates, pin_ip=self.pin_ip,
                repeats=self.repeats, dry_run=False,
                progress=self.progress.emit, should_stop=self._should_stop)
            outcome["prepare"] = info
            self.done.emit(outcome, None)
        except Exception:  # noqa: BLE001
            self.done.emit(None, traceback.format_exc())
        finally:
            client.close()


class StrategyDialog(QDialog):
    def __init__(self, cfg: Config, host: str, parent=None) -> None:
        super().__init__(parent)
        self.cfg = cfg
        self.host = host
        self.settings = QSettings("VPN_Router", "DomainChecker")
        self.setWindowTitle(f"Подбор стратегии — {host}")
        self.resize(980, 700)
        mode = mode_of(cfg)
        layout = QVBoxLayout(self)

        intro = QLabel(
            "Сначала «Подготовить план» — приложение только прочитает nfqws2.conf "
            "и покажет команды будущего теста. Живой запуск выполняется только после "
            "явного подтверждения ниже: отдельный тестовый nfqws2 на очереди 301, "
            "правила только для проверочных соединений самого роутера. Основной "
            "nfqws2 и конфиг не меняются, после теста всё убирается автоматически."
        )
        intro.setWordWrap(True)
        layout.addWidget(intro)
        self.status = QLabel("Нажмите «Подготовить план».")
        self.status.setWordWrap(True)
        layout.addWidget(self.status)

        row = QHBoxLayout()
        self.prepare_btn = QPushButton("Подготовить план (dry-run)")
        self.prepare_btn.clicked.connect(self._prepare)
        self.prepare_btn.setToolTip(tooltip("strategy_open", mode))
        self.live_btn = QPushButton("Запустить живой тест…")
        self.live_btn.clicked.connect(self._run_live)
        self.live_btn.setToolTip(tooltip("strategy_live", mode))
        self.live_btn.setEnabled(False)
        self.stop_btn = QPushButton("Остановить")
        self.stop_btn.setProperty("class", "secondary")
        self.stop_btn.clicked.connect(self._stop_live)
        self.stop_btn.setEnabled(False)
        self.copy_btn = QPushButton("Копировать команды теста")
        self.copy_btn.setProperty("class", "secondary")
        self.copy_btn.clicked.connect(self._copy_commands)
        self.copy_btn.setEnabled(False)
        row.addWidget(self.prepare_btn)
        row.addWidget(self.live_btn)
        row.addWidget(self.stop_btn)
        row.addWidget(self.copy_btn)
        row.addStretch()
        layout.addLayout(row)

        self.view = QPlainTextEdit()
        self.view.setReadOnly(True)
        self.view.setPlaceholderText(
            "Здесь появится план команд теста, ход живого прогона и результат: "
            "какие стратегии заработали и что получилось убрать за собой.")
        layout.addWidget(self.view, stretch=1)

        close_btn = QPushButton("Закрыть")
        close_btn.setProperty("class", "secondary")
        close_btn.clicked.connect(self.close)
        bottom = QHBoxLayout()
        bottom.addStretch()
        bottom.addWidget(close_btn)
        layout.addLayout(bottom)

        raw_geometry = self.settings.value("strategyDialog/geometry")
        if raw_geometry is not None:
            try:
                self.restoreGeometry(raw_geometry)
            except Exception:  # noqa: BLE001
                pass

    def closeEvent(self, event) -> None:  # noqa: N802 — Qt API
        self.settings.setValue("strategyDialog/geometry", self.saveGeometry())
        self.settings.sync()
        # Не дать диалогу закрыться посреди живого теста: сначала уборка в ядре.
        worker = getattr(self, "_live_worker", None)
        if worker is not None and worker.isRunning():
            event.ignore()
            QMessageBox.information(
                self, "Идёт тест",
                "Дождитесь завершения теста или нажмите «Остановить» — временные "
                "правила на роутере должны быть убраны штатно.")
            return
        super().closeEvent(event)

    # ---------- подготовка (только чтение) ----------

    def _prepare(self) -> None:
        self.prepare_btn.setEnabled(False)
        self.live_btn.setEnabled(False)
        self.status.setText("Читаю конфигурацию nfqws2 на роутере…")
        worker = _PrepareWorker(self.cfg)
        worker.done.connect(self._on_prepared)
        worker.start()
        self._prepare_worker = worker

    def _on_prepared(self, payload: object, error: object) -> None:
        self.prepare_btn.setEnabled(True)
        if error is not None:
            QMessageBox.critical(self, "Ошибка подготовки", str(error)[:2000])
            self.status.setText("Ошибка подготовки.")
            return
        tester, info, own = payload  # type: ignore[misc]
        self.tester = tester
        self.info = info or {}
        self._own_candidates = own or []
        if self.info.get("error"):
            self.status.setText(str(self.info["error"]))
            self.view.setPlainText(
                "Подготовка остановлена: " + str(self.info["error"]) + "\n\n"
                "Живой тест не будет запускаться, пока приложение не сможет безопасно "
                "определить бинарь nfqws2, WAN-интерфейс и живой основной процесс.")
            self.copy_btn.setEnabled(False)
            self.live_btn.setEnabled(False)
            return

        candidates = list(self._own_candidates) + builtin_candidates()
        self._candidates = candidates
        # Dry-run: тот же оркестратор, но без единого SSH-вызова на запись.
        outcome = self.tester.run(self.host, candidates, dry_run=True)
        planned = outcome.get("commands") or []
        self._planned_commands = planned
        lines = [
            f"Домен: {self.host}",
            f"nfqws2: {self.info.get('binary', '')}",
            f"WAN-интерфейс: {self.info.get('iface', '')} ({self.info.get('iface_ip') or 'IP не определён'})",
            f"Основной nfqws2 PID: {', '.join(self.info.get('main_pids') or []) or 'не найден'}",
            f"Кандидатов стратегий: {len(candidates)} (из конфига: {len(self._own_candidates)}, встроенных: {len(builtin_candidates())})",
            "",
            "Команды будущего живого теста (сейчас НЕ выполняются):",
            "",
        ]
        for idx, command in enumerate(planned, 1):
            lines.append(f"# {idx}")
            lines.append(command)
            lines.append("")
        self.view.setPlainText("\n".join(lines).rstrip())
        self.copy_btn.setEnabled(bool(planned))
        self.live_btn.setEnabled(True)
        self.status.setText(
            "Dry-run план готов. Живой тест запустится только после подтверждения.")

    # ---------- живой тест ----------

    def _run_live(self) -> None:
        candidates = getattr(self, "_candidates", None)
        if not candidates:
            QMessageBox.information(self, "Нет плана", "Сначала нажмите «Подготовить план».")
            return
        answer = QMessageBox.question(
            self,
            "Подтверждение живого теста",
            f"Сейчас на роутере будет выполнен тестовый прогон для домена {self.host}:\n\n"
            "• отдельный nfqws2 на тестовой очереди 301 (основной процесс на 300 не трогается);\n"
            "• временные правила iptables только для проверочных соединений самого роутера "
            "(curl с портов 40000-40099), трафик ваших устройств не затрагивается;\n"
            "• после каждого кандидата тестовый процесс останавливается;\n"
            "• в конце временные правила и процессы убираются автоматически, "
            "а результат уборки будет показан.\n\n"
            "Конфиг роутера не меняется и ничего не применяется автоматически.\n\n"
            "Продолжить?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            self.status.setText("Живой тест отменён пользователем.")
            return

        # DNS-пин того же домена (как в live-прогонах): резолв через роутер.
        pin_ip: str | None = None
        try:
            client = RouterClient(self.cfg)
            try:
                dns = client.dns_test(self.host, "A")
                if dns.get("ips"):
                    pin_ip = dns["ips"][0]
            finally:
                client.close()
        except Exception:  # noqa: BLE001 — пин необязателен, тест пройдёт без него
            pin_ip = None

        self.live_btn.setEnabled(False)
        self.prepare_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.status.setText("Живой тест запущен…")
        self.view.setPlainText(
            f"Живой тест для {self.host} запущен.\n"
            f"Кандидатов: {len(candidates)}. Ход выполнения появится ниже.\n"
            "Не закрывайте окно до завершения (или нажмите «Остановить» — "
            "ядро всё равно выполнит уборку).\n")
        worker = _LiveWorker(self.cfg, self.host, candidates, pin_ip, repeats=2)
        worker.progress.connect(self._on_live_progress)
        worker.done.connect(self._on_live_done)
        worker.start()
        self._live_worker = worker

    def _stop_live(self) -> None:
        worker = getattr(self, "_live_worker", None)
        if worker is not None and worker.isRunning():
            worker.stop()
            self.stop_btn.setEnabled(False)
            self.status.setText("Остановлено пользователем — ядро убирает временные правила…")

    def _on_live_progress(self, text: str) -> None:
        self.status.setText(text)
        self.view.appendPlainText(text)

    def _on_live_done(self, outcome: object, error: object) -> None:
        self.live_btn.setEnabled(True)
        self.prepare_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        if error is not None:
            QMessageBox.critical(self, "Ошибка живого теста", str(error)[:2000])
            self.status.setText("Живой тест завершился с ошибкой.")
            return

        out = outcome or {}  # type: ignore[assignment]
        baseline = out.get("baseline")
        results = out.get("results") or []
        cleanup = out.get("cleanup") or {}
        lines = [
            f"Домен: {self.host}",
            "",
            "=== Базовая проверка (без обхода) ===",
        ]
        if baseline is not None:
            lines.append(
                f"код={baseline.code} время={baseline.ms} мс exit={baseline.exit_code} ok={baseline.ok}")
        if baseline is not None and baseline.ok:
            lines += [
                "",
                "Сайт открывается без обхода — стратегия не нужна, подбор не запускался.",
            ]
        elif out.get("cancelled"):
            lines += ["", "Прогон остановлен пользователем; показаны уже проверенные кандидаты."]
        if results:
            lines += ["", "=== Результаты кандидатов (сначала рабочие) ==="]
            for r in results:
                mark = "✅ РАБОТАЕТ" if r.ok else "❌ не сработал"
                ms = f"{r.avg_ms:.0f} мс" if r.avg_ms is not None else "—"
                lines.append(
                    f"{mark}  {r.name} [{r.source}] — {r.tries_ok}/{r.tries}, коды {r.codes}, {ms}")
            winners = [r for r in results if r.ok]
            if winners:
                lines += ["", "=== Лучшие стратегии: готовая строка для конфига ==="]
                for r in winners[:3]:
                    lines.append(f"\n{r.name}:")
                    lines.append(" ".join(r.steps))
            else:
                lines += [
                    "",
                    "Рабочих стратегий среди проверенных не найдено. Это бывает при блоке "
                    "по IP/порту (стратегия не поможет) или когда DPI режет селективно — "
                    "попробуйте другой домен или сообщите об этом случае в Issue проекта.",
                ]
        if out.get("error"):
            lines += ["", f"Ошибка прогона: {out['error']}"]
        lines += [
            "",
            "=== Уборка на роутере ===",
            f"временные цепочки убраны: {cleanup.get('chains_gone')}",
            f"тестовые процессы убраны: {cleanup.get('test_processes_gone')}",
            f"основной nfqws2 жив: {cleanup.get('main_alive')} (PID сейчас: {', '.join(cleanup.get('main_pids_now') or []) or '—'})",
        ]
        if cleanup.get("chains_gone") and cleanup.get("test_processes_gone") and cleanup.get("main_alive"):
            lines.append("Уборка чистая: роутер в исходном состоянии.")
        else:
            lines.append(
                "ВНИМАНИЕ: уборка не подтвердилась полностью — см. флаги выше. "
                "Откройте «Терминал роутера» и проверьте цепочки nfqws_test_* вручную.")
        self.view.setPlainText("\n".join(lines))
        self.status.setText("Живой тест завершён. Результат выше; конфиг не менялся.")

    def _copy_commands(self) -> None:
        text = "\n".join(getattr(self, "_planned_commands", []))
        if text:
            QApplication.clipboard().setText(text + "\n")
            self.status.setText("Команды теста скопированы.")
