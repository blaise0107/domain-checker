"""Диалог подбора nfqws2-стратегии в безопасном dry-run режиме (этап B).

Живой тест на роутере намеренно не запускается из этого диалога без будущей
отдельной проверки: здесь готовятся только чтение конфига, план команд и
показывается, что именно будет выполнено. Основной nfqws2 и конфиг не меняются.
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
from ..core.strategy_tester import StrategyTester, builtin_candidates, make_tester
from .hints import mode_of, tooltip


class _PrepareWorker(QThread):
    done = Signal(object, object)

    def __init__(self, cfg: Config) -> None:
        super().__init__()
        self.cfg = cfg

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


class StrategyDialog(QDialog):
    def __init__(self, cfg: Config, host: str, parent=None) -> None:
        super().__init__(parent)
        self.cfg = cfg
        self.host = host
        self.tester: StrategyTester | None = None
        self.info: dict = {}
        self.settings = QSettings("VPN_Router", "DomainChecker")
        self.setWindowTitle(f"Подбор стратегии — {host}")
        self.resize(980, 680)
        mode = mode_of(cfg)
        layout = QVBoxLayout(self)

        intro = QLabel(
            "Безопасный режим: приложение только читает nfqws2.conf и показывает команды теста. "
            "Живой тест не запускается автоматически и основной nfqws2 не меняется."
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
        self.copy_btn = QPushButton("Копировать команды теста")
        self.copy_btn.setProperty("class", "secondary")
        self.copy_btn.clicked.connect(self._copy_commands)
        self.copy_btn.setEnabled(False)
        row.addWidget(self.prepare_btn)
        row.addWidget(self.copy_btn)
        row.addStretch()
        layout.addLayout(row)

        self.view = QPlainTextEdit()
        self.view.setReadOnly(True)
        self.view.setPlaceholderText("Здесь появится список команд будущего теста и кандидаты стратегий.")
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

    def closeEvent(self, event) -> None:  # noqa: N802
        self.settings.setValue("strategyDialog/geometry", self.saveGeometry())
        self.settings.sync()
        super().closeEvent(event)

    def _prepare(self) -> None:
        self.prepare_btn.setEnabled(False)
        self.status.setText("Читаю конфигурацию nfqws2 на роутере…")
        worker = _PrepareWorker(self.cfg)
        worker.done.connect(self._on_prepared)
        worker.start()
        self._worker = worker

    def _on_prepared(self, payload: object, error: object) -> None:
        self.prepare_btn.setEnabled(True)
        if error is not None:
            QMessageBox.critical(self, "Ошибка подготовки", str(error)[:2000])
            self.status.setText("Ошибка подготовки.")
            return
        tester, info, own = payload  # type: ignore[misc]
        self.tester = tester
        self.info = info or {}
        if self.info.get("error"):
            self.status.setText(str(self.info["error"]))
            self.view.setPlainText(
                "Подготовка остановлена: " + str(self.info["error"]) + "\n\n"
                "Живой тест не будет запускаться, пока приложение не сможет безопасно "
                "определить бинарь nfqws2, WAN-интерфейс и живой основной процесс."
            )
            self.copy_btn.setEnabled(False)
            return

        candidates = list(own) + builtin_candidates()
        outcome = tester.run(self.host, candidates, dry_run=True)
        planned = outcome.get("commands") or []
        self._planned_commands = planned
        lines = [
            f"Домен: {self.host}",
            f"nfqws2: {self.info.get('binary', '')}",
            f"WAN-интерфейс: {self.info.get('iface', '')} ({self.info.get('iface_ip') or 'IP не определён'})",
            f"Основной nfqws2 PID: {', '.join(self.info.get('main_pids') or []) or 'не найден'}",
            f"Кандидатов стратегий: {len(candidates)} (из конфига: {len(own)}, встроенных: {len(builtin_candidates())})",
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
        self.status.setText("Dry-run план готов. Живой запуск отключён до отдельной проверки на роутере.")

    def _copy_commands(self) -> None:
        text = "\n".join(getattr(self, "_planned_commands", []))
        if text:
            QApplication.clipboard().setText(text + "\n")
            self.status.setText("Команды теста скопированы.")
