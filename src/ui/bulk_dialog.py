"""Массовая проверка доменов: read-only план + подтверждённая запись SNI/DNS."""

from __future__ import annotations

import traceback

from PySide6.QtCore import QSettings, Qt, QThread, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QDialog, QFileDialog, QHBoxLayout, QHeaderView,
    QLabel, QMessageBox, QPlainTextEdit, QPushButton, QTableWidget, QTableWidgetItem,
    QVBoxLayout,
)

from ..config import Config
from ..core.bulk import (
    BulkItem, BulkPlan, apply_plan, build_plan, build_write_commands,
    check_bulk_domains, parse_domain_list, plan_as_text, result_as_text,
)
from ..core.knowledge import Knowledge
from ..core.router import RouterClient
from .hints import mode_of, tooltip


class BulkCheckWorker(QThread):
    progress = Signal(str)
    finished_items = Signal(object, object)

    def __init__(self, domains: list[str], cfg: Config, knowledge: Knowledge) -> None:
        super().__init__()
        self.domains = domains
        self.cfg = cfg
        self.knowledge = knowledge
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def run(self) -> None:
        try:
            items = check_bulk_domains(
                self.domains, self.cfg, self.knowledge,
                progress=self.progress.emit,
                cancelled=lambda: self._cancelled,
            )
            self.finished_items.emit(items, None)
        except Exception:  # noqa: BLE001
            self.finished_items.emit(None, traceback.format_exc())


class BulkApplyWorker(QThread):
    progress = Signal(str)
    finished_apply = Signal(object, object)

    def __init__(self, plan: BulkPlan, cfg: Config) -> None:
        super().__init__()
        self.plan = plan
        self.cfg = cfg

    def run(self) -> None:
        client = RouterClient(self.cfg)
        try:
            result = apply_plan(client, self.plan, progress=self.progress.emit)
            self.finished_apply.emit(result, None)
        except Exception:  # noqa: BLE001
            self.finished_apply.emit(None, traceback.format_exc())
        finally:
            client.close()


class BulkDialog(QDialog):
    def __init__(self, cfg: Config, knowledge: Knowledge, parent=None) -> None:
        super().__init__(parent)
        self.cfg = cfg
        self.knowledge = knowledge
        self.worker: BulkCheckWorker | None = None
        self.apply_worker: BulkApplyWorker | None = None
        self.items: list[BulkItem] = []
        self.plan = BulkPlan([], [])

        self.settings = QSettings("VPN_Router", "DomainChecker")
        self.setWindowTitle("Массовая проверка доменов")
        self.resize(1080, 720)
        mode = mode_of(cfg)
        layout = QVBoxLayout(self)

        layout.addWidget(QLabel("Вставьте домены по одному на строку (или из файла). Проверка только читает роутер."))
        self.input = QPlainTextEdit()
        self.input.setPlaceholderText("example.com\napi.example.com\nhttps://example.org/path")
        self.input.setMaximumHeight(145)
        self.input.setToolTip(tooltip("bulk_input", mode))
        layout.addWidget(self.input)

        row = QHBoxLayout()
        self.load_btn = QPushButton("Загрузить из файла")
        self.load_btn.setProperty("class", "secondary")
        self.load_btn.clicked.connect(self._load_file)
        self.check_btn = QPushButton("Проверить список")
        self.check_btn.clicked.connect(self._start_check)
        self.check_btn.setToolTip(tooltip("bulk_check", mode))
        self.copy_btn = QPushButton("Копировать команды")
        self.copy_btn.setProperty("class", "secondary")
        self.copy_btn.clicked.connect(self._copy_commands)
        self.copy_btn.setToolTip(tooltip("bulk_copy", mode))
        self.copy_btn.setEnabled(False)
        self.apply_btn = QPushButton("Записать уверенные SNI/DNS на роутер")
        self.apply_btn.clicked.connect(self._start_apply)
        self.apply_btn.setToolTip(tooltip("bulk_apply", mode))
        self.apply_btn.setEnabled(False)
        row.addWidget(self.load_btn)
        row.addWidget(self.check_btn)
        row.addWidget(self.copy_btn)
        row.addWidget(self.apply_btn)
        row.addStretch()
        layout.addLayout(row)

        self.status = QLabel("Готово к массовой проверке.")
        self.status.setWordWrap(True)
        layout.addWidget(self.status)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["Домен", "Вердикт", "Уверенность", "План", "Причина"])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        layout.addWidget(self.table, stretch=1)

        self.plan_view = QPlainTextEdit()
        self.plan_view.setReadOnly(True)
        self.plan_view.setMaximumHeight(190)
        self.plan_view.setPlaceholderText("Здесь появится сводный план: что в SNI, что в DNS, а что требует ручного разбора.")
        layout.addWidget(self.plan_view)

        buttons = QHBoxLayout()
        self.save_btn = QPushButton("Сохранить отчёт")
        self.save_btn.setProperty("class", "secondary")
        self.save_btn.clicked.connect(self._save_report)
        self.save_btn.setEnabled(False)
        close_btn = QPushButton("Закрыть")
        close_btn.setProperty("class", "secondary")
        close_btn.clicked.connect(self.close)
        buttons.addWidget(self.save_btn)
        buttons.addStretch()
        buttons.addWidget(close_btn)
        layout.addLayout(buttons)

        raw_geometry = self.settings.value("bulkDialog/geometry")
        if raw_geometry is not None:
            try:
                self.restoreGeometry(raw_geometry)
            except Exception:  # noqa: BLE001
                pass

    def closeEvent(self, event) -> None:  # noqa: N802
        self.settings.setValue("bulkDialog/geometry", self.saveGeometry())
        self.settings.sync()
        if self.worker and self.worker.isRunning():
            self.worker.cancel()
            self.worker.finished.connect(self.close, Qt.ConnectionType.UniqueConnection)
            event.ignore()
            return
        super().closeEvent(event)

    def _load_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Выбрать список доменов", "", "Текстовые файлы (*.txt *.md *.csv);;Все файлы (*.*)")
        if not path:
            return
        try:
            from pathlib import Path

            text = Path(path).read_text(encoding="utf-8-sig")
        except OSError as exc:
            QMessageBox.critical(self, "Не удалось прочитать файл", str(exc))
            return
        self.input.setPlainText(text)
        self.status.setText(f"Загружен файл: {path}")

    def _start_check(self) -> None:
        if self.worker and self.worker.isRunning():
            return
        parsed = parse_domain_list(self.input.toPlainText())
        if not parsed.domains and not parsed.invalid:
            QMessageBox.information(self, "Пустой список", "Вставьте хотя бы один домен.")
            return
        details = [f"Проверяю доменов: {len(parsed.domains)}"]
        if parsed.invalid:
            details.append(f"Некорректных строк: {len(parsed.invalid)} ({', '.join(parsed.invalid[:5])})")
        if parsed.duplicates:
            details.append(f"Дубликатов пропущено: {parsed.duplicates}")
        self.status.setText(" · ".join(details))
        self.items = []
        self.plan = BulkPlan([], [])
        self.table.setRowCount(0)
        self.plan_view.clear()
        self.copy_btn.setEnabled(False)
        self.apply_btn.setEnabled(False)
        self.save_btn.setEnabled(False)
        self.check_btn.setEnabled(False)

        invalid_items = [BulkItem(raw=raw, host=None, error="некорректный домен") for raw in parsed.invalid]
        self.worker = BulkCheckWorker(list(parsed.domains), self.cfg, self.knowledge)
        self.worker.progress.connect(self.status.setText)
        self.worker.finished_items.connect(
            lambda items, error, invalid=invalid_items: self._on_items(items, error, invalid))
        self.worker.start()

    def _on_items(self, items: object, error: object, invalid_items: list[BulkItem]) -> None:
        self.check_btn.setEnabled(True)
        self.worker = None
        if error is not None:
            QMessageBox.critical(self, "Ошибка массовой проверки", str(error)[:2000])
            self.status.setText("Ошибка проверки.")
            return
        checked = list(items or [])  # type: ignore[arg-type]
        self.items = invalid_items + checked
        self.plan = build_plan(self.items)
        self._render_table()
        self.plan_view.setPlainText(plan_as_text(self.items, self.plan))
        has_plan = bool(self.plan.sni_domains or self.plan.dns_domains)
        self.copy_btn.setEnabled(has_plan)
        self.apply_btn.setEnabled(has_plan)
        self.save_btn.setEnabled(bool(self.items))
        self.status.setText(
            f"Готово: проверено {len(checked)}, в автоматический план SNI — {len(self.plan.sni_domains)}, "
            f"DNS — {len(self.plan.dns_domains)}."
        )

    def _render_table(self) -> None:
        self.table.setRowCount(0)
        colors = {"auto": "#1b5e20", "manual": "#e65100", "none": "#546e7a"}
        labels = {"auto": "автоматически", "manual": "вручную", "none": "ничего не надо"}
        for item in self.items:
            row = self.table.rowCount()
            self.table.insertRow(row)
            level = item.verdict.level if item.verdict else "ОШИБКА"
            confidence = item.verdict.confidence if item.verdict else "—"
            reason = item.error or item.reason
            values = [item.host or item.raw, level, confidence, labels.get(item.recommended, item.recommended), reason]
            for col, value in enumerate(values):
                cell = QTableWidgetItem(str(value))
                if col == 3:
                    color = colors.get(item.recommended)
                    if color:
                        cell.setForeground(QColor(color))
                self.table.setItem(row, col, cell)
        self.table.resizeColumnsToContents()

    def _commands_text(self) -> str:
        commands = build_write_commands(self.plan, self.cfg)
        return "\n".join(commands) + ("\n" if commands else "")

    def _copy_commands(self) -> None:
        text = self._commands_text()
        if text:
            QApplication.clipboard().setText(text)
            self.status.setText("Команды скопированы. Выполните их в терминале роутера при необходимости.")

    def _save_report(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, "Сохранить массовый отчёт", "bulk-domains-report.md", "Markdown (*.md);;Текст (*.txt);;Все файлы (*.*)")
        if not path:
            return
        try:
            from pathlib import Path

            Path(path).write_text(result_as_text(self.items, self.plan), encoding="utf-8")
            self.status.setText(f"Отчёт сохранён: {path}")
        except OSError as exc:
            QMessageBox.critical(self, "Не удалось сохранить", str(exc))

    def _start_apply(self) -> None:
        if self.apply_worker and self.apply_worker.isRunning():
            return
        if not (self.plan.sni_domains or self.plan.dns_domains):
            QMessageBox.information(self, "Нет плана записи", "Сначала выполните массовую проверку.")
            return
        summary = (
            f"Будут записаны только уверенные записи:\n"
            f"• SNI в основной список: {len(self.plan.sni_domains)}\n"
            f"• DNS-правила: {len(self.plan.dns_domains)}\n\n"
            "Перед записью приложение сделает резервные копии изменяемых файлов, "
            "после записи перезапустит nfqws2 (если менялись его списки) и проверит результат.\n\n"
            "Продолжить?"
        )
        answer = QMessageBox.question(
            self, "Подтверждение записи на роутер", summary,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self.apply_btn.setEnabled(False)
        self.check_btn.setEnabled(False)
        self.status.setText("Записываю подтверждённый план на роутер…")
        self.apply_worker = BulkApplyWorker(self.plan, self.cfg)
        self.apply_worker.progress.connect(self.status.setText)
        self.apply_worker.finished_apply.connect(self._on_apply_done)
        self.apply_worker.start()

    def _on_apply_done(self, result: object, error: object) -> None:
        self.apply_worker = None
        self.check_btn.setEnabled(True)
        if error is not None:
            QMessageBox.critical(self, "Ошибка записи", str(error)[:2000])
            self.status.setText("Ошибка записи.")
            return
        final_text = result_as_text(self.items, self.plan, result if isinstance(result, dict) else None)
        self.plan_view.setPlainText(final_text)
        errors = (result or {}).get("errors") if isinstance(result, dict) else []
        if errors:
            QMessageBox.warning(
                self, "Запись завершена с ошибками",
                "Проверьте отчёт ниже. Резервные копии были созданы перед записью, "
                "поэтому можно восстановить файлы из *.bak-* на роутере.",
            )
            self.status.setText("Запись завершена с ошибками — см. отчёт.")
        else:
            self.status.setText("Запись завершена. Проверьте сайты и при необходимости выполните повторную проверку.")
            QMessageBox.information(self, "Готово", "Уверенные SNI/DNS-записи записаны и проверены.")
        self.apply_btn.setEnabled(bool(self.plan.sni_domains or self.plan.dns_domains))
