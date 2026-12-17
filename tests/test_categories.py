import os
import sys
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from PySide6.QtWidgets import QApplication, QScrollArea  # noqa: E402

from src.ui.main_window import MainWindow  # noqa: E402


class CategoryNavigationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])
        cls.window = MainWindow()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.window.close()

    def test_category_buttons_present_and_one_checked(self):
        self.assertEqual(
            set(self.window.cat_buttons),
            {"check", "actions", "evidence", "pitfalls", "panels"},
        )
        checked = [k for k, b in self.window.cat_buttons.items() if b.isChecked()]
        self.assertEqual(len(checked), 1)

    def test_go_category_scrolls_without_crash(self):
        for key in ("check", "actions", "evidence", "pitfalls", "panels"):
            self.window._go_category(key)
            self.assertEqual(self.window.current_category, key)
            self.assertTrue(self.window.cat_buttons[key].isChecked())

    def test_unknown_category_falls_back_to_check(self):
        self.window._go_category("no-such-category")
        self.assertEqual(self.window.current_category, "check")

    def test_panes_are_scroll_areas(self):
        self.assertIsInstance(self.window.left_scroll, QScrollArea)
        self.assertIsInstance(self.window.right_scroll, QScrollArea)

    def test_novice_hint_visibility_by_mode(self):
        self.window._refresh_mode_hints("novice")
        self.assertFalse(self.window.novice_hint.isHidden())
        self.window._refresh_mode_hints("pro")
        self.assertTrue(self.window.novice_hint.isHidden())

    def test_recheck_button_exists(self):
        self.assertEqual(self.window.recheck_btn.text(), "Проверить снова")


if __name__ == "__main__":
    unittest.main()
