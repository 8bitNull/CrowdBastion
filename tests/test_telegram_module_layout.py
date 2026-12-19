"""Telegram shell module layout: moved helpers live in lib/telegram.sh only."""
import re
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
MAIN = ROOT / 'crowdbastion.sh'
TELEGRAM = ROOT / 'lib' / 'telegram.sh'
FUNCTIONS = (
    'resolve_telegram_paths', 'update_telegram_profiles', 'setup_telegram_notification',
    'test_telegram_notification', 'check_telegram_settings',
    'disable_telegram_notification', 'manage_telegram',
)
SOURCE_LINE = 'source "${SCRIPT_DIR}/lib/telegram.sh"'


def definitions(text):
    return set(re.findall(r'^([A-Za-z_][A-Za-z0-9_]*)\(\) \{', text, re.M))


class TelegramModuleLayout(unittest.TestCase):
    def test_module_exists_and_defines_moved_helpers(self):
        self.assertTrue(TELEGRAM.is_file())
        text = TELEGRAM.read_text(encoding='utf-8')
        found = definitions(text)
        for name in FUNCTIONS:
            self.assertIn(name, found)
        self.assertEqual(text.count('resolve_telegram_paths() {'), 1)

    def test_main_sources_module_instead_of_defining_helpers(self):
        text = MAIN.read_text(encoding='utf-8')
        found = definitions(text)
        for name in FUNCTIONS:
            self.assertNotIn(name, found)
        self.assertIn('# shellcheck source=lib/telegram.sh\n' + SOURCE_LINE, text)
        self.assertLess(text.index('source "${SCRIPT_DIR}/lib/notify.sh"'), text.index(SOURCE_LINE))
        self.assertLess(text.index('TG_NOTIF_FILE='), text.index(SOURCE_LINE))
        self.assertLess(text.index('PROFILES_FILE='), text.index(SOURCE_LINE))


if __name__ == '__main__':
    unittest.main()
