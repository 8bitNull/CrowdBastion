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


def all_definitions(text):
    return set(re.findall(r'^([A-Za-z_][A-Za-z0-9_]*)\(\) [({]', text, re.M))


def definition_count(text, name):
    return len(re.findall(r'^' + re.escape(name) + r'\(\) [({]', text, re.M))


class TelegramModuleLayout(unittest.TestCase):
    def test_module_exists_and_defines_moved_helpers(self):
        self.assertTrue(TELEGRAM.is_file())
        text = TELEGRAM.read_text(encoding='utf-8')
        found = all_definitions(text)
        for name in FUNCTIONS:
            self.assertIn(name, found)
            self.assertEqual(definition_count(text, name), 1)
        self.assertEqual(definition_count(text, 'resolve_telegram_paths'), 1)

    def test_main_sources_module_instead_of_defining_helpers(self):
        text = MAIN.read_text(encoding='utf-8')
        found = all_definitions(text)
        for name in FUNCTIONS:
            self.assertNotIn(name, found)
        self.assertIn('# shellcheck source=lib/telegram.sh\n' + SOURCE_LINE, text)
        self.assertLess(text.index('source "${SCRIPT_DIR}/lib/notify.sh"'), text.index(SOURCE_LINE))
        self.assertLess(text.index('TG_NOTIF_FILE='), text.index(SOURCE_LINE))
        self.assertLess(text.index('PROFILES_FILE='), text.index(SOURCE_LINE))



class TelegramDefinitionDetectionRegression(unittest.TestCase):
    def test_duplicate_subshell_definition_in_main_is_detected(self):
        for name in FUNCTIONS:
            with self.subTest(name=name):
                simulated_main = f'{name}() (\n    :\n)\n'
                self.assertIn(name, all_definitions(simulated_main))
                self.assertEqual(definition_count(simulated_main, name), 1)
        real_main = MAIN.read_text(encoding='utf-8')
        self.assertEqual(set(FUNCTIONS) & all_definitions(real_main), set())

if __name__ == '__main__':
    unittest.main()
