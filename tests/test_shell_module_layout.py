"""Shell module layout: moved firewall, AppSec and health helpers live in lib/ only."""
import re
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
MAIN = ROOT / 'crowdbastion.sh'
FIREWALL = ROOT / 'lib' / 'firewall.sh'
FUNCTIONS = (
    'firewall_status', 'safe_manual_ban', 'manage_admin_allowlist',
    'diagnose_self_report',
)
SOURCE_LINE = 'source "${SCRIPT_DIR}/lib/firewall.sh"'
APPSEC = ROOT / 'lib' / 'appsec_audit.sh'
APPSEC_FUNCTIONS = (
    'appsec_default_listener_ready', 'appsec_containers',
    'diagnose_appsec_containers',
)
APPSEC_SOURCE_LINE = 'source "${SCRIPT_DIR}/lib/appsec_audit.sh"'
HEALTH_SUMMARY = ROOT / 'lib' / 'health_summary.sh'
HEALTH_SUMMARY_FUNCTIONS = ('check_web_health_status',)
HEALTH_SUMMARY_SOURCE_LINE = 'source "${SCRIPT_DIR}/lib/health_summary.sh"'


def definitions(text):
    return set(re.findall(r'^([A-Za-z_][A-Za-z0-9_]*)\(\) \{', text, re.M))


class FirewallModuleLayout(unittest.TestCase):
    def test_module_exists_and_defines_moved_helpers(self):
        self.assertTrue(FIREWALL.is_file())
        text = FIREWALL.read_text(encoding='utf-8')
        found = definitions(text)
        for name in FUNCTIONS:
            self.assertIn(name, found)
            self.assertEqual(text.count(name + '() {'), 1)

    def test_main_sources_module_instead_of_defining_helpers(self):
        text = MAIN.read_text(encoding='utf-8')
        found = definitions(text)
        for name in FUNCTIONS:
            self.assertNotIn(name, found)
        self.assertIn('# shellcheck source=lib/firewall.sh\n' + SOURCE_LINE, text)
        self.assertEqual(text.count(SOURCE_LINE), 1)
        self.assertLess(text.index('FIREWALL_DROPIN='), text.index(SOURCE_LINE))


class AppSecModuleLayout(unittest.TestCase):
    def test_module_exists_and_defines_moved_helpers(self):
        self.assertTrue(APPSEC.is_file())
        text = APPSEC.read_text(encoding='utf-8')
        found = definitions(text)
        for name in APPSEC_FUNCTIONS:
            self.assertIn(name, found)
            self.assertEqual(len(re.findall(r'^' + re.escape(name) + r'\(\) \{', text, re.M)), 1)

    def test_main_sources_module_instead_of_defining_helpers(self):
        text = MAIN.read_text(encoding='utf-8')
        found = definitions(text)
        for name in APPSEC_FUNCTIONS:
            self.assertNotIn(name, found)
        self.assertIn('# shellcheck source=lib/appsec_audit.sh\n' + APPSEC_SOURCE_LINE, text)
        self.assertEqual(text.count(APPSEC_SOURCE_LINE), 1)
        self.assertLess(text.index('APPSEC_FILE='), text.index(APPSEC_SOURCE_LINE))


class HealthSummaryModuleLayout(unittest.TestCase):
    def test_module_exists_and_defines_moved_helpers(self):
        self.assertTrue(HEALTH_SUMMARY.is_file())
        text = HEALTH_SUMMARY.read_text(encoding='utf-8')
        found = definitions(text)
        for name in HEALTH_SUMMARY_FUNCTIONS:
            self.assertIn(name, found)
            self.assertEqual(len(re.findall(r'^' + re.escape(name) + r'\(\) \{', text, re.M)), 1)

    def test_main_sources_module_instead_of_defining_helpers(self):
        text = MAIN.read_text(encoding='utf-8')
        found = definitions(text)
        for name in HEALTH_SUMMARY_FUNCTIONS:
            self.assertNotIn(name, found)
        self.assertIn('# shellcheck source=lib/health_summary.sh\n' + HEALTH_SUMMARY_SOURCE_LINE, text)
        self.assertEqual(text.count(HEALTH_SUMMARY_SOURCE_LINE), 1)
        self.assertLess(text.index('MAINTENANCE_LOCK='), text.index(HEALTH_SUMMARY_SOURCE_LINE))


if __name__ == '__main__':
    unittest.main()
