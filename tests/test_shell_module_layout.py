"""Shell module layout: moved firewall, AppSec, health and WebUI helpers live in lib/ only."""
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
FIREWALL_OPS_FUNCTIONS = ('repair_firewall_bouncer', 'manage_firewall_ops')
SOURCE_LINE = 'source "${SCRIPT_DIR}/lib/firewall.sh"'
APPSEC = ROOT / 'lib' / 'appsec_audit.sh'
APPSEC_FUNCTIONS = (
    'appsec_default_listener_ready', 'appsec_containers',
    'diagnose_appsec_containers',
)
APPSEC_ACTION_FUNCTIONS = (
    'link_docker_appsec', 'setup_appsec', 'check_appsec_status',
    'verify_appsec', 'rollback_appsec_runtime', 'disable_appsec',
)
APPSEC_SOURCE_LINE = 'source "${SCRIPT_DIR}/lib/appsec_audit.sh"'
HEALTH_SUMMARY = ROOT / 'lib' / 'health_summary.sh'
HEALTH_SUMMARY_FUNCTIONS = ('check_web_health_status',)
HEALTH_SUMMARY_SOURCE_LINE = 'source "${SCRIPT_DIR}/lib/health_summary.sh"'
WEBUI = ROOT / 'lib' / 'webui.sh'
WEBUI_FUNCTIONS = (
    'valid_port', 'webui_owned', 'webui_lapi_status', 'webui_compose_up',
    'rollback_webui', 'deploy_web_ui', 'uninstall_web_ui',
    'reset_webui_credentials', 'manage_web_ui',
)
WEBUI_SOURCE_LINE = 'source "${SCRIPT_DIR}/lib/webui.sh"'
MAINTENANCE_SOURCE_LINE = 'source "${SCRIPT_DIR}/lib/maintenance.sh"'
MAINTENANCE = ROOT / 'lib' / 'maintenance.sh'
MAINTENANCE_LOCK_LINE = "MAINTENANCE_LOCK='/run/lock/crowdsec-1key.lock'"
CORE_RULES_CHANGED_LINE = 'CORE_RULES_CHANGED=false'
SMART_AUDIT_FUNCTION = 'smart_audit_and_optimize'
HUB_MAINTENANCE = ROOT / 'lib' / 'hub_maintenance.sh'
HUB_RULES_FUNCTIONS = (
    'manage_waf_rules', 'manage_rule_installation', 'manage_rule_updates',
    'manage_rule_removal', 'enable_auto_update', 'manage_auto_update',
)
HUB_COLLECTIONS_FUNCTIONS = (
    'install_collections', 'install_web_rules', 'get_registered_machines',
    'verify_and_heal_host_core', 'check_and_clean_redundant_instances',
    'install_baseline_collections', 'reset_waf_to_core_baseline',
    'uninstall_specific_waf_collection', 'uninstall_all_waf_extensions',
)
HUB_MAINTENANCE_SOURCE_LINE = 'source "${SCRIPT_DIR}/lib/hub_maintenance.sh"'
UPDATE_LOGROTATE_FILE_LINE = "UPDATE_LOGROTATE_FILE='/etc/logrotate.d/crowdsec-1key'"
USER_EXPERIENCE = ROOT / 'lib' / 'user_experience.sh'
ADVANCED_MENU_FUNCTIONS = (
    'manage_installation', 'show_website_withdrawal_help',
    'manage_website_protection', 'manage_real_ip', 'manage_diagnostics',
    'manage_website_diagnostics', 'manage_relay_diagnostics',
    'manage_basic_repairs', 'manage_integrations', 'show_main_menu',
    'manage_advanced',
)
USER_EXPERIENCE_SOURCE_LINE = 'source "${SCRIPT_DIR}/lib/user_experience.sh"'
NODE_ROLES_LINE = "NODE_ROLES=''"
LOG_REPAIR_FUNCTIONS = (
    'cleanup_log_repair', 'prepare_log_repair', 'apply_staged_log_repair',
    'repair_log_acquis', 'enable_prometheus_metrics', 'bind_crowdsec_console',
    'enable_sqlite_wal',
)
INSTALL_CORE = ROOT / 'lib' / 'install_core.sh'
INSTALL_CORE_FUNCTIONS = ('install_crowdsec_core',)
INSTALL_CORE_SOURCE_LINE = 'source "${SCRIPT_DIR}/lib/install_core.sh"'
UNINSTALL = ROOT / 'lib' / 'uninstall.sh'
UNINSTALL_FUNCTIONS = (
    'v2bx_purge_preflight', 'audit_crowdsec_residuals',
    'deep_purge_residuals', 'uninstall_crowdsec_all',
    'manage_uninstall_center',
)
UNINSTALL_SOURCE_LINE = 'source "${SCRIPT_DIR}/lib/uninstall.sh"'
PATH_CONSTANT_LINES = (
    'CS_DATA_DIR="/var/lib/crowdsec"',
    'SYSTEMD_UNIT_DIR="/etc/systemd/system"',
    'SSH_AUTH_LOG="/var/log/auth.log"',
    'SSH_SECURE_LOG="/var/log/secure"',
    'V2BX_OBSERVER_LIB_DIR="/usr/local/lib/crowdsec-v2bx-observer"',
    'V2BX_OBSERVER_STATE_DIR="/var/lib/crowdsec-v2bx-observer"',
    'V2BX_ALERTS_LIB_DIR="/usr/local/lib/crowdsec-v2bx-alerts"',
    'V2BX_ALERTS_STATE_DIR="/var/lib/crowdsec-v2bx-alerts"',
)


def definitions(text):
    return set(re.findall(r'^([A-Za-z_][A-Za-z0-9_]*)\(\) \{', text, re.M))


def all_definitions(text):
    return set(re.findall(r'^([A-Za-z_][A-Za-z0-9_]*)\(\) [({]', text, re.M))


def definition_count(text, name):
    return len(re.findall(r'^' + re.escape(name) + r'\(\) [({]', text, re.M))


def main_defines(text, name):
    return name in all_definitions(text)


class FirewallModuleLayout(unittest.TestCase):
    def test_module_exists_and_defines_moved_helpers(self):
        self.assertTrue(FIREWALL.is_file())
        text = FIREWALL.read_text(encoding='utf-8')
        found = all_definitions(text)
        for name in FUNCTIONS:
            self.assertIn(name, found)
            self.assertEqual(definition_count(text, name), 1)

    def test_main_sources_module_instead_of_defining_helpers(self):
        text = MAIN.read_text(encoding='utf-8')
        found = all_definitions(text)
        for name in FUNCTIONS:
            self.assertNotIn(name, found)
            self.assertFalse(main_defines(text, name))
        self.assertIn('# shellcheck source=lib/firewall.sh\n' + SOURCE_LINE, text)
        self.assertEqual(text.count(SOURCE_LINE), 1)
        self.assertLess(text.index('FIREWALL_DROPIN='), text.index(SOURCE_LINE))

    def test_module_has_no_host_fallback_dropin(self):
        text = FIREWALL.read_text(encoding='utf-8')
        self.assertIn('firewall_migration_pending', all_definitions(text))
        self.assertNotIn('/etc/systemd/system/crowdsec-firewall-bouncer.service.d', text)


class FirewallOpsModuleLayout(unittest.TestCase):
    def test_module_exists_and_defines_moved_ops(self):
        self.assertTrue(FIREWALL.is_file())
        text = FIREWALL.read_text(encoding='utf-8')
        found = all_definitions(text)
        for name in FIREWALL_OPS_FUNCTIONS:
            self.assertIn(name, found)
            self.assertEqual(len(re.findall(r'^' + re.escape(name) + r'\(\) [({]', text, re.M)), 1)

    def test_main_sources_module_instead_of_defining_ops(self):
        text = MAIN.read_text(encoding='utf-8')
        found = all_definitions(text)
        for name in FIREWALL_OPS_FUNCTIONS:
            self.assertNotIn(name, found)
        self.assertIn('# shellcheck source=lib/firewall.sh\n' + SOURCE_LINE, text)
        self.assertEqual(text.count(SOURCE_LINE), 1)
        self.assertLess(text.index('FIREWALL_DROPIN='), text.index(SOURCE_LINE))


class AppSecModuleLayout(unittest.TestCase):
    def test_module_exists_and_defines_moved_helpers(self):
        self.assertTrue(APPSEC.is_file())
        text = APPSEC.read_text(encoding='utf-8')
        found = all_definitions(text)
        for name in APPSEC_FUNCTIONS:
            self.assertIn(name, found)
            self.assertEqual(definition_count(text, name), 1)

    def test_main_sources_module_instead_of_defining_helpers(self):
        text = MAIN.read_text(encoding='utf-8')
        found = all_definitions(text)
        for name in APPSEC_FUNCTIONS:
            self.assertNotIn(name, found)
            self.assertFalse(main_defines(text, name))
        self.assertIn('# shellcheck source=lib/appsec_audit.sh\n' + APPSEC_SOURCE_LINE, text)
        self.assertEqual(text.count(APPSEC_SOURCE_LINE), 1)
        self.assertLess(text.index('APPSEC_FILE='), text.index(APPSEC_SOURCE_LINE))


class AppSecActionsModuleLayout(unittest.TestCase):
    def test_module_exists_and_defines_moved_actions(self):
        self.assertTrue(APPSEC.is_file())
        text = APPSEC.read_text(encoding='utf-8')
        found = all_definitions(text)
        for name in APPSEC_ACTION_FUNCTIONS:
            self.assertIn(name, found)
            self.assertEqual(len(re.findall(r'^' + re.escape(name) + r'\(\) [({]', text, re.M)), 1)

    def test_main_sources_module_instead_of_defining_actions(self):
        text = MAIN.read_text(encoding='utf-8')
        found = all_definitions(text)
        for name in APPSEC_ACTION_FUNCTIONS:
            self.assertNotIn(name, found)
        self.assertIn('# shellcheck source=lib/appsec_audit.sh\n' + APPSEC_SOURCE_LINE, text)
        self.assertEqual(text.count(APPSEC_SOURCE_LINE), 1)
        self.assertLess(text.index('APPSEC_FILE='), text.index(APPSEC_SOURCE_LINE))


class HealthSummaryModuleLayout(unittest.TestCase):
    def test_module_exists_and_defines_moved_helpers(self):
        self.assertTrue(HEALTH_SUMMARY.is_file())
        text = HEALTH_SUMMARY.read_text(encoding='utf-8')
        found = all_definitions(text)
        for name in HEALTH_SUMMARY_FUNCTIONS:
            self.assertIn(name, found)
            self.assertEqual(definition_count(text, name), 1)

    def test_main_sources_module_instead_of_defining_helpers(self):
        text = MAIN.read_text(encoding='utf-8')
        found = all_definitions(text)
        for name in HEALTH_SUMMARY_FUNCTIONS:
            self.assertNotIn(name, found)
            self.assertFalse(main_defines(text, name))
        self.assertIn('# shellcheck source=lib/health_summary.sh\n' + HEALTH_SUMMARY_SOURCE_LINE, text)
        self.assertEqual(text.count(HEALTH_SUMMARY_SOURCE_LINE), 1)
        self.assertLess(text.index('MAINTENANCE_LOCK='), text.index(HEALTH_SUMMARY_SOURCE_LINE))


class WebUIModuleLayout(unittest.TestCase):
    def test_module_exists_and_defines_moved_helpers(self):
        self.assertTrue(WEBUI.is_file())
        text = WEBUI.read_text(encoding='utf-8')
        found = all_definitions(text)
        for name in WEBUI_FUNCTIONS:
            self.assertIn(name, found)
            self.assertEqual(len(re.findall(r'^' + re.escape(name) + r'\(\) [({]', text, re.M)), 1)

    def test_main_sources_module_instead_of_defining_helpers(self):
        text = MAIN.read_text(encoding='utf-8')
        found = all_definitions(text)
        for name in WEBUI_FUNCTIONS:
            self.assertNotIn(name, found)
        self.assertIn('# shellcheck source=lib/webui.sh\n' + WEBUI_SOURCE_LINE, text)
        self.assertEqual(text.count(WEBUI_SOURCE_LINE), 1)
        self.assertGreater(text.index(WEBUI_SOURCE_LINE), text.index(MAINTENANCE_SOURCE_LINE))
        self.assertLess(text.index(WEBUI_SOURCE_LINE), text.index('FIREWALL_DROPIN='))


class HubRulesModuleLayout(unittest.TestCase):
    def test_module_exists_and_defines_moved_rules_helpers(self):
        self.assertTrue(HUB_MAINTENANCE.is_file())
        text = HUB_MAINTENANCE.read_text(encoding='utf-8')
        found = all_definitions(text)
        for name in HUB_RULES_FUNCTIONS:
            self.assertIn(name, found)
            self.assertEqual(definition_count(text, name), 1)
        self.assertIn('local rotation="$UPDATE_LOGROTATE_FILE"', text)
        self.assertNotIn('/etc/logrotate.d/', text)

    def test_module_has_no_host_fallback_update_log(self):
        text = HUB_MAINTENANCE.read_text(encoding='utf-8')
        self.assertIn('hub_event', all_definitions(text))
        self.assertNotIn('/var/log/crowdsec-1key-update.log', text)

    def test_main_sources_module_instead_of_defining_rules_helpers(self):
        text = MAIN.read_text(encoding='utf-8')
        found = all_definitions(text)
        for name in HUB_RULES_FUNCTIONS:
            self.assertNotIn(name, found)
            self.assertFalse(main_defines(text, name))
        self.assertIn('# shellcheck source=lib/hub_maintenance.sh\n' + HUB_MAINTENANCE_SOURCE_LINE, text)
        self.assertEqual(text.count(HUB_MAINTENANCE_SOURCE_LINE), 1)
        self.assertEqual(text.count(UPDATE_LOGROTATE_FILE_LINE + '\n'), 1)
        self.assertLess(text.index("UPDATE_LOG='/var/log/crowdsec-1key-update.log'"), text.index(UPDATE_LOGROTATE_FILE_LINE))
        self.assertLess(text.index(UPDATE_LOGROTATE_FILE_LINE), text.index('CORE_RULES_CHANGED=false'))


class HubCollectionsModuleLayout(unittest.TestCase):
    def test_module_exists_and_defines_moved_collections_helpers(self):
        self.assertTrue(HUB_MAINTENANCE.is_file())
        text = HUB_MAINTENANCE.read_text(encoding='utf-8')
        found = all_definitions(text)
        for name in HUB_COLLECTIONS_FUNCTIONS:
            self.assertIn(name, found)
            self.assertEqual(len(re.findall(r'^' + re.escape(name) + r'\(\) [({]', text, re.M)), 1)

    def test_main_sources_module_instead_of_defining_collections_helpers(self):
        text = MAIN.read_text(encoding='utf-8')
        found = all_definitions(text)
        for name in HUB_COLLECTIONS_FUNCTIONS:
            self.assertNotIn(name, found)
        self.assertIn('# shellcheck source=lib/hub_maintenance.sh\n' + HUB_MAINTENANCE_SOURCE_LINE, text)
        self.assertEqual(text.count(HUB_MAINTENANCE_SOURCE_LINE), 1)


class MaintenanceOptimizeModuleLayout(unittest.TestCase):
    def test_module_defines_smart_audit_and_optimize_once(self):
        self.assertTrue(MAINTENANCE.is_file())
        text = MAINTENANCE.read_text(encoding='utf-8')
        found = all_definitions(text)
        self.assertIn(SMART_AUDIT_FUNCTION, found)
        self.assertEqual(len(re.findall(r'^' + re.escape(SMART_AUDIT_FUNCTION) + r'\(\) \(', text, re.M)), 1)

    def test_main_sources_module_without_defining_smart_audit_and_optimize(self):
        text = MAIN.read_text(encoding='utf-8')
        found = all_definitions(text)
        self.assertNotIn(SMART_AUDIT_FUNCTION, found)
        self.assertEqual(text.count(MAINTENANCE_SOURCE_LINE), 1)
        self.assertEqual(text.count(MAINTENANCE_SOURCE_LINE + '\n'), 1)
        self.assertEqual(len(re.findall(r'^' + re.escape(MAINTENANCE_LOCK_LINE) + r'$', text, re.M)), 1)
        self.assertEqual(len(re.findall(r'^' + re.escape(CORE_RULES_CHANGED_LINE) + r'$', text, re.M)), 1)
        self.assertLess(text.index(MAINTENANCE_LOCK_LINE), text.index(MAINTENANCE_SOURCE_LINE))
        self.assertLess(text.index(CORE_RULES_CHANGED_LINE), text.index(MAINTENANCE_SOURCE_LINE))


class AdvancedMenuModuleLayout(unittest.TestCase):
    def test_module_exists_and_defines_moved_menus(self):
        self.assertTrue(USER_EXPERIENCE.is_file())
        text = USER_EXPERIENCE.read_text(encoding='utf-8')
        found = all_definitions(text)
        for name in ADVANCED_MENU_FUNCTIONS:
            self.assertIn(name, found)
            self.assertEqual(len(re.findall(r'^' + re.escape(name) + r'\(\) [({]', text, re.M)), 1)

    def test_main_sources_module_instead_of_defining_menus(self):
        text = MAIN.read_text(encoding='utf-8')
        found = all_definitions(text)
        for name in ADVANCED_MENU_FUNCTIONS:
            self.assertNotIn(name, found)
        self.assertIn('# shellcheck source=lib/user_experience.sh\n' + USER_EXPERIENCE_SOURCE_LINE, text)
        self.assertEqual(text.count(USER_EXPERIENCE_SOURCE_LINE), 1)
        self.assertEqual(len(re.findall(r'^' + re.escape(NODE_ROLES_LINE) + r'$', text, re.M)), 1)
        self.assertLess(text.index(NODE_ROLES_LINE), text.index(USER_EXPERIENCE_SOURCE_LINE))


class MaintenanceLogRepairModuleLayout(unittest.TestCase):
    def test_module_exists_and_defines_moved_log_repair_helpers(self):
        self.assertTrue(MAINTENANCE.is_file())
        text = MAINTENANCE.read_text(encoding='utf-8')
        found = all_definitions(text)
        for name in LOG_REPAIR_FUNCTIONS:
            self.assertIn(name, found)
            self.assertEqual(definition_count(text, name), 1)

    def test_main_sources_module_instead_of_defining_log_repair_helpers(self):
        text = MAIN.read_text(encoding='utf-8')
        found = all_definitions(text)
        for name in LOG_REPAIR_FUNCTIONS:
            self.assertNotIn(name, found)
        self.assertEqual(text.count(MAINTENANCE_SOURCE_LINE), 1)
        self.assertEqual(text.count(MAINTENANCE_SOURCE_LINE + '\n'), 1)
        self.assertLess(text.index(MAINTENANCE_LOCK_LINE), text.index(MAINTENANCE_SOURCE_LINE))
        self.assertLess(text.index(CORE_RULES_CHANGED_LINE), text.index(MAINTENANCE_SOURCE_LINE))



class InstallCoreModuleLayout(unittest.TestCase):
    def test_module_exists_and_defines_moved_install_core_once(self):
        self.assertTrue(INSTALL_CORE.is_file())
        text = INSTALL_CORE.read_text(encoding='utf-8')
        found = all_definitions(text)
        for name in INSTALL_CORE_FUNCTIONS:
            self.assertIn(name, found)
            self.assertEqual(definition_count(text, name), 1)
            self.assertEqual(len(re.findall(r'^' + re.escape(name) + r'\(\) \(', text, re.M)), 1)

    def test_module_uses_hoisted_paths_without_host_literals(self):
        text = INSTALL_CORE.read_text(encoding='utf-8')
        self.assertIn('prepare_relay_logs "$SSH_AUTH_LOG" "$SSH_SECURE_LOG"', text)
        self.assertNotIn('/var/log/auth.log', text)
        self.assertNotIn('/var/log/secure', text)

    def test_main_sources_module_instead_of_defining_install_core(self):
        text = MAIN.read_text(encoding='utf-8')
        found = all_definitions(text)
        for name in INSTALL_CORE_FUNCTIONS:
            self.assertNotIn(name, found)
            self.assertFalse(main_defines(text, name))
        self.assertIn('# shellcheck source=lib/install_core.sh\n' + INSTALL_CORE_SOURCE_LINE, text)
        self.assertEqual(text.count(INSTALL_CORE_SOURCE_LINE), 1)
        self.assertIn('main_operation', found)
        self.assertIn('configure_log_acquis', found)
        for line in PATH_CONSTANT_LINES[:4]:
            self.assertEqual(text.count(line + '\n'), 1)
            self.assertLess(text.index(line), text.index(INSTALL_CORE_SOURCE_LINE))


class UninstallModuleLayout(unittest.TestCase):
    def test_module_exists_and_defines_moved_uninstall_helpers_once(self):
        self.assertTrue(UNINSTALL.is_file())
        text = UNINSTALL.read_text(encoding='utf-8')
        found = all_definitions(text)
        for name in UNINSTALL_FUNCTIONS:
            self.assertIn(name, found)
            self.assertEqual(definition_count(text, name), 1)

    def test_module_uses_hoisted_paths_and_defensive_removal_guards(self):
        text = UNINSTALL.read_text(encoding='utf-8')
        for literal in ('/var/lib/crowdsec', '/usr/local/lib/crowdsec-v2bx',
                        '/var/lib/crowdsec-v2bx', '/etc/systemd/system'):
            self.assertNotIn(literal, text)
        self.assertIn('${SYSTEMD_UNIT_DIR}/${service}.service', text)
        for guard in ('${CS_DIR:?}', '${CS_DATA_DIR:?}', '${WEBUI_DIR:?}',
                      '${MAINTENANCE_RUNTIME:?}', '${HUB_RUNNER_DIR:?}'):
            self.assertIn(guard, text)

    def test_main_sources_module_instead_of_defining_uninstall_helpers(self):
        text = MAIN.read_text(encoding='utf-8')
        found = all_definitions(text)
        for name in UNINSTALL_FUNCTIONS:
            self.assertNotIn(name, found)
            self.assertFalse(main_defines(text, name))
        self.assertIn('# shellcheck source=lib/uninstall.sh\n' + UNINSTALL_SOURCE_LINE, text)
        self.assertEqual(text.count(UNINSTALL_SOURCE_LINE), 1)
        self.assertIn('main_operation', found)
        self.assertIn('configure_log_acquis', found)
        for line in PATH_CONSTANT_LINES:
            self.assertEqual(text.count(line + '\n'), 1)
            self.assertLess(text.index(line), text.index(UNINSTALL_SOURCE_LINE))


class DefinitionDetectionRegression(unittest.TestCase):
    def test_all_definitions_covers_brace_and_subshell_forms(self):
        text = (
            'brace_helper() {\n'
            '    :\n'
            '}\n'
            'subshell_helper() (\n'
            '    :\n'
            ')\n'
        )
        found = all_definitions(text)
        self.assertIn('brace_helper', found)
        self.assertIn('subshell_helper', found)
        self.assertEqual(definition_count(text, 'brace_helper'), 1)
        self.assertEqual(definition_count(text, 'subshell_helper'), 1)

    def test_duplicate_subshell_definition_in_main_is_detected(self):
        for name in FUNCTIONS + FIREWALL_OPS_FUNCTIONS + APPSEC_FUNCTIONS + APPSEC_ACTION_FUNCTIONS + HEALTH_SUMMARY_FUNCTIONS + WEBUI_FUNCTIONS + HUB_RULES_FUNCTIONS + HUB_COLLECTIONS_FUNCTIONS + ADVANCED_MENU_FUNCTIONS + LOG_REPAIR_FUNCTIONS + INSTALL_CORE_FUNCTIONS + UNINSTALL_FUNCTIONS + (SMART_AUDIT_FUNCTION,):
            with self.subTest(name=name):
                simulated_main = f'some_other() {{ :; }}\n{name}() (\n    :\n)\n'
                self.assertFalse(name not in all_definitions(simulated_main))
                self.assertTrue(main_defines(simulated_main, name))
                self.assertEqual(definition_count(simulated_main, name), 1)
        # The real main must still define none of the moved names, including subshell syntax.
        real_main = MAIN.read_text(encoding='utf-8')
        moved = set(FUNCTIONS + FIREWALL_OPS_FUNCTIONS + APPSEC_FUNCTIONS + APPSEC_ACTION_FUNCTIONS + HEALTH_SUMMARY_FUNCTIONS + WEBUI_FUNCTIONS + HUB_RULES_FUNCTIONS + HUB_COLLECTIONS_FUNCTIONS + ADVANCED_MENU_FUNCTIONS + LOG_REPAIR_FUNCTIONS + INSTALL_CORE_FUNCTIONS + UNINSTALL_FUNCTIONS + (SMART_AUDIT_FUNCTION,))
        self.assertEqual(moved & all_definitions(real_main), set())


if __name__ == '__main__':
    unittest.main()
