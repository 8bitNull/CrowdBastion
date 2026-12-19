"""Flow probe module layout: split helpers, one-way imports and explicit re-exports."""
import ast
import importlib
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / 'lib'
PROBE = LIB / 'crowdbastion_flow_probe.py'
CONFIG = LIB / 'crowdbastion_flow_probe_config.py'
STATE = LIB / 'crowdbastion_flow_probe_state.py'

CONFIG_SYMBOLS = (
    'LIMIT', 'read_file', 'run_command', '_exists', '_configuration_roots',
    '_listener_identity', '_parse_active_acquisitions', '_configuration_with_acquisitions',
    '_stream_configuration', '_fingerprint_paths', 'config_fingerprint', '_component_fingerprints',
)
STATE_SYMBOLS = ('_validated_timestamp', '_pending_inventory', '_parse_acceptance_history')
PROBE_EXPORTS = (
    'read_file', 'run_command', 'config_fingerprint', 'discover', '_parse_active_acquisitions',
    '_parse_acceptance_history', '_pending_inventory', '_validated_timestamp',
)


def top_level_imports(path):
    """Return (imported module names, ImportFrom nodes) for module-level statements only."""
    tree = ast.parse(path.read_text(encoding='utf-8'))
    names, from_nodes = set(), []
    for node in tree.body:
        if isinstance(node, ast.Import):
            names.update(alias.name.split('.')[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module.split('.')[0])
            from_nodes.append(node)
    return names, from_nodes


def top_level_definitions(path):
    tree = ast.parse(path.read_text(encoding='utf-8'))
    return {node.name for node in tree.body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}


def top_level_reexports(path, module):
    _, nodes = top_level_imports(path)
    names = set()
    for node in nodes:
        if node.module == module and node.level == 0:
            names.update(alias.name for alias in node.names)
    return names


class FlowProbeModuleLayout(unittest.TestCase):
    def test_split_modules_exist(self):
        self.assertTrue(CONFIG.is_file())
        self.assertTrue(STATE.is_file())

    def test_probe_imports_and_exports_public_helpers(self):
        lib = str(LIB)
        if lib not in sys.path:
            sys.path.insert(0, lib)
        probe = importlib.import_module('crowdbastion_flow_probe')
        for name in PROBE_EXPORTS:
            self.assertTrue(hasattr(probe, name), name)
            if name != 'discover':
                self.assertTrue(callable(getattr(probe, name)), name)

    def test_split_modules_do_not_import_probe_at_top_level(self):
        for path in (CONFIG, STATE):
            imports, _ = top_level_imports(path)
            self.assertNotIn('crowdbastion_flow_probe', imports, path.name)

    def test_split_modules_keep_shared_time_and_os_modules(self):
        for path in (CONFIG, STATE):
            _, nodes = top_level_imports(path)
            for node in nodes:
                self.assertNotIn(node.module, ('time', 'os'),
                                 f'{path.name}: from {node.module} import ...')

    def test_probe_explicitly_reexports_migrated_symbols(self):
        config_exports = top_level_reexports(PROBE, 'crowdbastion_flow_probe_config')
        state_exports = top_level_reexports(PROBE, 'crowdbastion_flow_probe_state')
        for name in CONFIG_SYMBOLS:
            self.assertIn(name, config_exports, name)
        for name in STATE_SYMBOLS:
            self.assertIn(name, state_exports, name)
        probe_defs = top_level_definitions(PROBE)
        for name in CONFIG_SYMBOLS + STATE_SYMBOLS:
            if name in ('LIMIT',):
                continue
            self.assertNotIn(name, probe_defs, name)
        self.assertIn('discover', probe_defs)

    def test_migrated_definitions_live_in_split_modules(self):
        config_defs = top_level_definitions(CONFIG)
        state_defs = top_level_definitions(STATE)
        for name in CONFIG_SYMBOLS:
            if name == 'LIMIT':
                continue
            self.assertIn(name, config_defs, name)
        for name in STATE_SYMBOLS:
            self.assertIn(name, state_defs, name)


if __name__ == '__main__':
    unittest.main()
