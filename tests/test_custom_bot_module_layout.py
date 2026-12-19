"""Bot helper module layout: install manifest, imports and one-way dependencies."""
import ast
import importlib.util
import re
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / 'lib'
CUSTOM_BOT = ROOT / 'lib' / 'custom_bot.sh'


def manifest_helpers():
    text = CUSTOM_BOT.read_text(encoding='utf-8')
    match = re.search(r'^CUSTOM_BOT_HELPERS=\((.*?)\)', text, re.M | re.S)
    if not match:
        raise AssertionError('CUSTOM_BOT_HELPERS array not found')
    return [item.strip().strip('\'"') for item in match.group(1).split() if item.strip()]


def imported_modules(path):
    tree = ast.parse(path.read_text(encoding='utf-8'))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split('.')[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module.split('.')[0])
    return names


class ModuleLayout(unittest.TestCase):
    def test_manifest_helpers_exist_and_cover_all_bot_helpers(self):
        helpers = manifest_helpers()
        self.assertEqual(len(helpers), len(set(helpers)))
        self.assertTrue((LIB / 'crowdsec_bot.py').is_file())
        for name in helpers:
            self.assertTrue((LIB / name).is_file(), name)
        bot_helpers = {path.name for path in LIB.glob('crowdsec_bot_*.py')}
        self.assertLessEqual(bot_helpers, set(helpers), sorted(bot_helpers - set(helpers)))
        # Every helper the main bot resolves by sibling name must be installed too.
        bot_source = (LIB / 'crowdsec_bot.py').read_text(encoding='utf-8')
        for name in re.findall(r"sibling\('([a-z0-9_]+)'\)", bot_source):
            self.assertIn(name + '.py', helpers, name)

    def test_main_bot_imports_without_source_path(self):
        spec = importlib.util.spec_from_file_location('layout_bot', LIB / 'crowdsec_bot.py')
        bot = importlib.util.module_from_spec(spec)
        sys.modules['layout_bot'] = bot
        try:
            spec.loader.exec_module(bot)
        finally:
            sys.modules.pop('layout_bot', None)
        self.assertIn('overview', bot.VIEWS)
        self.assertTrue(callable(bot.esc))

    def test_helpers_do_not_import_main_bot_or_cycle(self):
        helpers = {Path(name).stem for name in manifest_helpers()}
        for module in sorted(helpers):
            imports = imported_modules(LIB / (module + '.py'))
            if module != 'crowdsec_bot_settings':
                self.assertNotIn('crowdsec_bot', imports, module)
            local = imports & (helpers | {'crowdsec_bot', 'crowdsec_config'})
            for name in local:
                if name == module:
                    continue
                # Direct two-module cycles are forbidden for crowdsec_bot helpers.
                back = imported_modules(LIB / (name + '.py')) if (LIB / (name + '.py')).exists() else set()
                if module.startswith('crowdsec_bot_') and name.startswith('crowdsec_bot_'):
                    self.assertNotIn(module, back, f'{module} <-> {name}')


if __name__ == '__main__':
    unittest.main()
