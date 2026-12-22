"""Module loading, maintenance copy and compatibility entry consistency."""
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import unittest

import workflow_fixture

ROOT = Path(__file__).resolve().parents[1]
MAIN = ROOT / 'crowdbastion.sh'
LEGACY = ROOT / 'install-crowdsec-1panel.sh'
SOURCE_LINE = re.compile(r'^source "\$\{SCRIPT_DIR\}/(lib/[^"]+)"$', re.M)


def sourced_libs(text):
    return SOURCE_LINE.findall(text)


class RepositoryModuleSources(unittest.TestCase):
    def test_every_sourced_lib_file_exists_in_repository(self):
        targets = sourced_libs(MAIN.read_text(encoding='utf-8'))
        self.assertTrue(targets, 'no lib source lines found in crowdbastion.sh')
        self.assertEqual(len(targets), len(set(targets)), 'duplicate lib source lines')
        missing = [target for target in targets if not (ROOT/target).is_file()]
        self.assertEqual(missing, [], 'main script sources missing lib files')


class MaintenanceRuntimeCopy(workflow_fixture.WorkflowFixtureMixin, unittest.TestCase):
    PREFLIGHT_BYPASS = (
        'maintenance_tool() { if [[ "$1" == runtime-preflight ]]; then return 0; fi; '
        'python3 "${SCRIPT_DIR}/lib/crowdsec_maintenance.py" "$@"; }\n')

    def install_runtime(self):
        result = self.run_shell('install_maintenance_runtime', overrides=self.PREFLIGHT_BYPASS)
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)
        runtime = self.base/'usr/local/lib/crowdsec-1key'
        release = (runtime/'current').resolve()
        self.assertTrue((release/'manager.sh').is_file())
        return runtime, release

    @staticmethod
    def tree(root):
        return {path.relative_to(root).as_posix(): path.read_bytes()
                for path in sorted(root.rglob('*')) if path.is_file()}

    def test_real_maintenance_copy_contains_manager_and_complete_lib(self):
        _, release = self.install_runtime()
        self.assertEqual((release/'manager.sh').read_bytes(), self.source.read_bytes())
        source_lib = self.tree(self.base/'lib')
        copy_lib = self.tree(release/'lib')
        self.assertEqual(set(copy_lib), set(source_lib))
        for relative, content in source_lib.items():
            with self.subTest(relative=relative):
                self.assertEqual(copy_lib[relative], content)
        targets = sourced_libs((release/'manager.sh').read_text(encoding='utf-8'))
        self.assertTrue(targets)
        for target in targets:
            with self.subTest(target=target):
                self.assertTrue((release/target).is_file(),
                                'maintenance copy misses '+target)

    def run_runtime_shell(self, entry, command):
        script = ('source '+shlex.quote(str(entry))+'\n'
                  'check_root() { return 0; }\n'
                  'detect_os() { return 0; }\n'
                  'python3() { printf "ARG:%s\\n" "$@"; }\n'+command)
        env = {**os.environ, 'TERM': 'dumb', 'PYTHONDONTWRITEBYTECODE': '1'}
        return subprocess.run(['bash', '-c', script], cwd=self.base, env=env,
                              text=True, capture_output=True, timeout=10)

    def manager_from(self, result, action):
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)
        args = [line[4:] for line in result.stdout.splitlines() if line.startswith('ARG:')]
        self.assertGreaterEqual(len(args), 2, result.stdout+result.stderr)
        self.assertTrue(args[0].endswith('/lib/crowdbastion_network.py'), args)
        self.assertEqual(args[1], action)
        self.assertIn('--manager', args)
        return args[args.index('--manager')+1]

    def test_every_network_action_uses_existing_copy_manager(self):
        runtime, release = self.install_runtime()
        entry = runtime/'current/manager.sh'
        self.assertFalse((runtime/'current/crowdbastion.sh').exists())
        for action in ('status', 'plan', 'apply', 'verify', 'commit', 'rollback'):
            with self.subTest(action=action):
                manager = self.manager_from(
                    self.run_runtime_shell(entry, 'network_tool '+action), action)
                self.assertEqual(manager, str(entry))
                self.assertTrue(Path(manager).is_file(), manager)
        manager = self.manager_from(
            self.run_runtime_shell(entry, 'main --network-plan'), 'plan')
        self.assertEqual(manager, str(entry))
        self.assertTrue(Path(manager).is_file(), manager)

    def test_network_runtime_status_is_known_for_copy_manager_only(self):
        runtime, release = self.install_runtime()
        entry = release/'manager.sh'
        code = (
            'import sys\n'
            'from pathlib import Path\n'
            'sys.path.insert(0, sys.argv[1])\n'
            'import crowdbastion_network as network\n'
            'runtime = Path(sys.argv[2]); entry = Path(sys.argv[3])\n'
            'cron = Path(sys.argv[4])\n'
            'print(network.runtime_status(entry, runtime, cron)["state"])\n'
            'print(network.runtime_status(entry.parent/"crowdbastion.sh", runtime, cron)["state"])\n'
        )
        result = subprocess.run(
            [sys.executable, '-I', '-c', code, str(release/'lib'), str(runtime),
             str(entry), str(self.base/'etc/cron.d/missing-cron')],
            text=True, capture_output=True, timeout=10,
            env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split(), ['known', 'unknown'])


class CompatibilityEntry(workflow_fixture.WorkflowFixtureMixin, unittest.TestCase):
    def test_legacy_compatibility_symlink_and_isolated_help_match(self):
        self.assertTrue(LEGACY.is_symlink())
        self.assertEqual(os.readlink(LEGACY), 'crowdbastion.sh')
        self.assertEqual(LEGACY.resolve(strict=True), MAIN.resolve())
        main = self.base/'crowdbastion.sh'
        main.write_bytes(self.source.read_bytes())
        main.chmod(0o755)
        legacy = self.base/'install-crowdsec-1panel.sh'
        legacy.symlink_to('crowdbastion.sh')
        env = {**os.environ, 'TERM': 'dumb', 'PYTHONDONTWRITEBYTECODE': '1',
               'HOME': str(self.base)}
        outputs = []
        for entry in (main, legacy, self.base/'./install-crowdsec-1panel.sh'):
            with self.subTest(entry=str(entry)):
                result = subprocess.run(['bash', str(entry), '--help'], cwd=self.base,
                                        env=env, text=True, capture_output=True, timeout=15)
                self.assertEqual(result.returncode, 0, result.stdout+result.stderr)
                self.assertIn('用法：sudo bash crowdbastion.sh', result.stdout)
                outputs.append((result.stdout, result.stderr))
        self.assertEqual(outputs[0], outputs[1])
        self.assertEqual(outputs[0], outputs[2])


if __name__ == '__main__':
    unittest.main()
