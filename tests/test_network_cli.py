"""Exercise the real main single-operation dispatch with external work replaced."""
import os
from pathlib import Path
import json
import shlex
import shutil
import subprocess
import unittest

from workflow_fixture import WorkflowFixtureMixin

ROOT = Path(__file__).resolve().parents[1]

class NetworkCLI(unittest.TestCase):
    def run_shell(self, command, answer=''):
        script = 'source '+shlex.quote(str(ROOT/'crowdbastion.sh'))+'\n'+r'''
check_root() { return 0; }
detect_os() { return 0; }
network_tool() { local state; case "$1" in status) state=audited ;; plan) state=ready ;; apply) state=staged ;; verify) state=verified ;; commit) state=committed ;; rollback) state=rolled_back ;; esac; printf '{"version":1,"state":"%s","changes":[],"scope":{"ingress":[]}}\n' "$state"; }
locked_operation() { printf 'locked\n'; MAINTENANCE_LOCK_HELD=true "$@"; }
'''+command
        return subprocess.run(['bash', '-c', script], input=answer, text=True, capture_output=True, timeout=8)
    def test_readonly_and_mutating_dispatch_and_single_operation(self):
        for action in ('status', 'plan'):
            result = self.run_shell('main --network-'+action)
            self.assertEqual(result.returncode, 0, result.stdout+result.stderr)
            self.assertEqual(json.loads(result.stdout)['state'], {'status': 'audited', 'plan': 'ready'}[action]); self.assertNotIn('locked', result.stdout)
        for action in ('verify', 'commit', 'rollback'):
            result = self.run_shell('main --network-'+action)
            self.assertEqual(result.returncode, 0, result.stdout+result.stderr)
            self.assertIn({'verify': '核验通过', 'commit': '已提交', 'rollback': '已回退'}[action], result.stdout); self.assertIn('locked', result.stdout)
        result = self.run_shell('main --network-plan --network-apply', 'y\n')
        self.assertNotEqual(result.returncode, 0); self.assertNotIn('\"state\"', result.stdout)
    def test_apply_presents_plan_and_honors_confirmation(self):
        result = self.run_shell('main --network-apply', 'n\n')
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)
        self.assertIn('计划可执行', result.stdout); self.assertNotIn('已暂存', result.stdout)
        result = self.run_shell('main --network-apply', 'y\n')
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr); self.assertIn('已暂存', result.stdout)
    def test_help_lists_all_six_operations(self):
        result = self.run_shell('main --help')
        self.assertEqual(result.returncode, 0)
        for action in ('status', 'plan', 'apply', 'verify', 'commit', 'rollback'):
            self.assertIn('--network-'+action, result.stdout)


class NetworkStatusEntry(WorkflowFixtureMixin, unittest.TestCase):
    def run_entry(self, entry, command, cwd=None):
        script = 'source '+shlex.quote(str(entry))+'\n'+r'''
check_root() { return 0; }
detect_os() { return 0; }
python3() { printf 'ARG:%s\n' "$@"; }
'''+command
        env = dict(os.environ, TERM='dumb', PYTHONDONTWRITEBYTECODE='1')
        return subprocess.run(['bash', '-c', script], cwd=cwd or self.base,
                              env=env, text=True, capture_output=True, timeout=10)

    def invocation(self, result):
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)
        args = [line[4:] for line in result.stdout.splitlines() if line.startswith('ARG:')]
        self.assertGreaterEqual(len(args), 2, result.stdout+result.stderr)
        self.assertTrue(args[0].endswith('/lib/crowdbastion_network.py'), args)
        return args

    def manager_from(self, result, action):
        args = self.invocation(result)
        self.assertEqual(args[1], action)
        self.assertIn('--manager', args)
        index = args.index('--manager')
        self.assertLess(index + 1, len(args))
        return args[index + 1]

    def repo_entry(self):
        target = self.base/'crowdbastion.sh'
        target.write_bytes(self.source.read_bytes())
        target.chmod(0o755)
        legacy = self.base/'install-crowdsec-1panel.sh'
        legacy.symlink_to('crowdbastion.sh')
        return target, legacy

    def installed_runtime(self):
        runtime = self.base/'usr/local/lib/crowdsec-1key'
        release = runtime/'release-fixture'
        self.copy_manager_tree(release)
        (runtime/'.crowdsec-1key-managed').touch()
        (runtime/'current').symlink_to(release)
        return runtime

    def copy_manager_tree(self, directory):
        directory.mkdir(parents=True, exist_ok=True)
        (directory/'manager.sh').write_bytes(self.source.read_bytes())
        (directory/'manager.sh').chmod(0o755)
        shutil.copytree(self.base/'lib', directory/'lib')
        return directory/'manager.sh'

    def test_status_uses_copy_entry_only_for_valid_maintenance_copy(self):
        repo, legacy = self.repo_entry()
        for entry in (repo, legacy, './install-crowdsec-1panel.sh'):
            with self.subTest(repository_entry=str(entry)):
                result = self.run_entry(entry, 'main --network-status')
                self.assertEqual(self.manager_from(result, 'status'), str(repo))
        runtime = self.installed_runtime()
        copy = runtime/'current/manager.sh'
        for entry in (copy, 'usr/local/lib/crowdsec-1key/current/manager.sh'):
            with self.subTest(copy_entry=str(entry)):
                result = self.run_entry(entry, 'main --network-status')
                self.assertEqual(self.manager_from(result, 'status'), str(copy))

    def test_invalid_copy_and_arbitrary_manager_name_do_not_become_source(self):
        runtime = self.installed_runtime()
        current = runtime/'current'
        current.unlink()
        current.mkdir()
        self.copy_manager_tree(current)
        result = self.run_entry(current/'manager.sh', 'main --network-status')
        self.assertEqual(self.manager_from(result, 'status'), str(current/'crowdbastion.sh'))
        shutil.rmtree(current)
        foreign = self.base/'foreign-release'
        foreign_manager = self.copy_manager_tree(foreign)
        current.symlink_to(foreign)
        result = self.run_entry(current/'manager.sh', 'main --network-status')
        self.assertEqual(self.manager_from(result, 'status'), str(current/'crowdbastion.sh'))
        arbitrary = self.base/'arbitrary'
        self.copy_manager_tree(arbitrary)
        result = self.run_entry(arbitrary/'manager.sh', 'main --network-status')
        self.assertEqual(self.manager_from(result, 'status'), str(arbitrary/'crowdbastion.sh'))
        current.unlink()
        other = runtime/'release-custom'
        other.mkdir()
        shutil.copy2(foreign_manager, other/'manager.sh')
        (other/'lib').symlink_to(foreign/'lib', target_is_directory=True)
        current.symlink_to(other)
        result = self.run_entry(current/'manager.sh', 'main --network-status')
        self.assertEqual(self.manager_from(result, 'status'), str(current/'crowdbastion.sh'))
        current.unlink()
        (runtime/'.crowdsec-1key-managed').unlink()
        current.symlink_to(runtime/'release-fixture')
        result = self.run_entry(current/'manager.sh', 'main --network-status')
        self.assertEqual(self.manager_from(result, 'status'), str(current/'crowdbastion.sh'))

    def test_non_status_actions_use_copy_manager_for_valid_maintenance_copy(self):
        runtime = self.installed_runtime()
        entry = runtime/'current/manager.sh'
        expected = str(runtime/'current/manager.sh')
        self.assertFalse((runtime/'current/crowdbastion.sh').exists())
        for action in ('plan', 'apply', 'verify', 'commit', 'rollback'):
            with self.subTest(action=action):
                result = self.run_entry(entry, 'network_tool '+action)
                self.assertEqual(self.manager_from(result, action), expected)
        result = self.run_entry(entry, 'main --network-plan')
        self.assertEqual(self.manager_from(result, 'plan'), expected)
