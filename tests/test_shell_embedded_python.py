"""Shell-embedded Python migration: no heredocs left, extracted subcommands keep behavior."""
import importlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / 'lib'
sys.path.insert(0, str(LIB))

SHELL_FILES = ('lib/host_web_bouncer.sh', 'lib/maintenance.sh',
               'lib/private_transport.sh', 'lib/remote_bouncer.sh')
NEW_MODULES = ('crowdsec_host_web', 'crowdsec_remote_bouncer_release')


def run_module(module, *args):
    return subprocess.run([sys.executable, str(LIB / (module + '.py')), *args],
                          capture_output=True, text=True, timeout=10)


class ShellHeredocRemoved(unittest.TestCase):
    def test_no_embedded_python_heredoc_remains(self):
        for relative in SHELL_FILES:
            text = (ROOT / relative).read_text(encoding='utf-8')
            with self.subTest(file=relative):
                self.assertNotIn("<<'PY'", text)
                self.assertNotIn('python3 - ', text)

    def test_shell_scripts_call_existing_python_modules(self):
        for relative, module in (('lib/host_web_bouncer.sh', 'crowdsec_host_web.py'),
                                 ('lib/maintenance.sh', 'crowdsec_maintenance.py'),
                                 ('lib/private_transport.sh', 'crowdsec_transport.py'),
                                 ('lib/remote_bouncer.sh', 'crowdsec_remote_bouncer_release.py')):
            text = (ROOT / relative).read_text(encoding='utf-8')
            with self.subTest(file=relative):
                self.assertIn(module, text)
                self.assertTrue((LIB / module).is_file())

    def test_new_modules_compile_and_import(self):
        for name in NEW_MODULES:
            with self.subTest(module=name):
                result = subprocess.run([sys.executable, '-m', 'py_compile', str(LIB / (name + '.py'))],
                                        capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(importlib.import_module(name))


class HostWebCommands(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='cb-host-web-py-')
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.main = self.base / 'etc/nginx/nginx.conf'
        self.main.parent.mkdir(parents=True)
        self.snippet = self.main.parent / 'conf.d/crowdsec_nginx.conf'
        self.main.write_text('events {}\nhttp {\n include '+str(self.main.parent/'conf.d/*.conf')+';\n server { listen 80; }\n}\n')
        self.effective = self.base / 'effective.conf'
        self.effective.write_text('# configuration file '+str(self.main)+':\n'+self.main.read_text())

    def test_preflight_accepts_standard_configuration(self):
        result = run_module('crowdsec_host_web', 'config', 'preflight', str(self.effective), str(self.main), str(self.snippet))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, '')

    def test_preflight_rejects_lua_hook_with_same_message(self):
        self.effective.write_text(self.effective.read_text().replace('server {', 'access_by_lua_block { return }\n server {'))
        result = run_module('crowdsec_host_web', 'config', 'preflight', str(self.effective), str(self.main), str(self.snippet))
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr.strip(), '发现已有 Lua 钩子；请手动评估现有 WAF，未覆盖配置')

    def test_include_adds_official_include_inside_http_block(self):
        self.main.write_text('events {}\nhttp {\n server { listen 80; }\n}\n')
        result = run_module('crowdsec_host_web', 'config', 'include', str(self.effective), str(self.main), str(self.snippet))
        self.assertEqual(result.returncode, 0, result.stderr)
        text = self.main.read_text()
        self.assertIn('include '+str(self.snippet)+';', text)
        self.assertLess(text.index('http {'), text.index('include '+str(self.snippet)+';'))
        self.assertLess(text.index('include '+str(self.snippet)+';'), text.index('server {'))

    def test_loaded_requires_bouncer_section_and_request_hook(self):
        self.effective.write_text(self.effective.read_text()+'# configuration file '+str(self.snippet)+':\naccess_by_lua_block { return }\n')
        result = run_module('crowdsec_host_web', 'config', 'loaded', str(self.effective), str(self.main), str(self.snippet))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.effective.write_text('# configuration file '+str(self.main)+':\n'+self.main.read_text())
        result = run_module('crowdsec_host_web', 'config', 'loaded', str(self.effective), str(self.main), str(self.snippet))
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr.strip(), '官方 Bouncer 配置未进入有效配置，网站尚未接入')

    def test_rollback_added_lists_only_new_package_accounts(self):
        before = self.base / 'before.json'
        after = self.base / 'after.json'
        before.write_text(json.dumps([{'name': 'existing-firewall'}]))
        after.write_text(json.dumps([{'name': 'existing-firewall'}, {'name': 'crowdsec-nginx-bouncer-1234567890'}, {'name': 'other-1'}]))
        result = run_module('crowdsec_host_web', 'rollback-added', str(before), str(after), 'crowdsec-nginx-bouncer')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), 'crowdsec-nginx-bouncer-1234567890')

    def test_rollback_added_rejects_invalid_structure(self):
        before = self.base / 'before.json'
        after = self.base / 'after.json'
        before.write_text('{}')
        after.write_text('[]')
        result = run_module('crowdsec_host_web', 'rollback-added', str(before), str(after), 'crowdsec-nginx-bouncer')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr.strip(), 'Bouncer 列表结构无效')

    def test_validate_snapshot_accepts_list_and_rejects_object(self):
        valid = self.base / 'valid.json'
        valid.write_text(json.dumps([{'name': 'existing-firewall'}]))
        self.assertEqual(run_module('crowdsec_host_web', 'validate-snapshot', str(valid)).returncode, 0)
        invalid = self.base / 'invalid.json'
        invalid.write_text('{}')
        result = run_module('crowdsec_host_web', 'validate-snapshot', str(invalid))
        self.assertNotEqual(result.returncode, 0)


class TransportNetworksCommand(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='cb-transport-py-')
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)

    def inspection(self, identities):
        path = self.base / 'inspection.json'
        path.write_text(json.dumps([{'NetworkSettings': {'Networks': {
            f'net{i}': {'NetworkID': identity} for i, identity in enumerate(identities)}}}]))
        return path

    def test_valid_networks_print_in_order(self):
        first, second = 'a' * 64, '0123456789abcdef' * 4
        result = run_module('crowdsec_transport', 'networks', str(self.inspection([first, second])))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [first, second])

    def test_invalid_network_id_fails_without_stdout(self):
        result = run_module('crowdsec_transport', 'networks', str(self.inspection(['abc'])))
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        self.assertIn('Docker network ID 无效', result.stderr)


class MaintenanceWebuiPortCommand(unittest.TestCase):
    def test_owned_port_returns_zero_and_foreign_or_empty_returns_one(self):
        owned = run_module('crowdsec_maintenance', 'webui-owns-port', '  PID\n 1234\n 5678\n',
                           'LISTEN 0 128 0.0.0.0:3000 users:(("node",pid=1234,fd=20))')
        self.assertEqual(owned.returncode, 0, owned.stderr)
        foreign = run_module('crowdsec_maintenance', 'webui-owns-port', '  PID\n 1234\n',
                             'LISTEN 0 128 0.0.0.0:3000 users:(("node",pid=9999,fd=20))')
        self.assertEqual(foreign.returncode, 1)
        empty = run_module('crowdsec_maintenance', 'webui-owns-port', '  PID\n 1234\n', '')
        self.assertEqual(empty.returncode, 1)


class RemoteReleaseCommands(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='cb-release-py-')
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)

    def test_digest_extracts_sha256_for_exact_asset(self):
        digest = 'ab' * 32
        metadata = self.base / 'release.json'
        metadata.write_text(json.dumps({'assets': [
            {'name': 'crowdsec-firewall-bouncer-linux-amd64.tgz', 'digest': 'sha256:' + digest},
            {'name': 'other', 'digest': 'sha256:' + 'cd' * 32}]}))
        result = run_module('crowdsec_remote_bouncer_release', 'digest', str(metadata),
                            'crowdsec-firewall-bouncer-linux-amd64.tgz')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), digest)

    def test_digest_rejects_missing_or_untrusted_digest(self):
        metadata = self.base / 'release.json'
        for assets in ([], [{'name': 'crowdsec-firewall-bouncer-linux-amd64.tgz', 'digest': 'sha256:xyz'}],
                       [{'name': 'crowdsec-firewall-bouncer-linux-amd64.tgz', 'digest': ''}]):
            metadata.write_text(json.dumps({'assets': assets}))
            result = run_module('crowdsec_remote_bouncer_release', 'digest', str(metadata),
                                'crowdsec-firewall-bouncer-linux-amd64.tgz')
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, '')

    def test_unpack_extracts_only_expected_regular_files(self):
        archive = self.base / 'bouncer.tgz'
        unpack = self.base / 'unpack'
        unpack.mkdir()
        with tarfile.open(archive, 'w:gz') as tar:
            for name, payload in (('crowdsec-firewall-bouncer', b'#!/bin/sh\nexit 0\n'),
                                  ('config/crowdsec-firewall-bouncer.yaml', b'mode: iptables\n')):
                member = tarfile.TarInfo('crowdsec-firewall-bouncer-v0.0.36/' + name)
                member.size = len(payload)
                tar.addfile(member, io.BytesIO(payload))
        result = run_module('crowdsec_remote_bouncer_release', 'unpack', str(archive), str(unpack))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((unpack / 'crowdsec-firewall-bouncer').read_bytes(), b'#!/bin/sh\nexit 0\n')
        self.assertEqual((unpack / 'crowdsec-firewall-bouncer.yaml').read_bytes(), b'mode: iptables\n')
        self.assertEqual(sorted(path.name for path in unpack.iterdir()),
                         ['crowdsec-firewall-bouncer', 'crowdsec-firewall-bouncer.yaml'])

    def test_unpack_rejects_missing_or_non_regular_member(self):
        archive = self.base / 'bouncer.tgz'
        unpack = self.base / 'unpack'
        unpack.mkdir()
        with tarfile.open(archive, 'w:gz') as tar:
            payload = b'mode: iptables\n'
            member = tarfile.TarInfo('crowdsec-firewall-bouncer-v0.0.36/config/crowdsec-firewall-bouncer.yaml')
            member.size = len(payload)
            tar.addfile(member, io.BytesIO(payload))
        result = run_module('crowdsec_remote_bouncer_release', 'unpack', str(archive), str(unpack))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(list(unpack.iterdir()), [])


if __name__ == '__main__':
    unittest.main()
