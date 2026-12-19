"""Offline, non-root checks for the pinned specialist dependency preparer."""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / 'tests'
SCRIPT = TESTS / 'prepare_specialist_deps.py'
MANIFEST = TESTS / 'specialist-deps.json'
SHA256_RE = re.compile(r'^[0-9a-f]{64}$')


def load_script():
    spec = importlib.util.spec_from_file_location('prepare_specialist_deps', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_web_constants():
    spec = importlib.util.spec_from_file_location('crowdsec_web', ROOT / 'lib' / 'crowdsec_web.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_tar(path, members):
    with tarfile.open(path, 'w:gz') as tar:
        for name, data, kind in members:
            info = tarfile.TarInfo(name)
            if kind == 'dir':
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                tar.addfile(info)
            elif kind == 'symlink':
                info.type = tarfile.SYMTYPE
                info.linkname = '/etc/passwd'
                tar.addfile(info)
            else:
                info.mode = 0o755
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def synthetic_manifest(tmp, *, sha=None, kind='tar', url='https://example.invalid/a.tgz', env=None):
    """Build a one-resource manifest plus the real archive bytes next to it."""
    tmp = Path(tmp)
    archive = tmp / 'archive.tgz'
    if kind == 'tar':
        make_tar(archive, [('pkg-1.0/', b'', 'dir'), ('pkg-1.0/bin/tool', b'#!/bin/sh\nexit 0\n', 'file')])
        target = 'pkg/pkg-1.0/bin/tool'
        extract = 'pkg'
    else:
        archive.write_bytes(b'synthetic archive bytes')
        target = 'archive.tgz'
        extract = None
    digest = sha if sha is not None else sha256_bytes(archive.read_bytes())
    manifest = {
        'version': 1,
        'resources': [{
            'name': 'sample',
            'version': '1.0',
            'kind': kind,
            'url': url,
            'sha256': digest,
            'sha256_source': 'tests/test_specialist_deps.py',
            'archive': 'archive.tgz',
            'extract_dir': extract,
            'target': target,
            'env': env if env is not None else {'SAMPLE_TEST_TOOL': target},
            'tests': ['test_sample'],
            'module': None,
            'notes': 'synthetic fixture',
        }],
    }
    path = tmp / 'manifest.json'
    path.write_text(json.dumps(manifest))
    return path, archive, digest


class ManifestSchema(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads(MANIFEST.read_text(encoding='utf-8'))
        cls.by_name = {entry['name']: entry for entry in cls.manifest['resources']}

    def test_manifest_is_valid_and_complete(self):
        self.assertEqual(set(self.manifest), {'version', 'resources'})
        self.assertEqual(self.manifest['version'], 1)
        resources = self.manifest['resources']
        self.assertIsInstance(resources, list)
        self.assertTrue(resources)
        names = [entry['name'] for entry in resources]
        self.assertEqual(len(names), len(set(names)))
        required = {'name', 'version', 'kind', 'url', 'sha256', 'sha256_source', 'archive',
                    'extract_dir', 'target', 'env', 'tests', 'notes', 'module'}
        for entry in resources:
            with self.subTest(name=entry.get('name')):
                self.assertTrue(required <= set(entry))
                self.assertRegex(entry['name'], r'^[a-z0-9][a-z0-9-]*$')
                self.assertIsInstance(entry['version'], str)
                self.assertTrue(entry['version'])
                self.assertIn(entry['kind'], ('tar', 'deb', 'archive', 'manual', 'python'))
                self.assertIsInstance(entry['env'], dict)
                self.assertIsInstance(entry['tests'], list)
                self.assertTrue(entry['tests'])
                self.assertIsInstance(entry['notes'], str)
                if entry['kind'] in ('tar', 'deb', 'archive'):
                    self.assertTrue(entry['url'].startswith('https://'))
                    self.assertRegex(entry['archive'], r'^[A-Za-z0-9._+~-]+$')
                    self.assertIsNotNone(entry['target'])
                if entry['kind'] in ('tar', 'deb'):
                    self.assertIsNotNone(entry['extract_dir'])
                if entry['kind'] in ('manual', 'python'):
                    self.assertIsNone(entry['url'])
                    self.assertIsNone(entry['sha256'])
                    self.assertIsNone(entry['sha256_source'])

    def test_known_sha256_entries_are_64_hex_and_sourced_in_repository(self):
        for entry in self.manifest['resources']:
            with self.subTest(name=entry['name']):
                sha = entry['sha256']
                if sha is None:
                    self.assertIsNone(entry['sha256_source'])
                    continue
                self.assertRegex(sha, SHA256_RE)
                source = entry['sha256_source']
                match = re.fullmatch(r'([^:]+):(\d+)', source)
                self.assertIsNotNone(match, f'{entry["name"]}: sha256_source 需为 path:line')
                path = ROOT / match.group(1)
                self.assertTrue(path.is_file(), f'sha256_source 不存在: {source}')
                lines = path.read_text(encoding='utf-8').splitlines()
                line = lines[int(match.group(2)) - 1]
                self.assertIn(sha, line, f'{entry["name"]}: {source} 未包含所记录的 SHA256')

    def test_known_hashes_match_product_and_verify_web_constants(self):
        web = load_web_constants()
        self.assertEqual(self.by_name['openresty-bouncer']['sha256'], web.BOUNCER_SHA)
        self.assertEqual(self.by_name['lua-resty-http']['sha256'], web.HTTP_SHA)
        sys.path.insert(0, str(TESTS))
        try:
            import verify_web
        finally:
            sys.path.remove(str(TESTS))
        for name, (version, digest) in verify_web.PACKAGES.items():
            with self.subTest(name=name):
                self.assertEqual(self.by_name[name]['sha256'], digest)
                self.assertEqual(self.by_name[name]['version'], version)

    def test_audit_recorded_hashes_match_manifest(self):
        audit = (ROOT / 'docs' / 'audit' / '2026-11-04-specialist-dependency-validation.md').read_text(encoding='utf-8')
        for name in ('crowdsec-release', 'gost'):
            with self.subTest(name=name):
                self.assertIn(self.by_name[name]['sha256'], audit)

    def test_expected_env_variable_names(self):
        env = {}
        for entry in self.manifest['resources']:
            env.update(entry['env'])
        for key in ('CROWDBASTION_TEST_BOUNCER_ARCHIVE', 'CROWDBASTION_TEST_HTTP_ARCHIVE',
                    'CROWDSEC_TEST_RELEASE', 'GOST_TEST_BINARY',
                    'CROWDBASTION_TEST_NGINX', 'CROWDBASTION_TEST_LUA_PREFIX'):
            self.assertIn(key, env)
        self.assertIsNone(self.by_name['nginx-lua-runtime']['sha256'])
        self.assertIsNone(self.by_name['pycdlib']['sha256'])


class PrepareScript(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='crowdbastion-deps-test-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.dest = self.root / 'deps'
        self.script = load_script()

    def run_main(self, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch('sys.stdout', stdout), mock.patch('sys.stderr', stderr):
            status = self.script.main(list(args))
        return status, stdout.getvalue(), stderr.getvalue()

    def test_verify_only_fails_for_missing_file(self):
        manifest, _, _ = synthetic_manifest(self.root)
        status, _, err = self.run_main('--manifest', str(manifest), '--dest', str(self.dest),
                                       '--verify-only', '--offline')
        self.assertEqual(status, 1)
        self.assertIn('missing', err)
        self.assertFalse((self.dest / 'env.sh').exists())

    def test_verify_only_fails_for_mismatched_file(self):
        manifest, archive, digest = synthetic_manifest(self.root)
        self.dest.mkdir()
        (self.dest / archive.name).write_bytes(b'corrupted bytes')
        status, _, err = self.run_main('--manifest', str(manifest), '--dest', str(self.dest),
                                       '--verify-only', '--offline')
        self.assertEqual(status, 1)
        self.assertIn('mismatch', err)
        self.assertIn(digest, err)
        self.assertIn(sha256_bytes(b'corrupted bytes'), err)

    def test_verify_only_accepts_matching_file_and_prints_env(self):
        manifest, archive, digest = synthetic_manifest(self.root)
        self.dest.mkdir()
        (self.dest / archive.name).write_bytes(archive.read_bytes())
        (self.dest / 'pkg' / 'pkg-1.0' / 'bin').mkdir(parents=True)
        (self.dest / 'pkg' / 'pkg-1.0' / 'bin' / 'tool').write_bytes(b'#!/bin/sh\n')
        status, out, err = self.run_main('--manifest', str(manifest), '--dest', str(self.dest),
                                         '--verify-only', '--offline', '--print-env')
        self.assertEqual(status, 0, err)
        self.assertIn('verified', err)
        expected = f'export SAMPLE_TEST_TOOL={self.dest.resolve() / "pkg/pkg-1.0/bin/tool"}'
        self.assertIn(expected, out)

    def test_offline_never_downloads_and_fails_when_missing(self):
        manifest, _, _ = synthetic_manifest(self.root)
        with mock.patch.object(self.script.urllib.request, 'urlopen',
                               side_effect=AssertionError('offline must not download')) as urlopen:
            status, _, err = self.run_main('--manifest', str(manifest), '--dest', str(self.dest),
                                           '--offline', '--print-env')
        self.assertEqual(status, 1)
        urlopen.assert_not_called()
        self.assertIn('offline', err)

    def test_null_sha256_is_refused_without_downloading(self):
        manifest, _, _ = synthetic_manifest(self.root, sha=None)
        data = json.loads(manifest.read_text())
        data['resources'][0]['sha256'] = None
        data['resources'][0]['sha256_source'] = None
        manifest.write_text(json.dumps(data))
        with mock.patch.object(self.script.urllib.request, 'urlopen',
                               side_effect=AssertionError('null sha256 must not download')) as urlopen:
            status, _, err = self.run_main('--manifest', str(manifest), '--dest', str(self.dest),
                                           '--print-env')
        self.assertEqual(status, 1)
        urlopen.assert_not_called()
        self.assertIn('SHA256', err)
        self.assertIn('拒绝自动下载', err)

    def test_download_rejects_non_https_and_wrong_digest(self):
        target = self.root / 'download.bin'
        with self.assertRaises(ValueError):
            self.script.download('http://example.invalid/a', target, '0' * 64)
        self.assertFalse(target.exists())

        class Response(io.BytesIO):
            def __init__(self, payload):
                super().__init__(payload)
                self.headers = {'Content-Length': str(len(payload))}

            def geturl(self):
                return 'https://example.invalid/a'

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self.close()

        with mock.patch.object(self.script.urllib.request, 'urlopen',
                               return_value=Response(b'payload')):
            with self.assertRaisesRegex(ValueError, 'SHA256'):
                self.script.download('https://example.invalid/a', target, '0' * 64)
        self.assertFalse(target.exists())
        leftovers = [p for p in self.root.iterdir() if p.name.endswith('.part')]
        self.assertEqual(leftovers, [])

        with mock.patch.object(self.script.urllib.request, 'urlopen',
                               return_value=Response(b'payload')):
            self.script.download('https://example.invalid/a', target, sha256_bytes(b'payload'))
        self.assertEqual(target.read_bytes(), b'payload')

    def test_tar_extraction_places_files_and_rejects_links(self):
        manifest, archive, _ = synthetic_manifest(self.root)
        self.dest.mkdir()
        (self.dest / archive.name).write_bytes(archive.read_bytes())
        status, _, err = self.run_main('--manifest', str(manifest), '--dest', str(self.dest),
                                       '--offline', '--print-env')
        self.assertEqual(status, 0, err)
        tool = self.dest / 'pkg' / 'pkg-1.0' / 'bin' / 'tool'
        self.assertTrue(tool.is_file())
        self.assertTrue(os.access(tool, os.X_OK))
        env_file = self.dest / 'env.sh'
        self.assertTrue(env_file.is_file())
        self.assertIn('export SAMPLE_TEST_TOOL=', env_file.read_text())
        status, out, _ = self.run_main('--manifest', str(manifest), '--dest', str(self.dest),
                                       '--offline', '--print-env')
        self.assertEqual(status, 0)
        self.assertIn('export SAMPLE_TEST_TOOL=', out)

        bad = self.root / 'bad'
        bad.mkdir()
        bad_archive = bad / 'archive.tgz'
        make_tar(bad_archive, [('pkg-1.0/evil', b'', 'symlink')])
        with self.assertRaisesRegex(ValueError, '链接'):
            self.script.extract_tar(bad_archive, bad / 'out')

    def test_archive_kind_only_copies_verified_file(self):
        manifest, archive, _ = synthetic_manifest(self.root, kind='archive')
        self.dest.mkdir()
        (self.dest / archive.name).write_bytes(archive.read_bytes())
        status, _, err = self.run_main('--manifest', str(manifest), '--dest', str(self.dest),
                                       '--offline', '--print-env')
        self.assertEqual(status, 0, err)
        self.assertEqual((self.dest / archive.name).read_bytes(), archive.read_bytes())

    def test_unknown_only_name_is_usage_error(self):
        manifest, _, _ = synthetic_manifest(self.root)
        status, _, err = self.run_main('--manifest', str(manifest), '--dest', str(self.dest),
                                       '--only', 'no-such-resource')
        self.assertEqual(status, 2)
        self.assertIn('未知资源', err)

    def test_invalid_manifest_is_usage_error(self):
        bad = self.root / 'bad.json'
        bad.write_text('{"version": 2, "resources": []}')
        status, _, err = self.run_main('--manifest', str(bad), '--dest', str(self.dest))
        self.assertEqual(status, 2)
        self.assertIn('清单错误', err)

    def test_repository_manifest_verify_only_in_empty_temp_dest_fails_without_network(self):
        with mock.patch.object(self.script.urllib.request, 'urlopen',
                               side_effect=AssertionError('verify-only must not download')) as urlopen:
            status, _, err = self.run_main('--manifest', str(MANIFEST), '--dest', str(self.dest),
                                           '--verify-only', '--offline')
        self.assertEqual(status, 1)
        urlopen.assert_not_called()
        self.assertIn('openresty-bouncer', err)
        self.assertIn('nginx-lua-runtime', err)

    def test_cli_entrypoint_runs_as_script(self):
        manifest, archive, _ = synthetic_manifest(self.root)
        result = subprocess.run(
            [sys.executable, str(SCRIPT), '--manifest', str(manifest), '--dest', str(self.dest),
             '--verify-only', '--offline'],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 1)
        self.assertIn('missing', result.stderr)


if __name__ == '__main__':
    unittest.main()
