"""Offline, non-root checks for the pinned specialist dependency preparer."""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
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


def _ar_member(out, name, data):
    header = (f'{name:<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(data):<10}`\n').encode('ascii')
    out.write(header)
    out.write(data)
    if len(data) % 2:
        out.write(b'\n')


def make_deb(path, members):
    """Build a small standard Debian 2.0 package (ar + control.tar.gz + data.tar.gz)."""
    control_tar = io.BytesIO()
    with tarfile.open(fileobj=control_tar, mode='w:gz') as tar:
        info = tarfile.TarInfo('./control')
        data = b'Package: sample\nVersion: 1.0\nArchitecture: all\nMaintainer: x <x@example.invalid>\nDescription: x\n'
        info.size = len(data)
        info.mode = 0o644
        tar.addfile(info, io.BytesIO(data))
    data_tar = io.BytesIO()
    with tarfile.open(fileobj=data_tar, mode='w:gz') as tar:
        for name, payload, kind, link in members:
            info = tarfile.TarInfo(name)
            if kind == 'dir':
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                tar.addfile(info)
            elif kind == 'symlink':
                info.type = tarfile.SYMTYPE
                info.linkname = link
                tar.addfile(info)
            elif kind == 'hardlink':
                info.type = tarfile.LNKTYPE
                info.linkname = link
                tar.addfile(info)
            elif kind == 'fifo':
                info.type = tarfile.FIFOTYPE
                tar.addfile(info)
            elif kind == 'chardev':
                info.type = tarfile.CHRTYPE
                info.devmajor = 1
                info.devminor = 3
                tar.addfile(info)
            elif kind == 'blockdev':
                info.type = tarfile.BLKTYPE
                info.devmajor = 8
                info.devminor = 0
                tar.addfile(info)
            else:
                info.mode = 0o755
                info.size = len(payload)
                tar.addfile(info, io.BytesIO(payload))
    path = Path(path)
    with open(path, 'wb') as out:
        out.write(b'!<arch>\n')
        _ar_member(out, 'debian-binary', b'2.0\n')
        _ar_member(out, 'control.tar.gz', control_tar.getvalue())
        _ar_member(out, 'data.tar.gz', data_tar.getvalue())
    return path


def deb_members(extra=()):
    return [
        ('./usr/', b'', 'dir', None),
        ('./usr/sbin/', b'', 'dir', None),
        ('./usr/sbin/nginx', b'#!/bin/sh\nexit 0\n', 'file', None),
        ('./usr/lib/', b'', 'dir', None),
        ('./usr/lib/modules/', b'', 'dir', None),
        ('./usr/lib/modules/lua.so', b'lua module', 'file', None),
        ('./usr/lib/libx.so.1.0', b'lib', 'file', None),
        ('./usr/lib/libx.so.1', b'', 'symlink', 'libx.so.1.0'),
        *extra,
    ]


def synthetic_debs_manifest(tmp, *, packages=None, target='nginx-root/usr/sbin/nginx',
                           extract='nginx-root', url='https://example.invalid/a.deb'):
    """Build a two-package debs manifest with real .deb files next to it."""
    tmp = Path(tmp)
    if packages is None:
        first = make_deb(tmp / 'one.deb', deb_members())
        second = make_deb(tmp / 'two.deb', [
            ('./usr/', b'', 'dir', None),
            ('./usr/lib/', b'', 'dir', None),
            ('./usr/lib/liby.so.1.0', b'liby', 'file', None),
            ('./usr/lib/liby.so.1', b'', 'symlink', 'liby.so.1.0'),
        ])
        packages = [
            {'name': 'one', 'version': '1.0', 'url': url, 'sha256': sha256_bytes(first.read_bytes()),
             'sha256_source': 'tests/test_specialist_deps.py:1', 'archive': 'one.deb', 'notes': 'first'},
            {'name': 'two', 'version': '1.0', 'url': url, 'sha256': sha256_bytes(second.read_bytes()),
             'sha256_source': 'tests/test_specialist_deps.py:1', 'archive': 'two.deb', 'notes': 'second'},
        ]
    manifest = {
        'version': 1,
        'resources': [{
            'name': 'runtime',
            'version': 'one 1.0 + two 1.0',
            'kind': 'debs',
            'url': None,
            'sha256': None,
            'sha256_source': None,
            'archive': None,
            'extract_dir': extract,
            'target': target,
            'packages': packages,
            'env': {'RUNTIME_BIN': target, 'RUNTIME_PREFIX': extract},
            'tests': ['test_sample'],
            'module': None,
            'notes': 'synthetic multi-deb fixture',
        }],
    }
    path = tmp / 'manifest.json'
    path.write_text(json.dumps(manifest))
    return path, packages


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
                self.assertIn(entry['kind'], ('tar', 'deb', 'debs', 'archive', 'manual', 'python'))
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
                if entry['kind'] == 'debs':
                    self.assertIsNone(entry['url'])
                    self.assertIsNone(entry['sha256'])
                    self.assertIsNone(entry['sha256_source'])
                    self.assertIsNone(entry['archive'])
                    self.assertIsNotNone(entry['extract_dir'])
                    self.assertTrue(entry['target'].startswith(entry['extract_dir'] + '/'))
                    self.assertIsInstance(entry['packages'], list)
                    self.assertTrue(entry['packages'])
                    archives = []
                    for package in entry['packages']:
                        self.assertEqual(set(package), {'name', 'version', 'url', 'sha256',
                                                        'sha256_source', 'archive', 'notes'})
                        self.assertTrue(package['url'].startswith('https://'))
                        self.assertRegex(package['sha256'], SHA256_RE)
                        self.assertRegex(package['archive'], r'^[A-Za-z0-9._+~-]+$')
                        self.assertIsInstance(package['sha256_source'], str)
                        self.assertTrue(package['sha256_source'])
                        archives.append(package['archive'])
                    self.assertEqual(len(archives), len(set(archives)))
                if entry['kind'] in ('manual', 'python'):
                    self.assertIsNone(entry['url'])
                    self.assertIsNone(entry['sha256'])
                    self.assertIsNone(entry['sha256_source'])

    def assert_sourced(self, label, sha, source):
        self.assertRegex(sha, SHA256_RE)
        match = re.fullmatch(r'([^:]+):(\d+)', source)
        self.assertIsNotNone(match, f'{label}: sha256_source 需为 path:line')
        path = ROOT / match.group(1)
        self.assertTrue(path.is_file(), f'sha256_source 不存在: {source}')
        lines = path.read_text(encoding='utf-8').splitlines()
        line = lines[int(match.group(2)) - 1]
        self.assertIn(sha, line, f'{label}: {source} 未包含所记录的 SHA256')

    def test_known_sha256_entries_are_64_hex_and_sourced_in_repository(self):
        for entry in self.manifest['resources']:
            with self.subTest(name=entry['name']):
                if entry['kind'] == 'debs':
                    for package in entry['packages']:
                        with self.subTest(package=package['name']):
                            self.assert_sourced(f'{entry["name"]}/{package["name"]}',
                                                package['sha256'], package['sha256_source'])
                    continue
                sha = entry['sha256']
                if sha is None:
                    self.assertIsNone(entry['sha256_source'])
                    continue
                self.assert_sourced(entry['name'], sha, entry['sha256_source'])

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
        nginx = self.by_name['nginx-lua-runtime']
        self.assertEqual(nginx['kind'], 'debs')
        self.assertIsNone(nginx['sha256'])
        self.assertEqual(len(nginx['packages']), 9)
        self.assertEqual(nginx['extract_dir'], 'nginx-root')
        self.assertEqual(nginx['target'], 'nginx-root/usr/sbin/nginx')
        names = [package['name'] for package in nginx['packages']]
        self.assertIn('libluajit2-5.1-2', names)
        self.assertNotIn('libluajit-5.1-2', names)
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

    def test_debs_verify_only_checks_every_package_and_target(self):
        manifest, packages = synthetic_debs_manifest(self.root)
        self.dest.mkdir()
        for package in packages:
            (self.dest / package['archive']).write_bytes((self.root / package['archive']).read_bytes())
        status, _, err = self.run_main('--manifest', str(manifest), '--dest', str(self.dest),
                                       '--verify-only', '--offline')
        self.assertEqual(status, 1)
        self.assertIn('缺少目标', err)
        self.assertIn('runtime/one', err)
        self.assertIn('runtime/two', err)
        target = self.dest / 'nginx-root' / 'usr' / 'sbin' / 'nginx'
        target.parent.mkdir(parents=True)
        target.write_bytes(b'#!/bin/sh\n')
        target.chmod(0o644)
        status, _, err = self.run_main('--manifest', str(manifest), '--dest', str(self.dest),
                                       '--verify-only', '--offline')
        self.assertEqual(status, 1)
        self.assertIn('缺少目标', err)
        self.assertIn('常规可执行文件', err)
        target.chmod(0o755)
        status, _, err = self.run_main('--manifest', str(manifest), '--dest', str(self.dest),
                                       '--verify-only', '--offline')
        self.assertEqual(status, 0, err)
        self.assertIn('runtime/one', err)
        self.assertIn('runtime/two', err)
        self.assertIn('2 个包与目标', err)

        (self.dest / packages[1]['archive']).write_bytes(b'corrupted')
        status, _, err = self.run_main('--manifest', str(manifest), '--dest', str(self.dest),
                                       '--verify-only', '--offline')
        self.assertEqual(status, 1)
        self.assertIn('mismatch', err)
        self.assertIn('runtime/two', err)
        self.assertNotIn('runtime/one', err.split('runtime/two')[1])

    def test_debs_offline_refuses_to_download_missing_package(self):
        manifest, packages = synthetic_debs_manifest(self.root)
        with mock.patch.object(self.script.urllib.request, 'urlopen',
                               side_effect=AssertionError('offline must not download')) as urlopen:
            status, _, err = self.run_main('--manifest', str(manifest), '--dest', str(self.dest),
                                           '--offline')
        self.assertEqual(status, 1)
        urlopen.assert_not_called()
        self.assertIn('runtime/one', err)
        self.assertIn('offline', err)

    @unittest.skipUnless(shutil.which('dpkg-deb'), 'dpkg-deb required')
    def test_debs_extracts_all_packages_into_one_prefix_and_writes_env(self):
        manifest, _ = synthetic_debs_manifest(self.root)
        self.dest.mkdir()
        for name in ('one.deb', 'two.deb'):
            (self.dest / name).write_bytes((self.root / name).read_bytes())
        status, out, err = self.run_main('--manifest', str(manifest), '--dest', str(self.dest),
                                         '--offline', '--print-env')
        self.assertEqual(status, 0, err)
        prefix = self.dest / 'nginx-root'
        self.assertTrue((prefix / 'usr' / 'sbin' / 'nginx').is_file())
        self.assertTrue((prefix / 'usr' / 'lib' / 'modules' / 'lua.so').is_file())
        self.assertTrue((prefix / 'usr' / 'lib' / 'liby.so.1').is_symlink())
        self.assertEqual(os.readlink(prefix / 'usr' / 'lib' / 'liby.so.1'), 'liby.so.1.0')
        self.assertEqual(os.readlink(prefix / 'usr' / 'lib' / 'libx.so.1'), 'libx.so.1.0')
        expected = f'export RUNTIME_BIN={self.dest.resolve() / "nginx-root/usr/sbin/nginx"}'
        self.assertIn(expected, out)
        self.assertIn('export RUNTIME_PREFIX=', out)
        self.assertIn('RUNTIME_BIN=', (self.dest / 'env.sh').read_text())
        self.assertEqual([p for p in self.dest.iterdir() if p.name.startswith('.nginx-root.')], [])

    @unittest.skipUnless(shutil.which('dpkg-deb'), 'dpkg-deb required')
    def test_debs_rejects_traversal_absolute_and_escaping_links(self):
        cases = {
            'traversal': [('../escape', b'x', 'file', None)],
            'absolute link': [('./usr/evil', b'', 'symlink', '/etc/passwd')],
            'escaping link': [('./usr/evil', b'', 'symlink', '../../etc/passwd')],
            'hardlink': [('./usr/evil', b'', 'hardlink', 'usr/sbin/nginx')],
        }
        for label, extra in cases.items():
            with self.subTest(label=label):
                root = self.root / label.replace(' ', '-')
                root.mkdir()
                archive = make_deb(root / 'bad.deb', deb_members(extra))
                with self.assertRaises(ValueError):
                    self.script.inspect_deb(archive)
                out = root / 'out'
                with self.assertRaises(ValueError):
                    self.script.extract_debs([archive], out)
                self.assertFalse((root / 'escape').exists())
                self.assertFalse((root / 'etc').exists())

    @unittest.skipUnless(shutil.which('dpkg-deb'), 'dpkg-deb required')
    def test_debs_rejects_raw_dotdot_components_even_with_symlinked_dir(self):
        cases = {
            'raw-dotdot': [('./usr/a/../../evil', b'x', 'file', None)],
            'dotdot-middle': [('./usr/lib/../../../evil', b'x', 'file', None)],
            'dotdot-dir': [('./usr/../evil/', b'', 'dir', None)],
            'symlink-dir-plus-dotdot': [
                ('./usr/a', b'', 'symlink', '.'),
                ('./usr/a/../../evil', b'x', 'file', None),
            ],
        }
        for label, extra in cases.items():
            with self.subTest(label=label):
                root = self.root / label
                root.mkdir()
                archive = make_deb(root / 'bad.deb', deb_members(extra))
                with self.assertRaisesRegex(ValueError, r'\.\.|路径'):
                    self.script.inspect_deb(archive)
                out = root / 'out'
                with self.assertRaises(ValueError):
                    self.script.extract_debs([archive], out)
                self.assertFalse((root / 'evil').exists())
                self.assertFalse(out.exists())

    @unittest.skipUnless(shutil.which('dpkg-deb'), 'dpkg-deb required')
    def test_debs_rejects_special_member_types(self):
        for kind in ('fifo', 'chardev', 'blockdev'):
            with self.subTest(kind=kind):
                root = self.root / kind
                root.mkdir()
                archive = make_deb(root / 'bad.deb', deb_members([('./usr/devnode', b'', kind, None)]))
                with self.assertRaisesRegex(ValueError, '不支持的成员类型'):
                    self.script.inspect_deb(archive)

    @unittest.skipUnless(shutil.which('dpkg-deb'), 'dpkg-deb required')
    def test_debs_accepts_prefix_internal_relative_symlinks(self):
        members = deb_members([
            ('./usr/lib/libluajit-5.1.so.2', b'', 'symlink', 'libluajit-5.1.so.2.1.0'),
            ('./usr/lib/x86_64-linux-gnu/', b'', 'dir', None),
            ('./usr/lib/x86_64-linux-gnu/lua/', b'', 'dir', None),
            ('./usr/lib/x86_64-linux-gnu/lua/5.1/', b'', 'dir', None),
            ('./usr/lib/x86_64-linux-gnu/lua/5.1/cjson.so', b'', 'symlink', '../../libcjson.so.1'),
        ])
        archive = make_deb(self.root / 'good.deb', members)
        self.script.inspect_deb(archive)
        out = self.root / 'out'
        self.script.extract_debs([archive], out)
        self.assertEqual(os.readlink(out / 'usr/lib/libluajit-5.1.so.2'), 'libluajit-5.1.so.2.1.0')
        self.assertEqual(os.readlink(out / 'usr/lib/x86_64-linux-gnu/lua/5.1/cjson.so'), '../../libcjson.so.1')
        self.assertEqual([p for p in self.root.iterdir() if p.name.startswith('.out.')], [])

    def test_verify_staging_links_rejects_realpath_escape(self):
        staging = self.root / 'staging'
        (staging / 'usr').mkdir(parents=True)
        os.symlink('.', staging / 'usr' / 'a')
        os.symlink('a/../../outside', staging / 'usr' / 'b')
        with self.assertRaisesRegex(ValueError, '越出解包目录'):
            self.script._verify_staging_links(staging)
        (staging / 'usr' / 'b').unlink()
        os.symlink('a', staging / 'usr' / 'ok')
        self.script._verify_staging_links(staging)

    @unittest.skipUnless(shutil.which('dpkg-deb'), 'dpkg-deb required')
    def test_extract_debs_cleans_staging_when_unpack_fails_midway(self):
        manifest, _ = synthetic_debs_manifest(self.root)
        out_parent = self.root / 'unpack'
        out_parent.mkdir()
        real_run = subprocess.run
        calls = []

        def failing_run(cmd, *args, **kwargs):
            calls.append(cmd)
            if len(calls) == 2:
                return subprocess.CompletedProcess(cmd, 1, '', 'simulated dpkg failure')
            return real_run(cmd, *args, **kwargs)

        with mock.patch.object(self.script.subprocess, 'run', side_effect=failing_run):
            with self.assertRaisesRegex(RuntimeError, 'dpkg-deb -x 失败'):
                self.script.extract_debs([self.root / 'one.deb', self.root / 'two.deb'],
                                         out_parent / 'nginx-root')
        self.assertEqual(len(calls), 2)
        self.assertFalse((out_parent / 'nginx-root').exists())
        self.assertEqual([p for p in out_parent.iterdir() if p.name.startswith('.nginx-root.')], [])

    def test_manifest_rejects_dot_archive_names(self):
        for kind in ('tar', 'archive'):
            for bad_name in ('.', '..'):
                with self.subTest(kind=kind, archive=bad_name):
                    path, _, _ = synthetic_manifest(self.root, kind=kind)
                    data = json.loads(path.read_text())
                    data['resources'][0]['archive'] = bad_name
                    if kind == 'archive':
                        data['resources'][0]['target'] = bad_name
                    path.write_text(json.dumps(data))
                    status, _, err = self.run_main('--manifest', str(path), '--dest', str(self.dest))
                    self.assertEqual(status, 2)
                    self.assertIn('清单错误', err)
        base_manifest, _ = synthetic_debs_manifest(self.root)
        base = json.loads(base_manifest.read_text())
        for bad_name in ('.', '..'):
            with self.subTest(kind='debs', archive=bad_name):
                data = json.loads(json.dumps(base))
                data['resources'][0]['packages'][0]['archive'] = bad_name
                path = self.root / f'bad-debs-archive-{bad_name.replace(".", "dot")}.json'
                path.write_text(json.dumps(data))
                status, _, err = self.run_main('--manifest', str(path), '--dest', str(self.dest))
                self.assertEqual(status, 2)
                self.assertIn('清单错误', err)

    @unittest.skipUnless(shutil.which('dpkg-deb'), 'dpkg-deb required')
    def test_debs_verify_only_rejects_non_executable_and_directory_target(self):
        manifest, packages = synthetic_debs_manifest(self.root)
        self.dest.mkdir()
        for package in packages:
            (self.dest / package['archive']).write_bytes((self.root / package['archive']).read_bytes())
        target = self.dest / 'nginx-root' / 'usr' / 'sbin' / 'nginx'
        target.parent.mkdir(parents=True)
        target.mkdir()
        status, _, err = self.run_main('--manifest', str(manifest), '--dest', str(self.dest),
                                       '--verify-only', '--offline')
        self.assertEqual(status, 1)
        self.assertIn('缺少目标', err)
        target.rmdir()
        target.write_bytes(b'#!/bin/sh\n')
        target.chmod(0o644)
        status, _, err = self.run_main('--manifest', str(manifest), '--dest', str(self.dest),
                                       '--verify-only', '--offline')
        self.assertEqual(status, 1)
        self.assertIn('缺少目标', err)
        target.chmod(0o755)
        status, _, err = self.run_main('--manifest', str(manifest), '--dest', str(self.dest),
                                       '--verify-only', '--offline')
        self.assertEqual(status, 0, err)

    @unittest.skipUnless(shutil.which('dpkg-deb'), 'dpkg-deb required')
    def test_debs_missing_key_files_triggers_reextract_and_fails_verify_only(self):
        root = self.root / 'keyfiles'
        root.mkdir()
        modules = [
            ('./usr/', b'', 'dir', None),
            ('./usr/sbin/', b'', 'dir', None),
            ('./usr/sbin/nginx', b'#!/bin/sh\nexit 0\n', 'file', None),
            ('./usr/lib/', b'', 'dir', None),
            ('./usr/lib/nginx/', b'', 'dir', None),
            ('./usr/lib/nginx/modules/', b'', 'dir', None),
            ('./usr/lib/nginx/modules/ngx_http_lua_module.so', b'lua', 'file', None),
            ('./usr/lib/nginx/modules/ndk_http_module.so', b'ndk', 'file', None),
        ]
        archive = make_deb(root / 'nginx.deb', modules)
        package = {'name': 'nginx', 'version': '1.0', 'url': 'https://example.invalid/nginx.deb',
                   'sha256': sha256_bytes(archive.read_bytes()),
                   'sha256_source': 'tests/test_specialist_deps.py:1', 'archive': 'nginx.deb',
                   'notes': 'key-file fixture'}
        manifest = {
            'version': 1,
            'resources': [{
                'name': 'nginx-lua-runtime',
                'version': 'nginx 1.0',
                'kind': 'debs',
                'url': None, 'sha256': None, 'sha256_source': None, 'archive': None,
                'extract_dir': 'nginx-root',
                'target': 'nginx-root/usr/sbin/nginx',
                'packages': [package],
                'env': {'CROWDBASTION_TEST_NGINX': 'nginx-root/usr/sbin/nginx'},
                'tests': ['test_sample'], 'module': None, 'notes': 'key-file fixture',
            }],
        }
        manifest_path = root / 'manifest.json'
        manifest_path.write_text(json.dumps(manifest))
        dest = root / 'deps'
        dest.mkdir()
        (dest / 'nginx.deb').write_bytes(archive.read_bytes())
        target = dest / 'nginx-root' / 'usr' / 'sbin' / 'nginx'
        target.parent.mkdir(parents=True)
        target.write_bytes(b'#!/bin/sh\n')
        target.chmod(0o755)
        status, _, err = self.run_main('--manifest', str(manifest_path), '--dest', str(dest),
                                       '--verify-only', '--offline')
        self.assertEqual(status, 1)
        self.assertIn('缺少关键文件', err)
        self.assertIn('ngx_http_lua_module.so', err)
        self.assertIn('ndk_http_module.so', err)
        status, _, err = self.run_main('--manifest', str(manifest_path), '--dest', str(dest),
                                       '--offline')
        self.assertEqual(status, 0, err)
        self.assertTrue((dest / 'nginx-root' / 'usr' / 'lib' / 'nginx' / 'modules' /
                         'ngx_http_lua_module.so').is_file())
        self.assertTrue((dest / 'nginx-root' / 'usr' / 'lib' / 'nginx' / 'modules' /
                         'ndk_http_module.so').is_file())
        status, _, err = self.run_main('--manifest', str(manifest_path), '--dest', str(dest),
                                       '--verify-only', '--offline')
        self.assertEqual(status, 0, err)

    def test_debs_manifest_validation_rejects_invalid_shapes(self):
        bad_cases = []
        base_manifest, packages = synthetic_debs_manifest(self.root)
        base = json.loads(base_manifest.read_text())

        def mutate(label, change):
            data = json.loads(json.dumps(base))
            change(data['resources'][0])
            path = self.root / f'bad-{label}.json'
            path.write_text(json.dumps(data))
            bad_cases.append((label, path))

        mutate('empty-packages', lambda r: r.update(packages=[]))
        mutate('target-outside-extract', lambda r: r.update(target='other/nginx'))
        mutate('non-https-url', lambda r: r['packages'][0].update(url='http://example.invalid/a.deb'))
        mutate('null-sha', lambda r: r['packages'][0].update(sha256=None))
        mutate('missing-source', lambda r: r['packages'][0].update(sha256_source=''))
        mutate('duplicate-archive', lambda r: r['packages'][1].update(archive=r['packages'][0]['archive']))
        mutate('top-level-url', lambda r: r.update(url='https://example.invalid/x'))
        for label, path in bad_cases:
            with self.subTest(label=label):
                status, _, err = self.run_main('--manifest', str(path), '--dest', str(self.dest))
                self.assertEqual(status, 2)
                self.assertIn('清单错误', err)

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
