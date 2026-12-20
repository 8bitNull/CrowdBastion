#!/usr/bin/env python3
"""Prepare pinned specialist test resources and emit a sourceable env script.

Reads ``tests/specialist-deps.json``. Every downloadable resource must carry a
SHA256 recorded in this repository (see ``sha256_source``); entries without a
trusted digest (``"sha256": null``) are never downloaded automatically and are
reported as requiring manual confirmation. ``kind: "debs"`` resources group
several pinned Debian packages (each with its own HTTPS URL and SHA256) that
are verified individually and unpacked together into one ``extract_dir`` with
``dpkg-deb -x`` (never installed). Only the Python standard library is used.
Downloads are HTTPS-only, written to a temporary file, hashed, and moved into
place only after the digest matches. Members of ``debs`` packages are inspected
before extraction: path traversal (including any raw ``..`` component),
absolute symlinks, symlinks escaping the extraction prefix, hard links and
special file types are rejected; links that stay inside the extraction prefix
are kept because the runtime libraries resolve their sonames through them, and
after extraction every symlink is re-checked with ``realpath`` to resolve
inside the staging directory.

Exit status: 0 when every selected resource is ready, 1 when any selected
resource is missing, unverified or mismatched, 2 on usage/manifest errors.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import posixpath
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_MANIFEST = SCRIPT_DIR / 'specialist-deps.json'
DEFAULT_DEST_NAME = '.deps'
KINDS = ('tar', 'deb', 'debs', 'archive', 'manual', 'python')
SIMPLE_NAME_RE = re.compile(r'[A-Za-z0-9._+~-]+')
SHA256_RE = re.compile(r'^[0-9a-f]{64}$')
CHUNK = 1024 * 1024
# Files that must exist inside a prepared ``debs`` extract_dir for resources
# whose payload is known to the preparer; a stale/partial cache missing any of
# them is re-extracted instead of being treated as ready.
DEBS_REQUIRED_FILES = {
    'nginx-lua-runtime': (
        'usr/lib/nginx/modules/ngx_http_lua_module.so',
        'usr/lib/nginx/modules/ndk_http_module.so',
    ),
}


class ManifestError(ValueError):
    pass


def load_manifest(path):
    try:
        data = json.loads(Path(path).read_text(encoding='utf-8'))
    except OSError as error:
        raise ManifestError(f'无法读取清单 {path}: {error}') from error
    except json.JSONDecodeError as error:
        raise ManifestError(f'清单不是合法 JSON {path}: {error}') from error
    validate_manifest(data)
    return data


def check_archive_name(value, label):
    if not isinstance(value, str) or not SIMPLE_NAME_RE.fullmatch(value) or value in ('.', '..'):
        raise ManifestError(f'{label}: archive 必须是简单文件名')


def validate_manifest(data):
    if not isinstance(data, dict) or set(data) != {'version', 'resources'}:
        raise ManifestError('清单顶层必须仅包含 version 与 resources')
    if type(data['version']) is not int or data['version'] != 1:
        raise ManifestError('不支持的清单 version（需要整数 1）')
    resources = data['resources']
    if not isinstance(resources, list) or not resources:
        raise ManifestError('resources 必须是非空数组')
    names = set()
    for entry in resources:
        if not isinstance(entry, dict):
            raise ManifestError('资源条目必须是对象')
        name = entry.get('name')
        if not isinstance(name, str) or not re.fullmatch(r'[a-z0-9][a-z0-9-]*', name):
            raise ManifestError(f'资源名无效: {name!r}')
        if name in names:
            raise ManifestError(f'资源名重复: {name}')
        names.add(name)
        for field in ('version', 'kind', 'url', 'sha256', 'sha256_source', 'archive',
                      'extract_dir', 'target', 'env', 'tests', 'notes'):
            if field not in entry:
                raise ManifestError(f'{name}: 缺少字段 {field}')
        if not isinstance(entry['version'], str) or not entry['version']:
            raise ManifestError(f'{name}: version 必须是非空字符串')
        kind = entry['kind']
        if kind not in KINDS:
            raise ManifestError(f'{name}: 未知 kind {kind!r}')
        sha = entry['sha256']
        if sha is not None and (not isinstance(sha, str) or not SHA256_RE.fullmatch(sha)):
            raise ManifestError(f'{name}: sha256 必须是 64 位小写 hex 或 null')
        if sha is not None:
            if not isinstance(entry['sha256_source'], str) or not entry['sha256_source']:
                raise ManifestError(f'{name}: 有 sha256 时必须填写 sha256_source')
        url = entry['url']
        if kind == 'debs':
            if url is not None or sha is not None or entry['sha256_source'] is not None:
                raise ManifestError(f'{name}: debs 资源不应设置顶层 url/sha256/sha256_source')
            if entry['archive'] is not None:
                raise ManifestError(f'{name}: debs 资源不应设置 archive')
            packages = entry.get('packages')
            if not isinstance(packages, list) or not packages:
                raise ManifestError(f'{name}: debs 资源需要非空 packages 数组')
            if not isinstance(entry['extract_dir'], str) or not entry['extract_dir']:
                raise ManifestError(f'{name}: debs 资源需要 extract_dir')
            check_relative(entry['extract_dir'], f'{name}: extract_dir')
            if not isinstance(entry['target'], str) or not entry['target']:
                raise ManifestError(f'{name}: target 必须是非空相对路径')
            check_relative(entry['target'], f'{name}: target')
            if not entry['target'].startswith(entry['extract_dir'].rstrip('/') + '/'):
                raise ManifestError(f'{name}: target 必须位于 extract_dir 之内')
            seen_archives = set()
            for index, package in enumerate(packages):
                label = f'{name}: packages[{index}]'
                if not isinstance(package, dict):
                    raise ManifestError(f'{label} 必须是对象')
                for field in ('name', 'version', 'url', 'sha256', 'sha256_source', 'archive', 'notes'):
                    if field not in package:
                        raise ManifestError(f'{label}: 缺少字段 {field}')
                extra = set(package) - {'name', 'version', 'url', 'sha256', 'sha256_source', 'archive', 'notes'}
                if extra:
                    raise ManifestError(f'{label}: 未知字段 {", ".join(sorted(extra))}')
                for field in ('name', 'version', 'notes'):
                    if not isinstance(package[field], str) or not package[field]:
                        raise ManifestError(f'{label}: {field} 必须是非空字符串')
                if not isinstance(package['url'], str) or not package['url'].startswith('https://'):
                    raise ManifestError(f'{label}: url 必须是 https:// 地址')
                check_archive_name(package['archive'], label)
                if package['archive'] in seen_archives:
                    raise ManifestError(f'{label}: archive 文件名重复')
                seen_archives.add(package['archive'])
                if not isinstance(package['sha256'], str) or not SHA256_RE.fullmatch(package['sha256']):
                    raise ManifestError(f'{label}: sha256 必须是 64 位小写 hex')
                if not isinstance(package['sha256_source'], str) or not package['sha256_source']:
                    raise ManifestError(f'{label}: 必须填写 sha256_source')
        elif kind in ('tar', 'deb', 'archive'):
            if not isinstance(url, str) or not url.startswith('https://'):
                raise ManifestError(f'{name}: url 必须是 https:// 地址')
            check_archive_name(entry['archive'], name)
            if not isinstance(entry['target'], str) or not entry['target']:
                raise ManifestError(f'{name}: target 必须是非空相对路径')
            check_relative(entry['target'], f'{name}: target')
            if kind in ('tar', 'deb'):
                if not isinstance(entry['extract_dir'], str) or not entry['extract_dir']:
                    raise ManifestError(f'{name}: {kind} 资源需要 extract_dir')
                check_relative(entry['extract_dir'], f'{name}: extract_dir')
            if kind == 'archive' and entry['target'] != entry['archive']:
                raise ManifestError(f'{name}: archive 资源的 target 必须等于 archive 文件名')
        elif kind == 'manual':
            if not isinstance(entry['target'], str) or not entry['target']:
                raise ManifestError(f'{name}: manual 资源需要 target')
            check_relative(entry['target'], f'{name}: target')
            if url is not None:
                raise ManifestError(f'{name}: manual 资源不应设置 url')
        else:  # python
            if not isinstance(entry['target'], str) or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', entry['target']):
                raise ManifestError(f'{name}: python 资源的 target 必须是模块名')
            if url is not None or sha is not None:
                raise ManifestError(f'{name}: python 资源由 pip 管理，不应设置 url 或 sha256')
        env = entry['env']
        if not isinstance(env, dict) or any(
                not isinstance(k, str) or not re.fullmatch(r'[A-Z][A-Z0-9_]*', k)
                or not isinstance(v, str) or not v for k, v in env.items()):
            raise ManifestError(f'{name}: env 必须是 变量名 -> 相对路径 的映射')
        for value in env.values():
            check_relative(value, f'{name}: env')
        if not isinstance(entry['tests'], list) or not all(isinstance(t, str) and t for t in entry['tests']):
            raise ManifestError(f'{name}: tests 必须是字符串数组')
        if not isinstance(entry['notes'], str):
            raise ManifestError(f'{name}: notes 必须是字符串')


def check_relative(value, label):
    path = Path(value)
    if path.is_absolute() or '..' in path.parts:
        raise ManifestError(f'{label} 必须是 dest 内的相对路径: {value}')


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as stream:
        for chunk in iter(lambda: stream.read(CHUNK), b''):
            digest.update(chunk)
    return digest.hexdigest()


def download(url, destination, expected_sha256):
    """Stream an HTTPS resource to a temp file, verify SHA256, then rename."""
    if not url.startswith('https://'):
        raise ValueError('仅允许 https:// 下载地址')
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=destination.name + '.', suffix='.part', dir=destination.parent)
    os.close(fd)
    digest = hashlib.sha256()
    try:
        request = urllib.request.Request(url, headers={'User-Agent': 'crowdbastion-specialist-deps/1'})
        with urllib.request.urlopen(request, timeout=120) as response:
            final_url = response.geturl()
            if not final_url.startswith('https://'):
                raise ValueError(f'重定向到非 HTTPS 地址: {final_url}')
            with open(temporary, 'wb') as output:
                while True:
                    chunk = response.read(CHUNK)
                    if not chunk:
                        break
                    digest.update(chunk)
                    output.write(chunk)
        actual = digest.hexdigest()
        if actual != expected_sha256:
            raise ValueError(f'SHA256 不匹配: 期望 {expected_sha256}，实际 {actual}')
        os.chmod(temporary, 0o644)
        os.replace(temporary, destination)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def extract_tar(archive, extract_dir):
    """Extract regular files and directories only; reject links and traversal."""
    extract_dir = Path(extract_dir)
    parent = extract_dir.parent
    parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix='.' + extract_dir.name + '.', dir=parent))
    os.chmod(staging, 0o755)
    try:
        with tarfile.open(archive) as tar:
            for member in tar.getmembers():
                name = member.name
                rel = Path(name)
                if rel.is_absolute() or '..' in rel.parts:
                    raise ValueError(f'归档成员路径无效: {name}')
                if member.isdir():
                    (staging / rel).mkdir(parents=True, exist_ok=True)
                elif member.isfile():
                    target = staging / rel
                    target.parent.mkdir(parents=True, exist_ok=True)
                    source = tar.extractfile(member)
                    if source is None:
                        raise ValueError(f'无法读取归档成员: {name}')
                    with source, open(target, 'wb') as output:
                        shutil.copyfileobj(source, output)
                    mode = 0o755 if member.mode & 0o111 else 0o644
                    os.chmod(target, mode)
                else:
                    raise ValueError(f'归档包含不支持的成员类型（链接/设备）: {name}')
        if extract_dir.exists():
            shutil.rmtree(extract_dir)
        os.replace(staging, extract_dir)
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)


def _check_deb_member(member):
    """Reject traversal and special members; allow links that stay in the prefix.

    Any raw ``..`` path component is rejected outright: ``normpath`` alone would
    collapse ``./usr/a/../../evil`` to ``evil`` and let the kernel resolve the
    original path outside the extraction directory when combined with a
    symlinked directory.
    """
    name = member.name
    if not isinstance(name, str) or not name:
        raise ValueError('归档成员名为空')
    if name.startswith('/'):
        raise ValueError(f'归档成员路径无效（绝对路径）: {name}')
    if '..' in name.split('/'):
        raise ValueError(f'归档成员路径无效（包含 .. 分量）: {name}')
    normalized = posixpath.normpath(name)
    if normalized == '..' or normalized.startswith('../'):
        raise ValueError(f'归档成员路径无效（路径穿越）: {name}')
    if member.isdir() or member.isfile():
        return
    if member.issym():
        link = member.linkname
        if not link:
            raise ValueError(f'符号链接缺少目标: {name}')
        if link.startswith('/'):
            raise ValueError(f'归档包含指向绝对路径的符号链接: {name} -> {link}')
        resolved = posixpath.normpath(posixpath.join(posixpath.dirname(normalized), link))
        if resolved == '..' or resolved.startswith('../'):
            raise ValueError(f'归档包含越出解包目录的符号链接: {name} -> {link}')
        return
    if member.islnk():
        raise ValueError(f'归档包含不支持的硬链接成员: {name}')
    raise ValueError(f'归档包含不支持的成员类型（设备/管道等）: {name}')


def inspect_deb(archive):
    """Validate every member of a .deb data tarball without extracting it."""
    tool = shutil.which('dpkg-deb')
    if not tool:
        raise RuntimeError('需要 dpkg-deb 解包 Debian 包（不安装系统服务）')
    with tempfile.TemporaryFile() as errors:
        process = subprocess.Popen([tool, '--fsys-tarfile', str(archive)],
                                   stdout=subprocess.PIPE, stderr=errors)
        try:
            try:
                with tarfile.open(fileobj=process.stdout, mode='r|') as tar:
                    for member in tar:
                        _check_deb_member(member)
            except (tarfile.TarError, EOFError) as error:
                raise ValueError(f'无法读取 Debian 包内容: {error}') from error
            finally:
                if process.stdout is not None:
                    process.stdout.close()
            return_code = process.wait(timeout=120)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
        if return_code != 0:
            errors.seek(0)
            message = errors.read().decode('utf-8', 'replace').strip()
            raise RuntimeError(f'dpkg-deb --fsys-tarfile 失败: {message}')


def extract_deb(archive, extract_dir):
    tool = shutil.which('dpkg-deb')
    if not tool:
        raise RuntimeError('需要 dpkg-deb 解包 Debian 包（不安装系统服务）')
    extract_dir = Path(extract_dir)
    extract_dir.mkdir(parents=True, exist_ok=True)
    result = subprocess.run([tool, '-x', str(archive), str(extract_dir)],
                            capture_output=True, text=True, timeout=120)
    if result.returncode != 0:
        raise RuntimeError(f'dpkg-deb -x 失败: {result.stderr.strip()}')


def _verify_staging_links(staging):
    """Ensure every symlink inside ``staging`` resolves inside ``staging``."""
    root = os.path.realpath(staging)
    for dirpath, dirnames, filenames in os.walk(staging, followlinks=False):
        for entry in dirnames + filenames:
            path = os.path.join(dirpath, entry)
            if not os.path.islink(path):
                continue
            resolved = os.path.realpath(path)
            try:
                inside = os.path.commonpath([root, resolved]) == root
            except ValueError:
                inside = False
            if not inside:
                raise ValueError(
                    f'解包后符号链接越出解包目录: {os.path.relpath(path, staging)} -> {os.readlink(path)}')


def extract_debs(archives, extract_dir):
    """Validate all packages first, then unpack them into one fresh directory."""
    for archive in archives:
        inspect_deb(archive)
    extract_dir = Path(extract_dir)
    parent = extract_dir.parent
    parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix='.' + extract_dir.name + '.', dir=parent))
    os.chmod(staging, 0o755)
    try:
        tool = shutil.which('dpkg-deb')
        if not tool:
            raise RuntimeError('需要 dpkg-deb 解包 Debian 包（不安装系统服务）')
        for archive in archives:
            result = subprocess.run([tool, '-x', str(archive), str(staging)],
                                    capture_output=True, text=True, timeout=120)
            if result.returncode != 0:
                raise RuntimeError(f'dpkg-deb -x 失败 ({Path(archive).name}): {result.stderr.strip()}')
        _verify_staging_links(staging)
        if extract_dir.exists():
            shutil.rmtree(extract_dir)
        os.replace(staging, extract_dir)
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)


def manual_ready(entry, dest):
    if entry['kind'] == 'python':
        return importlib.util.find_spec(entry['target']) is not None
    return (Path(dest) / entry['target']).exists()


def _verify_archive(name, archive, sha, log):
    if not archive.is_file():
        log(f'[missing] {name}: 缺少 {archive}')
        return False
    actual = sha256_file(archive)
    if actual != sha:
        log(f'[mismatch] {name}: {archive} SHA256 不匹配（期望 {sha}，实际 {actual}）')
        return False
    log(f'[verified] {name}: {archive}')
    return True


def _fetch_archive(name, url, archive, sha, *, offline, log):
    if archive.exists():
        actual = sha256_file(archive)
        if actual != sha:
            log(f'[mismatch] {name}: 已存在的 {archive} SHA256 不匹配（期望 {sha}，实际 {actual}），拒绝覆盖')
            return False
        log(f'[cached] {name}: {archive}')
        return True
    if offline:
        log(f'[offline] {name}: 缺少 {archive}，离线模式不下载')
        return False
    try:
        log(f'[download] {name}: {url}')
        download(url, archive, sha)
    except Exception as error:  # noqa: BLE001 - report per-resource failure
        log(f'[failed] {name}: 下载或校验失败: {error}')
        if archive.exists() and sha256_file(archive) != sha:
            archive.unlink()
        return False
    log(f'[verified] {name}: {archive}')
    return True


def prepare_resource(entry, dest, *, verify_only, offline, log):
    """Return (status, env_paths); status is 'ok', 'manual' or 'failed'.

    'manual' means the resource was found locally but carries no trusted SHA256
    (or is installed by pip); it is reported, never downloaded or verified.
    """
    name = entry['name']
    dest = Path(dest)
    sha = entry['sha256']
    kind = entry['kind']
    if kind in ('manual', 'python'):
        if manual_ready(entry, dest):
            note = '存在但清单无 SHA256，未做完整性校验' if kind == 'manual' else '模块可导入（由 pip 安装，非本脚本管理）'
            log(f'[manual] {name}: {note}')
            return 'manual', entry['env']
        hint = ('请按 tests/README.md 人工准备并确认来源后放到目标路径'
                if kind == 'manual' else '请执行 pip install -r tests/requirements-integration.txt')
        log(f'[missing] {name}: 清单 sha256 为 null，拒绝自动下载；{hint}')
        return 'failed', {}
    if kind == 'debs':
        return _prepare_debs(entry, dest, verify_only=verify_only, offline=offline, log=log)
    if sha is None:
        log(f'[refused] {name}: 清单缺少可信 SHA256，拒绝自动下载；请人工确认后填入 sha256 与 sha256_source')
        return 'failed', {}
    if not isinstance(sha, str) or not SHA256_RE.fullmatch(sha):
        log(f'[refused] {name}: sha256 格式无效')
        return 'failed', {}
    archive = dest / entry['archive']
    if verify_only:
        if not _verify_archive(name, archive, sha, log):
            return 'failed', {}
        target = entry.get('target')
        if target and not (dest / target).exists():
            log(f'[missing] {name}: 已校验归档但缺少目标 {dest / target}')
            return 'failed', {}
        return 'ok', entry['env']
    if not _fetch_archive(name, entry['url'], archive, sha, offline=offline, log=log):
        return 'failed', {}
    try:
        if kind == 'tar' and not (dest / entry['target']).exists():
            extract_tar(archive, dest / entry['extract_dir'])
        elif kind == 'deb' and not (dest / entry['target']).exists():
            extract_deb(archive, dest / entry['extract_dir'])
    except Exception as error:  # noqa: BLE001
        log(f'[failed] {name}: 解包失败: {error}')
        return 'failed', {}
    target = entry['target']
    if target and not (dest / target).exists():
        log(f'[failed] {name}: 解包后缺少目标 {dest / target}')
        return 'failed', {}
    return 'ok', entry['env']


def _target_executable(path):
    return path.is_file() and os.access(path, os.X_OK)


def _missing_debs_key_files(entry, dest):
    extract_dir = dest / entry['extract_dir']
    return [rel for rel in DEBS_REQUIRED_FILES.get(entry['name'], ())
            if not (extract_dir / rel).is_file()]


def _prepare_debs(entry, dest, *, verify_only, offline, log):
    name = entry['name']
    packages = entry['packages']
    archives = []
    for package in packages:
        label = f'{name}/{package["name"]}'
        sha = package['sha256']
        if not isinstance(sha, str) or not SHA256_RE.fullmatch(sha):
            log(f'[refused] {label}: sha256 格式无效')
            return 'failed', {}
        archive = dest / package['archive']
        archives.append(archive)
        if verify_only:
            if not _verify_archive(label, archive, sha, log):
                return 'failed', {}
        elif not _fetch_archive(label, package['url'], archive, sha, offline=offline, log=log):
            return 'failed', {}
    target = dest / entry['target']
    if verify_only:
        if not _target_executable(target):
            log(f'[missing] {name}: 已按顺序校验 {len(packages)} 个包但缺少目标 {target}（需为常规可执行文件）')
            return 'failed', {}
        missing_keys = _missing_debs_key_files(entry, dest)
        if missing_keys:
            log(f'[missing] {name}: 缺少关键文件 {", ".join(missing_keys)}（位于 {dest / entry["extract_dir"]}）')
            return 'failed', {}
        log(f'[verified] {name}: {len(packages)} 个包与目标 {target}')
        return 'ok', entry['env']
    missing_keys = _missing_debs_key_files(entry, dest)
    if not _target_executable(target) or missing_keys:
        try:
            extract_debs(archives, dest / entry['extract_dir'])
        except Exception as error:  # noqa: BLE001
            log(f'[failed] {name}: 解包失败: {error}')
            return 'failed', {}
    if not _target_executable(target):
        log(f'[failed] {name}: 解包后缺少目标 {target}（需为常规可执行文件）')
        return 'failed', {}
    missing_keys = _missing_debs_key_files(entry, dest)
    if missing_keys:
        log(f'[failed] {name}: 解包后缺少关键文件 {", ".join(missing_keys)}')
        return 'failed', {}
    return 'ok', entry['env']


def render_env(env_map, dest):
    dest = Path(dest).resolve()
    lines = ['# Generated by tests/prepare_specialist_deps.py; source this file from the repository root.',
             f'# CROWDBASTION_TEST_DEPS_DIR={shlex.quote(str(dest))}']
    for key in sorted(env_map):
        lines.append(f'export {key}={shlex.quote(str(dest / env_map[key]))}')
    return '\n'.join(lines) + '\n'


def write_env_file(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=path.name + '.', suffix='.tmp', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            stream.write(text)
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description='准备固定版本专项测试资源并输出可 source 的环境变量脚本。')
    parser.add_argument('--dest', type=Path,
                        default=Path(os.environ.get('CROWDBASTION_TEST_DEPS_DIR')
                                     or SCRIPT_DIR / DEFAULT_DEST_NAME),
                        help='资源目录（默认 $CROWDBASTION_TEST_DEPS_DIR 或 tests/.deps）')
    parser.add_argument('--manifest', type=Path, default=DEFAULT_MANIFEST,
                        help='资源清单 JSON（默认 tests/specialist-deps.json）')
    parser.add_argument('--only', action='append', default=[], metavar='NAME',
                        help='仅处理指定资源，可重复或逗号分隔')
    parser.add_argument('--verify-only', action='store_true', help='只校验已有文件，不下载或解包')
    parser.add_argument('--offline', action='store_true', help='禁止任何网络下载，只用本地已有文件')
    parser.add_argument('--print-env', action='store_true', help='把已就绪资源的环境变量 export 行打印到标准输出')
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)

    def log(message):
        print(message, file=sys.stderr, flush=True)

    try:
        manifest = load_manifest(args.manifest)
    except ManifestError as error:
        log(f'清单错误: {error}')
        return 2
    resources = manifest['resources']
    names = [entry['name'] for entry in resources]
    selected_names = []
    for value in args.only:
        for item in value.split(','):
            item = item.strip()
            if item:
                selected_names.append(item)
    if selected_names:
        unknown = sorted(set(selected_names) - set(names))
        if unknown:
            log(f'未知资源: {", ".join(unknown)}；可用: {", ".join(names)}')
            return 2
        chosen = [entry for entry in resources if entry['name'] in set(selected_names)]
    else:
        chosen = resources
    dest = Path(args.dest)
    if not args.verify_only:
        try:
            dest.mkdir(parents=True, exist_ok=True)
        except OSError as error:
            log(f'无法创建资源目录 {dest}: {error}')
            return 2
    env_map = {}
    failed = []
    manual = []
    for entry in chosen:
        status, env = prepare_resource(entry, dest, verify_only=args.verify_only,
                                       offline=args.offline, log=log)
        if status == 'ok':
            env_map.update(env)
        elif status == 'manual':
            env_map.update(env)
            manual.append(entry['name'])
        else:
            failed.append(entry['name'])
    text = render_env(env_map, dest)
    if not args.verify_only:
        try:
            write_env_file(dest / 'env.sh', text)
        except OSError as error:
            log(f'无法写入 {dest / "env.sh"}: {error}')
            return 2
        log(f'环境变量脚本: {dest / "env.sh"}（{len(env_map)} 个变量）')
    if args.print_env:
        sys.stdout.write(text)
        sys.stdout.flush()
    if failed:
        log(f'未就绪资源: {", ".join(failed)}')
        return 1
    if manual:
        log(f'已就绪但清单无 SHA256 或由 pip 管理（未做摘要校验）: {", ".join(manual)}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
