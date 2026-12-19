#!/usr/bin/env python3
"""Bounded configuration reads and fingerprints for the read-only flow probe."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

LIMIT = 1024 * 1024


def read_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > LIMIT:
            raise ValueError('unreadable configuration')
        return stream.read(LIMIT + 1)


def run_command(args, timeout):
    # Files bound in-memory output even for a large nginx -T or broken daemon.
    with tempfile.TemporaryFile() as output:
        result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=output,
                                stderr=subprocess.DEVNULL, timeout=timeout, check=False)
        output.seek(0)
        data = output.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise ValueError('probe output too large')
        return subprocess.CompletedProcess(args, result.returncode, data.decode('utf-8', errors='replace'), '')


def _exists(path):
    return path.exists() or path.is_symlink()


def _configuration_roots(cs_dir, host_root):
    return [cs_dir, host_root/'etc/nginx', host_root/'etc/openresty',
            host_root/'usr/share/nginx/modules-available',
            host_root/'usr/local/openresty/nginx/conf', host_root/'etc/V2bX',
            host_root/'usr/local/lib/crowdsec-v2bx-observer/config.json']


def _listener_identity(address):
    if not isinstance(address, str) or any(c in address for c in '\r\n\t'):
        raise ValueError('invalid AppSec listener')
    match = re.fullmatch(r'\[([^\]]+)\]:(\d+)', address)
    if match:
        host, port = match.groups()
    else:
        host, port = address.rsplit(':', 1)
    if not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise ValueError('invalid AppSec listener port')
    host = str(ipaddress.ip_address(host)) if host not in ('', '*') else '*'
    return host, int(port)


def _parse_active_acquisitions(cs_dir, deadline=None):
    """Resolve the existing YAML setup without making YAML a fresh-host dependency."""
    result = dict(appsec=None, paths=[], appsec_files=[], listeners=[], guard_complete=False)
    config = cs_dir/'config.yaml'
    if not _exists(config):
        result.update(appsec=False, guard_complete=True)
        return result
    try:
        if deadline is not None and time.monotonic() >= deadline:
            raise ValueError('acquisition discovery budget expired')
        import yaml
        from crowdsec_config import acquisition_locations, appsec_sources, merged_config
        total = 0

        def preflight(path):
            nonlocal total
            if deadline is not None and time.monotonic() >= deadline:
                raise ValueError('acquisition discovery budget expired')
            path = Path(path)
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid())
                    or info.st_mode & 0o022):
                raise ValueError('unsafe acquisition configuration')
            data = read_file(path)
            total += len(data)
            if total > 8 * LIMIT:
                raise ValueError('acquisition byte budget exceeded')
            return data

        preflight(config)
        if _exists(Path(str(config)+'.local')):
            preflight(Path(str(config)+'.local'))
        data = merged_config(str(config))
        service = data.get('crowdsec_service', {})
        # Legacy minimal inventories have no explicit acquisition references.
        # Their file guard remains useful, but AppSec presence stays unknown.
        if isinstance(service, dict) and not service.get('acquisition_dir') and not service.get('acquisition_path'):
            result['guard_complete'] = True
            return result
        directory, single, _ = acquisition_locations(cs_dir, 'crowdsec-1key-appsec.yaml')
        directory = Path(directory)
        result['paths'] = [directory] + ([Path(single)] if single else [])
        if any('..' in path.parts for path in result['paths']):
            raise ValueError('unsafe acquisition parent traversal')
        if directory.is_symlink() or (_exists(directory) and not directory.is_dir()):
            raise ValueError('unsafe acquisition directory')
        files = ([Path(single)] if single and _exists(Path(single)) else [])
        if directory.exists():
            files.extend(sorted(path for path in directory.iterdir() if path.suffix in ('.yaml', '.yml')))
        files = list(dict.fromkeys(files))
        if len(files) > 512:
            raise ValueError('too many acquisition files')
        for path in files:
            documents = yaml.safe_load_all(preflight(path))
            if any(doc is not None and not isinstance(doc, dict) for doc in documents):
                raise ValueError('invalid acquisition document')
        documents = appsec_sources(cs_dir)
        listeners = sorted({_listener_identity(doc.get('listen_addr')) for _, doc in documents})
        if deadline is not None and time.monotonic() >= deadline:
            raise ValueError('acquisition discovery budget expired')
        result.update(appsec=bool(documents), appsec_files=sorted({Path(path) for path, _ in documents}),
                      listeners=listeners, guard_complete=True)
    except ImportError:
        pass
    except (OSError, TypeError, ValueError, RuntimeError):
        pass
    except yaml.YAMLError:
        pass
    return result


def _configuration_with_acquisitions(roots, acquisitions):
    return roots + [path for path in acquisitions['paths']
                    if not any(path.is_relative_to(root) for root in roots)]


def _stream_configuration(path, digest, remaining, deadline):
    """Hash regular trusted files without raising the text/JSON probe memory limit."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid not in (0, os.geteuid())
                or before.st_mode & 0o022 or before.st_size > remaining):
            raise ValueError('unsafe or over-budget configuration')
        size = 0
        while True:
            if deadline is not None and time.monotonic() >= deadline:
                raise ValueError('configuration budget expired')
            chunk = stream.read(min(65536, remaining-size+1))
            if not chunk:
                break
            size += len(chunk)
            if size > remaining:
                raise ValueError('configuration byte budget exceeded')
            digest.update(chunk)
        after = os.fstat(stream.fileno())
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError('configuration changed while hashing')
        return size


def _fingerprint_paths(paths, allowed, deadline=None, excluded=()):
    digest = hashlib.sha256(b'crowdbastion-flow-validator-v1\0')
    complete = True
    count = 0
    total = 0
    for root in paths:
        if deadline is not None and time.monotonic() >= deadline:
            return digest.hexdigest(), False
        digest.update(str(root).encode())
        if not _exists(root):
            digest.update(b'absent\0')
            continue
        try:
            if root.is_dir() and not root.is_symlink():
                entries = os.walk(root, followlinks=False, onerror=lambda e: (_ for _ in ()).throw(e))
            else:
                entries = [(root.parent, [], [root.name])]
            for base, dirs, files in entries:
                if deadline is not None and time.monotonic() >= deadline:
                    return digest.hexdigest(), False
                dirs[:] = sorted(d for d in dirs if d != '__pycache__' and Path(base)/d not in excluded)
                for name in sorted(files + [d for d in dirs if (Path(base)/d).is_symlink()]):
                    count += 1
                    if count > 512 or total > 8 * LIMIT or (deadline is not None and time.monotonic() >= deadline):
                        return digest.hexdigest(), False
                    path = Path(base)/name
                    digest.update(str(path).encode() + b'\0')
                    try:
                        if path.is_symlink():
                            digest.update(os.fsencode(os.readlink(path)))
                            resolved = path.resolve(strict=True)
                            if not any(resolved.is_relative_to(parent) for parent in allowed):
                                raise ValueError('external config link')
                            source = resolved
                        else:
                            source = path
                        total += _stream_configuration(source, digest, 8 * LIMIT-total, deadline)
                    except (OSError, RuntimeError, ValueError):
                        complete = False
                    digest.update(b'\0')
        except (OSError, ValueError):
            complete = False
    return digest.hexdigest(), complete


def config_fingerprint(cs_dir, host_root=None, deadline=None, acquisitions=None):
    """Bounded active-config guard; Hub cache is rebuildable, enabled links are hashed."""
    cs_dir = Path(cs_dir)
    host_root = Path(host_root) if host_root is not None else cs_dir.parent.parent
    if acquisitions is None:
        import crowdbastion_flow_probe as probe
        acquisitions = probe._active_acquisitions(cs_dir, deadline)
    roots = _configuration_with_acquisitions(_configuration_roots(cs_dir, host_root), acquisitions)
    # Explicit acquisition inputs remain active even under the otherwise
    # rebuildable Hub tree, so the cache exclusion must not hide them.
    roots += [path for path in acquisitions['paths'] if path.is_relative_to(cs_dir/'hub') and path not in roots]
    # The downloaded Hub tree is not active configuration. Its enabled symlink
    # targets are still streamed by the traversal of parsers/scenarios/collections.
    if any(root.is_symlink() for root in roots):
        return hashlib.sha256(b'unsafe configuration root').hexdigest(), False
    modules = host_root/'usr/share/nginx/modules-available'
    if _exists(modules):
        from crowdbastion_ux import validate_private_destination
        try:
            validate_private_destination(modules/'.crowdbastion-probe')
        except (OSError, ValueError):
            return hashlib.sha256(b'unsafe module configuration directory').hexdigest(), False
    value, complete = _fingerprint_paths(roots, roots, deadline, excluded=(cs_dir/'hub',))
    return value, complete and acquisitions['guard_complete']


def _component_fingerprints(cs_dir, host_root, deadline, acquisitions=None):
    if acquisitions is None:
        import crowdbastion_flow_probe as probe
        acquisitions = probe._active_acquisitions(cs_dir, deadline)
    roots = _configuration_with_acquisitions(_configuration_roots(cs_dir, host_root), acquisitions)
    groups = {
        'core': [cs_dir/name for name in ('config.yaml', 'config.yaml.local', 'local_api_credentials.yaml',
                                         'online_api_credentials.yaml', 'simulation.yaml', 'contexts', 'patterns',
                                         'parsers', 'scenarios', 'postoverflows', 'collections', 'acquis.yaml', 'acquis.d')],
        'firewall': [cs_dir/'bouncers'/name for name in ('crowdsec-firewall-bouncer.yaml',
                    'crowdsec-firewall-bouncer.yaml.local', 'crowdsec-firewall-bouncer.yaml.remote.json')],
        'appsec': [cs_dir/name for name in ('appsec-configs', 'appsec-rules')],
        'proxy': [host_root/'etc/V2bX/config.json', host_root/'usr/local/lib/crowdsec-v2bx-observer/config.json'],
    }
    groups['core'] = _configuration_with_acquisitions(groups['core'], acquisitions)
    groups['appsec'] += acquisitions['appsec_files']
    result = {}
    for kind, paths in groups.items():
        if ((kind == 'appsec' and acquisitions['appsec'] is None)
                or (kind == 'core' and not acquisitions['guard_complete'])):
            result[kind] = None
            continue
        value, complete = _fingerprint_paths(paths, roots, deadline)
        if kind == 'appsec' and complete:
            locations = json.dumps([str(path) for path in acquisitions['paths']], separators=(',', ':'))
            value = hashlib.sha256((value+'\0'+locations).encode()).hexdigest()
        result[kind] = value if complete else None
    return result
