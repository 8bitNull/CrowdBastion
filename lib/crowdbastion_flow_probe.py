#!/usr/bin/env python3
"""Bounded read-only inventory. Raw configuration and credentials never leave it.

模块契约（与 docs/audit/2026-11-04-intelligent-flow-review.md 对应）：

- 职责：在共享时间预算内只读采集部署清单、网站实例、接入状态、来源与
  pending 变更，输出脱敏后的快照；不写配置、不执行修改操作。
- 任务与证据来源：快照各字段来自系统命令与受约束的本地配置文件读取，
  配置/探测助手由 crowdbastion_flow_probe_config.py 与
  crowdbastion_flow_probe_state.py 提供并在本模块显式 re-export。
- 何时保持“待验证”：命令超时、输出过大、权限不足或证据缺失时标记
  unknown/limitations，不推断为正常；缺少有效 AppSec 监听/采集证据时网站
  保持未接入，来源证据不足时保持待人工核验。
- 锁内复核点：guard 流程在管理锁内重新调用 discover() 生成快照，并比对指纹
  与实例 config_hash/network/integration_hash；预算耗尽或指纹不完整时拒绝修改。
- 对应关系：模块拆分与第五、六轮预算/恢复清单/AppSec 端点核对修复见
  docs/audit/2026-11-04-intelligent-flow-review.md；测试回归映射见
  tests/README.md 智能流程回归入口映射表。
"""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

from crowdbastion_flow_probe_config import (
    LIMIT, read_file, run_command, _exists, _configuration_roots, _listener_identity,
    _parse_active_acquisitions, _configuration_with_acquisitions, _stream_configuration,
    _fingerprint_paths, config_fingerprint, _component_fingerprints,
)
from crowdbastion_flow_probe_state import (
    _validated_timestamp, _pending_inventory, _parse_acceptance_history,
)

from crowdbastion_health import acquisition_state, parse_acquisition_metrics


class Probes:
    def __init__(self, budget, runner):
        self.deadline = time.monotonic() + max(0, budget)
        self.runner = runner or run_command
        self.limitations = []

    def command(self, *args):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            if '快速检查时间已用完；未检查项目保持未知' not in self.limitations:
                self.limitations.append('快速检查时间已用完；未检查项目保持未知')
            return None
        try:
            result = self.runner(list(args), min(2.0, remaining))
            if len(result.stdout or '') > LIMIT:
                raise ValueError('large output')
            return result
        except (OSError, ValueError, subprocess.TimeoutExpired):
            self.limitations.append(f'{args[0]} 检查未完成')
            return None

    def service(self, unit):
        result = self.command('systemctl', 'show', unit, '--property=LoadState,ActiveState')
        if result is None or result.returncode:
            return 'unknown'
        values = dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)
        if values.get('LoadState') == 'not-found':
            return 'missing'
        if values.get('LoadState') != 'loaded':
            return 'unknown'
        return {'active': 'ok', 'inactive': 'fault', 'failed': 'fault'}.get(values.get('ActiveState'), 'unknown')

    def check(self, args, failure='unknown'):
        result = self.command(*args)
        if result is None or result.returncode == 127:
            return 'unknown'
        return 'ok' if result.returncode == 0 else failure


def _active_acquisitions(cs_dir, deadline=None):
    """Bound optional YAML parsing as well as system commands by the shared budget."""
    unknown = dict(appsec=None, paths=[], appsec_files=[], listeners=[], guard_complete=False)
    if not _exists(cs_dir/'config.yaml'):
        return dict(unknown, appsec=False, guard_complete=True)
    remaining = min(2.0, deadline-time.monotonic()) if deadline is not None else 2.0
    if remaining <= 0:
        return unknown
    parse_deadline = time.monotonic()+remaining
    script = ('import json,pathlib,sys;sys.path.insert(0,sys.argv[1]);'
              'from crowdbastion_flow_probe import _parse_active_acquisitions;'
              'print(json.dumps(_parse_active_acquisitions(pathlib.Path(sys.argv[2]),float(sys.argv[3])),default=str))')
    args = [sys.executable] + (['-S'] if sys.flags.no_site else [])
    args += ['-c', script, str(Path(__file__).parent), str(cs_dir), str(parse_deadline)]
    try:
        result = run_command(args, remaining)
        if result.returncode:
            return unknown
        data = json.loads(result.stdout)
        for key in ('paths', 'appsec_files'):
            data[key] = [Path(path) for path in data[key]]
        data['listeners'] = [tuple(listener) for listener in data['listeners']]
        return data
    except (OSError, TypeError, ValueError, subprocess.TimeoutExpired):
        return unknown

def _registry(path, limitations):
    if not _exists(path):
        return {}
    try:
        value = json.loads(read_file(path))
        if not isinstance(value, dict):
            raise ValueError('invalid registry')
        return value
    except (OSError, ValueError):
        limitations.append('已有网站登记无法读取，需核对后再修改')
        return {}


def _target(identity, label, runtime, network, effective, owned=False, connected=False, transport=False):
    return dict(id=identity, label=label, runtime=runtime, network=network, owned=owned,
                connected=connected, transport=transport,
                config_hash=hashlib.sha256(effective.encode()).hexdigest(),
                realip='unknown', request_verification='pending', web_logs='unknown',
                server_names=[], integration_hash=None)


def _web_rules(probes):
    result = probes.command('cscli', 'collections', 'list', '-o', 'json')
    if result is None or result.returncode:
        return 'unknown'
    try:
        data = json.loads(result.stdout)
        items = data.get('collections') if isinstance(data, dict) else data
        if not isinstance(items, list) or any(not isinstance(item, dict) or not isinstance(item.get('name'), str) for item in items):
            return 'unknown'
        required = {'crowdsecurity/nginx', 'crowdsecurity/base-http-scenarios'}
        enabled = {item['name'] for item in items if isinstance(item.get('status'), str)
                   and item['status'].strip() == 'enabled'}
        return 'ok' if required <= enabled else 'missing'
    except (TypeError, ValueError):
        return 'unknown'


def _appsec_listener_state(listeners, probes):
    result = probes.command('ss', '-H', '-lnt')
    if result is None or result.returncode or not listeners:
        return 'unknown'
    observed = set()
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        try:
            observed.add(_listener_identity(fields[3]))
        except ValueError:
            continue
    def present(listener):
        if listener in observed:
            return True
        host, port = listener
        return host == '*' and any(other_port == port and (other_host == '*' or ipaddress.ip_address(other_host).is_unspecified)
                                   for other_host, other_port in observed)
    return 'ok' if all(present(listener) for listener in listeners) else 'unknown'


def _web_evidence(target, effective, sources, mounts=None):
    from crowdsec_realip_diagnose import http_directives
    from crowdsec_web import mount_path
    paths, uncertain = set(), False
    names = set()
    for context, words, _ in http_directives(effective):
        if not words or 'stream' in context:
            continue
        if words[0] == 'server_name':
            names.update(words[1:])
        if words[0] != 'access_log' or len(words) < 2:
            continue
        path = words[1]
        if path == 'off':
            continue
        if not path.startswith('/') or '$' in path or path.startswith('/dev/') or '..' in Path(path).parts:
            uncertain = True
            continue
        if target['runtime'] == 'docker':
            try:
                # Reading metrics does not require a writable mount.
                path, _ = mount_path(path, [{**item, 'RW': True} for item in mounts or []])
            except (KeyError, TypeError, ValueError):
                uncertain = True
                continue
        paths.add(path)
    target['server_names'] = sorted(names)
    if sources is None or not paths:
        return target
    matched = {path: sources.get('file:'+path, sources.get(path)) for path in paths}
    available = {path: value for path, value in matched.items() if value is not None}
    state = acquisition_state(available) if available else 'pending'
    if state == 'fault':
        target['web_logs'] = 'fault'
    elif any(value is None for value in matched.values()):
        target['web_logs'] = 'missing'
    elif not uncertain:
        target['web_logs'] = state
    return target


def _integration_fingerprint(target, cs_dir, installs, transport, deadline, mounts=None):
    """Hash only this runtime's registration and Bouncer settings; never emit secrets."""
    roots = _configuration_roots(cs_dir, cs_dir.parent.parent)
    paths, registration = [], {}
    try:
        if target['runtime'] == 'docker':
            name = target['label']
            registration = {'install': installs.get(name), 'transport': transport.get(name)}
            for registry in ('crowdsec-1key-web-installs.json', 'crowdsec-1key-docker-endpoints.json'):
                if _exists(cs_dir/registry) and not isinstance(json.loads(read_file(cs_dir/registry)), dict):
                    return None
            entry = installs.get(name)
            if entry:
                from crowdsec_web import mount_path
                remote = entry['container_assets']+'/bouncer.conf'
                local, _ = mount_path(remote, [{**item, 'RW': True} for item in mounts or []])
                if Path(local) != Path(entry['host_assets'])/'bouncer.conf':
                    return None
                paths = [Path(local), Path(local+'.local')]
                roots.append(Path(entry['host_assets']))
        else:
            service = target['runtime']
            config = cs_dir/f'bouncers/crowdsec-{service}-bouncer.conf'
            paths = [config, Path(str(config)+'.local')]
            links = cs_dir/'crowdsec-1key-appsec-links.yaml'
            if _exists(links):
                import yaml
                try:
                    data = yaml.safe_load(read_file(links))
                except yaml.YAMLError:
                    return None
                if not isinstance(data, dict):
                    return None
                registration = {'appsec': data.get(str(config))}
        value, complete = _fingerprint_paths(paths, roots, deadline)
        if not complete:
            return None
        return hashlib.sha256((value+'\0'+json.dumps(registration, sort_keys=True, separators=(',', ':'))).encode()).hexdigest()
    except (ImportError, OSError, KeyError, TypeError, ValueError):
        return None


def _appsec_connected(target, cs_dir, mounts, acquisitions, appsec_state, installs, transport, deadline):
    """Request/IP audit proves the hook; AppSec additionally needs its actual endpoint."""
    if (time.monotonic() >= deadline or appsec_state != 'ok' or not acquisitions
            or acquisitions.get('appsec') is not True or not target.get('transport')):
        return False
    try:
        from urllib.parse import urlsplit
        from crowdsec_appsec import config
        from crowdsec_web import mount_path
        from crowdbastion_ux import validate_private_destination
        local_mount = None
        if target['runtime'] == 'docker':
            entry = (installs or {}).get(target['label'])
            if not isinstance(entry, dict) or entry.get('status') != 'installed':
                return False
            remote = entry['container_assets']+'/bouncer.conf'
            readable = [{**mount, 'RW': True} for mount in mounts or []]
            main, _ = mount_path(remote, readable)
            if Path(main) != Path(entry['host_assets'])/'bouncer.conf':
                return False
            local, local_mount = mount_path(remote+'.local', readable)
        else:
            main = cs_dir/f'bouncers/crowdsec-{target["runtime"]}-bouncer.conf'
            local = str(main)+'.local'
        def settings(path):
            if time.monotonic() >= deadline:
                raise ValueError('AppSec connection budget expired')
            validate_private_destination(Path(path))
            if len(read_file(path)) > LIMIT:
                raise ValueError('large Bouncer settings')
            return config(path)
        values = settings(main)
        if _exists(Path(local)):
            values.update(settings(local))
        elif local_mount and local_mount['Destination'].rstrip('/') == remote+'.local':
            return False
        def endpoint(value):
            parsed = urlsplit(value)
            if (parsed.scheme != 'http' or parsed.username or parsed.password or parsed.query or parsed.fragment
                    or parsed.path not in ('', '/') or not parsed.port):
                raise ValueError('invalid AppSec URL')
            return str(ipaddress.ip_address(parsed.hostname or '')), parsed.port
        current = endpoint(values.get('APPSEC_URL', ''))
        listeners = acquisitions['listeners']
        if target['network'] != 'host':
            registered = (transport or {}).get(target['label'])
            return (isinstance(registered, dict) and current == endpoint(registered.get('appsec_url', ''))
                    and current in listeners)
        if current in listeners:
            return True
        address = ipaddress.ip_address(current[0])
        return address.is_loopback and any(port == current[1] and host != '*'
                    and ipaddress.ip_address(host).version == address.version
                    and ipaddress.ip_address(host).is_unspecified for host, port in listeners)
    except (OSError, TypeError, ValueError, KeyError):
        return False


def _audit_target(target, effective, cs_dir, probes, mounts=None, acquisitions=None,
                  appsec_state='unknown', installs=None, transport=None):
    if not target['owned']:
        return target
    with tempfile.TemporaryDirectory(prefix='crowdbastion-web-evidence-') as directory:
        work = Path(directory)
        (work/'effective').write_text(effective)
        (work/'mounts').write_text(json.dumps(mounts or []))
        (work/'events').touch(mode=0o600)
        helper = Path(__file__).with_name('crowdsec_request_audit.py')
        if target['runtime'] == 'docker':
            args = ['status', str(cs_dir/'crowdsec-1key-ip-verifications.json'), target['label'],
                    str(work/'effective'), str(cs_dir/'crowdsec-1key-web-installs.json'), str(work/'mounts')]
        else:
            service = target['runtime']
            args = ['status-host', str(cs_dir/'crowdsec-1key-ip-verifications.json'), target['id'],
                    str(work/'effective'), str(cs_dir/'crowdsec-1key-appsec-links.yaml'), str(work/'mounts'),
                    str(cs_dir/f'bouncers/crowdsec-{service}-bouncer.conf')]
        result = probes.command('env', 'CROWDBASTION_HEALTH_EVENTS='+str(work/'events'), sys.executable, str(helper), *args)
        records = (work/'events').read_text().splitlines()
        audited = result is not None and result.returncode in (0, 2) and 'web\tok' in records and 'web\tunknown' not in records
        if audited and result.returncode == 0:
            target['realip'] = 'verified'
        target['connected'] = audited and _appsec_connected(target, cs_dir, mounts, acquisitions, appsec_state,
                                                           installs, transport, probes.deadline)
    return target


def _audit_transport(item, name, registry, probes):
    if item.get('HostConfig', {}).get('NetworkMode') == 'host':
        return True
    if name not in registry:
        return False
    try:
        from crowdsec_transport import plan
        entry = registry[name]
        identities = sorted({n['NetworkID'] for n in item['NetworkSettings']['Networks'].values()})
        if not identities or any(not re.fullmatch(r'[0-9a-f]{64}', n) for n in identities):
            return False
        networks = probes.command('docker', 'network', 'inspect', *identities)
        if networks is None or networks.returncode:
            return False
        current = plan(item, json.loads(networks.stdout), entry['api_url'], entry['appsec_url'])
        if current != entry:
            return False
        sockets = probes.command('ss', '-H', '-lnt')
        if sockets is None or sockets.returncode:
            return False
        addresses = {line.split()[3] for line in sockets.stdout.splitlines() if len(line.split()) >= 4}
        if any(current[k].removeprefix('http://') not in addresses for k in ('api_url', 'appsec_url')):
            return False
        for key, suffix in (('api_url', '/v1/decisions'), ('appsec_url', '/')):
            result = probes.command('docker', 'exec', item['Id'], 'curl', '-sS', '--noproxy', '*',
                                    '--connect-timeout', '1', '--max-time', '2', '-o', '/dev/null', '-w', '%{http_code}',
                                    current[key].rstrip('/')+suffix)
            if result is None or result.returncode:
                return False
            code = result.stdout.strip()
            if (key == 'api_url' and code not in ('401', '403')) or (key == 'appsec_url' and not re.fullmatch(r'[234][0-9]{2}', code)):
                return False
        return True
    except (KeyError, TypeError, ValueError):
        return False


def _acceptance_history(cs_dir, path, deadline):
    remaining = min(2.0, deadline-time.monotonic())
    if remaining <= 0:
        return dict(valid=False, summary='历史验收：本次检查时间不足，历史记录尚未核验。')
    unavailable = dict(valid=False, summary='历史验收记录无法完整核验，请重新验证具体入口。')
    try:
        if not _exists(path):
            return dict(valid=False, summary='历史验收：尚无可用记录，实际拦截待验证。')
        script = ('import json,pathlib,sys;sys.path.insert(0,sys.argv[1]);'
                  'from crowdbastion_flow_probe import _parse_acceptance_history;'
                  'print(json.dumps(_parse_acceptance_history(pathlib.Path(sys.argv[2]),pathlib.Path(sys.argv[3]))))')
        args = [sys.executable] + (['-S'] if sys.flags.no_site else [])
        args += ['-c', script, str(Path(__file__).parent), str(cs_dir), str(path)]
        result = run_command(args, remaining)
        if result.returncode:
            return unavailable
        report = json.loads(result.stdout)
        if (not isinstance(report, dict) or set(report) != {'valid', 'summary'}
                or type(report['valid']) is not bool or not isinstance(report['summary'], str)):
            return unavailable
        return report
    except (OSError, ValueError, TypeError, subprocess.TimeoutExpired):
        return unavailable


def discover(cs_dir, state_dir, budget=10.0, runner=None):
    cs_dir, state_dir = Path(cs_dir), Path(state_dir)
    host_root = cs_dir.parent.parent
    probes = Probes(budget, runner)
    pending, pending_complete = _pending_inventory(state_dir, probes.deadline)
    acquisitions = _active_acquisitions(cs_dir, probes.deadline)
    fingerprint, complete = config_fingerprint(cs_dir, host_root, probes.deadline, acquisitions)
    components = _component_fingerprints(cs_dir, host_root, probes.deadline, acquisitions)
    if acquisitions['appsec'] is None:
        probes.limitations.append('AppSec 有效采集配置无法完整解析，需核对已有配置和 YAML 解析依赖')
    checks, targets = {}, []
    sources = None
    inventory = dict(core=_exists(cs_dir/'config.yaml'),
                     bouncer=_exists(cs_dir/'bouncers/crowdsec-firewall-bouncer.yaml'),
                     remote=_exists(cs_dir/'bouncers/crowdsec-firewall-bouncer.yaml.remote.json'),
                     appsec=acquisitions['appsec'],
                     v2bx=_exists(host_root/'etc/V2bX/config.json'),
                     observer=_exists(host_root/'usr/local/lib/crowdsec-v2bx-observer/config.json'))
    checks['core'] = probes.service('crowdsec') if inventory['core'] else 'missing'
    if inventory['core']:
        checks['config'] = probes.check(('crowdsec', '-t'), 'fault')
        checks['api'] = probes.check(('cscli', 'lapi', 'status'))
        metrics = probes.command('cscli', 'metrics', 'show', 'acquisition', '-o', 'json')
        try:
            sources = parse_acquisition_metrics(metrics.stdout) if metrics is not None and metrics.returncode == 0 else None
            checks['logs'] = acquisition_state(sources) if sources is not None else 'unknown'
        except (TypeError, ValueError):
            checks['logs'] = 'unknown'
    checks['web_rules'] = _web_rules(probes) if inventory['core'] else 'missing'
    checks['bouncer'] = probes.service('crowdsec-firewall-bouncer') if inventory['bouncer'] or inventory['remote'] else 'missing'
    if inventory['remote']:
        # Registration alone is not proof of a working center or applied decisions.
        checks['remote'] = 'unknown'
    if inventory['v2bx']:
        checks['v2bx_service'] = probes.service('V2bX')
    if inventory['observer']:
        checks['observer'] = probes.service('crowdsec-v2bx-observer')
    if inventory['appsec'] is True:
        checks['appsec'] = _appsec_listener_state(acquisitions['listeners'], probes)
    elif inventory['appsec'] is None:
        checks['appsec'] = 'unknown'
    else:
        checks['appsec'] = 'missing'
    installs = _registry(cs_dir/'crowdsec-1key-web-installs.json', probes.limitations)
    transport = _registry(cs_dir/'crowdsec-1key-docker-endpoints.json', probes.limitations)
    for service in ('nginx', 'openresty'):
        result = probes.command(service, '-T')
        if result is not None and result.returncode == 0 and result.stdout.strip():
            configured = _exists(cs_dir/f'bouncers/crowdsec-{service}-bouncer.conf')
            effective = result.stdout
            # Hook presence is only connection evidence, never actual request verification.
            target = _target('host:'+service, '宿主机 '+service, service, 'host', effective, configured, False, True)
            _web_evidence(target, effective, sources)
            target['integration_hash'] = _integration_fingerprint(target, cs_dir, installs, transport, probes.deadline)
            targets.append(_audit_target(target, effective, cs_dir, probes,
                                         acquisitions=acquisitions, appsec_state=checks['appsec']))
    containers = probes.command('docker', 'ps', '--no-trunc', '--format', '{{json .}}')
    if containers is not None and containers.returncode == 0:
        try:
            rows = [json.loads(line) for line in containers.stdout.splitlines() if line.strip()]
            candidates, seen = [], set()
            for row in rows:
                if (not isinstance(row, dict) or not isinstance(row.get('ID'), str)
                        or not re.fullmatch(r'[a-f0-9]{12,64}', row['ID'])
                        or not isinstance(row.get('Image', ''), str) or not isinstance(row.get('Names', ''), str)):
                    probes.limitations.append('网站容器清单无法完整读取')
                    continue
                if row['ID'] not in seen:
                    candidates.append(row)
                    seen.add(row['ID'])
            def priority(row):
                name = row.get('Names', '').lstrip('/')
                if name in installs or name in transport:
                    return 0
                return 1 if re.search(r'nginx|openresty|npm|proxy.manager', row.get('Image', '')+' '+name, re.I) else 2
            candidates.sort(key=priority)
            if len(candidates) > 32:
                probes.limitations.append('网站容器扫描达到 32 个候选上限，部分容器尚未检查')
            for row in candidates[:32]:
                if time.monotonic() >= probes.deadline:
                    probes.limitations.append('网站容器扫描时间已用完，部分容器尚未检查')
                    break
                identity = row.get('ID', '')
                inspection = probes.command('docker', 'inspect', identity)
                if inspection is None or inspection.returncode:
                    continue
                item = json.loads(inspection.stdout)[0]
                full_id = item.get('Id', '')
                if not re.fullmatch(r'[a-f0-9]{12,64}', full_id):
                    raise ValueError('invalid container identity')
                effective = probes.command('docker', 'exec', full_id, 'nginx', '-T')
                if effective is None or effective.returncode or not effective.stdout.strip():
                    if priority(row) < 2:
                        probes.limitations.append('候选网站容器的有效配置无法读取')
                    continue
                name = item.get('Name', '').lstrip('/')
                network = item.get('HostConfig', {}).get('NetworkMode', 'unknown')
                owned = name in installs
                target = _target('docker:'+full_id, name, 'docker', network, effective.stdout,
                                 owned, False, _audit_transport(item, name, transport, probes))
                _web_evidence(target, effective.stdout, sources, item.get('Mounts', []))
                target['integration_hash'] = _integration_fingerprint(target, cs_dir, installs, transport, probes.deadline, item.get('Mounts', []))
                targets.append(_audit_target(target, effective.stdout, cs_dir, probes, item.get('Mounts', []),
                                             acquisitions, checks['appsec'], installs, transport))
        except (IndexError, KeyError, TypeError, ValueError):
            probes.limitations.append('网站容器清单无法完整读取')
    if not pending_complete:
        complete = False
        probes.limitations.append('未完成变更清单无法完整安全核对，请从高级工具核对后再修改')
    if not complete:
        probes.limitations.append('部分配置不能安全核对，直接修改需先完成专项检查')
    scope_issue, legacy_roles = '', []
    try:
        from crowdbastion_node import load
        legacy_roles = load(state_dir/'node-roles.json')
    except FileNotFoundError:
        pass
    except (OSError, ValueError):
        scope_issue = '节点用途配置无法安全读取；内容损坏可从菜单 [4] → [7] 重设，权限或路径异常请先修正。'
    acceptance = _acceptance_history(cs_dir, state_dir/'relay-acceptance.json', probes.deadline)
    return dict(version=1, checked_at=time.time(), fingerprint=fingerprint, fingerprint_complete=complete,
                component_fingerprints=components,
                inventory=inventory, checks=checks, targets=targets, pending=pending,
                pending_scan_complete=pending_complete,
                limitations=list(dict.fromkeys(probes.limitations)), scope_issue=scope_issue, legacy_roles=legacy_roles, acceptance=acceptance)
