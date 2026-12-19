#!/usr/bin/env python3
"""Bounded state inventory for the read-only flow probe."""
import hashlib
import json
import os
from pathlib import Path
import re
import time

from crowdbastion_flow_probe_config import LIMIT, read_file, _exists


def _validated_timestamp(value):
    # Compare integers before any float conversion, including giant JSON ints.
    # This also rejects NaN/infinity and excludes bool's integer subclassing.
    if type(value) not in (int, float) or not 0 <= value <= 253402300799:
        raise ValueError('invalid timestamp')
    return value


def _pending_inventory(state_dir, deadline):
    """An incomplete recovery inventory must never authorize another change."""
    from crowdbastion_ux import validate_private_destination
    pending, complete = [], True

    def budget():
        if time.monotonic() >= deadline:
            raise ValueError('pending inventory budget expired')

    def directory(path):
        validate_private_destination(path/'scan', missing_parents=True)
        return _exists(path)

    total = 0
    def record(path):
        nonlocal total
        budget()
        validate_private_destination(path)
        data = read_file(path)
        total += len(data)
        if len(data) > LIMIT or total > 8 * LIMIT:
            raise ValueError('pending inventory byte budget exceeded')
        def unique(pairs):
            value = {}
            for key, item in pairs:
                if key in value:
                    raise ValueError('duplicate transaction field')
                value[key] = item
            return value
        def invalid_constant(_):
            raise ValueError('nonfinite transaction value')
        value = json.loads(data, object_pairs_hook=unique, parse_constant=invalid_constant)
        if not isinstance(value, dict):
            raise ValueError('invalid transaction record')
        budget()
        return value

    migration = state_dir/'firewall-migration'
    try:
        if directory(migration):
            budget()
            terminal = False
            for name in ('committed', 'rolled-back'):
                marker = migration/name
                validate_private_destination(marker)
                terminal = _exists(marker) or terminal
            if not terminal:
                pending.append({'kind': 'firewall', 'state': 'migration_pending'})
            budget()
    except (OSError, ValueError, RuntimeError):
        complete = False

    tx_root = state_dir/'changes'
    try:
        if not directory(tx_root):
            return pending, complete
        budget()
        states = {'arming', 'applying', 'staged', 'verified', 'rolling_back',
                  'rollback_incomplete', 'committed', 'rolled_back'}
        transaction_count = 0
        with os.scandir(tx_root) as entries:
            for count, entry in enumerate(entries, 1):
                budget()
                if count > 130:  # 128 transactions plus the two engine metadata files.
                    raise ValueError('pending inventory entry budget exceeded')
                path = Path(entry.path)
                if entry.name == '.lock':
                    validate_private_destination(path)
                    continue
                if entry.name == '.crowdbastion-managed':
                    marker = record(path)
                    if (set(marker) != {'version'} or type(marker['version']) is not int or marker['version'] != 1
                            or tx_root.stat().st_mode & 0o077):
                        raise ValueError('invalid transaction ownership marker')
                    continue
                if not re.fullmatch(r'[0-9a-f]{32}', entry.name) or not entry.is_dir(follow_symlinks=False):
                    raise ValueError('unsafe transaction directory')
                transaction_count += 1
                if transaction_count > 128:
                    raise ValueError('pending transaction count exceeded')
                manifest = record(path/'manifest.json')
                journal = record(path/'journal.json')
                kind, state = manifest.get('kind'), journal.get('state')
                if kind not in ('network', 'port-policy') or not isinstance(state, str) or state not in states:
                    raise ValueError('invalid transaction kind or state')
                for value in (manifest, journal):
                    if 'version' in value and (type(value['version']) is not int or value['version'] != 1):
                        raise ValueError('invalid transaction version')
                if 'id' in manifest and manifest['id'] != entry.name:
                    raise ValueError('invalid transaction identity')
                if 'effects' in manifest and (not isinstance(manifest['effects'], list)
                        or any(not isinstance(effect, dict) or set(effect) != {'resource', 'before', 'after'}
                               for effect in manifest['effects'])):
                    raise ValueError('invalid transaction effects')
                if 'items' in journal and (not isinstance(journal['items'], list)
                        or any(not isinstance(item, str) or item not in ('planned', 'started', 'done', 'reverted')
                               for item in journal['items'])
                        or ('effects' in manifest and len(journal['items']) != len(manifest['effects']))):
                    raise ValueError('invalid transaction item states')
                if ('errors' in journal and not isinstance(journal['errors'], list)
                        or 'metadata' in manifest and not isinstance(manifest['metadata'], dict)
                        or 'runtime' in manifest and not isinstance(manifest['runtime'], dict)):
                    raise ValueError('invalid transaction metadata')
                expiry = _validated_timestamp(journal.get('deadline'))
                if 'manifest_sha256' in journal:
                    canonical = json.dumps(manifest, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()
                    if journal['manifest_sha256'] != hashlib.sha256(canonical).hexdigest():
                        raise ValueError('changed transaction manifest')
                if state not in ('committed', 'rolled_back'):
                    pending.append({'kind': kind, 'state': state, 'deadline': expiry})
        budget()
    except (OSError, ValueError, TypeError, RuntimeError):
        complete = False
    return pending, complete


def _parse_acceptance_history(cs_dir, path):
    """Worker body: one legacy content fingerprint serves summary and applicability."""
    unavailable = dict(valid=False, summary='历史验收记录无法完整核验，请重新验证具体入口。')
    try:
        from crowdbastion_ux import acceptance_summary, tree_fingerprint
        record = json.loads(read_file(path))
        if not isinstance(record, dict):
            raise ValueError('invalid acceptance record')
        stamp = _validated_timestamp(record.get('time'))
        current = tree_fingerprint(cs_dir)
        now = time.time()
        summary = acceptance_summary(path, cs_dir, now=now, fingerprint=current)
        return dict(valid=record['code'] == 0 and 0 <= now-stamp <= 86400 and record['fingerprint'] == current,
                    summary=summary)
    except (OSError, OverflowError, ValueError, TypeError, KeyError, RuntimeError):
        return unavailable
