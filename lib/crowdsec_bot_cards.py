#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Pure card formatting and alert-sample helpers shared by the interactive bot.

No Telegram, subprocess or filesystem side effects; safe to import without the main script.
"""
from datetime import datetime, timezone
import html
import ipaddress
import json
import re

VIEW_SIZE = 5


def esc(value, limit=160):
    return html.escape(str(value or '')[:limit])


def card_esc(value, limit=60):
    # Bound serialized HTML without cutting entities or tags.
    result = ''
    for char in str(value or '')[:limit]:
        escaped = html.escape(char)
        if len(result)+len(escaped) > limit:
            break
        result += escaped
    return result


def display_duration(value):
    raw = str(value or '')
    if len(raw) > 48:
        return esc(raw, 40)
    parts = re.findall(r'(\d+(?:\.\d+)?)([hms])', raw)
    if not parts or ''.join(n+u for n, u in parts) != raw:
        return esc(raw or '未记录', 40)
    seconds = sum(float(n)*{'h': 3600, 'm': 60, 's': 1}[u] for n, u in parts)
    if seconds >= 3600:
        return f'{int(seconds//3600)} 小时'+(f' {int(seconds%3600//60)} 分' if seconds%3600 >= 60 else '')
    return f'{int(seconds//60)} 分 {int(seconds%60)} 秒' if seconds >= 60 else f'{int(seconds)} 秒'


def display_time(value):
    try:
        date = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        return date.replace(tzinfo=date.tzinfo or timezone.utc).astimezone(timezone.utc).strftime('%m-%d %H:%M:%S UTC')
    except (ValueError, TypeError, OverflowError):
        return '未记录'


def disposition(value):
    return {'ban': '封禁', 'captcha': '验证码'}.get(str(value), esc(value or '未记录', 20))


def detail_button(data, details):
    return {'text': '⬅️ 返回简洁版' if details else '📄 查看详情',
            'callback_data': data if details else 'more:'+data}


def page_controls(prefix, page, pages):
    row = []
    if page:
        row.append({'text': '⬅️ 上一页', 'callback_data': f'{prefix}:{page-1}'})
    row.append({'text': '🔄 刷新', 'callback_data': f'{prefix}:{page}'})
    if page+1 < pages:
        row.append({'text': '下一页 ➡️', 'callback_data': f'{prefix}:{page+1}'})
    return row


def page_slice(items, page):
    pages = max(1, (len(items)+VIEW_SIZE-1)//VIEW_SIZE)
    page = min(max(0, int(page)), pages-1)
    return items[page*VIEW_SIZE:(page+1)*VIEW_SIZE], page, pages


def decision_buttons(group, decisions, detail=False):
    if not detail:
        return [{'text': '📋 查看要求', 'callback_data': 'dd:'+group['key']+':0'}]
    aids = list(dict.fromkeys(str(d['alert_id']) for d in decisions if re.fullmatch(r'[1-9][0-9]{0,17}', str(d['alert_id']))))
    return [{'text': '🔍 查看告警 #'+aid, 'callback_data': 'ins:'+aid} for aid in aids[:2]]


def decision_actions(group):
    if group['scope'].lower() == 'ip':
        try:
            value = str(ipaddress.ip_address(group['value']))
            return [{'text': '🔓 解封此 IP', 'callback_data': 'unban:'+value},
                    {'text': '🛡️ 加入日志白名单', 'callback_data': 'white:'+value}]
        except ValueError:
            pass
    return []


def validated_ip(value):
    return str(ipaddress.ip_address(value.strip()))


def meta_values(meta):
    if isinstance(meta, dict):
        return meta
    if isinstance(meta, list):
        return {item['key']: item.get('value', '') for item in meta
                if isinstance(item, dict) and isinstance(item.get('key'), str)}
    return {}


def context_value(value):
    if isinstance(value, str) and value.lstrip().startswith('['):
        try:
            value = json.loads(value)
        except ValueError:
            return [value]
    return value if isinstance(value, list) else [value]


def request_samples(alert):
    context = meta_values(alert.get('meta'))
    context_paths = context_value(context.get('http_path', context.get('target_uri', '')))
    context_uas = context_value(context.get('http_user_agent', context.get('user_agent', '')))
    context_methods = context_value(context.get('http_verb', context.get('method', '')))
    single = all(len(values) == 1 for values in (context_paths, context_uas, context_methods))
    samples = []
    for event in alert.get('events') or []:
        if not isinstance(event, dict):
            continue
        meta = meta_values(event.get('meta'))
        path = meta.get('http_path', meta.get('uri', meta.get('target_uri')))
        if path is None:
            continue
        ua = meta.get('http_user_agent', meta.get('user_agent'))
        method = meta.get('http_verb', meta.get('method', ''))
        if alert.get('kind') == 'appsec' and single and context_paths[0] == path:
            if ua is None and ('http_user_agent' in context or 'user_agent' in context):
                ua = context_uas[0]
            method = method or context_methods[0]
        sample = (str(path), None if ua is None else str(ua), str(method))
        if sample not in samples:
            samples.append(sample)
        if len(samples) == 3:
            break
    if not samples and any(context_paths):
        # Arrays are independent context sets, not proven request/UA pairs.
        paths = ' | '.join(map(str, context_paths[:3]))
        ua = str(context_uas[0]) if single and ('http_user_agent' in context or 'user_agent' in context) else None
        samples.append((paths, ua, str(context_methods[0]) if single else ''))
    return samples
