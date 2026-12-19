#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Stable view metadata, menu routes and static help/tool cards for the interactive bot.

Imports only the pure card helpers; must not import the main bot script.
"""
from collections import namedtuple
import importlib.util
from pathlib import Path
import sys


def _cards():
    name = 'crowdsec_bot_cards'
    module = sys.modules.get(name)
    if module is None:
        target = Path(__file__).resolve().with_name(name + '.py')
        spec = importlib.util.spec_from_file_location(name, target)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name, None)
            raise
    return module


esc = _cards().esc


# Labels, commands, legacy aliases and navigation share stable view identifiers.
MenuView = namedtuple('MenuView', 'label renderer command description aliases parent refresh usage',
                      defaults=(None, '', (), 'home', True, ''))
VIEWS = {
    'overview': MenuView('📊 防护概况', 'module_system_status', 'overview', '服务状态与系统资源', ('📊 系统大屏', '📊 防护总览')),
    'alerts': MenuView('🚨 最近告警', 'module_recent_alerts', 'alerts', '查看最近告警', ('🚨 最新告警',)),
    'decisions': MenuView('🚫 封禁列表', 'module_decisions', 'decisions', '查看当前处置要求', ('🚫 封禁名单', '🚫 封禁决策'), refresh=False),
    'forensics': MenuView('🔍 告警详情', 'module_forensics', 'inspect', '查看指定或最新告警', ('🔍 取证穿透', '🔍 告警取证'),
                          parent='alerts', usage=' [ID]'),
    'analysis': MenuView('📈 访问分析', 'module_analysis', 'analysis', '告警与访问日志统计', ('📈 攻击分析',), refresh=False),
    'sites': MenuView('📦 容器状态', 'module_sites', 'containers', '容器健康与接入配置', ('🌐 站点体检',), refresh=False),
    'runtime': MenuView('🤖 机器人状态', 'module_bot_status', 'bot', '轮询、投递与待核对操作'),
    'tools': MenuView('🛠 管理工具', 'module_emergency_manager', 'tools', '白名单、重载与缓存', ('⚡ 应急管家', '🛠 运维工具'), refresh=False),
    'help': MenuView('❓ 使用帮助', 'module_help', 'help', '查看命令与操作说明', ('帮助',), refresh=False),
    'posture': MenuView('📈 24 小时告警', 'module_attack_posture', aliases=('🛡️ 攻击态势', '🛡️ 告警统计'), parent='analysis'),
    'sources': MenuView('🔎 可疑来源', 'module_top_hackers', aliases=('💀 黑客榜单',), parent='analysis'),
    'paths': MenuView('🎯 访问路径', 'module_top_targets', aliases=('🎯 漏洞靶心', '🎯 请求路径'), parent='analysis'),
    'whitelist': MenuView('📋 日志白名单', 'module_whitelist', aliases=('📋 日志解析白名单',), parent='tools'),
    'status': MenuView('🩺 综合状态', 'module_status', 'status', '防护健康与机器人运行状态'),
    'top': MenuView('📈 日志抽样排行', 'module_top', 'top', '可疑来源与请求路径排行', parent='analysis'),
}
MAIN_MENU = (('overview', 'alerts', 'decisions'), ('forensics', 'analysis', 'sites'),
             ('runtime', 'tools', 'help'))
ACTION_COMMANDS = (('ban', ' IP [时长]', '手动封禁 IP（需确认）'),
                   ('unban', ' IP', '提交 IP 解封（需确认）'),
                   ('white', ' IP', '加入日志白名单（需确认）'))
MAIN_KEYBOARD = {
    "keyboard": [[{"text": VIEWS[key].label} for key in row] for row in MAIN_MENU],
    "resize_keyboard": True,
    "is_persistent": True
}
MENU_ROUTES = {}
for _key, _view in VIEWS.items():
    for _label in (_view.label, *_view.aliases):
        MENU_ROUTES[_label] = _key
    if _view.command:
        MENU_ROUTES['/'+_view.command] = _key


def module_analysis():
    return ('📈 <b>访问分析</b>\n选择要查看的统计。',
            {'inline_keyboard': [[{'text': VIEWS[key].label, 'callback_data': 'nav:'+key}]
                                 for key in ('posture', 'sources', 'paths')]})


def home_card():
    return ('📱 <b>主菜单</b>\n选择下方功能。\n封禁、解封等操作会先请你确认。',
            {'inline_keyboard': [[{'text': VIEWS[key].label, 'callback_data': 'nav:'+key}
                                  for key in row] for row in MAIN_MENU]})


def module_emergency_manager():
    return ('🛠 <b>管理工具</b>\n选择操作，执行前会再次确认。', {'inline_keyboard': [
        [{'text': '📋 查看日志白名单', 'callback_data': 'nav:whitelist'}],
        [{'text': '🔄 重载检测服务', 'callback_data': 'em:reload_cs'}],
        [{'text': '🧹 释放文件缓存', 'callback_data': 'em:drop_caches'}]]})


def module_help():
    lines = ['❓ <b>使用帮助</b>', '查告警：最近告警 → 告警详情', '查拦截：告警详情 → 拦截记录',
             '查封禁：封禁列表', '做操作：管理工具，或使用下方命令', '', '<code>/start</code> — 打开主菜单']
    lines.extend('<code>/'+view.command+esc(view.usage)+'</code> — '+view.description
                 for view in VIEWS.values() if view.command)
    lines.extend('<code>/'+command+esc(usage)+'</code> — '+description
                 for command, usage, description in ACTION_COMMANDS)
    lines.extend(['', '网站拒绝记录：查询该来源的网站请求拒绝记录。',
                  '防火墙名单：查询该 IP 是否进入封禁集合，实际丢包尚未验证。',
                  '未查到网站记录可能是没有新访问、先被防火墙拦住，或记录不完整。',
                  '操作需在 60 秒内确认；结果待核对时，请先查询实际状态。'])
    return '\n'.join(lines)
