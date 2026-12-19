#!/usr/bin/env python3
"""Host nginx/openresty Bouncer config checks and package rollback helpers."""
import fnmatch
import json
import re
import sys
from pathlib import Path


def tokens(source):
    # Preserve quoted values; ignore comments and retain brace positions.
    return [(m.group(), m.end()) for m in re.finditer(
        r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|#[^\n]*|[{};]|[^\s{};#]+', source)
        if not m.group().startswith('#')]


def http_includes(source):
    parts = tokens(source)
    stack, includes, http_positions = [], [], []
    for i, (token, end) in enumerate(parts):
        if token == '{':
            previous = parts[i-1][0] if i else ''
            if previous == 'http' and not stack:
                http_positions.append(end)
            stack.append(previous)
        elif token == '}':
            if not stack:
                raise ValueError('HTTP 配置括号不匹配')
            stack.pop()
        elif token == 'include' and stack == ['http'] and i+2 < len(parts) and parts[i+2][0] == ';':
            includes.append(parts[i+1][0].strip('\"\''))
    if stack:
        raise ValueError('HTTP 配置括号不匹配')
    return includes, http_positions


def config(args):
    action, effective, main, snippet = args
    text = Path(effective).read_text()
    try:
        source = Path(main).read_text()
        includes, positions = http_includes(source)
        if len(positions) != 1:
            raise ValueError('仅支持主配置含单一 HTTP 块的标准安装')
        if action == 'preflight':
            if '# configuration file '+main+':' not in text:
                raise ValueError('有效配置未使用标准主配置路径，请手动安装')
            directives = [token for token, _ in tokens(text)]
            if any(re.fullmatch(r'\w+_by_lua(?:_file|_block)?', t) for t in directives):
                raise ValueError('发现已有 Lua 钩子；请手动评估现有 WAF，未覆盖配置')
            if 'lua_package_path' in directives or 'crowdsec_cache' in directives:
                raise ValueError('发现已有 Lua 路径或 CrowdSec 缓存，未覆盖配置')
            if re.search(r'\bsatisfy\s+any\s*;', text):
                raise ValueError('satisfy any 可能绕过请求检查，请先评估现有配置')
            if main.endswith('/etc/nginx/nginx.conf') and not any(fnmatch.fnmatchcase(snippet, p) for p in includes):
                raise ValueError('Nginx 主配置必须在 HTTP 块 include 标准 conf.d/*.conf')
        elif action == 'include':
            if not any(fnmatch.fnmatchcase(snippet, p) for p in includes):
                pos = positions[0]
                # Keep all original content; only add the official include.
                Path(main).write_text(source[:pos]+'\n    include '+snippet+';'+source[pos:])
        elif action == 'loaded':
            if '# configuration file '+snippet+':' not in text:
                raise ValueError('官方 Bouncer 配置未进入有效配置，网站尚未接入')
            if not re.search(r'\baccess_by_lua(?:_block|_file)?\b', text):
                raise ValueError('有效配置缺少 Web Bouncer 请求钩子')
        else:
            raise ValueError('未知宿主机配置检查')
    except (OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)


def rollback_added(args):
    before, after, package = args

    def names(path):
        data = json.loads(Path(path).read_text())
        if not isinstance(data, list) or any(not isinstance(x, dict) or not isinstance(x.get('name'), str) for x in data):
            raise ValueError('Bouncer 列表结构无效')
        return {x['name'] for x in data}

    try:
        for name in sorted(names(after)-names(before)):
            if re.fullmatch(re.escape(package)+r'-\d+', name):
                print(name)
    except (OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)


def validate_snapshot(args):
    data = json.loads(Path(args[0]).read_text())
    assert isinstance(data, list) and all(isinstance(x, dict) and isinstance(x.get('name'), str) for x in data)


def main(argv):
    action, *args = argv
    if action == 'config':
        config(args)
    elif action == 'rollback-added':
        rollback_added(args)
    elif action == 'validate-snapshot':
        validate_snapshot(args)
    else:
        raise SystemExit(2)


if __name__ == '__main__':
    main(sys.argv[1:])
