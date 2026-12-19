#!/usr/bin/env python3
"""Check that every historical audit report is referenced by a documentation index.

Scans ``docs/audit/*.md`` (excluding ``README.md`` and ``REPORT_TEMPLATE.md``)
and verifies that each report file name is linked as a relative Markdown link
target from at least one of the index documents:

* ``docs/audit/README.md``
* ``docs/README.md``
* ``docs/verification.md``
* ``readme.md``

A report counts as indexed when an inline Markdown link, a reference-style
link definition or an HTML ``href`` attribute in one of those documents
resolves (relative to that document) to ``docs/audit/<report name>``.
Content inside fenced code blocks and inline code spans is ignored so a mere
code sample never satisfies the check. Only the standard library is used and
the script is strictly read-only.

Exit status: 0 when every report is indexed, 1 when reports are unindexed,
2 on scan or usage errors.
"""
import argparse
import re
import sys
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
AUDIT_DIR = ('docs', 'audit')
EXCLUDED = {'README.md', 'REPORT_TEMPLATE.md'}
INDEX_DOCUMENTS = ('docs/audit/README.md', 'docs/README.md', 'docs/verification.md', 'readme.md')

LINK = re.compile(r'!?\[(?:[^\[\]\\]|\\.|\[[^\[\]]*\])*\]\(([^)\n]+)\)')
REF_DEF = re.compile(r'^[ \t]{0,3}\[[^\]]+\]:[ \t]*(<[^>\n]*>|\S+)', re.M)
HTML_ATTR = re.compile(r'(?<![\w-])(?:href|src)\s*=\s*(?:"([^"]*)"|\'([^\']*)\')', re.I)
SCHEME = re.compile(r'^[A-Za-z][A-Za-z0-9+.-]*:')
FENCE = re.compile(r'^[ \t]{0,3}(`{3,}|~{3,})')
INLINE_CODE = re.compile(r'(`+)([^`\n]*?)\1')


def mask_code(text):
    """Blank fenced code blocks and inline code spans while preserving offsets."""
    lines = text.splitlines(keepends=True)
    masked = []
    fence = None
    for line in lines:
        match = FENCE.match(line)
        if fence is not None:
            if match and match.group(1)[0] == fence[0] and len(match.group(1)) >= len(fence):
                fence = None
            masked.append(re.sub(r'[^\n]', ' ', line))
            continue
        if match:
            fence = match.group(1)
            masked.append(re.sub(r'[^\n]', ' ', line))
            continue
        masked.append(INLINE_CODE.sub(lambda m: ' ' * len(m.group(0)), line))
    return ''.join(masked)


def extract_targets(text):
    """Yield (offset, target) pairs from markdown links, definitions and HTML."""
    masked = mask_code(text)
    for match in LINK.finditer(masked):
        value = match.group(1).strip()
        if value.startswith('<') and '>' in value:
            value = value[1:value.index('>')]
        else:
            value = value.split(None, 1)[0] if value else ''
        if value:
            yield match.start(), value
    for match in REF_DEF.finditer(masked):
        value = match.group(1).strip()
        if value.startswith('<') and value.endswith('>'):
            value = value[1:-1]
        if value:
            yield match.start(), value
    for match in HTML_ATTR.finditer(masked):
        value = match.group(1) if match.group(1) is not None else match.group(2)
        value = (value or '').strip()
        if value:
            yield match.start(), value


def is_external(target):
    return target.startswith('//') or target.startswith('#') or bool(SCHEME.match(target))


def audited_reports(root):
    root = Path(root)
    directory = root.joinpath(*AUDIT_DIR)
    if not directory.is_dir():
        return []
    return sorted(path.name for path in directory.glob('*.md')
                  if path.is_file() and path.name not in EXCLUDED)


def indexed_reports(root):
    """Return the set of audit report names linked from the index documents."""
    root = Path(root).resolve()
    audit = root.joinpath(*AUDIT_DIR)
    indexed = set()
    for relative in INDEX_DOCUMENTS:
        document = root / relative
        if not document.is_file():
            continue
        text = document.read_text(encoding='utf-8')
        for _, target in extract_targets(text):
            if is_external(target):
                continue
            path_part = unquote(target.split('#', 1)[0].split('?', 1)[0])
            if not path_part:
                continue
            candidate = root / path_part.lstrip('/') if path_part.startswith('/') else document.parent / path_part
            try:
                resolved = candidate.resolve()
            except OSError:
                continue
            if resolved.parent == audit.resolve() and resolved.name.endswith('.md'):
                indexed.add(resolved.name)
    return indexed


def check(root=ROOT):
    """Return the sorted list of audit report names missing from every index."""
    reports = audited_reports(root)
    indexed = indexed_reports(root)
    return [name for name in reports if name not in indexed]


def main(argv=None):
    parser = argparse.ArgumentParser(description='Check that every audit report is indexed.')
    parser.add_argument('--root', type=Path, default=ROOT, help='repository root to scan')
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        reports = audited_reports(root)
        missing = check(root)
    except (OSError, UnicodeError) as exc:
        print(f'audit index check error: {exc}', file=sys.stderr)
        return 2
    if missing:
        print(f'Unindexed audit reports ({len(missing)}):', file=sys.stderr)
        for name in missing:
            print(f'  docs/audit/{name}', file=sys.stderr)
        return 1
    print(f'Audit reports checked: {len(reports)} files, all referenced by index documents.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
