#!/usr/bin/env python3
"""Check relative Markdown links and images in published documentation.

Scans ``readme.md``, ``SECURITY.md`` and ``docs/**/*.md``. Validates relative
Markdown inline links/images, reference-style link definitions and HTML
``href``/``src`` attributes by checking that the target exists relative to the
document (``/-rooted`` targets resolve from the repository root). Fragments
(``#anchor``) and queries (``?x=1``) are stripped before checking.

Ignored targets:

* External or non-file schemes (``http:``, ``https:``, ``mailto:``, ``tel:``,
  protocol-relative ``//...``) and pure ``#anchor`` links.
* Unpublished local-only locations documented in ``docs/repository-layout.md``:
  paths containing a ``tmp``, ``private-audit``, ``superpowers`` or
  ``local-files.json`` path component (for example ``/tmp/...``,
  ``private-audit/...`` or ``../superpowers/...``). Historical audit reports
  may point at evidence retained only on the original workstation; new public
  documents must not link to local-only files.

Content inside fenced code blocks and inline code spans is not parsed. Only the
standard library is used and the script is strictly read-only.

Exit status: 0 when every checked target exists, 1 when targets are missing,
2 on scan or usage errors.
"""
import argparse
from collections import namedtuple
import re
import sys
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
TOP_LEVEL = ('readme.md', 'SECURITY.md')

LINK = re.compile(r'!?\[(?:[^\[\]\\]|\\.|\[[^\[\]]*\])*\]\(([^)\n]+)\)')
REF_DEF = re.compile(r'^[ \t]{0,3}\[[^\]]+\]:[ \t]*(<[^>\n]*>|\S+)', re.M)
HTML_ATTR = re.compile(r'(?<![\w-])(?:href|src)\s*=\s*(?:"([^"]*)"|\'([^\']*)\')', re.I)
SCHEME = re.compile(r'^[A-Za-z][A-Za-z0-9+.-]*:')
FENCE = re.compile(r'^[ \t]{0,3}(`{3,}|~{3,})')
INLINE_CODE = re.compile(r'(`+)([^`\n]*?)\1')

Problem = namedtuple('Problem', 'document line target')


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


def is_external(target):
    return target.startswith('//') or target.startswith('#') or bool(SCHEME.match(target))


def is_local_only(target):
    normalized = target.split('#', 1)[0].split('?', 1)[0].replace('\\', '/')
    if normalized.startswith('tmp/') or normalized.startswith('/tmp/') or '/tmp/' in normalized:
        return True
    parts = [part for part in normalized.split('/') if part not in ('', '.')]
    if 'private-audit' in parts or 'local-files.json' in parts or 'superpowers' in parts:
        return True
    return False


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


def iter_documents(root):
    root = Path(root)
    documents = [root / name for name in TOP_LEVEL if (root / name).is_file()]
    docs = root / 'docs'
    if docs.is_dir():
        for path in sorted(docs.rglob('*.md')):
            if not path.is_file():
                continue
            relative = path.relative_to(root)
            if relative.parts[:2] == ('docs', 'superpowers'):
                continue
            documents.append(path)
    return documents


def check(root=ROOT):
    """Return missing relative targets as Problem(document, line, target)."""
    root = Path(root).resolve()
    problems = []
    for document in iter_documents(root):
        text = document.read_text(encoding='utf-8')
        relative = document.relative_to(root).as_posix()
        for offset, target in extract_targets(text):
            if is_external(target) or is_local_only(target):
                continue
            path_part = unquote(target.split('#', 1)[0].split('?', 1)[0])
            if not path_part:
                continue
            if path_part.startswith('/'):
                candidate = root / path_part.lstrip('/')
            else:
                candidate = document.parent / path_part
            if not candidate.exists():
                line = text.count('\n', 0, offset) + 1
                problems.append(Problem(relative, line, target))
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description='Check relative documentation links.')
    parser.add_argument('--root', type=Path, default=ROOT, help='repository root to scan')
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        problems = check(root)
        documents = len(iter_documents(root))
    except (OSError, UnicodeError) as exc:
        print(f'doc link check error: {exc}', file=sys.stderr)
        return 2
    if problems:
        print(f'Missing relative documentation targets ({len(problems)}):', file=sys.stderr)
        for item in problems:
            print(f'  {item.document}:{item.line}: {item.target}', file=sys.stderr)
        return 1
    print(f'Documentation links checked: {documents} files, no missing relative targets.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
