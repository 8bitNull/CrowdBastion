#!/usr/bin/env python3
"""Check relative Markdown links and images in published documentation.

Scans ``readme.md``, ``SECURITY.md`` and ``docs/**/*.md``. Validates relative
Markdown inline links/images, reference-style link definitions and HTML
``href``/``src`` attributes by checking that the target exists relative to the
document (``/-rooted`` targets resolve from the repository root). Queries
(``?x=1``) are stripped before checking. For Markdown targets, fragments
(``path.md#anchor`` and same-document ``#anchor``) are also checked against the
GitHub-style heading slugs of the target document: ATX and Setext headings are
recognized (Setext underlines ``===``/``---`` count only after a plain paragraph
line, not inside fenced code blocks, lists, block quotes or tables), inline
Markdown markup and HTML tags are stripped while keeping tag text, text is
ASCII lowercased, punctuation removed (Chinese, letters, digits, spaces,
hyphens and underscores kept), spaces converted to ``-``, and duplicate
headings suffixed ``-1``, ``-2`` and so on (``A``/``A``/``A-1`` yields ``a``,
``a-1``, ``a-1-1``; ``A``/``A-1``/``A`` yields ``a``, ``a-1``, ``a-2``).

Ignored targets:

* External or non-file schemes (``http:``, ``https:``, ``mailto:``, ``tel:``,
  protocol-relative ``//...``) including any fragment they carry.
* Unpublished local-only locations documented in ``docs/repository-layout.md``:
  paths containing a ``tmp``, ``private-audit``, ``superpowers`` or
  ``local-files.json`` path component (for example ``/tmp/...``,
  ``private-audit/...`` or ``../superpowers/...``). Historical audit reports
  may point at evidence retained only on the original workstation; new public
  documents must not link to local-only files.

Content inside fenced code blocks and inline code spans is not parsed. Only the
standard library is used and the script is strictly read-only.

Exit status: 0 when every checked target and Markdown anchor exists, 1 when
targets or anchors are missing, 2 on scan or usage errors.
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
HEADING = re.compile(r'^[ \t]{0,3}#{1,6}[ \t]+(.+?)[ \t]*#*[ \t]*$')
SETEXT_UNDERLINE = re.compile(r'^[ \t]{0,3}(=+|-+)[ \t]*$')
LIST_OR_QUOTE = re.compile(r'^[ \t]{0,3}(?:>|(?:[-+*]|\d+[.)])(?:[ \t]+|$))')
THEMATIC_BREAK = re.compile(r'^[ \t]{0,3}(?:(?:\*[ \t]*){3,}|(?:-[ \t]*){3,}|(?:_[ \t]*){3,})$')
HTML_TAG = re.compile(r'</?[A-Za-z][A-Za-z0-9-]*(?:\s[^<>]*?)?\s*/?>')
ASCII_LOWER = str.maketrans('ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz')
LINK_TEXT = re.compile(r'!?\[([^\[\]]*)\]\([^)\n]*\)')
EMPHASIS_UNDERSCORE = re.compile(r'(?<!\w)_+|_+(?!\w)')
UNWANTED = re.compile(r'[^\w\s-]', re.UNICODE)

Problem = namedtuple('Problem', 'document line target')


def _mask_code_lines(text):
    """Return per-line masked text and whether each line is inside a fence."""
    lines = text.splitlines(keepends=True)
    masked = []
    fenced = []
    fence = None
    for line in lines:
        match = FENCE.match(line)
        if fence is not None:
            if match and match.group(1)[0] == fence[0] and len(match.group(1)) >= len(fence):
                fence = None
            masked.append(re.sub(r'[^\n]', ' ', line))
            fenced.append(True)
            continue
        if match:
            fence = match.group(1)
            masked.append(re.sub(r'[^\n]', ' ', line))
            fenced.append(True)
            continue
        masked.append(INLINE_CODE.sub(lambda m: ' ' * len(m.group(0)), line))
        fenced.append(False)
    return masked, fenced


def mask_code(text):
    """Blank fenced code blocks and inline code spans while preserving offsets."""
    masked, _ = _mask_code_lines(text)
    return ''.join(masked)


def is_external(target):
    return target.startswith('//') or bool(SCHEME.match(target))


def slugify(text):
    """Return a GitHub-style heading slug for one heading's text."""
    value = LINK_TEXT.sub(lambda m: m.group(1), text)
    value = HTML_TAG.sub('', value)
    value = value.replace('`', '')
    value = EMPHASIS_UNDERSCORE.sub('', value)
    value = value.translate(ASCII_LOWER)
    value = UNWANTED.sub('', value)
    value = value.strip().replace(' ', '-')
    return value


def _is_setext_paragraph(original, masked):
    """Return True when a line can be the text of a Setext heading."""
    if not original.strip():
        return False
    if masked.startswith('    ') or masked.startswith('\t'):
        return False
    stripped = masked.strip()
    if not stripped:
        return False
    if HEADING.match(masked) or SETEXT_UNDERLINE.match(masked):
        return False
    if THEMATIC_BREAK.match(masked) or LIST_OR_QUOTE.match(masked):
        return False
    if stripped.startswith('|'):
        return False
    return True


def heading_slugs(text):
    """Collect unique GitHub-style anchor slugs for ATX and Setext headings."""
    masked, fenced = _mask_code_lines(text)
    masked_text = ''.join(masked)
    original_lines = text.splitlines()
    masked_lines = masked_text.splitlines()
    slugs = set()
    counters = {}
    index = 0
    while index < len(original_lines):
        original = original_lines[index]
        masked_line = masked_lines[index]
        heading_text = None
        consumed = 1
        match = HEADING.match(masked_line)
        if match and not fenced[index]:
            original_match = HEADING.match(original)
            heading_text = original_match.group(1) if original_match else match.group(1)
        elif (index + 1 < len(original_lines)
              and not fenced[index]
              and not fenced[index + 1]
              and SETEXT_UNDERLINE.match(masked_lines[index + 1])
              and _is_setext_paragraph(original, masked_line)):
            heading_text = original.strip()
            consumed = 2
        if heading_text is not None:
            base = slugify(heading_text)
            slug = base
            if slug in slugs:
                number = counters.get(base, 1)
                while f'{base}-{number}' in slugs:
                    number += 1
                slug = f'{base}-{number}'
                counters[base] = number + 1
            else:
                counters.setdefault(base, 1)
            slugs.add(slug)
        index += consumed
    return slugs


def markdown_anchors(path):
    return heading_slugs(Path(path).read_text(encoding='utf-8'))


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
    """Return missing relative targets and anchors as Problem records."""
    root = Path(root).resolve()
    problems = []
    anchor_cache = {}

    def anchors_for(path):
        key = path.resolve()
        if key not in anchor_cache:
            anchor_cache[key] = markdown_anchors(key)
        return anchor_cache[key]

    for document in iter_documents(root):
        text = document.read_text(encoding='utf-8')
        relative = document.relative_to(root).as_posix()
        for offset, target in extract_targets(text):
            if is_external(target) or is_local_only(target):
                continue
            line = text.count('\n', 0, offset) + 1
            path_part, _, fragment = target.partition('#')
            path_part = unquote(path_part.split('?', 1)[0])
            fragment = unquote(fragment.split('?', 1)[0])
            if not path_part:
                if not fragment:
                    continue
                if fragment not in anchors_for(document):
                    problems.append(Problem(relative, line, target))
                continue
            if path_part.startswith('/'):
                candidate = root / path_part.lstrip('/')
            else:
                candidate = document.parent / path_part
            if not candidate.exists():
                problems.append(Problem(relative, line, target))
                continue
            if fragment and candidate.suffix.lower() == '.md' and candidate.is_file():
                if fragment not in anchors_for(candidate):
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
        print(f'Missing relative documentation targets or anchors ({len(problems)}):', file=sys.stderr)
        for item in problems:
            print(f'  {item.document}:{item.line}: {item.target}', file=sys.stderr)
        return 1
    print(f'Documentation links checked: {documents} files, no missing relative targets or anchors.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
