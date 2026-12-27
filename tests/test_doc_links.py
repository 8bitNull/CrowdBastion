"""Relative documentation link guard for published Markdown files."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'tools' / 'check-doc-links.py'


def load_module():
    spec = importlib.util.spec_from_file_location('check_doc_links', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DocumentationLinkCheck(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='crowdbastion-doc-links-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / 'docs').mkdir()
        (self.root / 'docs' / 'guide.md').write_text('# Guide\n\n## Part\n', encoding='utf-8')
        (self.root / 'docs' / 'image.png').write_bytes(b'png')

    def write(self, relative, text):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')

    def run_checker(self):
        return subprocess.run([sys.executable, str(SCRIPT), '--root', str(self.root)],
                              text=True, capture_output=True, timeout=10)

    def test_valid_links_images_and_root_relative_targets_pass(self):
        self.write('readme.md',
                   '[guide](docs/guide.md)\n![image](docs/image.png "title")\n'
                   '<a href="docs/guide.md#part">html</a>\n'
                   '[anchor](#part)\n\n## Part\n')
        self.write('SECURITY.md', '[guide](docs/guide.md?view=1)\n')
        self.write('docs/guide.md',
                   '[readme](../readme.md)\n[section](guide.md#part)\n'
                   '[rooted](/docs/image.png)\n[ref][r]\n\n[r]: ../SECURITY.md\n'
                   '\n## Part\n')
        result = self.run_checker()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('3 files', result.stdout)

    def test_broken_relative_links_fail_with_document_and_line(self):
        self.write('readme.md', 'Intro\n[missing](docs/missing.md)\n')
        self.write('SECURITY.md', '<img src="docs/missing.png">\n')
        self.write('docs/guide.md', '[outside](../missing.md)\n[ref][r]\n\n[r]: ../also-missing.md\n')
        result = self.run_checker()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('readme.md:2: docs/missing.md', result.stderr)
        self.assertIn('SECURITY.md:1: docs/missing.png', result.stderr)
        self.assertIn('docs/guide.md:1: ../missing.md', result.stderr)
        self.assertIn('docs/guide.md:4: ../also-missing.md', result.stderr)

    def test_external_links_local_only_targets_and_code_samples_are_ignored(self):
        self.write('readme.md',
                   '[web](https://example.com/x) [http](http://example.com) '
                   '[mail](mailto:test@example.com) [tel](tel:+100) '
                   '[proto](//example.com/x) [anchor](#section)\n'
                   '## Section\n'
                   '[tmp](/tmp/missing.json) [tmp2](../../tmp/missing)\n'
                   '[private](../private-audit/missing.txt) '
                   '[files](private-audit/local-files.json)\n'
                   '[plan](../superpowers/plans/missing.md)\n'
                   '`[sample](docs/missing.md)`\n'
                   '```markdown\n[fenced](docs/missing.md)\n```\n')
        self.write('docs/guide.md', '[tmp](/tmp/evidence.json)\n')
        result = self.run_checker()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_current_repository_documentation_has_no_broken_relative_links(self):
        result = subprocess.run([sys.executable, str(SCRIPT)], cwd=ROOT,
                                text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('no missing relative targets or anchors', result.stdout)
        names = [path.relative_to(ROOT).as_posix()
                 for path in load_module().iter_documents(ROOT)]
        self.assertIn('readme.md', names)
        self.assertIn('SECURITY.md', names)
        self.assertIn('docs/README.md', names)
        self.assertTrue(all(not name.startswith('docs/superpowers/') for name in names))

    def test_valid_chinese_and_duplicate_anchors_pass(self):
        self.write('readme.md',
                   '[a](docs/guide.md#防火墙后端与续封检查)\n'
                   '[b](docs/guide.md#web-bouncer-与环境适配)\n'
                   '[c](docs/guide.md#重复标题-1)\n'
                   '[d](docs/guide.md#重复标题-2)\n'
                   '[same](#本地标题)\n\n## 本地标题\n')
        self.write('docs/guide.md',
                   '# Guide\n\n## 防火墙后端与续封检查\n\n'
                   '## Web Bouncer 与环境适配\n\n'
                   '## 重复标题\n\n## 重复标题\n\n## 重复标题\n')
        result = self.run_checker()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_missing_anchor_fails_with_document_and_line(self):
        self.write('readme.md',
                   'Intro\n[bad](docs/guide.md#不存在)\n[bad2](#也不存在)\n')
        result = self.run_checker()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('readme.md:2: docs/guide.md#不存在', result.stderr)
        self.assertIn('readme.md:3: #也不存在', result.stderr)

    def test_headings_inside_code_blocks_are_not_anchors(self):
        self.write('readme.md',
                   '[fake](docs/guide.md#代码标题)\n'
                   '```markdown\n## 代码标题\n```\n'
                   '`## 行内标题`\n')
        self.write('docs/guide.md',
                   '# Guide\n\n```markdown\n## 代码标题\n```\n')
        result = self.run_checker()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('readme.md:1: docs/guide.md#代码标题', result.stderr)

    def test_external_url_with_fragment_is_not_checked(self):
        self.write('readme.md',
                   '[web](https://example.com/page#missing-anchor)\n'
                   '[proto](//example.com/page#missing-anchor)\n')
        result = self.run_checker()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_setext_headings_generate_anchors(self):
        self.write('readme.md',
                   '[h1](docs/guide.md#setext-one)\n'
                   '[h2](docs/guide.md#setext-two)\n'
                   '[inline](docs/guide.md#inline-code-heading)\n')
        self.write('docs/guide.md',
                   '# Guide\n\nSetext One\n==========\n\n'
                   'Setext Two\n----------\n\n'
                   'Inline `code` Heading\n--------------------\n')
        result = self.run_checker()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_setext_underline_in_fenced_code_and_non_paragraph_is_ignored(self):
        self.write('readme.md',
                   '[fenced](docs/guide.md#fenced-title)\n'
                   '[rule](docs/guide.md#thematic-break)\n'
                   '[list](docs/guide.md#list-item)\n'
                   '[quote](docs/guide.md#quoted-text)\n')
        self.write('docs/guide.md',
                   '# Guide\n\n'
                   '```text\nFenced Title\n------------\n```\n\n'
                   '---\n\n'
                   '- List Item\n------------\n\n'
                   '> Quoted Text\n--------------\n')
        result = self.run_checker()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        for anchor in ('fenced-title', 'thematic-break', 'list-item', 'quoted-text'):
            self.assertIn(f'docs/guide.md#{anchor}', result.stderr)

    def test_html_tags_are_stripped_from_heading_slugs(self):
        self.write('readme.md',
                   '[code](docs/guide.md#foo-bar)\n'
                   '[em](docs/guide.md#baz-qux)\n'
                   '[self](docs/guide.md#linebreak)\n')
        self.write('docs/guide.md',
                   '# Guide\n\n'
                   '## Foo <code>bar</code>\n\n'
                   '## <em>Baz</em> qux\n\n'
                   '## Line<br/>Break\n')
        result = self.run_checker()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_non_tag_angle_brackets_are_not_stripped(self):
        module = load_module()
        self.assertEqual(module.slugify('a < b and c > d'), 'a--b-and-c--d')
        self.assertEqual(module.slugify('x <code>y</code> z'), 'x-y-z')

    def test_duplicate_heading_suffixes_follow_github_order(self):
        module = load_module()
        self.assertEqual(
            module.heading_slugs('## A\n## A\n## A-1\n'),
            {'a', 'a-1', 'a-1-1'},
        )
        self.assertEqual(
            module.heading_slugs('## A\n## A-1\n## A\n'),
            {'a', 'a-1', 'a-2'},
        )

    def test_inline_code_is_masked_but_links_on_same_line_remain_checked(self):
        module = load_module()
        targets = [target for _, target in module.extract_targets(
            '`[ignored](a.md)` and [real](b.md)')]
        self.assertEqual(targets, ['b.md'])


if __name__ == '__main__':
    unittest.main()
