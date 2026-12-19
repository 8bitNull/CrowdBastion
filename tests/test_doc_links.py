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
        (self.root / 'docs' / 'guide.md').write_text('# Guide\n', encoding='utf-8')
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
                   '[anchor](#part)\n')
        self.write('SECURITY.md', '[guide](docs/guide.md?view=1)\n')
        self.write('docs/guide.md',
                   '[readme](../readme.md)\n[section](guide.md#part)\n'
                   '[rooted](/docs/image.png)\n[ref][r]\n\n[r]: ../SECURITY.md\n')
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
        self.assertIn('no missing relative targets', result.stdout)
        names = [path.relative_to(ROOT).as_posix()
                 for path in load_module().iter_documents(ROOT)]
        self.assertIn('readme.md', names)
        self.assertIn('SECURITY.md', names)
        self.assertIn('docs/README.md', names)
        self.assertTrue(all(not name.startswith('docs/superpowers/') for name in names))

    def test_inline_code_is_masked_but_links_on_same_line_remain_checked(self):
        module = load_module()
        targets = [target for _, target in module.extract_targets(
            '`[ignored](a.md)` and [real](b.md)')]
        self.assertEqual(targets, ['b.md'])


if __name__ == '__main__':
    unittest.main()
