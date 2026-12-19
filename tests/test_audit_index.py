"""Audit report index guard: every docs/audit report is referenced by an index document."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'tools' / 'check-audit-index.py'


def load_module():
    spec = importlib.util.spec_from_file_location('check_audit_index', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class AuditIndexCheck(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='crowdbastion-audit-index-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / 'docs' / 'audit').mkdir(parents=True)
        self.write('docs/audit/README.md', '# 验收索引\n')
        self.write('docs/README.md', '# 文档索引\n')
        self.write('docs/verification.md', '# 验证记录\n')
        self.write('readme.md', '# 项目\n')

    def write(self, relative, text):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')

    def run_checker(self):
        return subprocess.run([sys.executable, str(SCRIPT), '--root', str(self.root)],
                              text=True, capture_output=True, timeout=10)

    def test_fully_indexed_reports_return_zero(self):
        self.write('docs/audit/2026-01-01-first.md', '# first\n')
        self.write('docs/audit/2026-01-02-second.md', '# second\n')
        self.write('docs/audit/2026-01-03-third.md', '# third\n')
        self.write('docs/audit/2026-01-04-fourth.md', '# fourth\n')
        # README + template are excluded from the report count.
        self.write('docs/audit/README.md', '# 验收索引\n- [first](2026-01-01-first.md)\n')
        self.write('docs/audit/REPORT_TEMPLATE.md', '# 模板\n')
        # Any one of the index documents is enough, with or without fragment.
        self.write('docs/README.md', '# 文档索引\n[second](audit/2026-01-02-second.md#part)\n')
        self.write('docs/verification.md', '# 验证记录\n[third](audit/2026-01-03-third.md)\n')
        self.write('readme.md', '# 项目\n[fourth](docs/audit/2026-01-04-fourth.md)\n')
        result = self.run_checker()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('4 files', result.stdout)

    def test_unindexed_report_returns_nonzero_with_list(self):
        self.write('docs/audit/2026-01-01-indexed.md', '# indexed\n')
        self.write('docs/audit/2026-01-02-missing.md', '# missing\n')
        # Backticked or fenced paths are code samples, not links.
        self.write('docs/audit/README.md',
                   '# 验收索引\n- [indexed](2026-01-01-indexed.md)\n'
                   '`2026-01-02-missing.md`\n```markdown\n[missing](2026-01-02-missing.md)\n```\n')
        self.write('readme.md', '# 项目\n示例 2026-01-02-missing.md 不是链接\n')
        result = self.run_checker()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('Unindexed audit reports (1)', result.stderr)
        self.assertIn('docs/audit/2026-01-02-missing.md', result.stderr)
        self.assertNotIn('2026-01-01-indexed.md', result.stderr)

    def test_repository_audit_reports_are_all_indexed(self):
        result = subprocess.run([sys.executable, str(SCRIPT)], cwd=ROOT,
                                text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('all referenced by index documents', result.stdout)
        names = load_module().audited_reports(ROOT)
        self.assertTrue(names)
        self.assertNotIn('README.md', names)
        self.assertNotIn('REPORT_TEMPLATE.md', names)
        self.assertTrue(all(not name.startswith('2026-') or name.endswith('.md') for name in names))


if __name__ == '__main__':
    unittest.main()
