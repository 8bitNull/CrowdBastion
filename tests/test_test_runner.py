"""Contracts for shared fixtures and the local test entrypoint."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class WorkflowFixtureContract(unittest.TestCase):
    def test_fixture_has_no_discoverable_test_case_or_test_method(self):
        spec = importlib.util.find_spec('workflow_fixture')
        self.assertIsNotNone(spec, 'shared fixture must be independent of test classes')
        module = __import__('workflow_fixture')
        fixture = module.WorkflowFixtureMixin
        self.assertFalse(issubclass(fixture, unittest.TestCase))
        self.assertFalse(any(name.startswith('test_') for name in dir(fixture)))
        self.assertEqual(unittest.defaultTestLoader.loadTestsFromModule(module).countTestCases(), 0)

import json
import subprocess
import sys
import tempfile


class TestEntrypoint(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='crowdbastion-test-entrypoint-')
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.tests = self.base / 'tests'
        self.tests.mkdir()
        self.marker = self.base / 'executed'
        for name in ('core', 'quick', 'normal', 'integration', 'archive'):
            (self.tests / f'test_{name}.py').write_text(
                'import unittest\nfrom pathlib import Path\n'
                'class Case(unittest.TestCase):\n'
                f'    def test_{name}(self):\n'
                f'        Path({str(self.marker)!r}).write_text({name!r})\n')
        self.manifest = self.base / 'tiers.json'
        self.config = {'version': 1, 'core': ['test_core'], 'quick': ['test_quick'],
                       'integration': ['test_integration'], 'archive': ['test_archive']}
        self.manifest.write_text(json.dumps(self.config))

    def run_entrypoint(self, *args):
        # Separate interpreters prevent unittest discovery caching temporary modules.
        bootstrap = ('import sys;sys.path.insert(0,sys.argv[1]);import run_tests;'
                     'raise SystemExit(run_tests.main(sys.argv[4:],'
                     'test_dir=sys.argv[2],tiers_path=sys.argv[3]))')
        result = subprocess.run([sys.executable, '-c', bootstrap, str(ROOT/'tests'),
                                 str(self.tests), str(self.manifest), *args],
                                text=True, capture_output=True, timeout=10)
        return result

    def test_tiers_and_module_filters_list_without_running_setup(self):
        for tier, count in (('full', 5), ('core', 1), ('quick', 1), ('integration', 1), ('archive', 1)):
            with self.subTest(tier=tier):
                result = self.run_entrypoint('--tier', tier, '--list')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(len(result.stdout.splitlines()), count)
                if tier != 'full':
                    self.assertIn(f'test_{tier}.Case.test_{tier}', result.stdout)
                self.assertFalse(self.marker.exists())
        result = self.run_entrypoint('--module', 'test_normal', '--list')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), 'test_normal.Case.test_normal')

    def test_default_runs_full_suite_and_writes_per_test_timings(self):
        report = self.base / 'results' / 'timings.json'
        result = self.run_entrypoint('--timings', str(report), '--top', '1')
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(report.read_text())
        self.assertEqual(data['counts']['run'], 5)
        self.assertTrue(data['accepted'])
        self.assertEqual(len(data['tests']), 5)
        self.assertEqual({row['status'] for row in data['tests']}, {'passed'})
        self.assertTrue(all(row['seconds'] >= 0 for row in data['tests']))
        self.assertGreaterEqual(data['seconds'], 0)
        self.assertTrue(self.marker.exists())

    def test_failures_subtests_and_fixture_errors_cannot_be_reported_as_success(self):
        (self.tests/'test_bad.py').write_text('''import unittest
class Failures(unittest.TestCase):
    def test_subtest(self):
        with self.subTest(value=1): self.assertEqual(1, 2)
    def test_error(self):
        raise RuntimeError('intentional test error')
''')
        (self.tests/'test_fixture.py').write_text('''import unittest
def setUpModule(): raise RuntimeError('intentional fixture error')
class Fixture(unittest.TestCase):
    def test_not_run(self): pass
''')
        report = self.base/'timings.json'
        result = self.run_entrypoint('--timings', str(report))
        self.assertEqual(result.returncode, 1, result.stderr)
        data = json.loads(report.read_text())
        self.assertFalse(data['accepted'])
        self.assertEqual(data['counts']['failures'], 1)
        self.assertEqual(data['counts']['errors'], 2)
        self.assertIn('failed', {row['status'] for row in data['tests']})
        self.assertIn('error', {row['status'] for row in data['tests']})
        fixture = next(row for row in data['tests'] if 'setUpModule' in row['id'])
        self.assertIsNone(fixture['seconds'])

    def test_skip_reason_is_visible_and_strict_mode_rejects_skips(self):
        (self.tests/'test_skipped.py').write_text('''import unittest
class Optional(unittest.TestCase):
    @unittest.skip('official binary unavailable')
    def test_optional(self): pass
''')
        for strict, expected in ((False, 0), (True, 1)):
            with self.subTest(strict=strict):
                report = self.base/'timings.json'
                args = ['--timings', str(report)]
                if strict: args.append('--require-no-skips')
                result = self.run_entrypoint(*args)
                self.assertEqual(result.returncode, expected, result.stderr)
                data = json.loads(report.read_text())
                self.assertEqual(data['counts']['skipped'], 1)
                self.assertEqual(data['accepted'], not strict)
                row = next(row for row in data['tests'] if row['status'] == 'skipped')
                self.assertEqual(row['skip_reasons'], ['official binary unavailable'])
                self.assertIn('official binary unavailable', result.stderr)

    def test_invalid_manifest_or_unknown_module_fails_before_running(self):
        variants = [dict(self.config, quick=['test_typo']),
                    dict(self.config, quick=['test_quick', 'test_quick']),
                    dict(self.config, integration=['test_quick']),
                    dict(self.config, core=['test_archive']),
                    dict(self.config, archive=['test_core']),
                    {key: value for key, value in self.config.items() if key != 'core'},
                    dict(self.config, core='test_core'),
                    dict(self.config, quick='test_quick'),
                    dict(self.config, version=2)]
        for config in variants:
            with self.subTest(config=config):
                self.manifest.write_text(json.dumps(config))
                result = self.run_entrypoint('--list')
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(self.marker.exists())
        self.manifest.write_text(json.dumps(self.config))
        result = self.run_entrypoint('--module', 'test_missing')
        self.assertEqual(result.returncode, 2, result.stderr)
        result = self.run_entrypoint('--tier', 'unknown', '--list')
        self.assertEqual(result.returncode, 2)
        result = self.run_entrypoint('--tier', 'core', '--module', 'test_missing', '--list')
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertFalse(self.marker.exists())

    def test_empty_selection_and_broken_import_are_not_successful(self):
        result = self.run_entrypoint('--tier', 'quick', '--module', 'test_normal')
        self.assertEqual(result.returncode, 2, result.stderr)
        (self.tests/'test_broken.py').write_text('raise ImportError("broken dependency")\n')
        result = self.run_entrypoint('--tier', 'quick', '--list')
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn('broken dependency', result.stderr)

    def test_expected_failure_and_unexpected_success_preserve_unittest_semantics(self):
        (self.tests/'test_expected.py').write_text('''import unittest
class Expected(unittest.TestCase):
    @unittest.expectedFailure
    def test_expected(self): self.fail('known')
    @unittest.expectedFailure
    def test_unexpected(self): pass
''')
        report = self.base/'timings.json'
        result = self.run_entrypoint('--timings', str(report))
        self.assertEqual(result.returncode, 1, result.stderr)
        data = json.loads(report.read_text())
        self.assertEqual(data['counts']['expected_failures'], 1)
        self.assertEqual(data['counts']['unexpected_successes'], 1)
        self.assertIn('unexpected_success', {row['status'] for row in data['tests']})

    def test_repository_manifest_layers_are_valid_and_core_lists_only_assigned_modules(self):
        manifest = json.loads((ROOT / 'tests' / 'test_tiers.json').read_text())
        self.assertEqual(set(manifest), {'version', 'core', 'quick', 'integration', 'archive'})
        self.assertEqual(manifest['version'], 1)
        seen = set()
        for tier in ('core', 'quick', 'integration', 'archive'):
            modules = manifest[tier]
            self.assertIsInstance(modules, list)
            self.assertTrue(modules, tier)
            self.assertEqual(len(modules), len(set(modules)), tier)
            self.assertFalse(seen & set(modules), tier)
            seen.update(modules)
        available = {path.stem for path in (ROOT / 'tests').glob('test_*.py')}
        self.assertEqual(seen - available, set())
        result = subprocess.run(
            [sys.executable, str(ROOT / 'tests' / 'run_tests.py'), '--tier', 'core', '--list'],
            text=True, capture_output=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        listed = result.stdout.splitlines()
        self.assertTrue(listed)
        self.assertEqual({line.split('.')[0] for line in listed}, set(manifest['core']))

    def test_unwritable_timing_report_is_an_error(self):
        # A directory at the requested filename also fails reliably as root.
        result = self.run_entrypoint('--timings', str(self.tests))
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn('report', result.stderr.lower())

    def add_multi_module_fixture(self):
        """Add a deterministic multi-module fixture with isolated side-effect markers."""
        self.markers = {}
        for name in ('alpha', 'beta', 'gamma'):
            marker = self.base / f'marker_{name}'
            self.markers[name] = marker
            (self.tests / f'test_{name}.py').write_text(
                'import unittest\nfrom pathlib import Path\n'
                'class Case(unittest.TestCase):\n'
                f'    def test_{name}_one(self):\n'
                f'        with Path({str(marker)!r}).open("a") as handle:\n'
                f'            handle.write({name + "-one"!r} + "\\n")\n'
                f'    def test_{name}_two(self):\n'
                f'        with Path({str(marker)!r}).open("a") as handle:\n'
                f'            handle.write({name + "-two"!r} + "\\n")\n')
        self.config = {'version': 1, 'core': ['test_alpha', 'test_beta', 'test_gamma'],
                       'quick': ['test_quick'], 'integration': ['test_integration'],
                       'archive': ['test_archive']}
        self.manifest.write_text(json.dumps(self.config))

    def test_parallel_jobs_matches_serial_structure_and_side_effects(self):
        self.add_multi_module_fixture()
        serial_report = self.base / 'serial.json'
        parallel_report = self.base / 'parallel.json'
        serial = self.run_entrypoint('--tier', 'core', '--timings', str(serial_report))
        self.assertEqual(serial.returncode, 0, serial.stderr)
        serial_markers = {name: path.read_text() for name, path in self.markers.items()}
        for path in self.markers.values():
            path.unlink()
        parallel = self.run_entrypoint('--tier', 'core', '--jobs', '2', '--timings', str(parallel_report))
        self.assertEqual(parallel.returncode, 0, parallel.stderr)
        data = json.loads(parallel_report.read_text())
        baseline = json.loads(serial_report.read_text())
        self.assertEqual(set(data), {'version', 'tier', 'modules', 'seconds', 'accepted',
                                     'require_no_skips', 'counts', 'tests'})
        self.assertEqual(data['version'], 1)
        self.assertEqual(data['tier'], 'core')
        self.assertEqual(data['modules'], [])
        self.assertTrue(data['accepted'])
        self.assertEqual(data['counts'], {'run': 6, 'failures': 0, 'errors': 0, 'skipped': 0,
                                          'expected_failures': 0, 'unexpected_successes': 0})
        self.assertEqual(data['counts'], baseline['counts'])
        self.assertEqual([row['id'] for row in data['tests']], [row['id'] for row in baseline['tests']])
        self.assertEqual({row['status'] for row in data['tests']}, {'passed'})
        self.assertTrue(all(row['seconds'] >= 0 for row in data['tests']))
        self.assertTrue(all(row['skip_reasons'] == [] for row in data['tests']))
        self.assertGreaterEqual(data['seconds'], 0)
        self.assertEqual({name: path.read_text() for name, path in self.markers.items()},
                         serial_markers)
        again = self.run_entrypoint('--tier', 'core', '--jobs', '3')
        self.assertEqual(again.returncode, 0, again.stderr)

    def test_parallel_jobs_reports_failures_fixture_errors_and_strict_skips(self):
        (self.tests / 'test_bad.py').write_text('''import unittest
class Failures(unittest.TestCase):
    def test_subtest(self):
        with self.subTest(value=1): self.assertEqual(1, 2)
    def test_error(self):
        raise RuntimeError('intentional parallel error')
''')
        (self.tests / 'test_fixture.py').write_text('''import unittest
def setUpModule(): raise RuntimeError('intentional parallel fixture error')
class Fixture(unittest.TestCase):
    def test_not_run(self): pass
''')
        (self.tests / 'test_skipped.py').write_text('''import unittest
class Optional(unittest.TestCase):
    @unittest.skip('official binary unavailable')
    def test_optional(self): pass
''')
        report = self.base / 'timings.json'
        result = self.run_entrypoint('--tier', 'full', '--jobs', '3', '--timings', str(report))
        self.assertEqual(result.returncode, 1, result.stderr)
        data = json.loads(report.read_text())
        self.assertFalse(data['accepted'])
        self.assertEqual(data['counts']['failures'], 1)
        self.assertEqual(data['counts']['errors'], 2)
        self.assertEqual(data['counts']['skipped'], 1)
        self.assertIn('failed', {row['status'] for row in data['tests']})
        self.assertIn('error', {row['status'] for row in data['tests']})
        fixture = next(row for row in data['tests'] if 'setUpModule' in row['id'])
        self.assertIsNone(fixture['seconds'])
        self.assertIn('official binary unavailable', result.stderr)
        self.assertIn('intentional parallel error', result.stderr)
        self.assertIn('intentional parallel fixture error', result.stderr)
        strict = self.run_entrypoint('--tier', 'full', '--jobs', '2', '--require-no-skips',
                                     '--timings', str(report))
        self.assertEqual(strict.returncode, 1, strict.stderr)
        strict_data = json.loads(report.read_text())
        self.assertFalse(strict_data['accepted'])
        self.assertIn('Required checks skipped', strict.stderr)
        self.assertIn('Skipped checks:', strict.stderr)
        # Without failures, strict mode alone must still reject a skip.
        (self.tests / 'test_bad.py').unlink()
        (self.tests / 'test_fixture.py').unlink()
        strict = self.run_entrypoint('--tier', 'full', '--jobs', '2', '--require-no-skips',
                                     '--timings', str(report))
        self.assertEqual(strict.returncode, 1, strict.stderr)
        strict_data = json.loads(report.read_text())
        self.assertFalse(strict_data['accepted'])
        self.assertEqual(strict_data['counts']['skipped'], 1)

    def test_parallel_jobs_large_child_output_does_not_deadlock(self):
        noisy = self.tests / 'test_noisy.py'
        noisy.write_text(
            'import sys, unittest\n'
            'class Noisy(unittest.TestCase):\n'
            '    def test_noisy(self):\n'
            "        sys.stdout.write('o' * 500000 + '\\n')\n"
            "        sys.stderr.write('e' * 500000 + '\\n')\n")
        report = self.base / 'noisy.json'
        result = self.run_entrypoint('--tier', 'full', '--module', 'test_noisy', '--jobs', '2',
                                     '--timings', str(report))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('o' * 500000, result.stdout)
        self.assertIn('e' * 500000, result.stderr)
        data = json.loads(report.read_text())
        self.assertTrue(data['accepted'])
        self.assertEqual(data['counts']['run'], 1)
        self.assertEqual(data['tests'][0]['status'], 'passed')

    def test_invalid_jobs_and_parallel_list_keep_cli_contract(self):
        for value in ('0', '-1', 'abc'):
            with self.subTest(jobs=value):
                result = self.run_entrypoint('--jobs', value)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(self.marker.exists())
        result = self.run_entrypoint('--jobs', '2', '--list')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(result.stdout.splitlines()), 5)
        self.assertFalse(self.marker.exists())
        result = self.run_entrypoint('--jobs', '2', '--list', '--timings', str(self.base / 'x.json'))
        self.assertEqual(result.returncode, 2, result.stderr)

    def test_parallel_jobs_are_deterministic_and_surface_child_crash(self):
        self.add_multi_module_fixture()
        first = self.base / 'first.json'
        second = self.base / 'second.json'
        self.assertEqual(self.run_entrypoint('--tier', 'core', '--jobs', '2', '--timings', str(first)).returncode, 0)
        self.assertEqual(self.run_entrypoint('--tier', 'core', '--jobs', '2', '--timings', str(second)).returncode, 0)
        one = json.loads(first.read_text())
        two = json.loads(second.read_text())
        ids_one = [row['id'] for row in one['tests']]
        ids_two = [row['id'] for row in two['tests']]
        self.assertEqual(ids_one, ids_two)
        self.assertEqual(len(set(ids_one)), 6)
        self.assertEqual(one['counts'], two['counts'])
        # A child that dies without writing a report is an infrastructure error (2), not success.
        (self.tests / 'test_crash.py').write_text(
            'import os, unittest\nclass Crash(unittest.TestCase):\n'
            '    def test_crash(self): os._exit(7)\n')
        result = self.run_entrypoint('--tier', 'full', '--module', 'test_alpha', '--module', 'test_crash',
                                     '--jobs', '2', '--timings', str(self.base / 'crash.json'))
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn('test_crash', result.stderr)
        self.assertIn('7', result.stderr)
        self.assertFalse((self.base / 'crash.json').exists())



import contextlib
import importlib.util
import io
import os
import types
from unittest import mock


def load_run_tests_module():
    spec = importlib.util.spec_from_file_location('crowdbastion_run_tests_under_test', ROOT / 'tests' / 'run_tests.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ParallelChildReportValidation(unittest.TestCase):
    """Parent rejects malformed or mismatched child reports instead of crashing."""

    STUB_CHILD = (
        'import json, os, sys\n'
        'path = sys.argv[1]\n'
        'kind = os.environ["STUB_CHILD_REPORT_KIND"]\n'
        'tier = os.environ["STUB_CHILD_REPORT_TIER"]\n'
        'modules = json.loads(os.environ["STUB_CHILD_REPORT_MODULES"])\n'
        'base = {"version": 1, "tier": tier, "modules": modules, "seconds": 0.01, "accepted": True,\n'
        '        "require_no_skips": False,\n'
        '        "counts": {"run": 1, "failures": 0, "errors": 0, "skipped": 0,\n'
        '                   "expected_failures": 0, "unexpected_successes": 0},\n'
        '        "tests": [{"id": "test_alpha.Case.test_one", "seconds": 0.001,\n'
        '                   "status": "passed", "skip_reasons": []}]}\n'
        'if kind == "missing_counts":\n'
        '    del base["counts"]\n'
        'elif kind == "bad_counts":\n'
        '    base["counts"]["failures"] = "zero"\n'
        'elif kind == "wrong_version":\n'
        '    base["version"] = 2\n'
        'elif kind == "wrong_tier":\n'
        '    base["tier"] = "quick"\n'
        'elif kind == "wrong_modules":\n'
        '    base["modules"] = ["test_beta"]\n'
        'with open(path, "w", encoding="utf-8") as handle:\n'
        '    json.dump(base, handle)\n'
        'sys.exit(0)\n'
    )

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='crowdbastion-child-report-')
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.stub = self.base / 'stub_child.py'
        self.stub.write_text(self.STUB_CHILD, encoding='utf-8')
        self.run_tests = load_run_tests_module()

    def run_parallel_with_stub(self, kind, tier='core', modules=('test_alpha',)):
        class FakeCase(unittest.TestCase):
            def id(self):
                return 'test_alpha.Case.test_one'

            def runTest(self):
                pass

        args = types.SimpleNamespace(tier=tier, module=list(modules), jobs=2,
                                     require_no_skips=False, top=0)
        env = {'STUB_CHILD_REPORT_KIND': kind, 'STUB_CHILD_REPORT_TIER': tier,
               'STUB_CHILD_REPORT_MODULES': json.dumps(list(modules))}
        stderr = io.StringIO()
        stdout = io.StringIO()
        with mock.patch.dict(os.environ, env), \
                mock.patch.object(self.run_tests, 'parallel_worker_argv',
                                  lambda test_dir, tiers_path, worker_args, module, timings_path:
                                      [sys.executable, str(self.stub), str(timings_path)]), \
                contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(stdout):
            code, report = self.run_tests.run_parallel(
                unittest.TestSuite([FakeCase()]), self.base, self.base / 'tiers.json', args, 0.0)
        return code, report, stderr.getvalue()

    def test_child_report_missing_counts_returns_two_with_diagnostic(self):
        code, report, err = self.run_parallel_with_stub('missing_counts')
        self.assertEqual(code, 2)
        self.assertIsNone(report)
        self.assertIn('parallel test error:', err)
        self.assertIn('module test_alpha', err)
        self.assertIn('counts', err)

    def test_child_report_non_integer_count_returns_two(self):
        code, report, err = self.run_parallel_with_stub('bad_counts')
        self.assertEqual(code, 2)
        self.assertIsNone(report)
        self.assertIn('counts.failures must be an integer', err)

    def test_child_report_version_two_returns_two(self):
        code, report, err = self.run_parallel_with_stub('wrong_version')
        self.assertEqual(code, 2)
        self.assertIsNone(report)
        self.assertIn('version must be 1', err)

    def test_child_report_wrong_tier_or_modules_returns_two(self):
        code, report, err = self.run_parallel_with_stub('wrong_tier')
        self.assertEqual(code, 2)
        self.assertIsNone(report)
        self.assertIn('does not match requested tier', err)
        code, report, err = self.run_parallel_with_stub('wrong_modules')
        self.assertEqual(code, 2)
        self.assertIsNone(report)
        self.assertIn('do not match requested module', err)

    def test_valid_stub_child_report_is_merged(self):
        code, report, err = self.run_parallel_with_stub('valid')
        self.assertEqual(code, 0, err)
        self.assertIsNotNone(report)
        self.assertEqual(report['counts']['run'], 1)
        self.assertEqual(report['tests'][0]['id'], 'test_alpha.Case.test_one')


import workflow_fixture


class OptimizerFixtureContract(workflow_fixture.WorkflowFixtureMixin, unittest.TestCase):
    def test_transaction_fixture_runs_metrics_without_health_report_processes(self):
        self.assertTrue(callable(getattr(self, 'run_optimizer', None)),
                        'explicit optimizer transaction fixture is required')
        result = self.run_optimizer('n\nn\ny\ny\n', overrides=r'''
python3() {
 if [[ "${1##*/}" == crowdbastion_health.py ]]; then
  record unexpected-health-process; return 91
 fi
 command python3 "$@"
}
''')
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)
        self.assertTrue(workflow_fixture.yaml.safe_load((self.config/'config.yaml').read_text())['prometheus']['enabled'])
        self.assertNotIn('unexpected-health-process', self.commands())
        self.assertEqual(self.commands().count('optimizer-health\n'), 1)
        self.assertEqual(self.commands().count('systemctl restart crowdsec\n'), 1)

    def test_caller_can_override_diagnostic_status_without_bypassing_transaction(self):
        self.assertTrue(callable(getattr(self, 'run_optimizer', None)),
                        'explicit optimizer transaction fixture is required')
        result = self.run_optimizer('n\nn\ny\ny\n', overrides='''
check_health_status() { record caller-health; return 1; }
''')
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)
        self.assertTrue(workflow_fixture.yaml.safe_load((self.config/'config.yaml').read_text())['prometheus']['enabled'])
        self.assertNotIn('optimizer-health', self.commands())
        self.assertEqual(self.commands().count('caller-health\n'), 1)
        self.assertEqual(self.commands().count('systemctl restart crowdsec\n'), 1)
