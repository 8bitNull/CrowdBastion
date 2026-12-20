"""Contracts for the local tools/verify-change.sh verification helper.

Runs the helper against temporary git repositories with a stubbed
tests/run_tests.py (and, where needed, a stubbed shellcheck) so the checks
stay fast, offline and independent of ShellCheck being installed.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'tools' / 'verify-change.sh'

STUB_RUN_TESTS = r'''#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys

args = sys.argv[1:]
log = os.environ.get('STUB_ARGV_LOG')
if log:
    with open(log, 'a', encoding='utf-8') as handle:
        handle.write(json.dumps(args) + '\n')
if '--help' in args:
    lines = ['usage: run_tests.py [--tier TIER] [--module NAME] [--timings PATH] [--top N] [--require-no-skips]']
    if os.environ.get('STUB_HELP_HAS_JOBS') == '1':
        lines.append('  --jobs N              run tests in parallel')
    print('\n'.join(lines))
    sys.exit(0)
print('STUB RUNNER OUTPUT NOISE')
if os.environ.get('STUB_NO_WRITE') == '1':
    sys.exit(int(os.environ.get('STUB_EXIT', '2')))
candidate = os.environ.get('STUB_CANDIDATE_JSON')
if candidate:
    report = json.loads(Path(candidate).read_text(encoding='utf-8'))
else:
    report = {'version': 1, 'tier': 'stub', 'modules': [], 'seconds': 0.01, 'accepted': True,
              'require_no_skips': False,
              'counts': {'run': 1, 'failures': 0, 'errors': 0, 'skipped': 0,
                         'expected_failures': 0, 'unexpected_successes': 0},
              'tests': [{'id': 'test_demo.Demo.test_ok', 'seconds': 0.001,
                         'status': 'passed', 'skip_reasons': []}]}
if '--timings' in args:
    target = Path(args[args.index('--timings') + 1])
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(report), encoding='utf-8')
sys.exit(int(os.environ.get('STUB_EXIT', '0')))
'''

STUB_SHELLCHECK = '''#!/bin/sh
printf '%s\\n' "$*" >> "$STUB_SHELLCHECK_LOG"
printf '%s\\n' "${STUB_SHELLCHECK_OUTPUT:-}"
exit "${STUB_SHELLCHECK_EXIT:-0}"
'''


def git_env():
    env = dict(os.environ)
    env.update({'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_CONFIG_SYSTEM': os.devnull,
                'GIT_TERMINAL_PROMPT': '0'})
    env.pop('VERIFY_CHANGE_JOBS', None)
    return env


def make_report(tests, run=None, accepted=None):
    """Build a run_tests.py --timings shaped report from (id, status) pairs."""
    rows = [{'id': name, 'seconds': 0.001, 'status': status, 'skip_reasons': []}
            for name, status in tests]
    counts = {
        'run': len(rows) if run is None else run,
        'failures': sum(row['status'] == 'failed' for row in rows),
        'errors': sum(row['status'] == 'error' for row in rows),
        'skipped': sum(row['status'] == 'skipped' for row in rows),
        'expected_failures': sum(row['status'] == 'expected_failure' for row in rows),
        'unexpected_successes': sum(row['status'] == 'unexpected_success' for row in rows),
    }
    if accepted is None:
        accepted = not (counts['failures'] or counts['errors'] or counts['unexpected_successes'])
    return {'version': 1, 'tier': 'stub', 'modules': [], 'seconds': 0.01,
            'accepted': bool(accepted), 'require_no_skips': False,
            'counts': counts, 'tests': rows}


class VerifyChangeCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='crowdbastion-verify-change-')
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.repo = self.make_repo()
        self.bin = self.base / 'bin'
        self.bin.mkdir()
        self.argv_log = self.base / 'runner-argv.log'
        self.shellcheck_log = self.base / 'shellcheck-argv.log'
        self.add_tool('shellcheck', STUB_SHELLCHECK)

    def make_repo(self):
        repo = self.base / 'repo'
        repo.mkdir(parents=True)
        (repo / 'tools').mkdir()
        shutil.copy2(SCRIPT, repo / 'tools' / 'verify-change.sh')
        (repo / 'tests').mkdir()
        (repo / 'tests' / 'run_tests.py').write_text(STUB_RUN_TESTS, encoding='utf-8')
        (repo / 'lib').mkdir()
        (repo / 'lib' / 'sample.py').write_text('VALUE = 1\n', encoding='utf-8')
        (repo / 'lib' / 'example.sh').write_text('#!/usr/bin/env bash\nexample() { :; }\n', encoding='utf-8')
        (repo / 'crowdbastion.sh').write_text('#!/usr/bin/env bash\nmain() { :; }\nmain\n', encoding='utf-8')
        (repo / 'note.txt').write_text('notes\n', encoding='utf-8')
        self.git(repo, 'init', '-q')
        self.git(repo, 'add', '-A')
        self.git(repo, '-c', 'user.name=Test', '-c', 'user.email=test@example.com',
                 'commit', '-q', '-m', 'fixture')
        return repo

    def git(self, repo, *args):
        result = subprocess.run(['git', '-C', str(repo), *args], env=git_env(),
                                text=True, capture_output=True, timeout=30)
        if result.returncode != 0:
            self.fail(f'git {args} failed: {result.stderr}')
        return result

    def add_tool(self, name, content, directory=None):
        directory = directory or self.bin
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / name
        path.write_text(content, encoding='utf-8')
        path.chmod(0o755)
        return path

    def script_path(self, repo=None):
        return (repo or self.repo) / 'tools' / 'verify-change.sh'

    def run_script(self, *args, repo=None, cwd=None, env=None, path=None):
        full_env = git_env()
        if path is None:
            full_env['PATH'] = str(self.bin) + os.pathsep + full_env.get('PATH', '')
        else:
            full_env['PATH'] = path
        full_env['STUB_ARGV_LOG'] = str(self.argv_log)
        full_env['STUB_SHELLCHECK_LOG'] = str(self.shellcheck_log)
        if env:
            full_env.update(env)
        return subprocess.run(['bash', str(self.script_path(repo)), *args],
                              cwd=str(cwd or repo or self.repo), env=full_env,
                              text=True, capture_output=True, timeout=30)

    def runner_calls(self):
        if not self.argv_log.exists():
            return []
        return [json.loads(line) for line in self.argv_log.read_text(encoding='utf-8').splitlines() if line]

    def shellcheck_calls(self):
        if not self.shellcheck_log.exists():
            return []
        return self.shellcheck_log.read_text(encoding='utf-8').splitlines()

    def write_json(self, name, data):
        path = self.base / name
        path.write_text(json.dumps(data), encoding='utf-8')
        return path

    def assertNoBytecode(self, repo=None):
        caches = list((repo or self.repo).rglob('__pycache__'))
        self.assertEqual(caches, [], f'unexpected __pycache__ directories: {caches}')


class VerifyChangeArguments(VerifyChangeCase):
    def test_help_lists_options_exit_codes_and_baseline_workflow(self):
        result = self.run_script('--help', cwd=self.base, repo=ROOT)
        self.assertEqual(result.returncode, 0, result.stderr)
        for option in ('--tests', '--module', '--jobs', '--baseline', '--timings',
                       '--all-static', '--keep-timings', '--help', 'VERIFY_CHANGE_JOBS'):
            self.assertIn(option, result.stdout)
        self.assertIn('Exit status', result.stdout)
        self.assertIn('0  ', result.stdout)
        self.assertIn('1  ', result.stdout)
        self.assertIn('2  ', result.stdout)
        self.assertIn('--tier quick --timings', result.stdout)
        self.assertIn('--baseline', result.stdout)

    def test_invalid_options_return_two(self):
        valid_baseline = self.write_json('baseline.json', make_report([('test_a.A.test_ok', 'passed')]))
        bad_json = self.base / 'bad.json'
        bad_json.write_text('{not json', encoding='utf-8')
        bad_shape = self.write_json('shape.json', {'tests': 'nope', 'counts': {}})
        bad_status = self.write_json('status.json', {'version': 1, 'counts': {'run': 1},
                                                     'tests': [{'id': 'test_a.A.test_x', 'status': 'weird'}]})
        cases = [
            (('--bogus',), 'unknown option'),
            (('positional',), 'unexpected positional argument'),
            (('--tests',), 'requires a value'),
            (('--tests', 'bogus'), 'invalid --tests'),
            (('--jobs', '0'), 'invalid --jobs'),
            (('--jobs', '-2'), 'invalid --jobs'),
            (('--jobs', 'abc'), 'invalid --jobs'),
            (('--module',), 'requires a value'),
            (('--module', 'bad name'), 'invalid --module'),
            (('--baseline',), 'requires a value'),
            (('--timings',), 'requires a value'),
            (('--baseline', str(self.base / 'missing.json')), 'baseline file is missing'),
            (('--baseline', str(bad_json)), 'cannot read baseline JSON'),
            (('--baseline', str(bad_shape)), 'invalid baseline JSON'),
            (('--baseline', str(bad_status)), 'invalid baseline JSON'),
            (('--tests', 'none', '--baseline', str(valid_baseline)), '--baseline cannot be used'),
            (('--tests', 'none', '--timings', str(self.base / 'out.json')), '--timings cannot be used'),
        ]
        for args, message in cases:
            with self.subTest(args=args):
                result = self.run_script(*args)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn(message, result.stderr)
        self.assertEqual(self.runner_calls(), [])
        result = self.run_script('--tests', 'core', env={'VERIFY_CHANGE_JOBS': '0'})
        self.assertEqual(result.returncode, 2)
        self.assertIn('VERIFY_CHANGE_JOBS', result.stderr)
        self.assertEqual(self.runner_calls(), [])


class VerifyChangeStatic(VerifyChangeCase):
    def test_clean_or_unrelated_changes_skip_static_checks(self):
        result = self.run_script('--tests', 'none')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('static checks: SKIP', result.stdout)
        self.assertIn('tests: SKIP', result.stdout)
        (self.repo / 'docs.txt').write_text('unrelated\n', encoding='utf-8')
        result = self.run_script('--tests', 'none')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('static checks: SKIP', result.stdout)
        self.assertEqual(self.shellcheck_calls(), [])

    def test_untracked_python_files_are_compiled_without_bytecode_left_behind(self):
        (self.repo / 'lib' / 'new_ok.py').write_text('OK = True\n', encoding='utf-8')
        result = self.run_script('--tests', 'none')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('py_compile (1 files): PASS', result.stdout)
        self.assertNotIn('shellcheck', result.stdout)
        self.assertNoBytecode()
        (self.repo / 'lib' / 'new_bad.py').write_text('def broken(:\n', encoding='utf-8')
        result = self.run_script('--tests', 'none')
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('py_compile (2 files): FAIL', result.stdout)
        self.assertIn('new_bad.py', result.stdout)
        self.assertIn('static=FAIL', result.stdout)
        self.assertNoBytecode()

    def test_tracked_python_trailing_whitespace_fails_git_diff_check(self):
        (self.repo / 'lib' / 'sample.py').write_text('VALUE = 1   \n', encoding='utf-8')
        result = self.run_script('--tests', 'none')
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('git diff --check: FAIL', result.stdout)
        self.assertIn('py_compile (1 files): PASS', result.stdout)
        self.assertIn('lib/sample.py', result.stdout)

    def test_shell_syntax_error_fails_and_shellcheck_runs_once(self):
        (self.repo / 'lib' / 'example.sh').write_text('broken() {\n', encoding='utf-8')
        result = self.run_script('--tests', 'none')
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('bash -n', result.stdout)
        self.assertIn('FAIL (lib/example.sh)', result.stdout)
        self.assertIn('shellcheck (2 files): PASS', result.stdout)
        self.assertEqual(self.shellcheck_calls(),
                         ['-x -e SC2317,SC2329,SC2120,SC2119 -S warning crowdbastion.sh lib/example.sh'])

    def test_shellcheck_failure_is_reported_and_missing_shellcheck_fails_explicitly(self):
        (self.repo / 'crowdbastion.sh').write_text('#!/usr/bin/env bash\nmain() { :; }\nmain\n# edit\n',
                                                   encoding='utf-8')
        result = self.run_script('--tests', 'none', env={'STUB_SHELLCHECK_EXIT': '1',
                                                         'STUB_SHELLCHECK_OUTPUT': 'SC0000 fake finding'})
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('shellcheck (2 files): FAIL', result.stdout)
        self.assertIn('SC0000 fake finding', result.stdout)
        self.assertEqual(len(self.shellcheck_calls()), 1)

        no_shellcheck = self.base / 'no-shellcheck-bin'
        no_shellcheck.mkdir()
        for tool in ('python3', 'bash', 'git', 'mktemp', 'rm', 'mkdir', 'sh'):
            found = shutil.which(tool)
            if found:
                (no_shellcheck / tool).symlink_to(found)
        result = self.run_script('--tests', 'none', path=str(no_shellcheck))
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('shellcheck', result.stdout)
        self.assertIn('not found in PATH', result.stdout)
        self.assertIn('static=FAIL', result.stdout)

    def test_all_static_forces_full_checks_on_clean_tree(self):
        result = self.run_script('--tests', 'none', '--all-static')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('git diff --check: PASS', result.stdout)
        self.assertIn('bash -n (2 files): PASS', result.stdout)
        self.assertIn('shellcheck (2 files): PASS', result.stdout)
        self.assertIn('py_compile', result.stdout)
        self.assertIn('static=PASS', result.stdout)
        self.assertNoBytecode()
        self.assertEqual(len(self.shellcheck_calls()), 1)


class VerifyChangeRuns(VerifyChangeCase):
    def test_tier_and_module_runs_write_expected_timings_and_arguments(self):
        out = self.base / 'reports' / 'verify.json'
        result = self.run_script('--tests', 'quick', '--module', 'test_demo',
                                 '--module', 'test_other', '--timings', str(out))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.runner_calls()
        self.assertEqual(len(calls), 2)
        tier_call, module_call = calls[0], calls[1]
        self.assertIn('--tier', tier_call)
        self.assertEqual(tier_call[tier_call.index('--tier') + 1], 'quick')
        self.assertIn('--require-no-skips', tier_call)
        self.assertNotIn('--module', tier_call)
        self.assertEqual(tier_call[tier_call.index('--top') + 1], '5')
        self.assertEqual(tier_call[tier_call.index('--timings') + 1], str(out))
        self.assertEqual(module_call.count('--module'), 2)
        self.assertIn('test_demo', module_call)
        self.assertIn('test_other', module_call)
        self.assertNotIn('--require-no-skips', module_call)
        self.assertNotIn('--tier', module_call)
        self.assertEqual(module_call[module_call.index('--timings') + 1],
                         str(self.base / 'reports' / 'verify.modules.json'))
        self.assertTrue(out.is_file())
        self.assertTrue((self.base / 'reports' / 'verify.modules.json').is_file())
        self.assertIn(str(out), result.stdout)
        self.assertIn('verify.modules.json', result.stdout)
        self.assertIn('tier quick: PASS', result.stdout)
        self.assertIn('modules test_demo,test_other: PASS', result.stdout)

    def test_module_only_run_writes_timings_directly(self):
        out = self.base / 'only.json'
        result = self.run_script('--tests', 'none', '--module', 'test_demo', '--timings', str(out))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.runner_calls()
        self.assertEqual(len(calls), 1)
        self.assertIn('--module', calls[0])
        self.assertEqual(calls[0][calls[0].index('--timings') + 1], str(out))
        self.assertNotIn('tier', calls[0])
        self.assertTrue(out.is_file())
        self.assertFalse((self.base / 'only.modules.json').exists())

    def test_runner_failure_without_baseline_fails_and_unknown_tier_is_config_error(self):
        candidate = self.write_json('candidate.json', make_report(
            [('test_a.A.test_ok', 'passed'), ('test_a.A.test_bad', 'failed')], accepted=False))
        result = self.run_script('--tests', 'core', env={'STUB_CANDIDATE_JSON': str(candidate),
                                                         'STUB_EXIT': '1'})
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('tier core: FAIL', result.stdout)
        self.assertIn('failures=1', result.stdout)
        self.assertIn('tests=FAIL', result.stdout)
        result = self.run_script('--tests', 'core', env={'STUB_EXIT': '2'})
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn('tier core: FAIL', result.stdout)

    def test_jobs_is_passed_through_only_when_runner_advertises_it(self):
        result = self.run_script('--tests', 'core', '--jobs', '4',
                                 env={'STUB_HELP_HAS_JOBS': '1'})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.runner_calls()
        self.assertEqual(calls[0], ['--help'])
        self.assertEqual(len(calls), 2)
        tier_call = calls[1]
        self.assertEqual(tier_call[tier_call.index('--jobs') + 1], '4')
        self.assertNotIn('warning', result.stderr)

        self.argv_log.unlink()
        result = self.run_script('--tests', 'core', '--jobs', '4')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.runner_calls()
        self.assertEqual(calls[0], ['--help'])
        self.assertEqual(len(calls), 2)
        tier_call = calls[1]
        self.assertNotIn('--jobs', tier_call)
        self.assertEqual(result.stderr.count('does not advertise --jobs'), 1)

        self.argv_log.unlink()
        result = self.run_script('--tests', 'none', '--module', 'test_demo',
                                 env={'STUB_HELP_HAS_JOBS': '1', 'VERIFY_CHANGE_JOBS': '3'})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.runner_calls()
        self.assertEqual(calls[0], ['--help'])
        module_call = calls[1]
        self.assertEqual(module_call[module_call.index('--jobs') + 1], '3')

    def test_baseline_allows_known_failures_and_skips(self):
        baseline_tests = [('test_a.A.test_ok', 'passed'), ('test_a.A.test_fail', 'failed'),
                          ('test_a.A.test_skip', 'skipped')]
        baseline = self.write_json('baseline.json', make_report(baseline_tests))
        candidate = self.write_json('candidate.json', make_report(baseline_tests))
        result = self.run_script('--tests', 'core', '--baseline', str(baseline),
                                 env={'STUB_CANDIDATE_JSON': str(candidate), 'STUB_EXIT': '1'})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('baseline comparison: PASS (no new failures vs baseline)', result.stdout)
        self.assertNotIn('--require-no-skips', self.runner_calls()[-1])

        improved = self.write_json('improved.json', make_report(
            [('test_a.A.test_ok', 'passed'), ('test_a.A.test_fail', 'passed'),
             ('test_a.A.test_skip', 'skipped')]))
        result = self.run_script('--tests', 'core', '--baseline', str(baseline),
                                 env={'STUB_CANDIDATE_JSON': str(improved), 'STUB_EXIT': '1'})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('new failures: 0', result.stdout)
        self.assertIn('baseline comparison: PASS', result.stdout)

    def test_baseline_reports_new_failures_new_skips_missing_and_shortfall(self):
        baseline_tests = [('test_a.A.test_ok', 'passed'), ('test_a.A.test_fail', 'failed'),
                          ('test_a.A.test_skip', 'skipped'), ('test_a.A.test_other', 'passed')]
        baseline = self.write_json('baseline.json', make_report(baseline_tests))
        scenarios = [
            ('new failure', [('test_a.A.test_ok', 'passed'), ('test_a.A.test_fail', 'failed'),
                             ('test_a.A.test_skip', 'skipped'), ('test_a.A.test_other', 'passed'),
                             ('test_b.B.test_new', 'failed')],
             ['test_b.B.test_new'], 'new failures: 1'),
            ('new error', [('test_a.A.test_ok', 'error'), ('test_a.A.test_fail', 'failed'),
                           ('test_a.A.test_skip', 'skipped'), ('test_a.A.test_other', 'passed')],
             ['test_a.A.test_ok'], 'new failures: 1'),
            ('new skip', [('test_a.A.test_ok', 'passed'), ('test_a.A.test_fail', 'failed'),
                          ('test_a.A.test_skip', 'skipped'), ('test_a.A.test_other', 'passed'),
                          ('test_b.B.test_s', 'skipped')],
             ['test_b.B.test_s'], 'new skips: 1'),
            ('missing test', [('test_a.A.test_ok', 'passed'),
                              ('test_a.A.test_skip', 'skipped'), ('test_a.A.test_other', 'passed'),
                              ('test_b.B.test_other', 'passed')],
             ['test_a.A.test_fail'], 'missing baseline tests: 1'),
            ('shortfall', [('test_a.A.test_ok', 'passed'), ('test_a.A.test_fail', 'failed'),
                           ('test_a.A.test_skip', 'skipped')],
             ['test_a.A.test_other'], 'count shortfall'),
        ]
        for name, tests, listed, marker in scenarios:
            with self.subTest(name=name):
                candidate = self.write_json(f'candidate-{name.replace(" ", "-")}.json',
                                            make_report(tests))
                result = self.run_script('--tests', 'core', '--baseline', str(baseline),
                                         env={'STUB_CANDIDATE_JSON': str(candidate), 'STUB_EXIT': '1'})
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn('baseline comparison: FAIL', result.stdout)
                self.assertIn(marker, result.stdout)
                for item in listed:
                    self.assertIn(item, result.stdout)
                self.assertIn('tests=FAIL', result.stdout)

    def test_baseline_for_module_run_is_restricted_to_requested_modules(self):
        baseline = self.write_json('baseline.json', make_report([
            ('test_alpha.A.test_ok', 'passed'),
            ('test_alpha.A.test_bad', 'failed'),
            ('test_beta.B.test_bad', 'failed'),
        ]))
        alpha_candidate = self.write_json('alpha.json', make_report([
            ('test_alpha.A.test_ok', 'passed'),
            ('test_alpha.A.test_bad', 'failed'),
        ]))
        result = self.run_script('--tests', 'none', '--module', 'test_alpha',
                                 '--baseline', str(baseline),
                                 env={'STUB_CANDIDATE_JSON': str(alpha_candidate), 'STUB_EXIT': '1'})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('modules: test_alpha', result.stdout)
        self.assertIn('baseline comparison: PASS', result.stdout)

        alpha_broken = self.write_json('alpha-broken.json', make_report([
            ('test_alpha.A.test_ok', 'passed'),
            ('test_alpha.A.test_bad', 'failed'),
            ('test_alpha.A.test_new', 'failed'),
        ]))
        result = self.run_script('--tests', 'none', '--module', 'test_alpha',
                                 '--baseline', str(baseline),
                                 env={'STUB_CANDIDATE_JSON': str(alpha_broken), 'STUB_EXIT': '1'})
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('test_alpha.A.test_new', result.stdout)
        self.assertNotIn('test_beta.B.test_bad', result.stdout)

    def test_missing_runner_output_with_baseline_is_config_error(self):
        baseline = self.write_json('baseline.json', make_report([('test_a.A.test_ok', 'passed')]))
        result = self.run_script('--tests', 'core', '--baseline', str(baseline),
                                 env={'STUB_NO_WRITE': '1', 'STUB_EXIT': '2'})
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn('produced no timings JSON', result.stdout)

    def test_baseline_runner_exit_two_is_never_compared_even_with_written_timings(self):
        baseline = self.write_json('baseline.json', make_report([('test_a.A.test_ok', 'passed')]))
        candidate = self.write_json('candidate.json', make_report([('test_a.A.test_ok', 'passed')]))
        # The runner writes a report that matches the baseline and then exits 2:
        # that is a selection/configuration error, never a PASS.
        result = self.run_script('--tests', 'core', '--baseline', str(baseline),
                                 env={'STUB_CANDIDATE_JSON': str(candidate), 'STUB_EXIT': '2'})
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn('tier core: FAIL', result.stdout)
        self.assertIn('exited 2', result.stdout)
        self.assertIn('baseline not compared', result.stdout)
        self.assertNotIn('baseline comparison: PASS', result.stdout)
        self.assertIn('tests=FAIL', result.stdout)

        # Abnormal runner status (neither 0, 1 nor 2) is also a failure.
        result = self.run_script('--tests', 'core', '--baseline', str(baseline),
                                 env={'STUB_CANDIDATE_JSON': str(candidate), 'STUB_EXIT': '3'})
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('tier core: FAIL', result.stdout)
        self.assertIn('baseline not compared', result.stdout)
        self.assertNotIn('baseline comparison: PASS', result.stdout)

        # A stale file at the --timings path is removed before the run, so a
        # runner that writes nothing cannot be compared against stale data.
        out = self.base / 'stale.json'
        out.write_text(json.dumps(make_report([('test_a.A.test_ok', 'passed')])), encoding='utf-8')
        result = self.run_script('--tests', 'core', '--baseline', str(baseline), '--timings', str(out),
                                 env={'STUB_NO_WRITE': '1', 'STUB_EXIT': '2'})
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertFalse(out.exists(), 'stale timings file must be removed before the run')
        self.assertIn('produced no timings JSON', result.stdout)
        self.assertNotIn('baseline comparison: PASS', result.stdout)

        # Without --baseline the stale file is removed as well and never summarized.
        out.write_text(json.dumps(make_report([('test_a.A.test_ok', 'passed')])), encoding='utf-8')
        result = self.run_script('--tests', 'core', '--timings', str(out),
                                 env={'STUB_NO_WRITE': '1', 'STUB_EXIT': '2'})
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertFalse(out.exists())
        self.assertNotIn('failures=0', result.stdout)

    def test_baseline_and_timings_same_path_are_rejected_without_deleting_baseline(self):
        baseline = self.write_json('same.json', make_report([('test_a.A.test_ok', 'passed')]))
        before = baseline.read_bytes()
        for args in (
            ('--tests', 'core', '--baseline', str(baseline), '--timings', str(baseline)),
            ('--tests', 'none', '--module', 'test_alpha', '--baseline', str(baseline),
             '--timings', str(baseline)),
            ('--tests', 'core', '--baseline', 'same.json', '--timings', './same.json'),
        ):
            with self.subTest(args=args):
                result = self.run_script(*args, cwd=self.base)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn('same file', result.stderr)
                self.assertEqual(baseline.read_bytes(), before)
                self.assertEqual(self.runner_calls(), [])

    def test_baseline_rejects_inconsistent_candidate_reports(self):
        baseline = self.write_json('baseline.json', make_report([
            ('test_a.A.test_ok', 'passed'), ('test_a.A.test_fail', 'failed')]))
        bad_run = make_report([('test_a.A.test_ok', 'passed'), ('test_a.A.test_fail', 'failed')], run=3)
        bad_counts = make_report([('test_a.A.test_ok', 'passed'), ('test_a.A.test_fail', 'failed')])
        bad_counts['counts']['failures'] = 5
        bad_version = make_report([('test_a.A.test_ok', 'passed'), ('test_a.A.test_fail', 'failed')])
        bad_version['version'] = 2
        duplicate = make_report([('test_a.A.test_ok', 'passed'), ('test_a.A.test_ok', 'passed'),
                                 ('test_a.A.test_fail', 'failed')])
        scenarios = [
            ('counts.run mismatch', bad_run, 'counts.run'),
            ('counts mismatch', bad_counts, 'counts.failures'),
            ('version mismatch', bad_version, 'version must be 1'),
            ('duplicate ID', duplicate, 'duplicate test ID'),
        ]
        for name, report, marker in scenarios:
            with self.subTest(name=name):
                candidate = self.write_json(f'bad-candidate-{name.replace(" ", "-")}.json', report)
                result = self.run_script('--tests', 'core', '--baseline', str(baseline),
                                         env={'STUB_CANDIDATE_JSON': str(candidate), 'STUB_EXIT': '1'})
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn('baseline comparison: FAIL', result.stdout)
                self.assertIn(marker, result.stdout)
                self.assertNotIn('baseline comparison: PASS', result.stdout)

    def test_baseline_detects_status_category_changes(self):
        baseline = self.write_json('baseline.json', make_report([
            ('test_a.A.test_ok', 'passed'),
            ('test_a.A.test_flip', 'failed'),
            ('test_a.A.test_err', 'error'),
            ('test_a.A.test_skip', 'skipped'),
        ]))
        candidate = self.write_json('candidate.json', make_report([
            ('test_a.A.test_ok', 'passed'),
            ('test_a.A.test_flip', 'error'),
            ('test_a.A.test_err', 'failed'),
            ('test_a.A.test_skip', 'failed'),
        ]))
        result = self.run_script('--tests', 'core', '--baseline', str(baseline),
                                 env={'STUB_CANDIDATE_JSON': str(candidate), 'STUB_EXIT': '1'})
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('baseline comparison: FAIL', result.stdout)
        self.assertIn('status changes: 3', result.stdout)
        self.assertIn('test_a.A.test_flip (status change: failed -> error)', result.stdout)
        self.assertIn('test_a.A.test_err (status change: error -> failed)', result.stdout)
        self.assertIn('test_a.A.test_skip (status change: skipped -> failed)', result.stdout)
        self.assertIn('new failures: 3', result.stdout)
        self.assertNotIn('new failures: 0', result.stdout)

        # The same failing status categories as the baseline stay allowed.
        same = self.write_json('same-status.json', make_report([
            ('test_a.A.test_ok', 'passed'),
            ('test_a.A.test_flip', 'failed'),
            ('test_a.A.test_err', 'error'),
            ('test_a.A.test_skip', 'skipped'),
        ]))
        result = self.run_script('--tests', 'core', '--baseline', str(baseline),
                                 env={'STUB_CANDIDATE_JSON': str(same), 'STUB_EXIT': '1'})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('status changes: 0', result.stdout)
        self.assertIn('baseline comparison: PASS', result.stdout)

    def test_baseline_module_filter_attributes_fixture_errors_to_their_module(self):
        baseline = self.write_json('baseline.json', make_report([
            ('test_alpha.A.test_ok', 'passed'),
            ('setUpModule (test_alpha)', 'error'),
            ('test_beta.B.test_bad', 'failed'),
            ('setUpClass (test_beta.C)', 'error'),
        ]))
        candidate = self.write_json('alpha.json', make_report([
            ('test_alpha.A.test_ok', 'passed'),
            ('setUpModule (test_alpha)', 'error'),
        ]))
        result = self.run_script('--tests', 'none', '--module', 'test_alpha',
                                 '--baseline', str(baseline),
                                 env={'STUB_CANDIDATE_JSON': str(candidate), 'STUB_EXIT': '1'})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('baseline: (modules: test_alpha) run=2 bad=1 skipped=0', result.stdout)
        self.assertIn('missing baseline tests: 0', result.stdout)
        self.assertIn('baseline comparison: PASS', result.stdout)

        # Losing the alpha fixture error is a missing baseline test.
        missing = self.write_json('alpha-missing.json', make_report([
            ('test_alpha.A.test_ok', 'passed'),
        ]))
        result = self.run_script('--tests', 'none', '--module', 'test_alpha',
                                 '--baseline', str(baseline),
                                 env={'STUB_CANDIDATE_JSON': str(missing), 'STUB_EXIT': '1'})
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('missing baseline tests: 1', result.stdout)
        self.assertIn('setUpModule (test_alpha)', result.stdout)
        self.assertIn('baseline comparison: FAIL', result.stdout)

        # A new alpha fixture error is a new failure; beta fixture rows are excluded.
        baseline_clean = self.write_json('baseline-clean.json', make_report([
            ('test_alpha.A.test_ok', 'passed'),
            ('test_beta.B.test_bad', 'failed'),
            ('setUpClass (test_beta.C)', 'error'),
        ]))
        new_fixture = self.write_json('alpha-new-fixture.json', make_report([
            ('test_alpha.A.test_ok', 'passed'),
            ('setUpClass (test_alpha.C)', 'error'),
        ]))
        result = self.run_script('--tests', 'none', '--module', 'test_alpha',
                                 '--baseline', str(baseline_clean),
                                 env={'STUB_CANDIDATE_JSON': str(new_fixture), 'STUB_EXIT': '1'})
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('baseline: (modules: test_alpha) run=1 bad=0 skipped=0', result.stdout)
        self.assertIn('new failures: 1', result.stdout)
        self.assertIn('setUpClass (test_alpha.C)', result.stdout)
        self.assertNotIn('test_beta.B.test_bad', result.stdout)
        self.assertNotIn('setUpClass (test_beta.C)', result.stdout)

    def test_invalid_baseline_reports_are_rejected(self):
        cases = [
            ('version', dict(make_report([('test_a.A.test_ok', 'passed')]), version=2),
             'version must be 1'),
            ('run mismatch', make_report([('test_a.A.test_ok', 'passed')], run=5), 'counts.run'),
            ('summary mismatch', dict(make_report([('test_a.A.test_ok', 'passed')]),
                                      counts=dict(make_report([('test_a.A.test_ok', 'passed')])['counts'],
                                                  failures=2)),
             'counts.failures'),
            ('duplicate ID', make_report([('test_a.A.test_ok', 'passed'),
                                          ('test_a.A.test_ok', 'passed')]), 'duplicate test ID'),
            ('missing key', dict(make_report([('test_a.A.test_ok', 'passed')]),
                                 counts={'run': 1, 'failures': 0}), 'nonnegative integer'),
        ]
        for name, report, marker in cases:
            with self.subTest(name=name):
                baseline = self.write_json(f'bad-baseline-{name.replace(" ", "-")}.json', report)
                result = self.run_script('--tests', 'core', '--baseline', str(baseline))
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn('invalid baseline JSON', result.stderr)
                self.assertIn(marker, result.stderr)
                self.assertEqual(self.runner_calls(), [])


class VerifyChangeRealRunner(VerifyChangeCase):
    def make_repo(self):
        repo = self.base / 'real-repo'
        repo.mkdir(parents=True)
        (repo / 'tools').mkdir()
        shutil.copy2(SCRIPT, repo / 'tools' / 'verify-change.sh')
        tests = repo / 'tests'
        tests.mkdir()
        shutil.copy2(ROOT / 'tests' / 'run_tests.py', tests / 'run_tests.py')
        manifest = {'version': 1, 'core': ['test_core_ok'], 'quick': ['test_quick_ok'],
                    'integration': ['test_integration_ok'], 'archive': ['test_archive_ok']}
        (tests / 'test_tiers.json').write_text(json.dumps(manifest), encoding='utf-8')
        for name in ('test_core_ok', 'test_quick_ok', 'test_integration_ok', 'test_archive_ok'):
            (tests / f'{name}.py').write_text(
                'import unittest\nclass Case(unittest.TestCase):\n'
                '    def test_pass(self):\n        self.assertTrue(True)\n', encoding='utf-8')
        self.git(repo, 'init', '-q')
        self.git(repo, 'add', '-A')
        self.git(repo, '-c', 'user.name=Test', '-c', 'user.email=test@example.com',
                 'commit', '-q', '-m', 'fixture')
        return repo

    def test_real_runner_tier_module_timings_and_baseline_round_trip(self):
        out = self.base / 'core.json'
        result = self.run_script('--tests', 'core', '--timings', str(out))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        data = json.loads(out.read_text(encoding='utf-8'))
        self.assertEqual(data['tier'], 'core')
        self.assertEqual(data['counts']['run'], 1)
        self.assertTrue(data['accepted'])
        self.assertIn('tier core: PASS', result.stdout)
        self.assertNoBytecode()

        result = self.run_script('--tests', 'core', '--baseline', str(out))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('baseline comparison: PASS', result.stdout)

        both = self.base / 'both.json'
        result = self.run_script('--tests', 'quick', '--module', 'test_quick_ok',
                                 '--timings', str(both), '--jobs', '2')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(both.is_file())
        self.assertTrue((self.base / 'both.modules.json').is_file())
        help_text = subprocess.run([sys.executable, str(self.repo / 'tests' / 'run_tests.py'), '--help'],
                                   text=True, capture_output=True, timeout=30).stdout
        if '--jobs' in help_text:
            self.assertNotIn('warning', result.stderr)
        else:
            self.assertEqual(result.stderr.count('does not advertise --jobs'), 1)

        module_only = self.base / 'module.json'
        result = self.run_script('--tests', 'none', '--module', 'test_quick_ok',
                                 '--timings', str(module_only))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(module_only.is_file())
        self.assertEqual(json.loads(module_only.read_text(encoding='utf-8'))['modules'], ['test_quick_ok'])


class VerifyChangeLayout(unittest.TestCase):
    def test_script_exists_with_shebang_and_executable_bit(self):
        self.assertTrue(SCRIPT.is_file())
        self.assertTrue(SCRIPT.read_text(encoding='utf-8').startswith('#!/usr/bin/env bash\n'))
        self.assertTrue(os.access(SCRIPT, os.X_OK), 'tools/verify-change.sh must be executable')
        result = subprocess.run(['bash', '-n', str(SCRIPT)], text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__':
    unittest.main()
