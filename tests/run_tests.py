#!/usr/bin/env python3
"""Run existing unittest coverage with explicit subsets and optional timing evidence.

--jobs N (N > 1) runs the selected modules (test IDs grouped by the part before
the first dot) in separate subprocesses, at most N at a time with dynamic
scheduling. The parent merges child reports into the same timings JSON shape,
summary output and exit codes as serial mode. --jobs 1 (the default) keeps the
original in-process execution; --list ignores --jobs.
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

TEST_DIR = Path(__file__).resolve().parent
TIERS_PATH = TEST_DIR / 'test_tiers.json'
TIERS = ('core', 'quick', 'integration', 'archive')


def flatten(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from flatten(item)
        else:
            yield item


def select_tests(test_dir, tiers_path, tier, modules):
    loader = unittest.TestLoader()
    suite = loader.discover(str(test_dir))
    if loader.errors:
        raise ValueError('test discovery failed:\n' + '\n'.join(loader.errors))
    cases = list(flatten(suite))
    ids = [case.id() for case in cases]
    if len(set(ids)) != len(ids):
        raise ValueError('duplicate test IDs discovered')
    available = {name.split('.')[0] for name in ids}
    config = json.loads(Path(tiers_path).read_text())
    if not isinstance(config, dict) or set(config) != {'version', *TIERS}:
        raise ValueError('tier manifest must contain version, ' + ', '.join(TIERS))
    if type(config['version']) is not int or config['version'] != 1:
        raise ValueError('unsupported tier manifest version')
    assigned = set()
    for name in TIERS:
        values = config[name]
        if not isinstance(values, list) or any(not isinstance(value, str) for value in values):
            raise ValueError(f'{name}: expected a list of module names')
        if len(set(values)) != len(values) or assigned.intersection(values):
            raise ValueError(f'{name}: duplicate or overlapping module assignments')
        if set(values) - available:
            raise ValueError(f'{name}: unknown or empty modules: {sorted(set(values) - available)}')
        assigned.update(values)
    if set(modules) - available:
        raise ValueError(f'unknown modules: {sorted(set(modules) - available)}')
    selected = available if tier == 'full' else set(config[tier])
    if modules:
        selected = selected.intersection(modules)
    cases = [case for case in cases if case.id().split('.')[0] in selected]
    if not cases:
        raise ValueError('selection contains no tests')
    return unittest.TestSuite(cases)


class TimingResult(unittest.TextTestResult):
    """Measure test setup/body/cleanup; retain fixture errors without inventing timings."""
    priority = {'passed': 0, 'expected_failure': 1, 'skipped': 2,
                'unexpected_success': 3, 'failed': 4, 'error': 5}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.records = []
        self.active = None
        self.started = None

    def startTest(self, test):
        self.active = {'id': test.id(), 'seconds': None, 'status': 'passed', 'skip_reasons': []}
        self.records.append(self.active)
        self.started = time.perf_counter()
        super().startTest(test)

    def stopTest(self, test):
        self.active['seconds'] = time.perf_counter() - self.started
        self.active = None
        super().stopTest(test)

    def outcome(self, test, status, reason=None):
        record = self.active
        if record is None:
            record = {'id': test.id(), 'seconds': None, 'status': status, 'skip_reasons': []}
            self.records.append(record)
        if self.priority[status] > self.priority[record['status']]:
            record['status'] = status
        if reason is not None:
            record['skip_reasons'].append(reason)

    def addFailure(self, test, err):
        self.outcome(test, 'failed')
        super().addFailure(test, err)

    def addError(self, test, err):
        self.outcome(test, 'error')
        super().addError(test, err)

    def addSkip(self, test, reason):
        self.outcome(test, 'skipped', reason)
        super().addSkip(test, reason)

    def addExpectedFailure(self, test, err):
        self.outcome(test, 'expected_failure')
        super().addExpectedFailure(test, err)

    def addUnexpectedSuccess(self, test):
        self.outcome(test, 'unexpected_success')
        super().addUnexpectedSuccess(test)

    def addSubTest(self, test, subtest, err):
        if err is not None:
            self.outcome(test, 'failed' if issubclass(err[0], test.failureException) else 'error')
        super().addSubTest(test, subtest, err)


def parallel_worker_argv(test_dir, tiers_path, args, module, timings_path):
    """Build the child command that reruns one module with the parent's selection."""
    argv = [sys.executable, str(Path(__file__).resolve()),
            '--test-dir', str(test_dir), '--tiers-path', str(tiers_path),
            '--tier', args.tier, '--module', module,
            '--timings', str(timings_path), '--top', '0']
    if args.require_no_skips:
        argv.append('--require-no-skips')
    return argv


CHILD_COUNT_KEYS = ('run', 'failures', 'errors', 'skipped',
                    'expected_failures', 'unexpected_successes')


def validate_child_report(child, expected_tier, module):
    """Return a list of structural problems in one parallel child report."""
    if not isinstance(child, dict):
        return ['report must be a JSON object']
    problems = []
    version = child.get('version')
    if type(version) is not int or version != 1:
        problems.append(f'version must be 1 (got {version!r})')
    tests = child.get('tests')
    if not isinstance(tests, list):
        problems.append('tests must be a list')
    counts = child.get('counts')
    if not isinstance(counts, dict):
        problems.append('missing counts object')
    else:
        for key in CHILD_COUNT_KEYS:
            value = counts.get(key)
            if isinstance(value, bool) or not isinstance(value, int):
                problems.append(f'counts.{key} must be an integer (got {value!r})')
    if child.get('tier') != expected_tier:
        problems.append(f'tier {child.get("tier")!r} does not match requested tier {expected_tier!r}')
    if 'modules' in child:
        modules = child.get('modules')
        if not isinstance(modules, list) or modules != [module]:
            problems.append(f'modules {modules!r} do not match requested module {module!r}')
    return problems


def run_parallel(suite, test_dir, tiers_path, args, started):
    """Run modules in separate subprocesses, at most args.jobs at a time.

    Returns (exit_code, report_or_None). Modules start in discovery order and
    each new one starts as soon as a slot frees, so slow modules do not stall
    the queue behind them.
    """
    groups = {}
    for case in flatten(suite):
        groups.setdefault(case.id().split('.')[0], []).append(case.id())
    modules = list(groups)
    print(f'Tier: {args.tier}; selected {suite.countTestCases()} tests in {len(modules)} modules '
          f'with --jobs {args.jobs}', file=sys.stderr)
    pending = list(modules)
    running = {}
    finished = {}
    failed_children = []
    reports = {}
    problems = []
    with tempfile.TemporaryDirectory(prefix='crowdbastion-test-jobs-') as tmp:
        tmp_dir = Path(tmp)
        while pending or running:
            while pending and len(running) < args.jobs:
                module = pending.pop(0)
                report_path = tmp_dir / f'{module}.json'
                # Redirect to files instead of pipes: a child that writes more than
                # the pipe buffer can never block while the parent waits for exit.
                out_path = tmp_dir / f'{module}.out'
                err_path = tmp_dir / f'{module}.err'
                out_file = out_path.open('w', encoding='utf-8')
                err_file = err_path.open('w', encoding='utf-8')
                proc = subprocess.Popen(parallel_worker_argv(test_dir, tiers_path, args, module, report_path),
                                        stdout=out_file, stderr=err_file, text=True)
                running[module] = (proc, report_path, out_path, err_path, out_file, err_file)
            # Poll until at least one child exits so freed slots are refilled promptly.
            done = []
            while not done:
                for module, entry in running.items():
                    if entry[0].poll() is not None:
                        done.append(module)
                if not done:
                    time.sleep(0.02)
            for module in done:
                proc, report_path, out_path, err_path, out_file, err_file = running.pop(module)
                proc.wait()
                out_file.close()
                err_file.close()
                try:
                    out = out_path.read_text(encoding='utf-8', errors='replace')
                except OSError:
                    out = ''
                try:
                    err = err_path.read_text(encoding='utf-8', errors='replace')
                except OSError:
                    err = ''
                finished[module] = (proc.returncode, out, err, report_path)
        for module in modules:
            code, out, err, report_path = finished[module]
            if code not in (0, 1):
                problems.append(f'module {module} exited with status {code}')
            try:
                child = json.loads(report_path.read_text())
            except (OSError, ValueError) as exc:
                problems.append(f'module {module} produced no usable report: {exc}')
                child = None
            else:
                report_problems = validate_child_report(child, args.tier, module)
                if report_problems:
                    problems.append(
                        f'module {module} produced an invalid report: ' + '; '.join(report_problems))
                    child = None
            if code not in (0, 1) or child is None:
                failed_children.append((module, code, out, err))
            if child is not None:
                reports[module] = (child, out, err)
    failed_modules = {module for module, *_ in failed_children}
    for module in modules:
        if module in reports and module not in failed_modules:
            _, out, err = reports[module]
            sys.stdout.write(out)
            sys.stdout.flush()
            sys.stderr.write(err)
            sys.stderr.flush()
    for module, code, out, err in failed_children:
        print(f'Parallel module {module} failed without a complete report (exit {code}).', file=sys.stderr)
        if out:
            print(f'--- {module} stdout ---\n{out}', file=sys.stderr, end='' if out.endswith('\n') else '\n')
        if err:
            print(f'--- {module} stderr ---\n{err}', file=sys.stderr, end='' if err.endswith('\n') else '\n')
    for problem in problems:
        print(f'parallel test error: {problem}', file=sys.stderr)
    if problems:
        return 2, None
    records = []
    counts = {'run': 0, 'failures': 0, 'errors': 0, 'skipped': 0,
              'expected_failures': 0, 'unexpected_successes': 0}
    skipped_reasons = []
    for module in modules:
        child = reports[module][0]
        for key in counts:
            counts[key] += int(child['counts'].get(key, 0))
        records.extend(child['tests'])
        for row in child['tests']:
            for reason in row.get('skip_reasons', []):
                skipped_reasons.append(reason)
    accepted = (counts['failures'] == 0 and counts['errors'] == 0
                and counts['unexpected_successes'] == 0
                and not (args.require_no_skips and counts['skipped']))
    report = {'version': 1, 'tier': args.tier, 'modules': args.module,
              'seconds': time.perf_counter() - started, 'accepted': bool(accepted),
              'require_no_skips': args.require_no_skips,
              'counts': counts, 'tests': records}
    if skipped_reasons:
        print('Skipped checks:', file=sys.stderr)
        for reason in sorted(set(skipped_reasons)):
            print(f'  {skipped_reasons.count(reason)}: {reason}', file=sys.stderr)
    if args.require_no_skips and skipped_reasons:
        print('Required checks skipped; rejecting this run.', file=sys.stderr)
    slowest = sorted((row for row in records if row['seconds'] is not None),
                     key=lambda row: row['seconds'], reverse=True)[:args.top]
    if slowest:
        print('Slowest tests (setup/body/cleanup):', file=sys.stderr)
        for row in slowest:
            print(f"  {row['seconds']:.3f}s {row['id']}", file=sys.stderr)
    return (0 if accepted else 1), report


def main(argv=None, *, test_dir=TEST_DIR, tiers_path=TIERS_PATH):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--tier', choices=('full', *TIERS), default='full')
    parser.add_argument('--module', action='append', default=[], help='module name; repeat to select several')
    parser.add_argument('--list', action='store_true', help='list selected IDs without running fixtures')
    parser.add_argument('--timings', type=Path, help='write timing/status JSON')
    parser.add_argument('--top', type=int, default=10, help='number of slow tests to display (default: 10)')
    parser.add_argument('--require-no-skips', action='store_true', help='return failure if any selected check skips')
    parser.add_argument('--jobs', type=int, default=1,
                        help='run modules in up to N subprocesses at once (default: 1, serial; ignored with --list)')
    parser.add_argument('--test-dir', type=Path, default=None,
                        help='override the test directory (used by parallel worker subprocesses)')
    parser.add_argument('--tiers-path', type=Path, default=None,
                        help='override the tier manifest path (used by parallel worker subprocesses)')
    args = parser.parse_args(argv)
    if args.top < 0:
        parser.error('--top must be nonnegative')
    if args.jobs < 1:
        parser.error('--jobs must be at least 1')
    if args.list and args.timings:
        parser.error('--list cannot produce execution timings')
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
    started = time.perf_counter()
    resolved_test_dir = Path(args.test_dir if args.test_dir is not None else test_dir).resolve()
    resolved_tiers_path = Path(args.tiers_path if args.tiers_path is not None else tiers_path).resolve()
    try:
        suite = select_tests(resolved_test_dir, resolved_tiers_path, args.tier, args.module)
    except (OSError, ValueError, ImportError) as exc:
        print(f'test selection error: {exc}', file=sys.stderr)
        return 2
    if args.list:
        for case in flatten(suite):
            print(case.id())
        return 0
    if args.jobs > 1:
        code, report = run_parallel(suite, resolved_test_dir, resolved_tiers_path, args, started)
        if report is None:
            return code
        accepted = report['accepted']
    else:
        print(f'Tier: {args.tier}; selected {suite.countTestCases()} tests', file=sys.stderr)
        result = unittest.TextTestRunner(resultclass=TimingResult, verbosity=1).run(suite)
        accepted = result.wasSuccessful() and not (args.require_no_skips and result.skipped)
        report = {'version': 1, 'tier': args.tier, 'modules': args.module,
                  'seconds': time.perf_counter() - started, 'accepted': bool(accepted),
                  'require_no_skips': args.require_no_skips,
                  'counts': {'run': result.testsRun, 'failures': len(result.failures),
                             'errors': len(result.errors), 'skipped': len(result.skipped),
                             'expected_failures': len(result.expectedFailures),
                             'unexpected_successes': len(result.unexpectedSuccesses)},
                  'tests': result.records}
        if result.skipped:
            print('Skipped checks:', file=sys.stderr)
            for reason in sorted({reason for _, reason in result.skipped}):
                print(f'  {sum(reason == value for _, value in result.skipped)}: {reason}', file=sys.stderr)
        if args.require_no_skips and result.skipped:
            print('Required checks skipped; rejecting this run.', file=sys.stderr)
        slowest = sorted((row for row in result.records if row['seconds'] is not None),
                         key=lambda row: row['seconds'], reverse=True)[:args.top]
        if slowest:
            print('Slowest tests (setup/body/cleanup):', file=sys.stderr)
            for row in slowest:
                print(f"  {row['seconds']:.3f}s {row['id']}", file=sys.stderr)
    if args.timings:
        try:
            args.timings.parent.mkdir(parents=True, exist_ok=True)
            args.timings.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
        except OSError as exc:
            print(f'timing report error: {exc}', file=sys.stderr)
            return 2
    return 0 if accepted else 1


if __name__ == '__main__':
    raise SystemExit(main())
