#!/usr/bin/env bash
# Local development verification helper for CrowdBastion.
#
# Combines the static checks and regression runs normally executed by hand in
# development sessions (git diff --check, bash -n, ShellCheck, py_compile and
# tests/run_tests.py) into one command, with an optional comparison against a
# tests/run_tests.py --timings baseline snapshot (for example taken on main).
#
# The script can be called from any working directory: the repository root is
# resolved as the parent directory of tools/. It only reads the checkout and
# runs existing checks; the only files it writes are explicit --timings outputs
# (temporary timing files live under TMPDIR and are removed unless
# --keep-timings is given). run_tests.py itself may still create __pycache__
# files (already ignored by git).
#
# Exit status: 0 when every executed step passes (or static checks are skipped
# because no shell/Python file changed), 1 when a static check or a test run
# fails, 2 on usage or configuration errors.

set -o pipefail

CALLER_DIR=$PWD
SCRIPT_PATH=${BASH_SOURCE[0]}
case $SCRIPT_PATH in
    */*) SCRIPT_DIR_PART=${SCRIPT_PATH%/*} ;;
    *) SCRIPT_DIR_PART=. ;;
esac
SCRIPT_DIR=$(cd -- "$SCRIPT_DIR_PART" && pwd -P) || exit 2
ROOT=$(cd -- "$SCRIPT_DIR/.." && pwd -P) || exit 2

TESTS=core
JOBS=${VERIFY_CHANGE_JOBS:-}
JOBS_FROM_OPTION=0
BASELINE=
TIMINGS=
ALL_STATIC=0
KEEP_TIMINGS=0
MODULES=()

usage() {
    cat <<'EOF'
Usage: tools/verify-change.sh [OPTIONS]

Local development verification for CrowdBastion: combines the static checks
and test runs normally repeated by hand (git diff --check, bash -n, ShellCheck,
py_compile and tests/run_tests.py) with an optional comparison against a saved
tests/run_tests.py --timings baseline (for example from main). The script may
be invoked from any working directory; the repository root is resolved as the
parent directory of tools/. It only reads the checkout and runs existing
checks; the only files it writes are --timings outputs (temporary timing files
are removed unless --keep-timings is given). Requires bash >= 4.4.

Options:
  --tests {core,quick,full,none}
      Tier passed to tests/run_tests.py (default: core). "none" skips the tier
      run and performs only static checks unless --module is also given.
  --module NAME
      Repeatable. Run an additional tests/run_tests.py invocation restricted
      to these modules (--module NAME ...). Because tier and --module intersect
      in run_tests.py, this is a separate run rather than merged into the tier
      run. With --tests none only the module run executes.
  --jobs N
      Positive integer. Passed through as --jobs N to tests/run_tests.py only
      when its --help output advertises --jobs (probed once via subprocess);
      otherwise a single warning is printed to stderr and the option is
      ignored. Equivalent environment variable: VERIFY_CHANGE_JOBS.
  --baseline PATH
      JSON written by tests/run_tests.py --timings (e.g. a snapshot taken on
      main). The run passes when its failed/error/unexpected_success ID set and
      its skipped ID set add nothing beyond the baseline, and no baseline test
      ID is missing (nor fewer tests run than the baseline). For a --module run
      the baseline is restricted to the requested module names. Requires a
      readable, well-formed JSON file, and cannot be combined with
      --tests none without --module. The baseline should cover the same
      tier/module scope as the run being checked.
  --timings PATH
      Write the tier run's timing JSON to PATH. An additional --module run
      writes to the sibling "<PATH stem>.modules.json" (PATH ending in .json
      loses the suffix and gains .modules.json; otherwise .modules.json is
      appended) and the summary names that file. If only a module run executes
      (--tests none), it writes to PATH directly.
  --all-static
      Run every static check even when no shell or Python file is changed:
      git diff --check HEAD, bash -n and ShellCheck on crowdbastion.sh and
      lib/*.sh, and py_compile on every tracked/untracked *.py file.
  --keep-timings
      Keep the temporary directory holding this run's timing JSON files and
      print its path at the end.
  -h, --help
      Show this help and exit 0.

Static checks (run when any *.sh or *.py file is changed, or with --all-static):
  * git diff --check HEAD (staged and unstaged tracked changes; untracked files
    are not covered by git diff).
  * Shell changes: bash -n on crowdbastion.sh and lib/*.sh (plus any other
    changed *.sh file), then one ShellCheck run over the repository:
      shellcheck -x -e SC2317,SC2329,SC2120,SC2119 crowdbastion.sh lib/*.sh
    A shellcheck missing from PATH fails this check explicitly.
  * Python changes: py_compile on every changed existing *.py file (including
    untracked new files), compiled to a temporary cfile so this step leaves no
    __pycache__ behind.

Test runs:
  * Tier run: python3 tests/run_tests.py --tier <tier> [--jobs N] --timings
    <file> --top 5, with --require-no-skips unless --baseline is given.
  * Module run: python3 tests/run_tests.py --module NAME ... [--jobs N]
    --timings <file> --top 5 (never --require-no-skips).
  * Without --baseline a run passes when tests/run_tests.py exits 0. With
    --baseline a run passes only when the baseline comparison is clean.

Exit status:
  0  every executed step passed (static checks may have been skipped because
     no shell or Python file changed)
  1  a static check or a test run failed (including new failures, new skips or
     missing tests against the baseline)
  2  usage or configuration error: unknown option, invalid --tests value,
     --jobs not a positive integer, unreadable/invalid baseline JSON,
     --baseline/--timings without a test run, or tests/run_tests.py exiting 2

Environment:
  VERIFY_CHANGE_JOBS   default for --jobs when --jobs is not given

Examples:
  # Default development loop: static checks (when needed) + core tier.
  tools/verify-change.sh

  # Save a baseline snapshot on a checkout of main, then compare in a worktree
  # (recommended non-root flow: quick tier on main has known environment
  # failures and a root-only skip that the baseline comparison tolerates):
  python3 tests/run_tests.py --tier quick --timings /tmp/main-quick.json --top 0
  tools/verify-change.sh --tests quick --baseline /tmp/main-quick.json

  # Static checks only (forced full repository checks):
  tools/verify-change.sh --tests none --all-static

  # Tier run plus a focused module run, saving timing reports:
  tools/verify-change.sh --tests core --module test_verify_change \
      --timings /tmp/verify.json

  # Compare a focused module run against a baseline:
  tools/verify-change.sh --tests none --module test_verify_change \
      --baseline /tmp/main-quick.json
EOF
}

usage_error() {
    printf 'verify-change: %s\n' "$*" >&2
    printf "Try 'tools/verify-change.sh --help' for usage.\n" >&2
    exit 2
}

warn() {
    printf 'verify-change: warning: %s\n' "$*" >&2
}

make_abs() {
    case $1 in
        /*) printf '%s' "$1" ;;
        *) printf '%s/%s' "$CALLER_DIR" "$1" ;;
    esac
}

while (( $# > 0 )); do
    case $1 in
        -h|--help)
            usage
            exit 0
            ;;
        --tests|--tests=*)
            if [[ $1 == --tests=* ]]; then
                tests_value=${1#--tests=}
                shift
            else
                (( $# >= 2 )) || usage_error "option --tests requires a value"
                tests_value=$2
                shift 2
            fi
            case $tests_value in
                core|quick|full|none) TESTS=$tests_value ;;
                *) usage_error "invalid --tests value: '$tests_value' (expected core, quick, full or none)" ;;
            esac
            ;;
        --module|--module=*)
            if [[ $1 == --module=* ]]; then
                module_value=${1#--module=}
                shift
            else
                (( $# >= 2 )) || usage_error "option --module requires a value"
                module_value=$2
                shift 2
            fi
            if [[ ! $module_value =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*$ ]]; then
                usage_error "invalid --module name: '$module_value'"
            fi
            MODULES+=("$module_value")
            ;;
        --jobs|--jobs=*)
            if [[ $1 == --jobs=* ]]; then
                jobs_value=${1#--jobs=}
                shift
            else
                (( $# >= 2 )) || usage_error "option --jobs requires a value"
                jobs_value=$2
                shift 2
            fi
            if [[ ! $jobs_value =~ ^[1-9][0-9]*$ ]]; then
                usage_error "invalid --jobs value: '$jobs_value' (expected a positive integer)"
            fi
            JOBS=$jobs_value
            JOBS_FROM_OPTION=1
            ;;
        --baseline|--baseline=*)
            if [[ $1 == --baseline=* ]]; then
                baseline_value=${1#--baseline=}
                shift
            else
                (( $# >= 2 )) || usage_error "option --baseline requires a value"
                baseline_value=$2
                shift 2
            fi
            [[ -n $baseline_value ]] || usage_error "option --baseline requires a non-empty path"
            BASELINE=$(make_abs "$baseline_value")
            ;;
        --timings|--timings=*)
            if [[ $1 == --timings=* ]]; then
                timings_value=${1#--timings=}
                shift
            else
                (( $# >= 2 )) || usage_error "option --timings requires a value"
                timings_value=$2
                shift 2
            fi
            [[ -n $timings_value ]] || usage_error "option --timings requires a non-empty path"
            TIMINGS=$(make_abs "$timings_value")
            ;;
        --all-static)
            ALL_STATIC=1
            shift
            ;;
        --keep-timings)
            KEEP_TIMINGS=1
            shift
            ;;
        --)
            shift
            (( $# == 0 )) || usage_error "unexpected positional argument: $1"
            ;;
        -*)
            usage_error "unknown option: $1"
            ;;
        *)
            usage_error "unexpected positional argument: $1"
            ;;
    esac
done

if (( JOBS_FROM_OPTION == 0 )) && [[ -n $JOBS && ! $JOBS =~ ^[1-9][0-9]*$ ]]; then
    usage_error "invalid VERIFY_CHANGE_JOBS value: '$JOBS' (expected a positive integer)"
fi

HAS_TEST_RUN=0
if [[ $TESTS != none || ${#MODULES[@]} -gt 0 ]]; then
    HAS_TEST_RUN=1
fi
if [[ -n $BASELINE ]] && (( HAS_TEST_RUN == 0 )); then
    usage_error "--baseline cannot be used with --tests none without --module (no test run to compare)"
fi
if [[ -n $TIMINGS ]] && (( HAS_TEST_RUN == 0 )); then
    usage_error "--timings cannot be used with --tests none without --module (no test run to write)"
fi

command -v python3 >/dev/null 2>&1 || usage_error "python3 not found in PATH"
command -v git >/dev/null 2>&1 || warn "git not found in PATH; changed-file detection and git diff --check will fail"

validate_baseline() {
    python3 - "$1" <<'PY'
import json
import sys

VALID_STATUSES = {'passed', 'failed', 'error', 'skipped', 'expected_failure', 'unexpected_success'}
path = sys.argv[1]
try:
    with open(path, encoding='utf-8') as handle:
        data = json.load(handle)
except (OSError, UnicodeError, json.JSONDecodeError) as exc:
    print(f'verify-change: cannot read baseline JSON {path}: {exc}', file=sys.stderr)
    sys.exit(1)
if not isinstance(data, dict) or not isinstance(data.get('tests'), list) or not isinstance(data.get('counts'), dict):
    print(f'verify-change: invalid baseline JSON {path}: expected run_tests.py --timings output with "tests" and "counts"', file=sys.stderr)
    sys.exit(1)
if type(data['counts'].get('run')) is not int:
    print(f'verify-change: invalid baseline JSON {path}: counts.run must be an integer', file=sys.stderr)
    sys.exit(1)
for row in data['tests']:
    if not isinstance(row, dict) or not isinstance(row.get('id'), str) or row.get('status') not in VALID_STATUSES:
        print(f'verify-change: invalid baseline JSON {path}: every test entry needs a string id and a known status', file=sys.stderr)
        sys.exit(1)
PY
}

if [[ -n $BASELINE ]]; then
    if [[ ! -f $BASELINE || ! -r $BASELINE ]]; then
        usage_error "baseline file is missing or unreadable: $BASELINE"
    fi
    if ! validate_baseline "$BASELINE"; then
        exit 2
    fi
fi

cd -- "$ROOT" || usage_error "cannot enter repository root: $ROOT"

TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/verify-change.XXXXXX") || usage_error "cannot create temporary directory"
cleanup() {
    if (( KEEP_TIMINGS == 0 )) && [[ -n $TMP_DIR && -d $TMP_DIR ]]; then
        rm -rf -- "$TMP_DIR"
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

STATIC_STATUS=SKIP
STATIC_FAILED=0
TEST_STATUS=SKIP
TEST_FAILED=0
CONFIG_ERROR=0
TOTAL_START=$SECONDS

# Collect changed files: tracked changes against HEAD plus untracked files.
collect_changes() {
    local path
    local -a status_files=()
    if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        return 0
    fi
    while IFS= read -r -d '' path; do
        [[ -n $path ]] && status_files+=("$path")
    done < <(git -c core.quotepath=false diff --name-only -z HEAD 2>/dev/null; git -c core.quotepath=false ls-files --others --exclude-standard -z 2>/dev/null)
    for path in "${status_files[@]}"; do
        case $path in
            *.sh) CHANGED_SH+=("$path") ;;
            *.py) CHANGED_PY+=("$path") ;;
        esac
    done
}

print_indented() {
    local line
    [[ -n $1 ]] || return 0
    while IFS= read -r line; do
        printf '    %s\n' "$line"
    done <<< "$1"
}

compile_python_files() {
    local compile_dir=$1
    shift
    PYTHONDONTWRITEBYTECODE=1 python3 - "$compile_dir" "$@" <<'PY'
import os
import py_compile
import sys

target_dir = sys.argv[1]
failed = False
for index, name in enumerate(sys.argv[2:]):
    try:
        py_compile.compile(name, cfile=os.path.join(target_dir, f'{index}.pyc'), doraise=True)
    except py_compile.PyCompileError as exc:
        failed = True
        print(f'py_compile failed: {exc.msg.strip()}', file=sys.stderr)
    except OSError as exc:
        failed = True
        print(f'py_compile failed: {name}: {exc}', file=sys.stderr)
sys.exit(1 if failed else 0)
PY
}

run_static() {
    local step_start=$SECONDS
    local -a CHANGED_SH=()
    local -a CHANGED_PY=()
    local shell_needed=0 py_needed=0 static_failed=0
    local output file target

    collect_changes
    if (( ${#CHANGED_SH[@]} > 0 || ALL_STATIC == 1 )); then
        shell_needed=1
    fi
    if (( ${#CHANGED_PY[@]} > 0 || ALL_STATIC == 1 )); then
        py_needed=1
    fi
    if (( shell_needed == 0 && py_needed == 0 )); then
        printf 'static checks: SKIP (no changed shell or Python files; use --all-static to force)\n'
        STATIC_STATUS=SKIP
        return 0
    fi

    printf 'static checks:\n'

    # 1. Whitespace/conflict-marker check for tracked changes (staged + unstaged).
    if output=$(git diff --check HEAD 2>&1); then
        printf '  git diff --check: PASS\n'
    else
        printf '  git diff --check: FAIL\n'
        print_indented "$output"
        static_failed=1
    fi

    # 2. Shell syntax and ShellCheck.
    if (( shell_needed == 1 )); then
        local -a syntax_targets=()
        [[ -f crowdbastion.sh ]] && syntax_targets+=(crowdbastion.sh)
        for file in lib/*.sh; do
            [[ -f $file ]] && syntax_targets+=("$file")
        done
        for file in "${CHANGED_SH[@]}"; do
            [[ -f $file ]] || continue
            local seen=0
            for target in "${syntax_targets[@]}"; do
                if [[ $target == "$file" ]]; then
                    seen=1
                    break
                fi
            done
            if (( seen == 0 )); then
                syntax_targets+=("$file")
            fi
        done
        local syntax_ok=1
        for file in "${syntax_targets[@]}"; do
            if ! output=$(bash -n "$file" 2>&1); then
                syntax_ok=0
                printf '  bash -n: FAIL (%s)\n' "$file"
                print_indented "$output"
            fi
        done
        if (( syntax_ok == 1 )); then
            printf '  bash -n (%d files): PASS\n' "${#syntax_targets[@]}"
        else
            static_failed=1
        fi

        local -a sc_targets=()
        [[ -f crowdbastion.sh ]] && sc_targets+=(crowdbastion.sh)
        for file in lib/*.sh; do
            [[ -f $file ]] && sc_targets+=("$file")
        done
        if ! command -v shellcheck >/dev/null 2>&1; then
            printf '  shellcheck: FAIL (shellcheck not found in PATH; install ShellCheck or add it to PATH)\n'
            static_failed=1
        elif (( ${#sc_targets[@]} == 0 )); then
            printf '  shellcheck: FAIL (no shell files found to check)\n'
            static_failed=1
        else
            local sc_start=$SECONDS
            if output=$(shellcheck -x -e SC2317,SC2329,SC2120,SC2119 "${sc_targets[@]}" 2>&1); then
                printf '  shellcheck (%d files): PASS (%ds)\n' "${#sc_targets[@]}" $(( SECONDS - sc_start ))
            else
                printf '  shellcheck (%d files): FAIL (%ds)\n' "${#sc_targets[@]}" $(( SECONDS - sc_start ))
                print_indented "$output"
                static_failed=1
            fi
        fi
    fi

    # 3. Python syntax compilation into a temporary cfile (no workspace writes).
    if (( py_needed == 1 )); then
        local -a py_targets=()
        if (( ALL_STATIC == 1 )); then
            if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
                while IFS= read -r -d '' file; do
                    [[ -n $file && -f $file ]] && py_targets+=("$file")
                done < <(git -c core.quotepath=false ls-files -z -- '*.py'; git -c core.quotepath=false ls-files -z --others --exclude-standard -- '*.py')
            fi
        else
            for file in "${CHANGED_PY[@]}"; do
                [[ -f $file ]] && py_targets+=("$file")
            done
        fi
        if (( ${#py_targets[@]} == 0 )); then
            printf '  py_compile (0 files): PASS\n'
        else
            mkdir -p "$TMP_DIR/pyc"
            if output=$(compile_python_files "$TMP_DIR/pyc" "${py_targets[@]}" 2>&1); then
                printf '  py_compile (%d files): PASS\n' "${#py_targets[@]}"
            else
                printf '  py_compile (%d files): FAIL\n' "${#py_targets[@]}"
                print_indented "$output"
                static_failed=1
            fi
        fi
    fi

    if (( static_failed == 0 )); then
        STATIC_STATUS=PASS
    else
        STATIC_STATUS=FAIL
        STATIC_FAILED=1
    fi
    printf 'static checks: %s (%ds)\n' "$STATIC_STATUS" $(( SECONDS - step_start ))
}

summarize_timings() {
    python3 - "$1" <<'PY'
import json
import sys

try:
    with open(sys.argv[1], encoding='utf-8') as handle:
        data = json.load(handle)
    counts = data.get('counts', {})
    print('run={} failures={} errors={} skipped={}'.format(
        counts.get('run', '?'), counts.get('failures', '?'),
        counts.get('errors', '?'), counts.get('skipped', '?')))
except (OSError, UnicodeError, json.JSONDecodeError, AttributeError) as exc:
    print(f'unreadable timings JSON: {exc}')
PY
}

compare_baseline() {
    python3 - "$1" "$2" "$3" <<'PY'
import json
import sys

BAD = {'failed', 'error', 'unexpected_success'}
candidate_path, baseline_path, filter_csv = sys.argv[1:4]
modules = {name for name in filter_csv.split(',') if name}

try:
    with open(candidate_path, encoding='utf-8') as handle:
        candidate = json.load(handle)
    with open(baseline_path, encoding='utf-8') as handle:
        baseline = json.load(handle)
except (OSError, UnicodeError, json.JSONDecodeError) as exc:
    print(f'verify-change: baseline compare error: {exc}', file=sys.stderr)
    sys.exit(2)

cand_tests = candidate.get('tests', [])
cand_counts = candidate.get('counts', {})
base_tests = baseline.get('tests', [])
if modules:
    base_tests = [row for row in base_tests if row['id'].split('.', 1)[0] in modules]

base_bad = {row['id'] for row in base_tests if row['status'] in BAD}
base_skip = {row['id'] for row in base_tests if row['status'] == 'skipped'}
base_ids = {row['id'] for row in base_tests}
base_total = len(base_tests) if modules else baseline['counts']['run']

cand_bad = {row['id'] for row in cand_tests if row['status'] in BAD}
cand_skip = {row['id'] for row in cand_tests if row['status'] == 'skipped'}
cand_ids = {row['id'] for row in cand_tests}
cand_run = cand_counts.get('run', len(cand_tests))

new_bad = sorted(cand_bad - base_bad)
new_skip = sorted(cand_skip - base_skip)
missing = sorted(base_ids - cand_ids)
shortfall = isinstance(cand_run, int) and cand_run < base_total

scope = f" (modules: {','.join(sorted(modules))})" if modules else ''
print('candidate: run={} failures={} errors={} skipped={}'.format(
    cand_run, cand_counts.get('failures', '?'), cand_counts.get('errors', '?'),
    cand_counts.get('skipped', '?')))
print(f'baseline:{scope} run={base_total} bad={len(base_bad)} skipped={len(base_skip)}')
if shortfall:
    print(f'count shortfall: candidate ran {cand_run} tests, baseline has {base_total}')
print(f'new failures: {len(new_bad)}')
for item in new_bad:
    print(f'  - {item}')
print(f'new skips: {len(new_skip)}')
for item in new_skip:
    print(f'  - {item}')
print(f'missing baseline tests: {len(missing)}')
for item in missing:
    print(f'  - {item}')
ok = not new_bad and not new_skip and not missing and not shortfall
print('baseline comparison: ' + ('PASS (no new failures vs baseline)' if ok else 'FAIL (new failures vs baseline)'))
sys.exit(0 if ok else 1)
PY
}

JOBS_SUPPORTED=0
probe_jobs() {
    local help_text
    if [[ ! -f tests/run_tests.py ]]; then
        JOBS_SUPPORTED=0
        return 0
    fi
    if help_text=$(PYTHONDONTWRITEBYTECODE=1 python3 tests/run_tests.py --help 2>/dev/null) &&
       [[ $help_text =~ (^|[^[:alnum:]_-])--jobs([^[:alnum:]_-]|$) ]]; then
        JOBS_SUPPORTED=1
    else
        JOBS_SUPPORTED=0
    fi
}

sibling_modules_timings() {
    local path=$1
    if [[ $path == *.json ]]; then
        printf '%s.modules.json' "${path%.json}"
    else
        printf '%s.modules.json' "$path"
    fi
}

run_suite() {
    local label=$1
    local timings_out=$2
    local filter_csv=$3
    shift 3
    local -a cmd=(python3 tests/run_tests.py)
    local start=$SECONDS rc=0 elapsed status stats compare_output compare_rc line

    if [[ -n $JOBS && $JOBS_SUPPORTED == 1 ]]; then
        cmd+=(--jobs "$JOBS")
    fi
    if [[ -n $TIMINGS ]]; then
        printf '%s: timings -> %s\n' "$label" "$timings_out"
    fi
    PYTHONDONTWRITEBYTECODE=1 "${cmd[@]}" "$@" --timings "$timings_out" --top 5 || rc=$?
    elapsed=$(( SECONDS - start ))

    if [[ -n $BASELINE ]]; then
        if [[ ! -s $timings_out ]]; then
            status=FAIL
            TEST_FAILED=1
            (( rc == 2 )) && CONFIG_ERROR=1
            printf '%s: FAIL (%ds; tests/run_tests.py exited %d and produced no timings JSON to compare)\n' "$label" "$elapsed" "$rc"
            return 0
        fi
        compare_rc=0
        compare_output=$(compare_baseline "$timings_out" "$BASELINE" "$filter_csv") || compare_rc=$?
        if (( compare_rc == 0 )); then
            status=PASS
        else
            status=FAIL
            TEST_FAILED=1
        fi
        if (( compare_rc > 1 )); then
            CONFIG_ERROR=1
        fi
        printf '%s: %s (%ds; tests/run_tests.py exited %d)\n' "$label" "$status" "$elapsed" "$rc"
        if [[ -n $compare_output ]]; then
            while IFS= read -r line; do
                printf '  %s\n' "$line"
            done <<< "$compare_output"
        fi
        return 0
    fi

    if [[ -s $timings_out ]]; then
        stats=$(summarize_timings "$timings_out")
    else
        stats='run=? failures=? errors=? skipped=? (no timings JSON)'
    fi
    if (( rc == 0 )); then
        status=PASS
    else
        status=FAIL
        TEST_FAILED=1
        (( rc == 2 )) && CONFIG_ERROR=1
    fi
    printf '%s: %s (%s; tests/run_tests.py exited %d; %ds)\n' "$label" "$status" "$stats" "$rc" "$elapsed"
}

run_tests_step() {
    local step_start=$SECONDS
    local tier_timings="" module_timings="" filter_csv="" mod
    local -a tier_args=() module_args=()

    if [[ -n $JOBS ]]; then
        probe_jobs
        if (( JOBS_SUPPORTED == 0 )); then
            warn "tests/run_tests.py does not advertise --jobs; ignoring --jobs $JOBS"
        fi
    fi

    if [[ $TESTS != none ]]; then
        if [[ -n $TIMINGS ]]; then
            tier_timings=$TIMINGS
        else
            tier_timings="$TMP_DIR/tier-$TESTS.json"
        fi
        tier_args=(--tier "$TESTS")
        if [[ -z $BASELINE ]]; then
            tier_args+=(--require-no-skips)
        fi
    fi
    if (( ${#MODULES[@]} > 0 )); then
        if [[ $TESTS != none && -n $TIMINGS ]]; then
            module_timings=$(sibling_modules_timings "$TIMINGS")
        elif [[ -n $TIMINGS ]]; then
            module_timings=$TIMINGS
        elif [[ $TESTS != none ]]; then
            module_timings="$TMP_DIR/modules-$TESTS.json"
        else
            module_timings="$TMP_DIR/modules.json"
        fi
        for mod in "${MODULES[@]}"; do
            module_args+=(--module "$mod")
            if [[ -z $filter_csv ]]; then
                filter_csv=$mod
            else
                filter_csv+=",$mod"
            fi
        done
    fi

    printf 'tests:\n'
    if [[ $TESTS != none ]]; then
        run_suite "tier $TESTS" "$tier_timings" "" "${tier_args[@]}"
    fi
    if (( ${#MODULES[@]} > 0 )); then
        run_suite "modules $filter_csv" "$module_timings" "$filter_csv" "${module_args[@]}"
    fi
    if (( TEST_FAILED == 0 )); then
        TEST_STATUS=PASS
    else
        TEST_STATUS=FAIL
    fi
    printf 'tests: %s (%ds)\n' "$TEST_STATUS" $(( SECONDS - step_start ))
}

run_static
if (( HAS_TEST_RUN == 1 )); then
    run_tests_step
else
    printf 'tests: SKIP (--tests none)\n'
    TEST_STATUS=SKIP
fi

if (( KEEP_TIMINGS == 1 )); then
    printf 'kept temporary files in: %s\n' "$TMP_DIR"
fi
printf 'summary: static=%s tests=%s elapsed=%ds\n' "$STATIC_STATUS" "$TEST_STATUS" $(( SECONDS - TOTAL_START ))

if (( CONFIG_ERROR == 1 )); then
    exit 2
fi
if (( STATIC_FAILED == 1 || TEST_FAILED == 1 )); then
    exit 1
fi
exit 0
