#!/usr/bin/env bash
# Run lint checks and offline unit tests for laughing-octo-spork.

set -euo pipefail

MODE="all"
if [[ $# -gt 1 ]]; then
    echo "Usage: $0 [--lint-only|--tests-only]" >&2
    exit 2
fi
if [[ $# -eq 1 ]]; then
    case "$1" in
        --lint-only) MODE="lint" ;;
        --tests-only) MODE="tests" ;;
        *)
            echo "Usage: $0 [--lint-only|--tests-only]" >&2
            exit 2
            ;;
    esac
fi

require_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "ERROR: required tool '$1' is not installed" >&2
        exit 1
    fi
}

check_line_length() {
    awk '
        length($0) > 80 {
            printf "ERROR: %s:%d exceeds 80 columns (%d)\n",
                FILENAME, FNR, length($0) > "/dev/stderr"
            failed = 1
        }
        END { exit failed }
    ' "$@"
}

run_lint() {
    local -a py_files=()
    mapfile -t py_files < <(find src tests -type f -name '*.py' | sort)
    echo "==> Checking shell syntax (bash -n)"
    bash -n lint.sh
    echo "==> Checking 80-column line length"
    check_line_length lint.sh "${py_files[@]}"
    echo "==> Running shellcheck"
    require_cmd shellcheck
    shellcheck lint.sh
    echo "==> Running flake8"
    require_cmd flake8
    flake8 --max-line-length=80 src tests
    echo "==> Running mypy --strict"
    require_cmd mypy
    mypy --strict src tests
}

run_tests() {
    echo "==> Running unittest"
    PYTHONPATH=src python3 -W error::ResourceWarning -m unittest discover \
        --pattern "test_*.py" \
        --start-directory tests \
        --verbose
}

case "${MODE}" in
    lint) run_lint ;;
    tests) run_tests ;;
    all)
        run_lint
        run_tests
        ;;
esac
