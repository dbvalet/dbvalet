#!/usr/bin/env bash
# Checks how tests/with-test-keyring.sh handles a test keyring daemon that crashes mid-suite,
# with a stub `cargo` in place of the e2e suites. CI doesn't run it: it needs gnome-keyring,
# D-Bus and pgrep, and it aborts keyring daemons, so run it as a non-root user in a throwaway
# container:
#   bash tests/with-test-keyring-check.sh
set -euo pipefail

script=$(cd "$(dirname "$0")" && pwd)/with-test-keyring.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0

mkdir "$work/bin" "$work/locked-restart-bin"

# Stands in for `cargo test`: records its arguments, then plays this call's step of $STUB_PLAN.
cat >"$work/bin/cargo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"$STUB_CALLS"
read -ra steps <<<"$STUB_PLAN"
step=${steps[$(($(wc -l <"$STUB_CALLS") - 1))]}
daemon=$(pgrep -n -f 'gnome-keyring-daemon --foreground --unlock')

# A real crash logs GLib criticals, then spends a moment writing its core dump before it exits.
log_crash() {
    echo "** (gnome-keyring-daemon): CRITICAL **: stub: assertion 'client' failed" >"/proc/$daemon/fd/2"
    sleep 1
}

case $step in
pass)
    echo 'test a_test_that_passes ... ok'
    echo 'test a_test_the_crash_breaks ... ok'
    ;;
crash)
    echo 'test a_test_that_passes ... ok'
    log_crash
    echo 'test a_test_the_crash_breaks ... FAILED'
    kill -ABRT "$daemon"
    sleep 600
    ;;
fail-then-crash)
    echo 'test a_test_that_fails_on_its_own ... FAILED'
    log_crash
    kill -ABRT "$daemon"
    sleep 600
    ;;
esac
EOF

# The first daemon unlocks the keyring; any later one gets the wrong password and stays locked.
cat >"$work/locked-restart-bin/gnome-keyring-daemon" <<'EOF'
#!/usr/bin/env bash
if [[ -e $HOME/keyring-started ]]; then
    exec /usr/bin/gnome-keyring-daemon "$@" < <(printf wrong-password)
fi
touch "$HOME/keyring-started"
exec /usr/bin/gnome-keyring-daemon "$@"
EOF
chmod +x "$work/bin/cargo" "$work/locked-restart-bin/gnome-keyring-daemon"

# Runs the script on the given commands in a fresh D-Bus session, home and runtime directory.
# $1 is the stub plan, $2 extra PATH entries. Sets $output, $status and $calls.
run_script() {
    local plan=$1 path=$2 home
    shift 2
    home=$(mktemp -d "$work/home.XXXXXX")
    mkdir -m 0700 "$home/run"
    status=0
    output=$(HOME=$home XDG_RUNTIME_DIR=$home/run PATH="$path$work/bin:$PATH" \
        STUB_PLAN=$plan STUB_CALLS=$home/calls \
        dbus-run-session -- bash "$script" "$@" 2>&1) || status=$?
    calls=$(cat "$home/calls" 2>/dev/null || true)
    printf '%s\n' "$output" >"$home/output"
}

check() {
    local description=$1
    shift
    if "$@"; then
        echo "ok: $description"
    else
        echo "FAILED: $description"
        failures=$((failures + 1))
    fi
}

contains() { grep -qxF -- "$1" <<<"$output"; }
lacks() { ! grep -qF -- "$1" <<<"$output"; }

echo "== A suite that passes runs once"
run_script "pass" "" 'cargo test --locked --test e2e -- --ignored'
check "the job passes" test "$status" -eq 0
check "no warning" lacks '::warning::'
check "cargo ran once, unchanged" test "$calls" = 'test --locked --test e2e -- --ignored'

echo "== A crash restarts the keyring and re-runs only the tests that hadn't passed"
run_script "crash pass pass" "" \
    'cargo test --locked --test e2e -- --ignored' 'cargo test --locked --test e2e_tls -- --ignored'
check "the job passes" test "$status" -eq 0
check "a warning names the crash" contains '::warning::The test keyring (gnome-keyring-daemon) exited mid-suite (signal SIGABRT); restarting it and re-running the tests that had not passed: cargo test --locked --test e2e -- --ignored'
check "the re-run skips only the test that passed, and the next command runs unchanged" \
    test "$calls" = 'test --locked --test e2e -- --ignored
test --locked --test e2e -- --ignored --exact --skip a_test_that_passes
test --locked --test e2e_tls -- --ignored'

echo "== A crash in a command that isn't cargo test re-runs it whole"
run_script "crash pass" "" "sh -c 'cargo test --locked --test e2e_tls -- --ignored'"
check "the job passes" test "$status" -eq 0
check "the re-run has the same arguments" test "$calls" = 'test --locked --test e2e_tls -- --ignored
test --locked --test e2e_tls -- --ignored'

echo "== A second crash fails the job"
run_script "crash crash" "" 'cargo test --locked --test e2e -- --ignored'
check "the job fails" test "$status" -eq 1
check "one warning" test "$(grep -c '::warning::' <<<"$output")" -eq 1
check "the error names the second crash" contains '::error::The test keyring (gnome-keyring-daemon) exited mid-suite (signal SIGABRT); stopping: cargo test --locked --test e2e -- --ignored --exact --skip a_test_that_passes'

echo "== A test that failed before the crash fails the job, with no restart"
run_script "fail-then-crash pass" "" 'cargo test --locked --test e2e -- --ignored'
check "the job fails" test "$status" -eq 1
check "no warning" lacks '::warning::'
check "it says why there's no re-run" contains 'A test failed before the test keyring logged its first error, so this command is not re-run.'
check "the error names the crash" contains '::error::The test keyring (gnome-keyring-daemon) exited mid-suite (signal SIGABRT); stopping: cargo test --locked --test e2e -- --ignored'
check "cargo ran once" test "$calls" = 'test --locked --test e2e -- --ignored'

echo "== A restarted keyring that stays locked fails the job"
run_script "crash pass" "$work/locked-restart-bin:" 'cargo test --locked --test e2e -- --ignored'
check "the job fails" test "$status" -eq 1
check "one warning" test "$(grep -c '::warning::' <<<"$output")" -eq 1
check "the error says the keyring isn't unlocked" \
    grep -qE '^::error::The test keyring \(gnome-keyring-daemon, pid [0-9]+\) isn.t running and unlocked on the session bus$' <<<"$output"
check "cargo ran once" test "$calls" = 'test --locked --test e2e -- --ignored'

if ((failures)); then
    echo "$failures check(s) failed; outputs are in $work/home.*/output" >&2
    trap - EXIT
    exit 1
fi
echo "All checks passed."
