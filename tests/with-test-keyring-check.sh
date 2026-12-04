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
# Like libtest, it leaves out a test named by --skip.
cat >"$work/bin/cargo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"$STUB_CALLS"
read -ra steps <<<"$STUB_PLAN"
step=${steps[$(($(wc -l <"$STUB_CALLS") - 1))]}
daemon=$(pgrep -n -f 'gnome-keyring-daemon --foreground --unlock')

pass() {
    if [[ " $* " != *" --skip $1 "* ]]; then
        echo "test $1 ... ok"
    fi
}

# The two lines real crashes log on the daemon's stderr just before it aborts.
log_fatal_error() {
    echo "(gnome-keyring-daemon:$daemon): GLib-ERROR **: stub: g_variant_new: expected GVariant of type 'v'" >"/proc/$daemon/fd/2"
}
log_failed_assertion() {
    echo 'Bail out! GLib-GIO:ERROR:../../../gio/gdbusconnection.c:4771:invoke_get_property_in_idle_cb: assertion failed: (error != NULL)' >"/proc/$daemon/fd/2"
}

case $step in
pass)
    pass a_test_that_passes "$@"
    pass a_test_the_crash_breaks "$@"
    ;;
crash)
    pass a_test_that_passes "$@"
    log_failed_assertion
    echo 'test a_test_the_crash_breaks ... FAILED'
    kill -ABRT "$daemon"
    sleep 600
    ;;
crash-with-message)
    pass a_test_that_passes "$@"
    log_fatal_error
    echo 'test a_test_the_crash_breaks ... FAILED'
    kill -ABRT "$daemon"
    sleep 600
    ;;
fail)
    echo 'test a_test_that_fails_on_its_own ... FAILED'
    exit 101
    ;;
fail-then-crash)
    echo 'test a_test_that_fails_on_its_own ... FAILED'
    log_fatal_error
    kill -ABRT "$daemon"
    sleep 600
    ;;
silent-kill)
    pass a_test_that_passes "$@"
    kill -KILL "$daemon"
    sleep 600
    ;;
fatal-text-then-clean-exit)
    pass a_test_that_passes "$@"
    echo 'Bail out! GLib-GIO:ERROR:../stub.c:1:stub: assertion failed: (suite output)'
    kill -TERM "$daemon"
    sleep 600
    ;;
fatal-text-in-suite-output-then-abort)
    pass a_test_that_passes "$@"
    echo 'setup failed: GLib-GIO:ERROR:../stub.c:1:stub: in a message'
    echo '(gnome-keyring-daemon): GLib-ERROR **: stub: without the daemon'"'"'s pid'
    kill -ABRT "$daemon"
    sleep 600
    ;;
killed-then-crash)
    # Something else kills this suite, then the daemon aborts, while the script is held so it
    # sees both at once.
    pass a_test_that_passes "$@"
    group=$(ps -o pgid= -p $$ | tr -d ' ')
    wrapper=$(ps -o ppid= -p "$group" | tr -d ' ')
    setsid sh -c "kill -STOP $wrapper; kill -KILL -$group; sleep 1
        echo '(gnome-keyring-daemon:$daemon): GLib-ERROR **: stub' >/proc/$daemon/fd/2
        kill -ABRT $daemon; sleep 1; kill -CONT $wrapper" &
    sleep 600
    ;;
full-pipe-crash)
    # Freezes the script's tee and fills the pipe behind it, so a write to the pipe blocks. Thaws
    # tee once the script has exited, or after 30 s.
    copier=$(pgrep -n -x tee)
    wrapper=$(ps -o ppid= -p "$(ps -o pgid= -p $$ | tr -d ' ')" | tr -d ' ')
    kill -STOP "$copier"
    setsid sh -c "for _ in \$(seq 150); do kill -0 $wrapper 2>/dev/null || break; sleep 0.2; done
        kill -CONT $copier" &
    log_fatal_error
    yes filler | head -c 4000000 &
    sleep 1
    kill -ABRT "$daemon"
    sleep 600
    ;;
stalled-copier-crash)
    # Freezes the script's tee for longer than the script waits for it, then thaws it.
    copier=$(pgrep -n -x tee)
    kill -STOP "$copier"
    setsid sh -c "sleep 8; kill -CONT $copier" &
    log_fatal_error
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

echo "== A suite that fails while the keyring is up fails the job, with no restart"
run_script "fail pass" "" 'cargo test --locked --test e2e -- --ignored'
check "the job fails with the suite's status" test "$status" -eq 101
check "no warning" lacks '::warning::'
check "cargo ran once" test "$calls" = 'test --locked --test e2e -- --ignored'

echo "== A crash restarts the keyring and re-runs only the tests that hadn't passed"
run_script "crash pass pass" "" \
    'cargo test --locked --test e2e -- --ignored' 'cargo test --locked --test e2e_tls -- --ignored'
check "the job passes" test "$status" -eq 0
check "a warning names the crash" contains '::warning::The test keyring (gnome-keyring-daemon) crashed mid-suite (signal SIGABRT); restarting it and re-running the tests that had not passed: cargo test --locked --test e2e -- --ignored'
check "the re-run skips only the test that passed, and the next command runs unchanged" \
    test "$calls" = 'test --locked --test e2e -- --ignored
test --locked --test e2e -- --ignored --exact --skip a_test_that_passes
test --locked --test e2e_tls -- --ignored'
check "each command ran the test that passed once" test "$(grep -c '^test a_test_that_passes \.\.\. ok$' <<<"$output")" -eq 2

echo "== A crash in a command that isn't cargo test re-runs it whole (fatal GLib message form)"
run_script "crash-with-message pass" "" "sh -c 'cargo test --locked --test e2e_tls -- --ignored'"
check "the job passes" test "$status" -eq 0
check "the re-run has the same arguments" test "$calls" = 'test --locked --test e2e_tls -- --ignored
test --locked --test e2e_tls -- --ignored'

echo "== A second crash in the same command fails the job"
run_script "crash crash" "" 'cargo test --locked --test e2e -- --ignored'
check "the job fails" test "$status" -eq 1
check "one warning" test "$(grep -c '::warning::' <<<"$output")" -eq 1
check "the error names the second crash" contains '::error::The test keyring (gnome-keyring-daemon) exited mid-suite (signal SIGABRT); stopping: cargo test --locked --test e2e -- --ignored --exact --skip a_test_that_passes'

echo "== A second crash in a later command fails the job"
run_script "crash pass crash" "" \
    'cargo test --locked --test e2e -- --ignored' 'cargo test --locked --test e2e_tls -- --ignored'
check "the job fails" test "$status" -eq 1
check "one warning" test "$(grep -c '::warning::' <<<"$output")" -eq 1
check "the error names the later command" contains '::error::The test keyring (gnome-keyring-daemon) exited mid-suite (signal SIGABRT); stopping: cargo test --locked --test e2e_tls -- --ignored'

echo "== A test that failed before the crash fails the job, with no restart"
run_script "fail-then-crash pass" "" 'cargo test --locked --test e2e -- --ignored'
check "the job fails" test "$status" -eq 1
check "no warning" lacks '::warning::'
check "it says why there's no re-run" contains 'Not re-running the command: a test failed before the test keyring logged a fatal GLib error.'
check "the error names the crash" contains '::error::The test keyring (gnome-keyring-daemon) exited mid-suite (signal SIGABRT); stopping: cargo test --locked --test e2e -- --ignored'
check "cargo ran once" test "$calls" = 'test --locked --test e2e -- --ignored'

echo "== A keyring that dies without a fatal GLib error fails the job, with no restart"
run_script "silent-kill pass" "" 'cargo test --locked --test e2e -- --ignored'
check "the job fails" test "$status" -eq 1
check "no warning" lacks '::warning::'
check "it says why there's no re-run" contains 'Not re-running the command: the test keyring ended with signal SIGKILL, not SIGABRT.'
check "the error names the signal" contains '::error::The test keyring (gnome-keyring-daemon) exited mid-suite (signal SIGKILL); stopping: cargo test --locked --test e2e -- --ignored'

echo "== A keyring that exits cleanly fails the job, even after fatal-looking suite output"
run_script "fatal-text-then-clean-exit pass" "" 'cargo test --locked --test e2e -- --ignored'
check "the job fails" test "$status" -eq 1
check "no warning" lacks '::warning::'
check "it says why there's no re-run" contains 'Not re-running the command: the test keyring ended with exit status 0, not SIGABRT.'
check "cargo ran once" test "$calls" = 'test --locked --test e2e -- --ignored'

echo "== A keyring abort with fatal-looking text only in the suite's output fails the job"
run_script "fatal-text-in-suite-output-then-abort pass" "" 'cargo test --locked --test e2e -- --ignored'
check "the job fails" test "$status" -eq 1
check "no warning" lacks '::warning::'
check "it says why there's no re-run" contains 'Not re-running the command: the test keyring logged no fatal GLib error.'
check "cargo ran once" test "$calls" = 'test --locked --test e2e -- --ignored'

echo "== A suite killed by something else before the keyring aborted fails the job"
run_script "killed-then-crash pass" "" 'cargo test --locked --test e2e -- --ignored'
check "the job fails" test "$status" -eq 1
check "no warning" lacks '::warning::'
check "it says why there's no re-run" contains 'Not re-running the command: it had already ended (exit status 137).'
check "cargo ran once" test "$calls" = 'test --locked --test e2e -- --ignored'

echo "== A crash whose end mark can't be written fails the job in time, with no restart"
started=$SECONDS
run_script "full-pipe-crash pass" "" 'cargo test --locked --test e2e -- --ignored'
check "the script gives up within 20 seconds" test $((SECONDS - started)) -lt 20
check "the job fails" test "$status" -eq 1
check "no warning" lacks '::warning::'
check "it says why there's no re-run" contains "Not re-running the command: its output didn't reach the log within 5 seconds."
check "cargo ran once" test "$calls" = 'test --locked --test e2e -- --ignored'

echo "== A crash whose output can't be read in time fails the job, with no restart"
run_script "stalled-copier-crash pass" "" 'cargo test --locked --test e2e -- --ignored'
check "the job fails" test "$status" -eq 1
check "no warning" lacks '::warning::'
check "it says why there's no re-run" contains "Not re-running the command: its output didn't reach the log within 5 seconds."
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
