#!/usr/bin/env bash
# Runs each argument as a shell command, in turn, against a throwaway unlocked Secret Service
# keyring. Run it inside dbus-run-session.
#
# If that keyring daemon dies, D-Bus starts a locked one whose unlock prompt can never be
# answered here, and keychain calls fail or hang. So check it before each command, and stop
# the command the moment the daemon exits or its collection locks.
#
# gnome-keyring-daemon 50 can abort when a client goes away mid-call (GNOME gnome-keyring #195
# and #206, unfixed upstream). So once per run, a daemon that exits mid-command is restarted,
# and that command re-runs without the tests that had passed. A test that failed before the
# daemon logged its first error failed on its own, so then the command isn't re-run.
set -euo pipefail

KEYRING_READY_SECONDS=30
KEYRING_POLL_SECONDS=2
DBUS_REPLY_MILLISECONDS=5000
OUTPUT_DRAIN_SECONDS=5
# The suite log's line where the daemon logged its first GLib critical or error.
KEYRING_ERROR_MARK='-- the test keyring daemon logged an error here --'

suite_log=$(mktemp)
keyring=
bus_name=
suite=
watcher=
copier=
restarted=false

cleanup() {
    if [[ -n $suite ]]; then
        # The PID as well, in case this runs before setsid has made it a process group.
        kill -TERM -- "$suite" "-$suite" 2>/dev/null || true
    fi
    kill "$keyring" ${watcher:+"$watcher"} 2>/dev/null || true
    rm -f "$suite_log"
}
trap cleanup EXIT

# Copies the daemon's stderr to ours, marking the suite log at each critical or error.
relay_keyring_stderr() {
    local line
    while IFS= read -r line; do
        if [[ $line == *CRITICAL* || $line == *ERROR* ]]; then
            printf '%s\n' "$KEYRING_ERROR_MARK" >>"$suite_log"
        fi
        printf '%s\n' "$line" >&2
    done
}

# --foreground keeps the daemon our child, so we can wait on it. The password is a throwaway for
# this runner's empty login keyring. Arguments are passed on, e.g. --replace.
start_keyring() {
    gnome-keyring-daemon --foreground --unlock --components=secrets "$@" \
        < <(printf e2e-throwaway) >/dev/null 2> >(relay_keyring_stderr) &
    keyring=$!
}

bus_call() {
    dbus-send --session --print-reply=literal --reply-timeout="$DBUS_REPLY_MILLISECONDS" \
        "$@" 2>/dev/null
}

# Prints our daemon's unique bus name, if it owns org.freedesktop.secrets. Only messages sent
# to a unique name are guaranteed never to start a replacement daemon.
keyring_bus_name() {
    local reply name type pid
    reply=$(bus_call --dest=org.freedesktop.DBus /org/freedesktop/DBus \
        org.freedesktop.DBus.GetNameOwner string:org.freedesktop.secrets) || return 1
    read -r name <<<"$reply"
    reply=$(bus_call --dest=org.freedesktop.DBus /org/freedesktop/DBus \
        org.freedesktop.DBus.GetConnectionUnixProcessID "string:$name") || return 1
    read -r type pid <<<"$reply"
    [[ $type == uint32 && $pid == "$keyring" ]] && printf '%s\n' "$name"
}

# Prints "true" or "false": whether the default collection of the daemon at bus name $1 is locked.
collection_locked() {
    local reply
    reply=$(bus_call --dest="$1" /org/freedesktop/secrets/aliases/default \
        org.freedesktop.DBus.Properties.Get \
        string:org.freedesktop.Secret.Collection string:Locked) || return 1
    printf '%s\n' "${reply##* }"
}

wait_until_keyring_unlocked() {
    local deadline=$((SECONDS + KEYRING_READY_SECONDS))
    until bus_name=$(keyring_bus_name) && [[ $(collection_locked "$bus_name") == false ]]; do
        if ((SECONDS >= deadline)); then
            echo "::error::The test keyring (gnome-keyring-daemon, pid $keyring) isn't running and unlocked on the session bus" >&2
            exit 1
        fi
        sleep 1
    done
}

# Returns once the collection locks. Waiting on the daemon itself catches it dying.
wait_until_collection_locks() {
    until [[ $(collection_locked "$bus_name") == true ]]; do
        sleep "$KEYRING_POLL_SECONDS"
    done
}

# Runs command $1 in its own session, so stopping it also stops the tests and dbvalet processes
# it started, and copies its output to the suite log. Waits until it, the daemon or the watcher
# ends, sets $ended to that PID and $status to its exit status, then stops the command and the
# watcher.
run_watched() {
    local output
    : >"$suite_log"
    exec {output}> >(tee -a "$suite_log")
    copier=$!
    setsid sh -c "$1" >&"$output" &
    suite=$!
    exec {output}>&-
    wait_until_collection_locks &
    watcher=$!
    status=0
    wait -n -p ended "$keyring" "$watcher" "$suite" || status=$?
    if [[ $ended != "$suite" ]]; then
        # The PID as well, in case setsid hasn't made it a process group yet.
        kill -TERM -- "$suite" "-$suite" 2>/dev/null || true
    fi
    kill "$watcher" 2>/dev/null || true
    suite=
    wait_for_copier
}

# Lets tee copy the suite's last lines before anything else is printed. A process the suite
# left running may hold its output open, so give up after a few seconds.
wait_for_copier() {
    local deadline=$((SECONDS + OUTPUT_DRAIN_SECONDS))
    while kill -0 "$copier" 2>/dev/null && ((SECONDS < deadline)); do
        sleep 0.1
    done
}

keyring_exit_reason() {
    if ((status > 128)); then
        echo "signal SIG$(kill -l "$status")"
    else
        echo "exit status $status"
    fi
}

test_failed_before_keyring_error() {
    awk -v mark="$KEYRING_ERROR_MARK" '
        $0 == mark { exit }
        / \.\.\. FAILED$/ { failed = 1; exit }
        END { exit !failed }' "$suite_log"
}

# Prints command $1 with libtest's --skip for each test that passed in the suite log. Only a
# `cargo test ... -- ...` command passes those on to libtest, so any other prints unchanged.
without_passed_tests() {
    local skips
    case $1 in
    'cargo test '*' -- '*)
        skips=$(sed -n 's/^test \([^ ]*\) \.\.\. ok$/ --skip \1/p' "$suite_log" | tr -d '\n')
        printf '%s --exact%s\n' "$1" "$skips"
        ;;
    *) printf '%s\n' "$1" ;;
    esac
}

start_keyring
for command in "$@"; do
    wait_until_keyring_unlocked
    run_watched "$command"
    if [[ $ended == "$keyring" ]] && ! $restarted; then
        if test_failed_before_keyring_error; then
            echo "A test failed before the test keyring logged its first error, so this command is not re-run." >&2
        else
            echo "::warning::The test keyring (gnome-keyring-daemon) exited mid-suite ($(keyring_exit_reason)); restarting it and re-running the tests that had not passed: $command" >&2
            restarted=true
            command=$(without_passed_tests "$command")
            # A test's keychain call may have made D-Bus start a locked daemon in its place.
            start_keyring --replace
            wait_until_keyring_unlocked
            run_watched "$command"
        fi
    fi
    if [[ $ended == "$keyring" ]]; then
        echo "::error::The test keyring (gnome-keyring-daemon) exited mid-suite ($(keyring_exit_reason)); stopping: $command" >&2
        exit 1
    fi
    if [[ $ended == "$watcher" ]]; then
        echo "::error::The test keyring's collection locked mid-suite; stopping: $command" >&2
        exit 1
    fi
    watcher=
    if ((status != 0)); then
        exit "$status"
    fi
done
