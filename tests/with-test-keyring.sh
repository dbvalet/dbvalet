#!/usr/bin/env bash
# Runs each argument as a shell command, in turn, against a throwaway unlocked Secret Service
# keyring. Run it inside dbus-run-session.
#
# If that keyring daemon dies, D-Bus starts a locked one whose unlock prompt can never be
# answered here, and keychain calls fail or hang. So check it before each command, and stop
# the command the moment the daemon exits or its collection locks.
#
# gnome-keyring-daemon 50 can abort on a GLib error when a client goes away mid-call, and no
# fixed version is packaged. So once per run, a command that such a crash interrupted re-runs
# against a restarted daemon, without the tests that had passed. It isn't re-run unless the
# daemon aborted (SIGABRT) after logging a fatal error, with no test failed before that error
# and the command still running.
set -euo pipefail

KEYRING_READY_SECONDS=30
KEYRING_POLL_SECONDS=2
DBUS_REPLY_MILLISECONDS=5000
SUITE_STOP_SECONDS=10
OUTPUT_SYNC_SECONDS=5

# The daemon's stderr and every command's output go through one pipe, so this log has them in
# the order they were written.
output_log=$(mktemp)
exec {output}> >(tee "$output_log")
keyring=
bus_name=
suite=
watcher=
attempt=0
restarted=false

cleanup() {
    if [[ -n $suite ]]; then
        # The PID as well, in case this runs before setsid has made it a process group.
        kill -TERM -- "$suite" "-$suite" 2>/dev/null || true
    fi
    kill "$keyring" ${watcher:+"$watcher"} 2>/dev/null || true
    rm -f "$output_log"
}
trap cleanup EXIT

# --foreground keeps the daemon our child, so we can wait on it. The password is a throwaway for
# this runner's empty login keyring. Arguments are passed on, e.g. --replace.
start_keyring() {
    gnome-keyring-daemon --foreground --unlock --components=secrets "$@" \
        < <(printf e2e-throwaway) >/dev/null 2>&"$output" &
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

# Writes line $1 through the pipe and waits until tee has copied it to the log, so the log
# holds everything written before it. Fails if tee doesn't catch up in time.
sync_output() {
    local deadline=$((SECONDS + OUTPUT_SYNC_SECONDS))
    # Under timeout, because the write blocks while the pipe is full.
    printf '%s\n' "$1" | timeout "$OUTPUT_SYNC_SECONDS" cat >&"$output" || return 1
    until grep -qxF -- "$1" "$output_log"; do
        ((SECONDS < deadline)) || return 1
        sleep 0.1
    done
}

# Stops the command's process group, killing what's left of it after SUITE_STOP_SECONDS, and
# sets $suite_status to the command's exit status and $suite_was_running to whether it hadn't
# already exited. A command that had already exited keeps its own status, even 137 or 143.
stop_suite() {
    local deadline=$((SECONDS + SUITE_STOP_SECONDS)) state=
    read -r state < <(ps -o stat= -p "$suite") || true
    suite_was_running=false
    [[ $state == [!Z]* ]] && suite_was_running=true
    kill -TERM -- "$suite" "-$suite" 2>/dev/null || true
    while kill -0 -- "-$suite" 2>/dev/null && ((SECONDS < deadline)); do
        sleep 0.1
    done
    kill -KILL -- "-$suite" 2>/dev/null || true
    suite_status=0
    wait "$suite" || suite_status=$?
}

# Runs command $1 in its own session, so stopping it also stops the tests and dbvalet processes
# it started. Waits until it, the daemon or the watcher ends, sets $ended to that PID and
# $status to its exit status, then stops the command and the watcher. Marks the command's
# start and end in the log, and sets $output_synced to whether the end mark reached it.
run_watched() {
    attempt=$((attempt + 1))
    start_mark="== [$attempt] started: $1"
    end_mark="== [$attempt] ended"
    printf '%s\n' "$start_mark" >&"$output"
    setsid sh -c "$1" >&"$output" 2>&1 &
    suite=$!
    wait_until_collection_locks &
    watcher=$!
    status=0
    wait -n -p ended "$keyring" "$watcher" "$suite" || status=$?
    # wait unsets $ended first, and leaves it unset if it returns without a PID.
    ended=${ended-}
    kill "$watcher" 2>/dev/null || true
    suite_status=$status
    if [[ $ended != "$suite" ]]; then
        stop_suite
    fi
    suite=
    output_synced=true
    sync_output "$end_mark" || output_synced=false
}

keyring_exit_reason() {
    if ((status > 128)); then
        echo "signal SIG$(kill -l "$status")"
    else
        echo "exit status $status"
    fi
}

# Prints why the command that the daemon's exit interrupted mustn't be re-run, or nothing.
why_not_rerun() {
    if ((status != 128 + 6)); then
        echo "the test keyring ended with $(keyring_exit_reason), not SIGABRT"
    elif ! $suite_was_running || ((suite_status != 128 + 15 && suite_status != 128 + 9)); then
        echo "it had already ended (exit status $suite_status)"
    elif ! $output_synced; then
        echo "its output didn't reach the log within $OUTPUT_SYNC_SECONDS seconds"
    else
        # GLib's fatal lines, each at the start of a line: g_error's, with our daemon's PID, and a
        # failed assertion's. GLib aborts right after one, so a test that fails after it counts as
        # broken by the crash. Only the tests that passed are skipped, so a test that fails on its
        # own fails the re-run too; a one-off failure that landed after the fatal line can pass.
        # That is the cost of retrying at all.
        local fatal="^[(]gnome-keyring-daemon:${keyring}[)]: ([A-Za-z-]+-)?ERROR [*][*]: "
        fatal+="|^(Bail out! )?([A-Za-z-]+:)?ERROR:[^ :]+:[0-9]+:"
        awk -v start="$start_mark" -v end="$end_mark" -v fatal="$fatal" '
            $0 == start { inside = 1 }
            !inside { next }
            / \.\.\. FAILED$/ { failed = 1; exit }
            $0 ~ fatal { crashed = 1; exit }
            $0 == end { exit }
            END {
                if (failed) print "a test failed before the test keyring logged a fatal GLib error"
                else if (!crashed) print "the test keyring logged no fatal GLib error"
            }
        ' "$output_log"
    fi
}

# Prints command $1 with libtest's --skip for each test that passed in its last run. Only a
# `cargo test ... -- ...` command passes those on to libtest, so any other prints unchanged.
without_passed_tests() {
    local skips
    case $1 in
    'cargo test '*' -- '*)
        skips=$(awk -v start="$start_mark" -v end="$end_mark" '
            $0 == start { inside = 1 }
            $0 == end { exit }
            inside && / \.\.\. ok$/ { printf " --skip %s", $2 }
        ' "$output_log")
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
        reason=$(why_not_rerun)
        if [[ -n $reason ]]; then
            echo "Not re-running the command: $reason." >&2
        else
            echo "::warning::The test keyring (gnome-keyring-daemon) crashed mid-suite ($(keyring_exit_reason)); restarting it and re-running the tests that had not passed: $command" >&2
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
