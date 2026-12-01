#!/usr/bin/env bash
# Runs each argument as a shell command, in turn, against a throwaway unlocked Secret Service
# keyring. Run it inside dbus-run-session.
#
# If that keyring daemon dies, D-Bus starts a locked one whose unlock prompt can never be
# answered here, and keychain calls fail or hang. So check it before each command, and stop
# the command the moment the daemon exits or its collection locks.
set -euo pipefail

KEYRING_READY_SECONDS=30
KEYRING_POLL_SECONDS=2
DBUS_REPLY_MILLISECONDS=5000

# --foreground keeps the daemon our child, so we can wait on it and its stderr reaches the log.
# The password is a throwaway for this runner's empty login keyring.
gnome-keyring-daemon --foreground --unlock --components=secrets \
    < <(printf e2e-throwaway) >/dev/null &
keyring=$!
bus_name=
suite=
watcher=

cleanup() {
    if [[ -n $suite ]]; then
        # The PID as well, in case this runs before setsid has made it a process group.
        kill -TERM -- "$suite" "-$suite" 2>/dev/null || true
    fi
    kill "$keyring" ${watcher:+"$watcher"} 2>/dev/null || true
}
trap cleanup EXIT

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

for command in "$@"; do
    wait_until_keyring_unlocked
    # Its own session, so stopping it also stops the tests and dbvalet processes it started.
    setsid sh -c "$command" &
    suite=$!
    wait_until_collection_locks &
    watcher=$!
    status=0
    wait -n -p ended "$keyring" "$watcher" "$suite" || status=$?
    if [[ $ended == "$keyring" ]]; then
        reason="exit status $status"
        if ((status > 128)); then
            reason="signal SIG$(kill -l "$status")"
        fi
        echo "::error::The test keyring (gnome-keyring-daemon) exited mid-suite ($reason); stopping: $command" >&2
        exit 1
    fi
    if [[ $ended == "$watcher" ]]; then
        echo "::error::The test keyring's collection locked mid-suite; stopping: $command" >&2
        exit 1
    fi
    kill "$watcher" 2>/dev/null || true
    suite= watcher=
    if ((status != 0)); then
        exit "$status"
    fi
done
