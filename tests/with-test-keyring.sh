#!/usr/bin/env bash
# Runs each argument as a shell command, in turn, against a throwaway unlocked Secret Service
# keyring. Run it inside dbus-run-session.
#
# If that keyring daemon dies, D-Bus starts a locked one whose unlock prompt can never be
# answered here, and keychain calls fail or hang. So check it before each command and stop
# the command the moment the daemon exits.
set -euo pipefail

KEYRING_READY_SECONDS=30

# --foreground keeps the daemon our child, so we can wait on it and its stderr reaches the log.
# The password is a throwaway for this runner's empty login keyring.
gnome-keyring-daemon --foreground --unlock --components=secrets \
    < <(printf e2e-throwaway) >/dev/null &
keyring=$!
suite=

cleanup() {
    if [[ -n $suite ]]; then
        kill -TERM -- "-$suite" 2>/dev/null || true
    fi
    kill "$keyring" 2>/dev/null || true
}
trap cleanup EXIT

# True when our daemon owns org.freedesktop.secrets and its default collection is unlocked.
# Asking for the owner's PID never starts a replacement daemon.
keyring_is_unlocked() {
    local owner type pid locked
    owner=$(dbus-send --session --print-reply=literal --dest=org.freedesktop.DBus \
        /org/freedesktop/DBus org.freedesktop.DBus.GetConnectionUnixProcessID \
        string:org.freedesktop.secrets 2>/dev/null) || return 1
    read -r type pid <<<"$owner"
    [[ $type == uint32 && $pid == "$keyring" ]] || return 1
    locked=$(dbus-send --session --print-reply=literal --dest=org.freedesktop.secrets \
        /org/freedesktop/secrets/aliases/default org.freedesktop.DBus.Properties.Get \
        string:org.freedesktop.Secret.Collection string:Locked 2>/dev/null) || return 1
    [[ $locked == *"boolean false" ]]
}

wait_until_keyring_unlocked() {
    local deadline=$((SECONDS + KEYRING_READY_SECONDS))
    until keyring_is_unlocked; do
        if ((SECONDS >= deadline)); then
            echo "::error::The test keyring (gnome-keyring-daemon, pid $keyring) isn't running and unlocked on the session bus" >&2
            exit 1
        fi
        sleep 1
    done
}

for command in "$@"; do
    wait_until_keyring_unlocked
    # Its own session, so stopping it also stops the tests and dbvalet processes it started.
    setsid sh -c "$command" &
    suite=$!
    status=0
    wait -n -p ended "$keyring" "$suite" || status=$?
    if [[ $ended == "$keyring" ]]; then
        reason="exit status $status"
        if ((status > 128)); then
            reason="signal SIG$(kill -l "$status")"
        fi
        echo "::error::The test keyring (gnome-keyring-daemon) exited mid-suite ($reason); stopping: $command" >&2
        exit 1
    fi
    suite=
    if ((status != 0)); then
        exit "$status"
    fi
done
