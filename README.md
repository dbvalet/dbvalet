# dbvalet

A valet key for your database. Hand it to your AI agent, not the master key.

```
dbvalet run --role reader -- claude
```

dbvalet gives an AI coding agent (Claude Code, Codex, Cursor, or any command) a temporary PostgreSQL login for one run:

- The agent connects through a local proxy with a per-run token. The real password never enters its environment or its conversation.
- The login is read-only unless your repository's `dbvalet.toml` allows more.
- When the agent exits, its sessions end and the login is dropped.
- Every run is logged locally, including the SQL it ran.

**Status: not usable yet.** First release planned for December 2026.

## Install

There's no release yet, so build it from source, with a Rust toolchain at least as new as the `rust-version` in [`Cargo.toml`](Cargo.toml).

```
cargo install --locked --git https://github.com/dbvalet/dbvalet
```

On Linux, the build also needs the D-Bus headers (`sudo apt install libdbus-1-dev pkg-config` on Debian and Ubuntu), and dbvalet needs a Secret Service keychain at run time, such as `gnome-keyring`. On a headless machine, start one under `dbus-run-session` and unlock it with `gnome-keyring-daemon --unlock`, as this repository's CI does.

dbvalet needs PostgreSQL 15 or later.

## Quick start

**1. Store the admin login.** dbvalet keeps your database's admin connection string in the OS keychain (macOS Keychain, or Secret Service on Linux), under a short name such as `app`. The admin login needs to be a superuser or have `CREATEROLE`. It never goes in your repository.

```
$ dbvalet login app
Admin connection string for `app`: 
Stored the admin login for `app` in the OS keychain.
```

Paste a connection string like `postgresql://app_admin:<password>@db.example.test:5432/app`. The prompt hides what you type. You can also pipe it in on stdin.

**2. Prepare the database.** `init` creates a group role, `dbvalet_reader`, that can read the tables in the schemas you name (`public` by default; repeat `--schema` for more). It also writes `dbvalet.toml`.

```
$ dbvalet init app
dbvalet_reader can read the tables in `public` of database `app`.
Tables that `app_admin` creates later in `public` will be readable too. Tables another role creates need their own GRANT SELECT ... TO dbvalet_reader.

Created /home/dev/shop/dbvalet.toml with a `reader` role.
```

```toml
[databases.app]
max_ttl_minutes = 480

[databases.app.roles]
reader = { member_of = "dbvalet_reader", read_only = true }
```

**3. Commit `dbvalet.toml`.** It lists the databases and roles a run may use, and how long a run may keep its login (`max_ttl_minutes`, 8 hours by default). It holds no address or password, so it's safe to commit, and a change to it shows up in review.

```
git add dbvalet.toml
git commit -m "Let agents read the app database through dbvalet"
```

**4. Check the setup.** `doctor` connects as the admin login and checks what a run needs. A failed check says how to fix it.

```
$ dbvalet doctor app
ok   the keychain holds an admin login for `app`
ok   `app_admin` connects to db.example.test:5432/app
ok   TLS verify-full using the OS trust store
ok   PostgreSQL 17.12 (Debian 17.12-1.pgdg13+1) is 15 or later
ok   `app_admin` has CREATEROLE
ok   `app_admin` can end the sessions of logins it creates, because dbvalet sets createrole_self_grant on PostgreSQL 16 and later
ok   role `reader` (`dbvalet_reader`) has no dangerous attributes or memberships
ok   `app_admin` holds ADMIN on role `reader` (`dbvalet_reader`)
```

**5. Run your agent.**

```
dbvalet run -- claude
```

Any command works. The child gets `DATABASE_URL` and the usual `PGHOST`, `PGPORT`, `PGUSER`, `PGPASSWORD` and `PGDATABASE`, all pointing at the proxy:

```
$ dbvalet run -- psql -c 'SELECT count(*) FROM orders'
 count 
-------
     3
(1 row)
```

`--role` picks a role from `dbvalet.toml` (`reader` by default), and `--db` picks the database when the file lists more than one. `run` returns the command's exit code.

**6. Read the run log.** `dbvalet log` lists recent runs, newest first. `dbvalet log <run-id>` prints one.

```
$ dbvalet log
2026-11-30T10:46:18Z  dqt2jqgj5kpnxgas  app  reader  psql -c 'SELECT count(*) FROM orders'

$ dbvalet log dqt2jqgj5kpnxgas
run_id: dqt2jqgj5kpnxgas
started_at: 2026-11-30T10:46:18Z
database: app
role: reader
valid_until: 2026-11-30T11:01:18.138686Z
max_ttl: 480m
sql_log: enabled
command: psql -c 'SELECT count(*) FROM orders'

2026-11-30T10:46:18Z [Q] SELECT count(*) FROM orders
```

The run token and the login's password never appear in it. Passwords in SQL, such as `ALTER ROLE … PASSWORD '…'`, are replaced with `[REDACTED]`, but that's a best effort. Use `dbvalet run --no-sql-log` to keep the SQL text off disk. Logs live under `$XDG_STATE_HOME/dbvalet/runs/` (or `~/.local/state/dbvalet/runs/`).

**7. Clean up after a crash.** If dbvalet itself is killed, its login stays behind for a while. `dbvalet gc` drops it, and so does the next `dbvalet run`.

```
$ dbvalet gc
`app`: dropped the leftover login `dbvalet_fbzoi5zvhket5sju`
```

**A database on your own machine.** dbvalet always connects to the database with TLS and checks its certificate. For a local database without TLS, add `--allow-plaintext` to `doctor`, `init`, `run` and `gc`. It's refused for any host other than localhost.

### A role that can write

Read-only is the default. To let a run write, create a group role (`NOLOGIN`) with the grants you want, and add it to `dbvalet.toml`:

```toml
writer = { member_of = "app_writer", read_only = false }
```

Then run `dbvalet doctor app`. It refuses a group role that is, or belongs to, a role that is a superuser, has `CREATEROLE`, `BYPASSRLS` or `REPLICATION`, or is a built-in `pg_*` role. `run` refuses one too. It also checks that the admin login can manage the role, and prints the `GRANT` to run if it can't. Start a write run with `dbvalet run --role writer -- claude`.

What a write run creates, such as a table, is handed to the group role before the login is dropped.

## What dbvalet promises

- **The agent never sees a real password.** It gets a per-run token that works only against this run's proxy on `127.0.0.1`. dbvalet never prints or logs a password or a token.
- **The login doesn't outlive the run.** It's dropped when the command exits. If the command runs past `max_ttl`, dbvalet ends its database access and drops the login, and the command keeps running. If dbvalet is killed, the login stops accepting new connections within 15 minutes, and the next `dbvalet run` or `dbvalet gc` drops it.
- **Every run is logged locally,** with the time, command, role and SQL.
- **No telemetry.** dbvalet makes no network connection except to your database.

## What dbvalet doesn't do

- **It doesn't block SQL.** The proxy records statements but never refuses one. The database's own permissions do the enforcement: a read run's login can only do what `dbvalet_reader` can, and a write role can still `DELETE`. Give a write role only the grants you'd give the agent.
- **`default_transaction_read_only` only guards against accidents.** Read roles turn it on, but a session can turn it off. The group role's grants are the real limit.
- **The proxy isn't a network boundary.** Any PostgreSQL login can change its own password, so an agent can run `ALTER ROLE CURRENT_USER PASSWORD '…'` (or `\password` in `psql`) through the proxy. It then knows a password for its own temporary login, and can connect to the database directly, skipping the proxy and the run log, until the login expires or is dropped. Whether it can reach the database directly is up to the database's network rules (`pg_hba.conf`, firewalls, security groups).

## Threat model

dbvalet protects against the password leaking by accident: an agent that prints its environment, quotes a `.env` file or logs a connection string puts the password in its conversation, its transcript and the model provider's logs. With dbvalet there's no real password there to leak.

It doesn't defend against a hostile process running as your OS user. The agent runs as you, so it could run `dbvalet` itself, edit `dbvalet.toml`, or read the keychain. On Linux, Secret Service gives any process in your unlocked session the stored secrets without a prompt. If you need that boundary, run the agent as a different OS user, or in a container or VM without access to your keychain.

## Stopping a run

- **Ctrl-C** reaches the agent too, and dbvalet waits for it to exit. A second Ctrl-C forwards `SIGTERM`, and dbvalet tears down when the agent exits, or after 5 seconds if it hasn't (then it exits with 130). Ctrl-C presses in quick succession may count as one.
- **`SIGTERM` or `SIGHUP`**, which scripts and supervisors should send, is forwarded to the agent. dbvalet tears down when it exits, or after 5 seconds if it hasn't (then it exits with 143 or 129).
- **If dbvalet is killed with `SIGKILL`** on Linux, the agent gets `SIGTERM`. A set-user-ID or file-capability child, or a grandchild, keeps running. On macOS, the agent keeps running. In every case it loses database access once the proxy is gone, and `dbvalet gc` or the next run drops the login.

## Limits

- **PostgreSQL 15 or later.** `doctor` and `run` refuse 14, which is end-of-life.
- **PostgreSQL 19 warns about the expiring password.** The temporary login's `VALID UNTIL` is 15 minutes ahead and moves forward every 5 minutes, so with 19's default `password_expiration_warning_threshold` (7 days) clients such as `psql` print `WARNING:  role password will expire soon` on each connection. It's harmless.
- **`dbvalet_reader` belongs to the whole PostgreSQL server, not one database.** If you run `init` on two databases of the same server, both admin logins join `dbvalet_reader`, and each can read the other database's tables if it can connect there. On a shared server, use a separate server, or a group role you create for each database.
- **On PostgreSQL 16 and later, if a superuser created `dbvalet_reader`,** `init` can't give the admin login the rights it needs on it. A superuser, or a role holding `ADMIN OPTION` on it, has to run the `GRANT` that `init` prints.
- **`init` covers tables the admin login creates later, not tables other roles create.** Their owners must `GRANT SELECT … TO dbvalet_reader`. `init` says how many existing tables this applies to.
- **Supabase's shared pooler (Supavisor) isn't supported.** Use the direct connection.
- **RDS and Aurora** use certificates from Amazon's own CA, which the OS doesn't trust. Add `sslrootcert=<absolute path to Amazon's RDS CA bundle>` to the connection string you give `dbvalet login`.
- **Headless Linux needs a Secret Service.** Without one, `login` and `run` fail and say to install `gnome-keyring` or run under `dbus-run-session`.
- **Changing grants during a write run** (for example revoking the admin login's rights on the group role) can make its teardown fail. dbvalet prints the failure and keeps its record of the login, which stops accepting new connections within 15 minutes, and a later `gc` tries again.
- **A write run can block its own drop** in two ways: by preparing a transaction after `SET ROLE` to its group ([#103](https://github.com/dbvalet/dbvalet/issues/103)), or by re-granting a privilege its group holds `WITH GRANT OPTION` ([#104](https://github.com/dbvalet/dbvalet/issues/104)). The login still expires, at the latest at `max_ttl`, but a superuser may have to drop it.

Licensed under [Apache-2.0](LICENSE). Report vulnerabilities as described in [SECURITY.md](SECURITY.md).
