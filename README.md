# dbvalet

A valet key for your database. Hand it to your AI agent, not the master key.

```
dbvalet run --role reader -- claude
```

dbvalet gives an AI coding agent (Claude Code, Codex, Grok Build, or any command) a temporary PostgreSQL login for one run:

- The agent connects through a local proxy with a per-run token. dbvalet never hands it a real password.
- By default the login is set up for reading: it joins a group role that `init` grants `SELECT`, and its transactions start read-only. The database's grants decide what it can actually do.
- When the agent exits, dbvalet ends the login's sessions and drops it.
- Every run is logged locally, including, by default, the SQL it sent.

## Install

dbvalet runs on macOS and Linux. Install it with Homebrew:

```
brew install dbvalet/tap/dbvalet
```

To upgrade later, run `brew upgrade dbvalet`.

Prebuilt archives with build attestations are on [GitHub Releases](https://github.com/dbvalet/dbvalet/releases).

To build from source, use a Rust toolchain at least as new as the `rust-version` in [`Cargo.toml`](Cargo.toml). On Linux, install the D-Bus headers first (`sudo apt install libdbus-1-dev pkg-config` on Debian and Ubuntu).

```
cargo install --locked --git https://github.com/dbvalet/dbvalet
```

At run time, dbvalet keeps the admin login in the OS keychain: macOS Keychain, or a Secret Service such as `gnome-keyring` on Linux. On a headless Linux machine, start a session with `dbus-run-session`, and unlock the keyring in it with `gnome-keyring-daemon --unlock --components=secrets`, which reads the keyring password on stdin. This repository's CI does the same.

## Quick start

You need a PostgreSQL 15 or later database you can reach, a login for it that is a superuser or has `CREATEROLE`, your agent (such as Claude Code) installed, and your project's Git repository as the current directory. On headless Linux, run these steps inside the unlocked keyring session. The database owner's login is usually the right one, because dbvalet must be able to grant read access to your tables.

**1. Run `dbvalet setup`** and give the database a short name, such as `app`. Leave the name out and setup asks for one.

```
$ dbvalet setup app
 ▄████▄
██    █████████████▌   dbvalet setup
 ▀████▀    ▀▀  ▀██     database app

◇  Admin connection string (hidden, saved in the OS keychain)
│  ▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪▪
│
◇  Connecting to db.example.test:5432/app
│
◇  Schemas dbvalet_reader may read
│  public
│
◆  Stored the admin login for `app` in the keychain
│
◆  dbvalet_reader can read the tables in public of database `app`
│
●  Tables another role creates later need their own GRANT SELECT ... TO dbvalet_reader
│
◆  Created /home/dev/shop/dbvalet.toml
│
└  Checking `app`
╭ dbvalet doctor · app
│
│  ✓  the keychain holds an admin login for `app`
│  ✓  `app_admin` connects to db.example.test:5432/app
│  ✓  TLS verify-full using the OS trust store
│  ✓  PostgreSQL 17.12 (Debian 17.12-1.pgdg13+1)
│  ✓  `app_admin` has CREATEROLE
│  ✓  `app_admin` can end the sessions of logins it creates
│  ✓  role `reader` (`dbvalet_reader`) has no dangerous attributes or memberships
│  ✓  `app_admin` holds ADMIN on role `reader` (`dbvalet_reader`)
│
╰ 8 checks passed in 64ms

Ready. Start an agent with:
  dbvalet run -- claude
```

Setup does four things:

- It asks for the admin connection string, such as `postgresql://app_admin:<password>@db.example.test:5432/app`, and stores it in the OS keychain under `app`. The prompt hides what you type, and the string never goes in your repository.
- It lists the database's schemas, so you pick the ones to give read access to (use Space to pick, Enter to go on). It creates the group role `dbvalet_reader` if there's none, and lets it read the tables in them. Grants from an earlier run stay. If another role owns some of the tables, setup says how many stay unreadable.
- It creates `dbvalet.toml`. If the file already exists without `app`, it shows the entry and asks before adding it.
- It checks the result, as `dbvalet doctor` does. Most failed checks say how to fix them.

Setup is safe to run again: it offers to keep the stored login, and leaves an entry already in `dbvalet.toml` as it is. It needs a terminal. For scripts, see [Step by step](#step-by-step-for-scripts).

dbvalet always reaches the database over TLS and checks its certificate against the OS trust store, or against a CA file you name with `sslrootcert` in the connection string (see [Limits](#limits)). For a database on your own machine without TLS, add `--allow-plaintext` to `setup`, `doctor`, `init`, `run` and `gc`. It works only when the host is `localhost` or a loopback address such as `127.0.0.1` or `::1`.

**2. Commit `dbvalet.toml`.** It lists the roles a run may use, and how long a run may keep its login (`max_ttl_minutes`, 8 hours by default). It holds no address or password, and a change to it shows up in review.

```toml
[databases.app]
max_ttl_minutes = 480

[databases.app.roles]
reader = { member_of = "dbvalet_reader", read_only = true }
```

```
git add dbvalet.toml
git commit -m "Let agents read the app database through dbvalet"
```

**3. Run your agent.**

```
dbvalet run -- claude
```

Any command works. The child gets `DATABASE_URL` and the usual `PGHOST`, `PGPORT`, `PGUSER`, `PGPASSWORD` and `PGDATABASE`, all pointing at the proxy. For example, with `psql` and a table of your own:

```
$ dbvalet run -- psql -Atc 'SELECT count(*) FROM orders'
╭ dbvalet  app · reader · read-only default · 8h max
3
╰ dbvalet  Login dropped · 1 query · 247ms
  dbvalet log yegcqit5qwic5gce
```

The first line shows the database, role, default transaction mode and maximum access time. Here, `reader` starts transactions read-only. PostgreSQL grants determine what the command can do. On wider terminals the line also shows the local proxy address and the rolling password lifetime (`ttl`).

The receipt confirms that dbvalet dropped the temporary login. It shows how long the run took and how many queries it logged (omitted with `--no-sql-log`). Copy the `dbvalet log` command to inspect this exact run, even if another run has started since.

If the command fails, the receipt shows its exit code or signal alongside the cleanup result. If the access time runs out first, dbvalet ends database access and leaves the command running. You'll see an expiry notice instead of a receipt.

If dbvalet can't drop the login on exit or at expiry, it prints the error and a retry command, even with `--quiet`. Resolve the reported problem, then run `dbvalet gc` for TLS or `dbvalet gc --allow-plaintext` for a local plaintext run.

The heading and receipt go to stderr only when it's a terminal. The command's own output passes through unchanged. Use `--quiet` (`-q`) to hide both and still see errors.

`--role` picks a role from `dbvalet.toml` (`reader` by default), and `--db` picks the database when the file lists more than one. Leave `--db` out when stdin and stderr are both terminals, and dbvalet asks which one:

```
$ dbvalet run -- psql -Atc 'SELECT current_database()'
◇  Which database?
│  app
│
╭ dbvalet  app · reader · read-only default · 8h max
app
╰ dbvalet  Login dropped · 1 query · 242ms
  dbvalet log cyz37nnzmbuq2pjk
```

Otherwise dbvalet asks for `--db` instead. `run` returns the command's exit code.

**4. Read the run log.** `dbvalet log` lists recent runs, newest first. On a wide terminal it shows a table, with each command cut to fit the line. In a narrow window, the full run ID appears above the role and command. The database sits beside the ID, cut short when the window is too narrow for all of it. Use `dbvalet log <run-id>` to see the details.

```
$ dbvalet log
AGE     RUN ID            DB   ROLE    QUERIES  COMMAND
0s ago  yegcqit5qwic5gce  app  reader  1        psql -Atc 'SELECT count(*) FROM orders'
0s ago  jq3wjrmi3bucl57c  app  reader  0        dbvalet status
```

When the output goes to a file or another program, it's one line per run:

```
$ dbvalet log | cat
2026-12-08T16:19:51Z  yegcqit5qwic5gce  app  reader  psql -Atc 'SELECT count(*) FROM orders'
2026-12-08T16:19:51Z  jq3wjrmi3bucl57c  app  reader  dbvalet status
```

`dbvalet log --last` prints the newest run. Use the ID from a receipt to inspect a specific run. Pipe it to another program for the plain log.

```
$ dbvalet log yegcqit5qwic5gce | cat
run_id: yegcqit5qwic5gce
started_at: 2026-12-08T16:19:51Z
database: app
role: reader
valid_until: 2026-12-08T16:34:51.505198Z
max_ttl: 480m
sql_log: enabled
pid: 12526
proxy_port: 46533
command: psql -Atc 'SELECT count(*) FROM orders'

2026-12-08T16:19:51Z [Q] SELECT count(*) FROM orders
```

Add `--json` for scripts: `dbvalet log --json` prints the list, and `dbvalet log --last --json` one run with its statements.

The log holds the statement text the command sends, not the values bound to prepared statements. The run token and the login's password are always replaced with `[REDACTED]`. Passwords written in SQL, such as `ALTER ROLE … PASSWORD '…'`, are redacted too, but only on a best-effort basis. A statement over 64 KiB, or one that can't be decoded, is logged as a marker instead of its text. To keep SQL text and command arguments off disk, use `dbvalet run --no-sql-log -- claude`. Logs are under `~/.local/state/dbvalet/runs/`, or `$XDG_STATE_HOME/dbvalet/runs/` when that's set.

**5. See what's running.** `dbvalet status` lists the runs still going, and the logins that killed runs left behind. In a narrow window, use `--json` to see every field.

```
$ dbvalet status
STATE     DB   LOGIN                     ROLE    PROXY            PID    AGE
orphaned  app  dbvalet_juhy6aiwjyzzuevm  reader  127.0.0.1:46091  12496  0s ago
hint: 1 orphaned login waits for `dbvalet gc`
```

**6. Clean up after a crash.** If dbvalet itself is killed, its login stays behind. `dbvalet gc` drops it, and so does the next `dbvalet run` on that database. `gc --json` reports what it did as JSON.

```
$ dbvalet gc
`app`: dropped the leftover login `dbvalet_juhy6aiwjyzzuevm`
```

### Step by step, for scripts

`setup` does what these three commands do. Each works without a terminal.

**`dbvalet login`** stores the admin login in the keychain. It reads the connection string from a hidden prompt, or from stdin when that isn't a terminal, as here with the string in `ADMIN_URL`:

```
$ printf '%s' "$ADMIN_URL" | dbvalet login app
Stored the admin login for `app` in the OS keychain.
```

**`dbvalet init`** creates the group role `dbvalet_reader` and lets it read the tables in the schemas you name (`public` by default; repeat `--schema` for more). It creates `dbvalet.toml` if there's none. If there is one, it prints the entry to add to it.

```
$ dbvalet init app
dbvalet_reader can read the tables in `public` of database `app`.
Tables that `app_admin` creates later in `public` will be readable too. Tables another role creates need their own GRANT SELECT ... TO dbvalet_reader.

Created /home/dev/shop/dbvalet.toml with a `reader` role.
```

**`dbvalet doctor`** checks the stored login, the server, the admin login's rights, and each role `dbvalet.toml` lists for the database. `--json` prints the checks as JSON.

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

These examples show the plain output that scripts get. On a terminal, `init`, `doctor` and `gc` draw it in a frame, as setup does above.

### A role that can write

Read-only is the default. To let a run write, create a group role with `NOLOGIN` and give it the grants you want the agent to have. Then add it under `[databases.app.roles]` in `dbvalet.toml`:

```toml
writer = { member_of = "app_writer", read_only = false }
```

Run `dbvalet doctor app` again. It fails a group role that is, or belongs to, a superuser, a role with `CREATEROLE`, `BYPASSRLS` or `REPLICATION`, or a built-in `pg_*` role, and `run` refuses one too. `doctor` also checks that the admin login holds the rights `run` needs on the group role. If it doesn't, `doctor` prints the `GRANT` to run as a superuser. Start a write run with `dbvalet run --role writer -- claude`.

Tables and other objects the temporary login still owns are handed to the group role before the login is dropped.

## Shell completions

`dbvalet completions <zsh|bash|fish>` prints a completion script. To install it:

- **zsh:** `mkdir -p ~/.zfunc && dbvalet completions zsh > ~/.zfunc/_dbvalet`. Then add `fpath=(~/.zfunc $fpath)` to `~/.zshrc`, above any line that runs `compinit` (with oh-my-zsh, above `source $ZSH/oh-my-zsh.sh`). If nothing in `~/.zshrc` runs `compinit`, add `autoload -Uz compinit && compinit` below it.
- **bash:** add `eval "$(dbvalet completions bash)"` to `~/.bashrc`. Where terminals start login shells, as on macOS, add it instead to whichever of `~/.bash_profile`, `~/.bash_login` and `~/.profile` exists, in that order, below any line that sets `PATH`. Don't create a new one while another exists: bash reads only the first it finds. In `~/.profile`, which other shells read too, write `[ -n "$BASH_VERSION" ] && eval "$(dbvalet completions bash)"`.
- **fish:** run `mkdir -p $__fish_config_dir/completions && dbvalet completions fish > $__fish_config_dir/completions/dbvalet.fish` in fish.

Then open a new shell.

## Colour

dbvalet uses your terminal's colours. During a slow start, a small key takes shape until dbvalet hands the terminal to your command. Use `--color never` to turn off colour and the spinner, or set `NO_COLOR` to a nonempty value. Styling is also off by default when `TERM` is `dumb` or the output goes to a pipe or file.

`--color always` forces colour where supported. JSON and piped logs stay plain. On a colour terminal, `dbvalet log <run-id>` highlights statement types and dims timestamps.

## What dbvalet promises

- **dbvalet never hands the agent a real password.** The child gets a per-run token that works only against this run's proxy on `127.0.0.1`. dbvalet removes any `PG*` variables and `DATABASE_URL` it inherits. dbvalet itself never prints or logs the admin password, the temporary login's password or the token. When the server accepts a SCRAM verifier in `CREATE ROLE`, dbvalet never sends the temporary password to the server in plain text; when a server such as Neon says it requires a plaintext password, dbvalet retries `CREATE ROLE` with that short-lived password (over TLS for remote connections), so a server configured to log DDL statements records it. If you type the admin password into SQL or a command, the run log redacts it only on a best-effort basis.
- **The login doesn't outlive the run.** When the command exits, or when the run reaches `max_ttl`, dbvalet stops the proxy, ends the login's sessions and drops it. At `max_ttl` the command keeps running, without database access. If dbvalet is killed, or a drop fails, the login's password expires within 15 minutes, so it can't log in with it any more, and `dbvalet gc` or the next run on that database tries the drop again. dbvalet prints any drop that fails.
- **Every run is logged locally,** with the time, command, role and SQL.
- **No telemetry** of any kind.

## What dbvalet doesn't do

- **It doesn't block SQL.** The proxy forwards statements without filtering them. The database's own permissions do the enforcement: the login can do what its group role is granted, plus anything granted to `PUBLIC`. A write role can still `DELETE`, so give it only the grants you'd give the agent.
- **`default_transaction_read_only` only guards against accidents.** Read roles turn it on, but a session can turn it off. The grants are the real limit.
- **The proxy isn't a network boundary.** Any PostgreSQL login can change its own password, so an agent can run `ALTER ROLE CURRENT_USER PASSWORD '…'` (or `\password` in `psql`) through the proxy. It then knows a password for its own temporary login, and can connect to the database directly, skipping the proxy and the run log, until the login's password expires or dbvalet drops it. A direct session it opened in that time lasts until dbvalet ends the login's sessions. The database's own network and authentication rules (`pg_hba.conf`, firewalls, security groups) decide whether the agent can reach it directly.

## Threat model

dbvalet protects against the password leaking by accident: an agent that prints its environment or logs a connection string puts the password in its conversation, its transcript and the model provider's logs. dbvalet only controls what it hands the agent, so keep the real password out of files and variables the agent can already read, such as a `.env` file.

It doesn't defend against a hostile process running as your OS user. The agent runs as you, so it could run `dbvalet` itself, edit `dbvalet.toml`, or read the keychain. On Linux, Secret Service gives any process in your unlocked session the stored secrets without a prompt. If you need that boundary, run the agent as a different OS user, or in a container or VM without access to your keychain.

## Stopping a run

- **Ctrl-C** reaches the agent too, and dbvalet waits for it to exit. A second Ctrl-C forwards `SIGTERM`, and dbvalet tears down when the agent exits, or after 5 seconds if it hasn't (then it exits with 130). Ctrl-C presses in quick succession may count as one.
- **`SIGTERM` or `SIGHUP`**, which scripts and supervisors should send, is forwarded to the agent. dbvalet tears down when it exits, or after 5 seconds if it hasn't (then it exits with 143 or 129).
- **If dbvalet is killed with `SIGKILL`** on Linux, the agent gets `SIGTERM`. A set-user-ID or file-capability child, or a grandchild, keeps running. On macOS, the agent keeps running. In every case the proxy is gone, so the agent loses its database access through it, and `dbvalet gc` or the next run drops the login.

## Limits

- **PostgreSQL 15 or later.** `doctor` and `run` refuse 14, which is end-of-life.
- **PostgreSQL 19 warns about the expiring password.** The login's password is set to expire up to 15 minutes ahead (never past `max_ttl`), and dbvalet moves it forward every 5 minutes. With 19's default `password_expiration_warning_threshold` of 7 days, clients such as `psql` print `WARNING:  role password will expire soon` each time they log in through the proxy. It's harmless.
- **`dbvalet_reader` belongs to the whole PostgreSQL server, not one database.** If you run `init` on two databases of the same server, both admin logins join `dbvalet_reader`, so each can read the other database's tables if it can connect there. On a shared server, use a separate server, or a group role you create for each database.
- **If `dbvalet_reader` already exists and the admin login lacks rights on it,** for example because a superuser created it on PostgreSQL 16 or later, `init` stops and prints the `GRANT` that a superuser, or a role holding `ADMIN OPTION` on it, must run.
- **`init` can only grant what the admin login may grant.** It reports existing tables it couldn't make readable, and their owner must `GRANT SELECT … TO dbvalet_reader`. Tables the admin login creates later become readable automatically. Tables another role creates later need their own grant.
- **Supabase's shared pooler (Supavisor) isn't supported.** Use the direct connection (on Supabase's free plan, the direct host requires IPv6).
- **Supabase, RDS and Aurora** use certificates from their own CAs, which aren't in the OS trust store. Download the provider's CA certificate (`prod-ca-2021.crt` from Supabase's Database SSL settings, or `global-bundle.pem` or a regional bundle from the [AWS RDS certificate bundles](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.SSL.html#UsingWithRDS.SSL.RegionCertificateBundles)), then add `?sslrootcert=/absolute/path/to/downloaded-file` to the connection string you give `dbvalet login` (use `&` instead of `?` if it already has parameters).
- **Headless Linux needs a Secret Service.** Without one, `login` and `run` fail and say to install `gnome-keyring` or run under `dbus-run-session`.
- **Changing grants during a write run** (for example, revoking the admin login's rights on the group role) can make its teardown fail. dbvalet prints the failure and keeps its record of the login, and a later `gc` tries again.
- **A write run that prepares a transaction after `SET ROLE` to its group can block its own drop** ([#103](https://github.com/dbvalet/dbvalet/issues/103)). The login's password still expires, but the drop fails until the transaction's owner or a superuser rolls it back.
- **A write run that re-grants a privilege its group holds `WITH GRANT OPTION` can block its own drop** ([#104](https://github.com/dbvalet/dbvalet/issues/104)). The login's password still expires, but the drop fails until someone revokes that grant.
- **A write run can act as another role its group holds `SET` on** ([#98](https://github.com/dbvalet/dbvalet/issues/98)). It can `SET ROLE` to that role, and teardown won't hand back objects the run creates as that role. The temporary login is still dropped.

Licensed under [Apache-2.0](LICENSE). Report vulnerabilities as described in [SECURITY.md](SECURITY.md).
