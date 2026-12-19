# Changelog

Release notes for each dbvalet version. The release workflow copies a version's section into its GitHub release.

## v0.3.0

### What's new in v0.3.0

- **A new look in the terminal.** `dbvalet setup` and `dbvalet --help` show the brass key from dbvalet's website. When a run is slow to start, a small key takes shape until dbvalet hands the terminal to your command. `--color never` or `NO_COLOR` turns colour and the key animation off.
- **A shorter start line.** `dbvalet run` opens with the database, the role, its default transaction mode and the maximum access time. A wide terminal also shows the proxy address and the rolling password lifetime (`ttl`).
- **A receipt replaces the end line.** Once dbvalet has dropped the login, the receipt shows how long the run took, how many queries it logged (with SQL logging on) and the exact `dbvalet log <run-id>` command for this run. That command still opens this run after a newer one starts. If the command failed, the receipt also shows its exit code or signal.
- **Narrow windows.** Help, `status`, `log` and `setup` fit a 32-column terminal. In a narrow window, `status` and `log` put each entry's full login name or run ID on its own line. Help wraps its usage line only on a terminal, so piped help and error messages are unchanged.
- **Shorter `dbvalet doctor` checks.** Checks are shorter, and a failed check's suggested fix goes on its own line underneath.
- **A highlighted run log.** On a colour terminal, `dbvalet log <run-id>` highlights statement types and dims timestamps. It streams the file instead of reading it all into memory.

### Fixes

- **A retry command when a login can't be dropped.** If dbvalet can't drop the temporary login when the command exits or when the run reaches its `max_ttl`, it prints the error and the command that retries the cleanup. That's `dbvalet gc`, or `dbvalet gc --allow-plaintext` for a local plaintext run. It prints this even with `--quiet`. Before, it printed only the error.

## v0.2.0

### What's new in v0.2.0

- **`dbvalet setup [alias]`** walks you through storing the admin login, choosing the schemas to read, preparing the database and checking it, with questions on the terminal. It's the new first step. `login`, `init` and `doctor` still work on their own, for scripts.
- **`dbvalet run` shows a start line and an end line on a terminal**, on stderr: the database, role, proxy port and time limit when the run starts, and the dropped login, the number of logged queries (when SQL logging is on) and the run's length once the command has exited and the login is dropped. `--quiet` (`-q`) turns them off. When stderr isn't a terminal, they're left out, as before.
- **A `--db` picker.** When `dbvalet.toml` lists more than one database and you leave out `--db`, `run` asks which one when stdin and stderr are both terminals.
- **`dbvalet status [--json]`** lists the runs still going, and the logins killed runs left behind for `dbvalet gc`.
- **`dbvalet log --last`** prints the newest run. On a terminal, `dbvalet log` shows a table with each run's age and query count. `--json` gives the list, or one run with its statements, as JSON.
- **`dbvalet completions <zsh|bash|fish>`** prints a shell completion script.
- **Colour.** Output on a terminal is styled. `NO_COLOR` turns that off, and `--color <auto|always|never>` overrides it. `doctor` and `gc` also take `--json`.

### Fixes

- **More passwords are hidden in the run log.** Redacting a password written into SQL or a command's arguments is still best effort; `--no-sql-log` keeps both off disk. Newly hidden:
  - in a connection URI, a `password` parameter whose value contains a comma is now hidden whole, not only up to the comma. This also covers the role name on the start line (#135);
  - in logged SQL and arguments, a password written with backslash escapes in an `E'…'` or `U&'…'` string, or split across string pieces continued on the next line (#140);
  - in a connection URI, a password with a space in its `user:password@` part (#144).
- **`dbvalet login` and `dbvalet setup` won't point an alias at another database while dbvalet's records show a login on the old one**: a run still using it, or a killed run's login waiting for `dbvalet gc`. Replacing it then would leave that login where `gc` can't reach it (#148).
- **Names are shown escaped on screen.** A role, schema, database or file name holding terminal control characters is shown escaped in the output of `doctor`, `init` and `setup`, and in errors about connecting, roles, `dbvalet.toml` and file paths, so it can't change your terminal or pass for another name. One message is printed as the server sent it: the fix for a refused handover of a write run's objects (#174). The `GRANT` and `ALTER ROLE` advice dbvalet prints quotes the exact name, in PostgreSQL's `U&"…"` form when it holds such characters (#149).
