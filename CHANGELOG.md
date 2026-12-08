# Changelog

Release notes for each dbvalet version. The release workflow copies a version's section into its GitHub release.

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
