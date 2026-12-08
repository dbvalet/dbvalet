# Changelog

Release notes for each dbvalet version. The release workflow copies a version's section into its GitHub release.

## v0.2.0

### What's new in v0.2.0

- **`dbvalet setup [alias]`** walks you through storing the admin login, choosing the schemas to read, preparing the database and checking it, with questions on the terminal. It's the new first step. `login`, `init` and `doctor` still work on their own, for scripts.
- **`dbvalet run` shows a start line and an end line on a terminal**, on stderr: the database, role, proxy port and time limit when the run starts, and the dropped login, the number of queries and the run's length when it ends. `--quiet` (`-q`) turns them off. When stderr isn't a terminal, they're left out, as before.
- **A `--db` picker.** When `dbvalet.toml` lists more than one database and you leave out `--db`, `run` asks which one on a terminal.
- **`dbvalet status [--json]`** lists the runs still going, and the logins killed runs left behind for `dbvalet gc`.
- **`dbvalet log --last`** prints the newest run. On a terminal, `dbvalet log` shows a table with each run's age and query count. `--json` gives the list, or one run with its statements, as JSON.
- **`dbvalet completions <zsh|bash|fish>`** prints a shell completion script.
- **Colour.** Output on a terminal is styled. `NO_COLOR` turns that off, and `--color <auto|always|never>` overrides it. `doctor` and `gc` also take `--json`.

### Fixes

- **More passwords are hidden in the run log and on screen.** The run log keeps them out of logged SQL and of the command line it records, and the start line keeps them out of the role it shows:
  - a password in a connection string's `password=` parameter that contains a comma is now hidden whole, not just up to the comma (#135);
  - a password written with backslash escapes in an `E'…'` or `U&'…'` string, or split across string pieces continued on the next line, is now hidden (#140);
  - a password with a space in a connection string's `user:password@` part is now hidden (#144).
- **`dbvalet login` and `dbvalet setup` won't replace a stored admin login with one for another database while a run still depends on it**: a run is using it, or a killed run's login waits for `dbvalet gc`. Replacing it then would leave that login behind where `gc` can't reach it (#148).
- **Names are shown escaped on screen.** A role, schema, database or file name holding terminal control characters can no longer change your terminal or pass for another name in `doctor`, `init`, `setup` and error messages. The `GRANT` and `ALTER ROLE` advice dbvalet prints names the exact object, so you can run it as printed (#149).
