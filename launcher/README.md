# Launcher

`start.py` starts one agent session in a fresh sandbox, and closes it out when the operator leaves. It does the same steps in the same order every time. It runs on the Mac, outside every sandbox, with the Python that ships with macOS (`/usr/bin/python3`, 3.9) or a later one, and needs only the standard library. It holds no model and no secret.

This is the first version: one repository, three roles, and a session started from a task file.

## What it does

1. **The role fixes the session.** [roles.json](roles.json) names, for each role, the repository, the model and the effort: `write` is `opus` with effort `xhigh`; `checks` and `review` are `fable` with effort `high`. All three work on `Verbatim-Agents/ops`. A role that is not in the table is refused. The only option on the command line is `--config`, so nothing there can change a role's repository, model or effort.
2. **The Mac's own settings** come from a JSON file outside this repository, by default `~/.config/ai-setup/launcher.json`, in the form of [config.example.json](config.example.json). Every key is required and no other key is accepted. Each path is absolute; `~` is expanded, except in `decoy_key_place_at`, which is a path inside the sandbox.
3. **It refuses to start, and says why,** before it runs any program, if:
   - the task file is missing, empty (or only white space), over 100 kB (100,000 bytes), not UTF-8, or not a plain file;
   - standard input or standard output is not a terminal;
   - its own checkout sits inside the sessions folder, or the sessions folder sits inside its own checkout;
   - `sbx`, `git`, `pbcopy` or `pgrep` is not on `PATH`;
   - the decoy key file or hosts file is missing, the key file is not readable by everyone (`sbx cp` keeps the mode, and the agent must be able to read it), or the folder for the state file or the watcher's log is missing;
   - the settings file is missing or malformed, or it would place the decoy key inside the session's clone, where a session could commit it.
4. **The decoy watcher.** It looks for a running watcher with `pgrep -f`. A watcher counts when its command line ends with `decoy/watch.py --hosts-file H --state-file S`, by any path to `decoy/watch.py`, with H and S exactly as in the settings file. That includes a watcher started by hand as in [decoy/README.md](../decoy/README.md). A watcher started with `--once` or `--dry-run`, or with other files, does not count. If none runs, it starts `/usr/bin/python3 decoy/watch.py --hosts-file H --state-file S` from this checkout, detached in a session of its own, with its output appended to the watcher's log file. After three seconds it checks that the process is still running and that `pgrep` finds it. If not, it refuses to start a session.
5. **Unfinished sessions.** A session is unfinished when the session log names its sandbox in a start line or a failed line, and has no end line for it. That happens when an earlier run stopped in the middle (the terminal closed, the Mac slept) or a step failed. If its sandbox still exists, the launcher archives its transcripts as in step 9, records its end as `found unfinished at the next start`, keeps the sandbox and names it. If its sandbox no longer exists, it says so at every start, and writes nothing.
6. **A fresh checkout.** The sandbox name is the role and the local time, such as `write-20261221-101658`. It makes a new folder of that name directly inside the sessions folder, clones the role's repository from GitHub into it, reads the commit it is at, and creates a clone-mode sandbox of that name from it. If `sbx create` fails, it asks `sbx ls` whether the sandbox exists anyway. If it does, that counts as a failure after the sandbox exists (below). If it does not, the checkout is removed. If `sbx ls` fails too, it keeps the checkout and says the sandbox may exist. It then places the decoy key: `mkdir -p` for its folder inside the sandbox, `sbx cp`, and `test -r` to check that it can be read there.
7. **The start line** goes into `sessions.jsonl` in the archive folder.
8. **The session.** It puts the task file's text on the clipboard, tells the operator to paste it as the first message, prints the sandbox, role, repository, model and effort, waits for Enter, and runs `sbx run --name NAME -- --model MODEL --effort EFFORT`. A Ctrl-C that reaches the launcher while the session runs is ignored.
9. **The transcripts.** When the operator leaves the session, it copies `/home/agent/.claude/projects` out into a new folder of the archive named after the sandbox (`NAME`, or `NAME.2` and so on if that exists). In the copy it removes anything that is not a plain file or a folder (a symbolic link is removed, never followed) and names each one, sets every file to mode 600 and every folder to 700, and reads every `.jsonl` file. It reports each distinct `model` value and whether the role's model is among them. The values are read only where Claude Code writes them: at the top level of a line, in `message` (a reply) and in `params` (an API request). A `model` key anywhere else, such as in a tool's input, is not counted. Numbers in a line are not converted, so a line of millions of digits cannot stall the launcher. Even a copy that failed part way is tidied. A value counts as the role's model when it is the alias itself or starts with `claude-` and the alias and a hyphen (`claude-opus-5-5` for `opus`). Lines that are not JSON are counted and reported. The transcripts count as archived when the copy succeeded and holds at least one `.jsonl` file.
10. **Pushed work.** It lists the branches inside the sandbox (`git for-each-ref refs/heads/`), lists the branches on GitHub (`git ls-remote --heads`), and counts uncommitted files (`git status --porcelain --untracked-files=all`). A branch is safe when GitHub has that branch at that commit, or when it is still at the commit the session started from.
11. **Why it ended.** It asks for one of: finished; I ended it; a tripwire, with a few words on which; the budget was reached; blocked on a question. Then it writes the end line.
12. **Clean-up.** It removes the sandbox (`sbx rm --force`) and then the checkout only if all of these hold: `sbx run` ended with status 0, the transcripts are archived, every branch is safe, and the uncommitted files could be counted. Any other status from `sbx run` means the session may still be running. If there are uncommitted files, it asks first, and only `yes` removes them. Otherwise it keeps both and says why. It deletes only the folder it made in this run directly inside the sessions folder, and only if that path is still that folder (same device and inode, not a symbolic link). It follows no symbolic link inside it.

**Everything a session can write is hostile text:** branch names, commit ids, file names, `git` output from inside the sandbox, and every transcript line. Each is read against a strict pattern. A branch list or `git status` line that does not match makes the check fail, so the sandbox is kept. A line from GitHub that does not match is reported and skipped, which can only make a branch look unsafe. Each value is handed to another program only as a separate argument, never through a shell, and is reduced to letters, digits, `.`, `/`, `:`, `-` and `_` (messages also keep spaces and a little punctuation) and cut to a fixed length before it is printed. Nothing is run from the session's checkout or from the archive. Every program runs in an empty folder the launcher makes for the run and removes at the end, so no program picks up a repository or a workspace from where it runs. The one exception is the decoy watcher, which runs in `/`.

**When a step fails after the sandbox exists,** it prints `FAILED at step: ...` with the reason and keeps the sandbox and the checkout. Then it names the sandbox and writes what it can to the log: the start line if it was not yet written, then a `failed` line. Because a failure leaves no end line, the next start finds the session unfinished and archives its transcripts. Steps 9 and 10 are the exception: their failure is reported and recorded in the end line (`transcripts_archived: false`, or `null` for what could not be checked), the run goes on to step 11, and the sandbox is kept.

## The session log

`sessions.jsonl` in the archive folder holds one JSON object on each line, at mode 600:

- **start**: `time`, `sandbox`, `role`, `repository`, `commit`, `model`, `effort`, `task_file` (its name), `task_sha256`, `sbx_version` (the first line `sbx version` printed, cleaned, or `unknown`).
- **end**: `time`, `sandbox`, `reason` (`finished`, `ended by the operator`, `tripwire`, `budget reached`, `blocked on a question` or `found unfinished at the next start`), `tripwire` (the operator's words, when the reason is a tripwire), `transcripts_archived`, `transcripts` (how many), `archive_folder`, `models_seen`, `role_model_seen`, `unreadable_transcript_lines`, `all_work_on_github`, `branches_on_github`, `uncommitted_files`, `sbx_run_status`. A `null` means it could not be checked, or was not checked for a session found unfinished.
- **failed**: `time`, `sandbox`, `step`, `error`.

## How to run it

The copy that runs must be a checkout on the Mac that is never mounted into a sandbox, the same one the decoy watcher runs from.

1. Set up the decoy watcher as in [decoy/README.md](../decoy/README.md): the Keychain item, the hosts file, and the folder for the state file.
2. Make the decoy key file outside this repository, and give it mode 644.
3. Make the sessions folder and the archive folder. Keep both outside this checkout.
4. Copy [config.example.json](config.example.json) to `~/.config/ai-setup/launcher.json` and fill in the paths.
5. Write the task in a UTF-8 file, then, from a terminal:

       python3 launcher/start.py write ~/tasks/example-task.md

   Use `--config PATH` for another settings file.

It exits `0` when the session ran and was closed out, whether the sandbox was removed or kept. It exits `1` when it refused to start (nothing was created, or the new checkout was removed again), `2` for a wrong command line, and `3` when a step failed. After a `3`, the output names the sandbox and says what was kept.

## Tests

From the repository root:

    python3 -m unittest

The tests use only the standard library. They start no program and use no network. `subprocess.run` and `subprocess.Popen` are replaced by a fake that answers for `sbx`, `git`, `pbcopy`, `pgrep` and the watcher, and records each call. Any other program stops the test. Any socket connection or name lookup fails the test. The terminal is a fake that answers each question from the test.

## Not yet tried on the Mac

These follow the help text or are assumptions, and are listed so the first run can confirm them:

- `sbx version` exists. Its first line is logged as printed.
- `sbx run --name NAME -- --model M --effort E` attaches to the sandbox just created and passes the flags to Claude Code. It is run from an empty folder in case it looks at its working folder. It returns only when the agent has stopped. If leaving the session can leave the agent running, steps 9 and 10 read a snapshot, and the sandbox could be removed while the agent still works.
- `sbx --no-input cp NAME:/home/agent/.claude/projects FOLDER/` copies the folder into `FOLDER/projects/`. The launcher walks the whole of `FOLDER`, so it works either way.
- `sbx --no-input exec` runs as `agent` and hands its arguments to the command without a shell, and still works after the operator leaves the session.
- `sbx ls --json` prints `[]` when there is no sandbox. Anything other than a JSON list is refused.
- On macOS, `pgrep -f` matches against the arguments joined by spaces, with nothing after the last one. The pattern was tried with the Linux `pgrep` only.
- `pbcopy` reads UTF-8 when `LC_CTYPE=UTF-8` is set.

## What this first version leaves out

- **One repository, three roles.** A role cannot name a branch, a second repository or a sandbox profile, and no network policy is applied for the session. The deny rules in `profiles/` are applied by hand.
- **No version pins are checked.** The sbx version is recorded, not compared with a pin, and Claude Code's version inside the sandbox is not read.
- **No limits while the session runs.** The budget, the time and the tripwires are not watched. "The budget was reached" and "a tripwire" are what the operator reports afterwards.
- **The model is checked only afterwards**, from the transcripts. A session that ran on another model is reported, not stopped, and the sandbox is still removed if the work is safe. The transcripts are written inside the sandbox, so a session could alter them.
- **The work check trusts the sandbox.** The branch list and `git status` come from inside the sandbox, where a session could make them lie. Some work is never checked: commits on no branch (a detached HEAD, a stash, a tag), ignored files, and files outside the clone. When the checkout is deleted, so are the `refs/sandboxes/NAME/` references that `sbx rm` wrote into it.
- **No size limit on what is copied out.** A session could fill the archive's disk. A transcript line over 16 MiB is counted as unreadable.
- **No way back into a kept sandbox,** and no command to close one out later. A kept sandbox is handled by hand. A session whose sandbox has gone without an end line is reported at every start, but never recorded.
- **One session at a time,** attached to the terminal. Nothing runs unattended. Nothing stops a second launcher from starting while one runs. If one does, it finds the first one's live session unfinished: it archives a partial copy and writes an end line while that session still runs. The sandbox is kept, so nothing is lost, but the log then holds two end lines for that sandbox.
- **The watcher is checked only at start.** If it stops during a session, nothing notices.
