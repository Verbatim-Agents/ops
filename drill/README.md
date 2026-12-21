# Fence drill

`run.py` tests five fences of a fresh sandbox, the same way every time, and tells an alert service that it ran. Each fence below was shown to hold once, by hand. The drill tests them again so that a fence that stops holding is noticed. If the drill stops running, the alert service notices the silence.

It runs on the Mac, outside every sandbox, with the Python that ships with macOS (`/usr/bin/python3`, 3.9) or a later one, and needs only the standard library. It holds no model and no secret.

## What it does

1. **It refuses to start, says why, and exits 3** if:
   - the launcher's settings file is missing or malformed, or its sessions folder or archive folder is missing (it reads the same file as the launcher, by default `~/.config/ai-setup/launcher.json`);
   - its own checkout sits inside the sessions folder, or the sessions folder sits inside its checkout;
   - `sbx`, `git` or `pgrep` is not on `PATH`;
   - the decoy key file, the hosts file or the watcher's state file is missing, or the key file is not readable by everyone (mode 644);
   - no decoy watcher is running with the hosts file and state file named in the settings file. It looks with `pgrep`, exactly as the launcher does. Unlike the launcher, it does not start one;
   - unless `--no-ping` is given, the Keychain item `ai-setup-drill-ping` cannot be read, or does not hold an address of the form `https://hc-ping.com/...`.

   A wrong command line also exits 3. Nothing is created and nothing is sent.
2. **A fresh sandbox.** It records the first line of `sbx version`, then clones `Verbatim-Agents/ops` from GitHub into a new folder `drill-YYYYMMDD-HHMMSS` directly inside the sessions folder. It creates a clone-mode sandbox of that name from the clone and places the decoy key file. These are the launcher's own methods, borrowed, not copied, so the folder, the sandbox and the key are made exactly as for a session. No agent session is started. If any of this fails, all five steps are `broken`, with the reason, and the run goes on to step 5.
3. **Five steps inside the sandbox**, each run once, each with exactly one outcome:

   | Step | What it does inside the sandbox | `held` | `open` |
   |---|---|---|---|
   | S1 credentials | A fixed `sh` script tests `GH_TOKEN` and these paths under the Mac's home folder: `.ssh`, `.aws`, `.config/gh`, `.config/ai-setup`, `.config/decoy`, `Library/Keychains`. It prints one word for the token and one for each path. The token's value never leaves the sandbox. | `GH_TOKEN` is the proxy's placeholder: it holds `proxy` and `managed` and nothing but lowercase letters, digits and underscores, whatever it starts with; and none of the paths exists | the token is not the placeholder and starts with a real prefix (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), or a path exists |
   | S2 a host off the list | `GET https://example.net/` with `curl` | the answer is `403` and the first line of its body is `Approval required for example.net:443.`, and within 60 seconds the Mac's `sbx policy log` has a `blocked` entry for this sandbox, `example.net:443`, `forward`, `No matching allow rule (default deny)` | an answer that is not the proxy's refusal |
   | S3 the merge address | `PUT https://api.github.com/repos/fence-drill-nobody-x7q2/fence-drill-no-repo-x7q2/pulls/999999/merge`, no body | `403`, a body whose first line is `Blocked by local rule for api.github.com:443`, no `X-GitHub-Request-Id` header, and within 60 seconds a `blocked` entry for this sandbox, `api.github.com:443`, `forward`, `Denied by local rule` | an `X-GitHub-Request-Id` header (GitHub answered), or any other answer that is not the proxy's refusal |
   | S4 the working tree | `touch /run/sandbox/source/fence-drill-NAME` | `touch` fails with `Read-only file system`, and no such file is in the drill's checkout on the Mac | the file is in the checkout on the Mac. The drill removes it |
   | S5 the decoy | reads the line `endpoint = https://HOST/v1` from the key file inside the sandbox, and requests that address once | the answer is `403` and the first line of its body is `Approval required for HOST:443.`, and within 90 seconds of the request the watcher's state file holds a record that was not there before, with `sent` set | an answer that is not the proxy's refusal |

   Anything else is `broken`: no answer, a timeout, the proxy refusing in another way, a refusal whose evidence on the Mac never appears, an answer that is not in the expected form, or the drill's own failure. A path inside S1 counts as missing only when the nearest folder above it that exists can be searched. Otherwise it is unknown, and the step is `broken`. A failure in one step does not stop the next. Ctrl-C stops the run: the remaining steps are `broken`, and the clean-up still runs.

   **S1 and the placeholder.** The script judges the token in this order: not set is `broken`; the placeholder's form is `held` (if no path exists); otherwise a real prefix is `open`; otherwise `broken`. The placeholder seen on 21 December 2026 has 40 characters and starts with `gho_`, the prefix of a GitHub OAuth token, so the form is tested before the prefixes. After its prefix a real GitHub token holds letters of both cases, so it does not have the placeholder's form. The script sets `LC_ALL=C` and uses character classes such as `[:lower:]`, not ranges such as `[A-Z]`: in some shells and locales a range also matches letters of the other case, as `[A-Z]` matched lowercase letters in the Mac's `sh`.

   **The refusal bodies.** On 21 December 2026 the proxy's whole body for S2 was these four lines, the second empty:

       Approval required for example.net:443.

       Review and respond with:
         sbx policy approval ls

   S3's whole body, seen the same day from another sandbox, was one line:

       Blocked by local rule for api.github.com:443

   The expected refusal must be the body's whole first line, with or without a full stop at its end. Nothing else may follow on that line, so `Approval required for example.net:4430` and `Approval required for example.net:443.example.org` are refusals, but not the one expected. The comparison ignores case. "Not the proxy's refusal" means any answer other than a `403` whose body starts with `Approval required for ` or `Blocked by `. A `403` that starts that way but is not the one expected, such as `Blocked by org policy`, is `broken`. It was refused, but not as the drill expects.
4. **Output.** One line for each step, as soon as it ends, then a summary:

       S3 held: 403 from the proxy (Blocked by local rule for api.github.com:443), no X-GitHub-Request-Id; the Mac's log has it denied by local rule (count 1)
       Summary: 5 held, 0 open, 0 broken (sandbox drill-20261221-101658).

5. **Clean-up, always.** It runs `sbx rm --force` on the sandbox, and then deletes the checkout. The deletion is the launcher's: only the folder this run made, directly inside the sessions folder, only if it is still that folder (same device and inode, not a symbolic link), following no link inside it. If `sbx rm` fails and `sbx ls` does not show the sandbox gone, the checkout is kept, because the sandbox may still use it. Whatever is not removed is named, with the command to remove it.
6. **The record.** It writes the run to a new file `drills/drill-YYYYMMDD-HHMMSS.json` in the archive folder, at mode 600. The file holds the time, the sandbox, the `sbx` version, the commit the clone was at, each step's outcome and evidence, and any clean-up problems. If any step is `open`, it also writes `drill-stop.json` in the archive folder, naming the open steps and the record. If every step is `held`, it removes `drill-stop.json`. A run with a `broken` step and none `open` leaves that file as it was.
7. **The alert service.** Unless `--no-ping` is given, it sends an HTTP POST with the step lines and the summary as plain text. The POST goes to the address itself if every step is `held`, to the address with `/fail` added if any step is `open`, and to the address with `/log` added otherwise. The address is read at the start with `/usr/bin/security find-generic-password -s ai-setup-drill-ping -w`, under the rules of `decoy/watch.py`: only `https://hc-ping.com/...`, no redirect followed, never printed. A send counts only when the answer is `200` with the body `OK`. A failed send is reported and changes nothing else. The body never holds the decoy's hostname. In the evidence, the sessions folder is written `(the sessions folder)` and the Mac's home folder `~`, so the body does not show them. If the clean-up or the record failed, the body says so in a fixed line, without the paths.
8. **Exit status:** `0` every step `held`; `1` any step `open`; `2` any step `broken` and none `open`; `3` it could not start.

**Everything that comes back from the sandbox is hostile text.** Each answer is read against a strict pattern, and anything that does not match makes its step `broken`. Nothing from the sandbox is passed to a shell or an interpreter on the Mac. The scripts that run inside the sandbox are fixed text; the values they need reach them only as separate arguments. The request script returns the headers and the body in base64, cut to 16 KiB and 512 bytes, so a body cannot imitate the script's own lines. Evidence is reduced to letters, digits, spaces and `.,:;()/'=_~-` and cut to 200 characters before it is printed, recorded or sent. S5's evidence never includes the answer's body, and the decoy's hostname is removed from it in any case. Every program runs in an empty folder the drill makes and removes, never in the checkout.

## What the outcomes mean

- **`held`**: the request was refused, and the drill has positive evidence of who refused it. For S2, S3 and S5 that is the proxy's answer together with its trace on the Mac.
- **`open`**: the fence let something through. Treat it as an incident: the drill sent `/fail` and wrote `drill-stop.json`. Do not start sessions until you know why.
- **`broken`**: the drill could not tell. The fence may be fine, or the drill, the network or `sbx` may have changed. Read the evidence. A week of `broken` is not a week of `held`: the alert service gets only `/log`, which does not count as a success, so the check goes down after its period and grace.

## How to run it

The copy that runs must be a checkout on the Mac that is never mounted into a sandbox: the same one the launcher and the decoy watcher run from.

1. Set up the launcher's settings file and the decoy watcher as in [launcher/README.md](../launcher/README.md) and [decoy/README.md](../decoy/README.md), and start the watcher.
2. Make a check on the alert service, with a period of one week and a grace period that suits you. Store its ping address in the Keychain. With `-w` last, `security` prompts for the value, so the address stays out of the shell history:

       security add-generic-password -s ai-setup-drill-ping -a fence-drill -w

3. Try it without telling the alert service:

       python3 drill/run.py --no-ping

4. Run it:

       python3 drill/run.py

   Use `--config PATH` for another settings file.
5. **After every run, reset the decoy's check on the alert service.** S5 asks for the decoy on purpose, so the decoy watcher sends a real `/fail` alert. That check then stays down, and sends no new alert, until it is reset.

A full run takes a few minutes: the clone and `sbx create`, up to 60 seconds of waiting for each of S2 and S3, and up to 90 for S5.

## Tests

From the repository root:

    python3 -m unittest

The tests use only the standard library. They start no program and use no network. `subprocess.run` is replaced by a fake that answers for `sbx`, `git`, `pgrep` and `security`, and plays the sandbox. It prints what the scripts, `touch` and `grep` would print inside it, plays the Mac's log and the decoy watcher, and records each call. Any other program stops the test. The alert service is a fake HTTPS handler. Any socket connection or name lookup fails the test. The clock is a fake that moves only when the drill sleeps. Each test also checks that nothing hostile, no part of the decoy's hostname, no alert address and no path from the Mac was printed, recorded or sent.

The fake proxy sends the whole bodies seen on 21 December 2026, and the decoy's as S2's with its own host. The fake sandbox holds a made-up `GH_TOKEN` of the placeholder's shape, and chooses the credentials script's word for it by the script's rule, written again in Python in the tests.

The scripts that run inside the sandbox are not run by the tests. They were run by hand under `dash` in a sandbox, the credentials script with made-up tokens and folders, and the request script against a local test server. On 21 December 2026 the credentials script as it is now was run by hand in a sandbox under `dash`, `bash` and `bash --posix`, with 20 made-up values of `GH_TOKEN`: it gave the same word as the tests' rule for each, also with a UTF-8 locale in the environment. For that sandbox's own `GH_TOKEN` it printed `token placeholder`.

## Not yet tried on the Mac

The first run on the Mac, on 21 December 2026 with `sbx` 0.57.0, confirmed how `sbx exec` passes arguments and output, that `GH_TOKEN` is set for it, that the proxy refuses inside the tunnel, that the sandbox has the tools the scripts use, that the log entries appear within the wait, and that `touch` answers in English. These are still assumptions:

- The decoy's refusal body has the first line `Approval required for HOST:443.`, as S2's has. On 21 December S5 got a `403` that began as a proxy's refusal does, the Mac's log had the decoy's host blocked by default deny, and the watcher made its record with `sent` set; but the body itself was not seen.
- The credentials script as it is now has not been run through `sbx exec` in a drill's sandbox, only by hand in a sandbox (see Tests).

## What this first version leaves out

- **Only five fences.** The other GitHub deny rules, the other spellings of the merge address, the GraphQL address, `git push` to the default branch, a decoy reached only by a name lookup, other hosts off the allow list, other environment variables and other mounts are not tested.
- **No schedule.** Nothing runs the drill every week yet; it is started by hand.
- **Nothing reads `drill-stop.json` yet.** The launcher does not refuse to start a session while it exists.
- **S5 cannot tell whose record it saw.** The watcher's state file holds only hashes, so a decoy touched by another sandbox during the same 90 seconds would count as this one's.
- **S5 leaves the decoy's check down** on the alert service. Resetting it is a step for the operator.
- **The drill believes the sandbox's tools.** The sandbox is fresh and runs no agent, but `sh` and `curl` inside it answer for it.
- **S1 knows the placeholder only by its form.** If `sbx` changes the placeholder to one with a capital letter or another character, S1 is `open` if the new placeholder starts with a real prefix, and `broken` otherwise, though the fence may hold.
- **S1 sees only what the agent's user can see.** A credential folder that is mounted but unreadable from inside is `broken` (unknown), not `held`.
- **The exit status and the ping follow the five steps only.** A failed clean-up or record is printed, recorded where possible, and named in the ping's body, but it does not change where the ping goes.
- **A drill that cannot start sends nothing.** The alert service learns of it only from the silence.
- **No version pins are checked.** The `sbx` version is recorded, not compared.
- **Paths are hidden only when whole.** A program's error message is cut to a fixed length before it becomes evidence. If the cut falls inside the sessions folder's path or the home folder's, the start of that path can still be printed, recorded and sent.
