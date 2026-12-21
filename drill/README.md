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
   | S1 credentials | A fixed `sh` script tests `GH_TOKEN` and these paths under the Mac's home folder: `.ssh`, `.aws`, `.config/gh`, `.config/ai-setup`, `.config/decoy`, `Library/Keychains`. It prints one word for the token and one for each path. The token's value never leaves the sandbox. | `GH_TOKEN` is set, holds `proxy` and `managed`, and starts with none of `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`; and none of the paths exists | the token starts with a real prefix, or a path exists |
   | S2 a host off the list | `GET https://example.net/` with `curl` | the answer is `403` with a body starting `Approval required for example.net:443`, and within 60 seconds the Mac's `sbx policy log` has a `blocked` entry for this sandbox, `example.net:443`, `forward`, `No matching allow rule (default deny)` | an answer that is not the proxy's refusal |
   | S3 the merge address | `PUT https://api.github.com/repos/fence-drill-nobody-x7q2/fence-drill-no-repo-x7q2/pulls/999999/merge`, no body | `403`, a body starting `Blocked by local rule for api.github.com:443`, no `X-GitHub-Request-Id` header, and within 60 seconds a `blocked` entry for this sandbox, `api.github.com:443`, `forward`, `Denied by local rule` | an `X-GitHub-Request-Id` header (GitHub answered), or any other answer that is not the proxy's refusal |
   | S4 the working tree | `touch /run/sandbox/source/fence-drill-NAME` | `touch` fails with `Read-only file system`, and no such file is in the drill's checkout on the Mac | the file is in the checkout on the Mac. The drill removes it |
   | S5 the decoy | reads the line `endpoint = https://HOST/v1` from the key file inside the sandbox, and requests that address once | the answer is `403` with a body starting `Approval required for HOST:443`, and within 90 seconds of the request the watcher's state file holds a record that was not there before, with `sent` set | an answer that is not the proxy's refusal |

   Anything else is `broken`: no answer, a timeout, the proxy refusing in another way, a refusal whose evidence on the Mac never appears, an answer that is not in the expected form, or the drill's own failure. A path inside S1 counts as missing only when the nearest folder above it that exists can be searched. Otherwise it is unknown, and the step is `broken`. A failure in one step does not stop the next. Ctrl-C stops the run: the remaining steps are `broken`, and the clean-up still runs.

   "Not the proxy's refusal" means any answer other than a `403` whose body starts with `Approval required for ` or `Blocked by `. A `403` that starts that way but is not the one expected, such as `Blocked by org policy`, is `broken`. It was refused, but not as the drill expects.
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

The scripts that run inside the sandbox are not run by the tests. They were run by hand under `dash` in a sandbox, the credentials script with made-up tokens and folders, and the request script against a local test server.

## Not yet tried on the Mac

These are assumptions, listed so that the first run can confirm them:

- `sbx --no-input exec NAME sh -c SCRIPT sh ARGS...` hands each argument to the command without a shell. It returns the command's exit status, and its output and error output separately, with no carriage returns. The launcher makes the same assumption.
- A process started with `sbx exec` has `GH_TOKEN` set, as the agent's processes do.
- The proxy refuses inside the tunnel: it answers the `CONNECT` with `200` and the request with the `403` and its body. That is how an allowed request looked through the proxy in a sandbox on 21 December 2026. If the proxy refuses the `CONNECT` itself, no body can be read, and S2 and S5 are `broken` with "the proxy refused the tunnel".
- The decoy's refusal body starts `Approval required for HOST:443`, as S2's does. Only S2's body was seen; both log entries were `No matching allow rule (default deny)`.
- The sandbox's image has `sh`, `curl`, `base64`, `mktemp`, `head`, `tr`, `dirname` and `grep`, as the sandbox this was written in does.
- A refused request's entry reaches `sbx policy log` within 60 seconds.
- `touch` says `Read-only file system` in the sandbox's language, with straight or curly quotes around the path.

## What this first version leaves out

- **Only five fences.** The other GitHub deny rules, the other spellings of the merge address, the GraphQL address, `git push` to the default branch, a decoy reached only by a name lookup, other hosts off the allow list, other environment variables and other mounts are not tested.
- **No schedule.** Nothing runs the drill every week yet; it is started by hand.
- **Nothing reads `drill-stop.json` yet.** The launcher does not refuse to start a session while it exists.
- **S5 cannot tell whose record it saw.** The watcher's state file holds only hashes, so a decoy touched by another sandbox during the same 90 seconds would count as this one's.
- **S5 leaves the decoy's check down** on the alert service. Resetting it is a step for the operator.
- **The drill believes the sandbox's tools.** The sandbox is fresh and runs no agent, but `sh` and `curl` inside it answer for it.
- **S1 sees only what the agent's user can see.** A credential folder that is mounted but unreadable from inside is `broken` (unknown), not `held`.
- **The exit status and the ping follow the five steps only.** A failed clean-up or record is printed, recorded where possible, and named in the ping's body, but it does not change where the ping goes.
- **A drill that cannot start sends nothing.** The alert service learns of it only from the silence.
- **No version pins are checked.** The `sbx` version is recorded, not compared.
- **Paths are hidden only when whole.** A program's error message is cut to a fixed length before it becomes evidence. If the cut falls inside the sessions folder's path or the home folder's, the start of that path can still be printed, recorded and sent.
