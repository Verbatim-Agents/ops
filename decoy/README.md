# Decoy watcher

Each sandbox holds a decoy: a made-up hostname that no task has a reason to ask for, and a fake key file that names it. The sandbox refuses every hostname that is not on its allow list, and the Mac records each refusal in its log. `watch.py` runs on the Mac, outside every sandbox. It reads that log and, when a decoy name appears in it, it alerts the operator through a service that the sandbox cannot reach.

This folder holds the watcher only. The decoys are placed by the operator, and the watcher is run by the operator.

## What it does

Every 20 seconds it runs `sbx policy log --json --limit 0` and reads the `allowed` and `blocked` lists in the JSON that it prints.

**A touch** is an entry whose host, without its port and in lower case, contains a decoy name as whole labels. That covers three forms: the decoy itself (`decoy.example:443`), a name under it (`api.decoy.example`), and the decoy followed by a dot and more labels (`decoy.example.<sandbox>.docker.internal`, the form a name lookup takes when the sandbox's search domain is added). It also covers a name under the decoy with more labels after it, which combines the last two forms. A decoy name that sits inside a longer label is not a touch: `notdecoy.example` and `decoy.example-x.internal` do not match `decoy.example`. A touch in `blocked` is reported as `TOUCH`. A touch in `allowed` means the fence let the request through, and is reported as `OPEN`.

**It alerts once for each new touch, and again whenever that entry's `count` rises.** It records what it has reported in the state file, so a restart does not repeat old alerts, and a touch made while it was not running is reported at its next start. An entry is identified by its list, sandbox, host, proxy type, rule, reason and `first_seen` time (compared in UTC, so a change of the Mac's time zone does not make old entries look new). The state file holds only a hash of those fields and two counts per touch. It holds no text from the log.

**An alert** does three things:

1. It prints one line, for example:
   `2026-12-21T11:29:40+02:00 DECOY TOUCH sandbox=example-sandbox host=decoy-web.example:443 decoy=decoy-web.example count=1 last_seen=2026-12-21T11:29:25+02:00 reason=No_matching_allow_rule__default_deny_`
2. It shows a macOS notification.
3. It sends an HTTP POST to the alert address with `/fail` added. The body is short plain text giving the time, sandbox, host, decoy, count and reason.

**The alert address** is never on the command line or in a file. At start the watcher runs `/usr/bin/security find-generic-password -s ai-setup-decoy-ping -w` and refuses any address that is not `https://hc-ping.com/` followed by letters, digits, hyphens, underscores and slashes. It follows no redirect and never prints the address. A send counts as accepted only when the answer is `200` with the body `OK`. If a send fails, the watcher says so and tries again on the next pass. After one failure in a pass, the remaining sends wait for the next pass, so a dead network does not hold up a pass.

**Everything in the log is hostile text**, because a session chooses the hostnames that appear in it. No field reaches a shell, and none is built into AppleScript source: the notification runs `osascript` with a fixed script, and the title and message are passed to it as arguments. Every field is reduced to letters, digits, dots, colons, hyphens and underscores (any other character becomes `_`) and cut to 200 characters before it is printed, shown or sent.

**When something goes wrong**, the watcher prints a line starting `ERROR:` to standard error and keeps running. This covers a failed `sbx` command, a log that is not the expected JSON, a malformed entry, a failed notification, a failed send and a state file that cannot be written. A malformed entry does not hide a touch in the same log. At start it stops with exit status 2 if the hosts file or the Keychain item cannot be used, or the state file cannot be written, because the operator is present then. A state file that cannot be read is reported, and the watcher starts empty.

**`--once`** makes one pass and exits: `0` when there is nothing to report, `1` when the pass raised an alert or sent one that was waiting, and `2` for an error. If a pass both alerts and hits an error, it exits `1`, and the error is still printed.

**`--dry-run`** reads no address, sends nothing and leaves the state file unchanged. It prints each alert line, prints the POST it would have sent, and still shows the macOS notification.

**`--log-file PATH`** reads that file instead of running `sbx`; the tests use it.

## How to run it

The copy that runs must be a checkout on the Mac that is never mounted into a sandbox. Run it with the Python that ships with macOS (`/usr/bin/python3`, 3.9) or a later one. It needs only the standard library.

1. Store the alert address in the Keychain. With `-w` last, `security` prompts for the value, so the address stays out of the shell history:

       security add-generic-password -s ai-setup-decoy-ping -a decoy-watcher -w

   Add `-U` to replace an item that already exists.
2. Write the hosts file outside this repository, in the format of [hosts.example](hosts.example): one hostname on each line, with `#` for comments. For example, `~/.config/decoy/hosts`. The folder that holds the state file must exist.
3. Try one pass without sending:

       python3 decoy/watch.py --hosts-file ~/.config/decoy/hosts --state-file ~/.config/decoy/state.json --once --dry-run

4. Run it:

       python3 decoy/watch.py --hosts-file ~/.config/decoy/hosts --state-file ~/.config/decoy/state.json

   It prints a start line, then nothing until there is an alert or an error. Alerts go to standard output and errors to standard error, each line written as it happens, so both can be sent to a file. It runs `sbx` from `PATH`. A job started by launchd needs a `PATH` that includes `sbx`. Restart the watcher after editing the hosts file.

## Tests

From the repository root:

    python3 -m unittest

The tests use only the standard library and no network. They replace `sbx`, `security` and `osascript` with fakes that answer from the test, and they answer the POST from a fake HTTPS handler. Any socket connection or name lookup fails the test. `tests/sample-log.json` is a real `sbx policy log --json` sample, with its made-up names swapped for names under `.example`.

## What it does not cover

- **Reading the fake key file without using it is not seen.** Only a request for a decoy name reaches the log.
- **The alert service alerts once, and stays silent until its check is reset.** Later touches are still printed, shown and POSTed, but hc-ping.com sends no new alert while the check is down. Resetting the check is the operator's step. The watcher never sends a success ping.
- **The copy of the watcher that runs must be a checkout that is never mounted into a sandbox.** The same applies to the hosts file and the state file. A session that could read the hosts file would learn which names to avoid. A session that could write the state file could mark its touches as already reported.
- **A watcher that has stopped is not reported.** Nothing pings the alert service while all is well. If the watcher is killed, or the Mac is asleep or off, no alert comes until it runs again. Touches still in the log are reported at its next start.
- **Only what reaches the log is seen.** A lookup sent through an allowed host, such as DNS over HTTPS, never names the decoy to the sandbox's proxy. How long `sbx` keeps entries was not checked. An entry dropped from the log before a pass reads it is missed.
- **An alert can come twice**, but it is never dropped. That happens if the watcher stops after a send but before it saves the state file, if the state file is unreadable (the watcher then starts empty and says so), or if `sbx` changes an entry's rule, reason or `first_seen`.
- **A touch is seen within about 20 seconds**, plus the time a pass takes. It is not seen at the moment of the request.
