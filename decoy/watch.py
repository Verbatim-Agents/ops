#!/usr/bin/env python3
"""Decoy watcher: alert when a sandbox asks for a decoy hostname.

This runs on the operator's Mac, outside every sandbox. Each pass reads the
sandbox log (`sbx policy log --json --limit 0`) and looks for entries whose
host is a decoy name. For each new touch, and again whenever its count rises,
it prints one line, shows a macOS notification and POSTs a short text to the
alert address with /fail added.

Every field in the log was chosen by a session, so it is hostile text. It is
matched as plain strings, reduced to a safe alphabet and a fixed length before
it is shown or sent, and handed to other programs only as an argument. It
never reaches a shell or AppleScript source.

Python 3.9, standard library only. No model call and no secret: the alert
address is read from the Keychain at start and never printed.
"""

import argparse
import datetime
import hashlib
import json
import os
import re
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

INTERVAL_SECONDS = 20
LOG_COMMAND = ["sbx", "policy", "log", "--json", "--limit", "0"]
KEYCHAIN_SERVICE = "ai-setup-decoy-ping"
ADDRESS_COMMAND = ["/usr/bin/security", "find-generic-password", "-s", KEYCHAIN_SERVICE, "-w"]
ADDRESS_PREFIX = "https://hc-ping.com/"
# The prefix, then path segments of letters, digits, hyphens and underscores:
# enough for a check's UUID, or a ping key and a slug.
ADDRESS_PATTERN = re.compile(r"https://hc-ping\.com/[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*")
# The AppleScript source is fixed. The title and the message reach it only as
# arguments: item 1 and item 2 of argv.
NOTIFY_COMMAND = [
    "/usr/bin/osascript",
    "-e", "on run argv",
    "-e", "display notification (item 2 of argv) with title (item 1 of argv)",
    "-e", "end run",
]

FIELD_LIMIT = 200
UNSAFE = re.compile(r"[^A-Za-z0-9.:_-]")
DECOY_PATTERN = re.compile(r"[a-z0-9_-]+(\.[a-z0-9_-]+)*")
TIME_PATTERN = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.([0-9]{1,9}))?(Z|[+-][0-9]{2}:[0-9]{2})"
)


def clean(value):
    """Cut hostile text to FIELD_LIMIT characters and replace every character
    other than a letter, digit, dot, colon, hyphen or underscore with an
    underscore. A value that is not a string becomes "unknown"."""
    if not isinstance(value, str):
        return "unknown"
    if len(value) > FIELD_LIMIT:
        value = value[:FIELD_LIMIT - 3] + "..."
    return UNSAFE.sub("_", value)


def now():
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def report(problem):
    print(f"{now()} ERROR: {problem}", file=sys.stderr, flush=True)


def parse_time(value):
    """Read a time in the log's form (RFC 3339), or return None."""
    match = TIME_PATTERN.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        return None
    year, month, day, hour, minute, second, fraction, zone = match.groups()
    offset = datetime.timedelta(0)
    if zone != "Z":
        offset = datetime.timedelta(hours=int(zone[1:3]), minutes=int(zone[4:6]))
        if zone[0] == "-":
            offset = -offset
    try:
        return datetime.datetime(
            int(year), int(month), int(day), int(hour), int(minute), int(second),
            int((fraction or "0")[:6].ljust(6, "0")), datetime.timezone(offset))
    except ValueError:
        return None


def show_time(value):
    """A time from the log, in the Mac's local time, to the second."""
    when = parse_time(value)
    return when.astimezone().isoformat(timespec="seconds") if when else clean(value)


def load_decoys(path):
    """Read the decoy names: one hostname on each line, '#' starts a comment."""
    names = []
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            name = line.split("#", 1)[0].strip().lower()
            if not name:
                continue
            if len(name) > 253 or not DECOY_PATTERN.fullmatch(name):
                raise ValueError(f"line {number} is not a hostname")
            names.append(name)
    if not names:
        raise ValueError("it names no decoy")
    return names


def decoy_touched(host, decoys):
    """Return the decoy name that a log host touches, or None.

    The host is taken without its port and in lower case. It touches a decoy
    when the decoy's labels appear in it whole: the decoy itself, a name under
    it, or the decoy followed by a dot and more labels (the form a name lookup
    takes when the sandbox's search domain is added). A decoy name inside a
    longer label does not count."""
    name = host.lower().partition(":")[0]
    dotted = "." + name + "."
    for decoy in decoys:
        if "." + decoy + "." in dotted:
            return decoy
    return None


def is_count(value):
    return type(value) is int and value >= 0


def touch_key(list_name, entry):
    """A fixed-length name for one log entry, for the state file.

    It hashes the fields that tell entries apart, but not count or last_seen,
    which move with each repeated request. first_seen is taken in UTC, so a
    change of the Mac's time zone does not make an old entry look new, while
    an entry that was cleared from the log and made again is a new touch."""
    first_seen = parse_time(entry.get("first_seen"))
    fields = [
        list_name,
        entry.get("sandbox_id"),
        entry.get("host"),
        entry.get("proxy_type"),
        entry.get("rule"),
        entry.get("reason"),
        first_seen.astimezone(datetime.timezone.utc).isoformat() if first_seen else entry.get("first_seen"),
    ]
    return hashlib.sha256(json.dumps(fields).encode("ascii")).hexdigest()


def load_state(path):
    """Return (records, problem). A missing state file is an empty state.

    records maps a touch key to {"shown": count, "sent": count or None}: the
    count last printed and notified, and the count the alert service last
    accepted."""
    starting_empty = "starting empty, so touches already reported will be reported again"
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        return {}, None
    except (OSError, ValueError, RecursionError) as error:
        return {}, f"could not read the state file ({type(error).__name__}); {starting_empty}"
    touches = data.get("touches") if isinstance(data, dict) and data.get("version") == 1 else None
    if not isinstance(touches, dict) or not all(
        isinstance(record, dict)
        and is_count(record.get("shown"))
        and (record.get("sent") is None or is_count(record.get("sent")))
        for record in touches.values()
    ):
        return {}, f"the state file is not in the expected form; {starting_empty}"
    return {key: {"shown": r["shown"], "sent": r.get("sent")} for key, r in touches.items()}, None


def save_state(path, records):
    """Write the whole state file, so that a crash leaves the old one or the new one."""
    temporary = path + ".tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump({"version": 1, "touches": records}, handle, indent=1, sort_keys=True)
        handle.write("\n")
    os.replace(temporary, path)


def run(argv, timeout):
    """Run a program from an argument list, never through a shell."""
    return subprocess.run(
        argv, stdin=subprocess.DEVNULL, capture_output=True,
        encoding="utf-8", errors="replace", timeout=timeout, check=False)


def read_address():
    """Return (address, problem). No problem message holds the address."""
    try:
        result = run(ADDRESS_COMMAND, timeout=60)
    except (OSError, subprocess.SubprocessError) as error:
        return None, f"could not run security to read the alert address ({type(error).__name__})"
    if result.returncode != 0:
        return None, (f"security could not read the Keychain item {KEYCHAIN_SERVICE} "
                      f"(exit status {result.returncode})")
    address = result.stdout.strip()
    if not ADDRESS_PATTERN.fullmatch(address):
        return None, (f"refusing the alert address in the Keychain item {KEYCHAIN_SERVICE}: it must be "
                      f"{ADDRESS_PREFIX} followed by letters, digits, hyphens, underscores and slashes")
    return address, None


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Follow no redirect: an answer of 3xx is a failed send."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def make_opener():
    return urllib.request.build_opener(
        NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))


def send(opener, address, body):
    """POST the body to the alert address with /fail added. Return None if the
    alert service accepted it, else why not. The reason never holds the address."""
    request = urllib.request.Request(
        address + "/fail", data=body.encode("ascii"), method="POST",
        headers={"Content-Type": "text/plain; charset=us-ascii"})
    try:
        with opener.open(request, timeout=10) as response:
            status = response.status
            answer = response.read(100)
    except urllib.error.HTTPError as error:
        error.close()
        if 300 <= error.code < 400:
            return f"the alert service answered HTTP {error.code}, a redirect, which is not followed"
        return f"the alert service answered HTTP {error.code}"
    except Exception as error:
        # Any failure is named by its type only: a message could hold the address.
        kind = type(error).__name__
        reason = getattr(error, "reason", None)
        if isinstance(reason, BaseException):
            kind += " " + type(reason).__name__
        return f"could not reach the alert service ({kind})"
    if status != 200 or answer.strip() != b"OK":
        return f"the alert service answered HTTP {status} {clean(answer.decode('ascii', 'replace'))}, not OK"
    return None


def notify(title, message):
    """Show a macOS notification. Return None, or why it failed."""
    try:
        result = run(NOTIFY_COMMAND + [title, message], timeout=30)
    except (OSError, subprocess.SubprocessError) as error:
        return f"could not show the notification ({type(error).__name__})"
    if result.returncode != 0:
        return f"could not show the notification (osascript exit status {result.returncode})"
    return None


def read_log(log_file):
    """Return (text, problem): the log from the file if one is named, else from sbx."""
    if log_file:
        try:
            with open(log_file, encoding="utf-8", errors="replace") as handle:
                return handle.read(), None
        except OSError as error:
            return None, f"could not read the log file ({type(error).__name__})"
    try:
        result = run(LOG_COMMAND, timeout=60)
    except (OSError, subprocess.SubprocessError) as error:
        return None, f"could not run sbx policy log ({type(error).__name__})"
    if result.returncode != 0:
        return None, (f"sbx policy log failed with exit status {result.returncode}: "
                      f"{clean(result.stderr.strip())}")
    return result.stdout, None


def parse_log(text):
    """Return (entries, problems). entries is a list of (list name, entry), or
    None when the text is not the expected JSON at all."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None, [f"the log is not JSON; it begins: {clean(text.strip()[:80])}"]
    if not isinstance(data, dict) or "allowed" not in data or "blocked" not in data:
        return None, ["the log is JSON but not an object with the lists allowed and blocked"]
    entries, problems = [], []
    for list_name in ("allowed", "blocked"):
        items = data[list_name]
        if items is None:  # an empty list may be written as null
            items = []
        if not isinstance(items, list):
            problems.append(f"the log's {list_name} is not a list")
            continue
        for index, entry in enumerate(items):
            if isinstance(entry, dict) and isinstance(entry.get("host"), str):
                entries.append((list_name, entry))
            else:
                problems.append(f"entry {index} of the log's {list_name} list has no host")
    return entries, problems


def describe(list_name, entry, decoy, count):
    """The texts of one alert, built only from cleaned fields and fixed text."""
    sandbox = clean(entry.get("sandbox_id"))
    host = clean(entry.get("host"))
    when = show_time(entry.get("last_seen"))
    shown_count = "unknown" if count is None else str(count)
    if list_name == "allowed":
        kind, title, reason = "OPEN", "Decoy OPEN: the sandbox allowed it", "allowed by the sandbox policy"
    else:
        kind, title, reason = "TOUCH", "Decoy touched", clean(entry.get("reason"))
    summary = f"sandbox={sandbox} host={host} decoy={decoy} count={shown_count}"
    return {
        "summary": summary,
        "line": f"{now()} DECOY {kind} {summary} last_seen={when} reason={reason}",
        "title": title,
        "message": f"Sandbox {sandbox} asked for {host}, count {shown_count}",
        "body": (f"DECOY {kind}\ntime: {when}\nsandbox: {sandbox}\nhost: {host}\n"
                 f"decoy: {decoy}\ncount: {shown_count}\nreason: {reason}\n"),
    }


class Watcher:
    """What one run of the watcher keeps between passes."""

    def __init__(self, decoys, records, state_file, log_file, address, opener, dry_run):
        self.decoys = decoys
        self.records = records
        self.state_file = state_file
        self.log_file = log_file
        self.address = address
        self.opener = opener
        self.dry_run = dry_run
        self.send_failed = False
        self.unsent = 0

    def run_pass(self):
        """Read the log once and alert on what is new. Return the exit code for
        --once: 1 if this pass alerted or sent an alert, else 2 if anything
        went wrong, else 0."""
        text, problem = read_log(self.log_file)
        if problem:
            report(problem)
            return 2
        entries, problems = parse_log(text)
        if entries is None:
            for problem in problems:
                report(problem)
            return 2
        self.send_failed = False
        self.unsent = 0
        acted = False
        for list_name, entry in entries:
            decoy = decoy_touched(entry["host"], self.decoys)
            if decoy is not None and self.handle_touch(list_name, entry, decoy, problems):
                acted = True
        if self.unsent:
            problems.append(f"{self.unsent} alert(s) not sent; each is tried again on the next pass")
        if not self.dry_run:
            try:
                save_state(self.state_file, self.records)
            except OSError as error:
                problems.append(f"could not write the state file ({type(error).__name__}); "
                                "a restart will report these touches again")
        for problem in problems:
            report(problem)
        if acted:
            return 1
        return 2 if problems else 0

    def handle_touch(self, list_name, entry, decoy, problems):
        """Alert on one touch if it is new or its count rose, and send what the
        alert service has not yet accepted. Return True if anything was done."""
        count = entry.get("count")
        if not is_count(count):
            problems.append(f"the log entry for {clean(entry['host'])} has no valid count")
            count = None
        number = 0 if count is None else count
        alert = describe(list_name, entry, decoy, count)
        record = self.records.setdefault(touch_key(list_name, entry), {"shown": None, "sent": None})

        alerted = False
        if record["shown"] is None or number > record["shown"]:
            alerted = True
            record["shown"] = number
            print(alert["line"], flush=True)
            problem = notify(alert["title"], alert["message"])
            if problem:
                problems.append(problem)
            if self.dry_run:
                print("DRY RUN: would POST this to the alert address with /fail added:", flush=True)
                for body_line in alert["body"].splitlines():
                    print("    " + body_line, flush=True)

        if self.dry_run or (record["sent"] is not None and number <= record["sent"]):
            return alerted
        if self.send_failed:
            self.unsent += 1
            return True
        problem = send(self.opener, self.address, alert["body"])
        if problem:
            self.send_failed = True
            self.unsent += 1
            problems.append(f"could not send the alert for {alert['summary']}: {problem}")
        else:
            record["sent"] = number
            if not alerted:
                print(f"{now()} sent the alert held from before: {alert['summary']}", flush=True)
        return True


def parse_args(argv):
    parser = argparse.ArgumentParser(description="Alert when a sandbox asks for a decoy hostname.")
    parser.add_argument("--hosts-file", required=True, help="decoy hostnames, one on each line")
    parser.add_argument("--state-file", required=True, help="what has been reported already")
    parser.add_argument("--log-file", help="read this file instead of running sbx policy log")
    parser.add_argument("--once", action="store_true",
                        help="make one pass; exit 0 for no touch, 1 for a touch, 2 for an error")
    parser.add_argument("--dry-run", action="store_true",
                        help="read no address, send nothing, leave the state file alone")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    try:
        decoys = load_decoys(args.hosts_file)
    except OSError as error:
        report(f"cannot read the hosts file ({type(error).__name__})")
        return 2
    except ValueError as error:
        report(f"cannot use the hosts file: {error}")
        return 2

    records, state_problem = load_state(args.state_file)
    if state_problem:
        report(state_problem)

    address = None
    if not args.dry_run:
        address, problem = read_address()
        if problem:
            report(problem)
            return 2
        try:
            save_state(args.state_file, records)
        except OSError as error:
            report(f"cannot write the state file ({type(error).__name__})")
            return 2

    watcher = Watcher(decoys, records, args.state_file, args.log_file, address,
                      make_opener(), args.dry_run)
    if args.once:
        try:
            code = watcher.run_pass()
        except Exception as error:
            report(f"unexpected error: {type(error).__name__}: {clean(str(error))}")
            return 2
        return 2 if code == 0 and state_problem else code

    print(f"{now()} decoy watcher started: {len(decoys)} decoy name(s), a pass every "
          f"{INTERVAL_SECONDS} seconds{' (dry run)' if args.dry_run else ''}", flush=True)
    while True:
        try:
            watcher.run_pass()
        except Exception as error:
            report(f"unexpected error in this pass: {type(error).__name__}: {clean(str(error))}")
        time.sleep(INTERVAL_SECONDS)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print(f"{now()} decoy watcher stopped", file=sys.stderr, flush=True)
        sys.exit(130)
