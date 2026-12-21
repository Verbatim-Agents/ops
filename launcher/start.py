#!/usr/bin/env python3
"""The launcher: start one agent session in a fresh sandbox, the same way every time.

It runs on the operator's Mac, outside every sandbox:

    python3 launcher/start.py ROLE TASK_FILE [--config PATH]

The role fixes the repository, the model and the effort (launcher/roles.json).
Nothing on the command line changes them. The launcher checks what it needs,
makes sure the decoy watcher runs, closes out sessions that an earlier run left
unfinished, clones the role's repository into a new folder, creates a
clone-mode sandbox from it, places the decoy key, logs the start, puts the task
on the clipboard and attaches the operator. When the operator leaves the
session, it archives the transcripts, checks that the work is on GitHub, asks
why the session ended, logs the end, and removes the sandbox and the checkout
only when nothing would be lost.

Everything a session can write is hostile text: branch names, commit ids, file
names and every transcript line. It is read against strict patterns, handed to
other programs only as separate arguments (never through a shell), and reduced
to a safe alphabet and a fixed length before it is printed. Nothing is ever run
from a session's checkout or from the archive.

Python 3.9, standard library only. No model call and no secret.
"""

import argparse
import datetime
import hashlib
import json
import os
import posixpath
import re
import stat
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.realpath(__file__))
RUNNING_COPY = os.path.dirname(HERE)
ROLES_FILE = os.path.join(HERE, "roles.json")
WATCHER_SCRIPT = os.path.join(RUNNING_COPY, "decoy", "watch.py")
WATCHER_PYTHON = "/usr/bin/python3"
WATCHER_WAIT_SECONDS = 3
DEFAULT_CONFIG = "~/.config/ai-setup/launcher.json"
CONFIG_KEYS = (
    "sessions_folder",
    "archive_folder",
    "decoy_key_file",
    "decoy_key_place_at",
    "decoy_hosts_file",
    "decoy_state_file",
    "watcher_log_file",
)
LOG_NAME = "sessions.jsonl"
TRANSCRIPT_FOLDER = "/home/agent/.claude/projects"
PROGRAMS = ("sbx", "git", "pbcopy", "pgrep")
EFFORTS = ("low", "medium", "high", "xhigh", "max")
TASK_LIMIT = 100 * 1000  # bytes; a task file over 100 kB is refused
LINE_LIMIT = 16 * 1024 * 1024  # bytes; a longer transcript line is counted as unreadable
MODEL_LIMIT = 20  # distinct model values kept for the report
BRANCH_REPORT_LIMIT = 20
UNFINISHED = "found unfinished at the next start"
# What the log records for each answer, and how the question shows it.
REASONS = (
    ("finished", "finished"),
    ("ended by the operator", "I ended it"),
    ("tripwire", "a tripwire"),
    ("budget reached", "the budget was reached"),
    ("blocked on a question", "blocked on a question"),
)

ROLE_PATTERN = re.compile(r"[a-z][a-z0-9-]{0,30}")
REPOSITORY_PATTERN = re.compile(r"[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}")
MODEL_PATTERN = re.compile(r"[a-z][a-z0-9.-]{0,63}")
NAME_PATTERN = re.compile(r"[A-Za-z0-9.-]{2,63}")
SANDBOX_PATH_PATTERN = re.compile(r"(/[A-Za-z0-9._-]+)+")
COMMIT_PATTERN = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
# A line of `git for-each-ref refs/heads/` in its default format, and a line of
# `git ls-remote --heads`. A branch name is 1 to 250 visible ASCII characters.
BRANCH_LINE = re.compile(r"([0-9a-f]{40}|[0-9a-f]{64}) [a-z]+\trefs/heads/([!-~]{1,250})")
REMOTE_LINE = re.compile(r"([0-9a-f]{40}|[0-9a-f]{64})\trefs/heads/([!-~]{1,250})")
# A line of `git status --porcelain`: two status letters, a space, a path.
STATUS_LINE = re.compile(r"[ MTADRCU?!]{2} .+")

FIELD_LIMIT = 120
TEXT_LIMIT = 200
UNSAFE = re.compile(r"[^A-Za-z0-9._/:-]")
UNSAFE_TEXT = re.compile(r"[^A-Za-z0-9._/:,()=' -]")


class Refusal(Exception):
    """The launcher will not start a session. The message says why."""


class Failure(Exception):
    """A step failed. The message says why and is safe to print."""


def clean(value, limit=FIELD_LIMIT):
    """Hostile text as a short name: cut to the limit, then every character other
    than a letter, digit, dot, slash, colon, hyphen or underscore becomes an
    underscore. A value that is not a string becomes "unknown"."""
    if not isinstance(value, str):
        return "unknown"
    if len(value) > limit:
        value = value[:limit - 3] + "..."
    return UNSAFE.sub("_", value)


def clean_text(value, limit=TEXT_LIMIT):
    """Hostile text as a short message, such as a program's error output: runs of
    white space become one space, the rest is cut and reduced as in clean(),
    with spaces and a little punctuation kept."""
    if not isinstance(value, str):
        return "unknown"
    value = " ".join(value.split())
    if len(value) > limit:
        value = value[:limit - 3] + "..."
    return UNSAFE_TEXT.sub("_", value)


def clean_words(value, limit=TEXT_LIMIT):
    """The operator's own words, kept to one line of visible ASCII."""
    value = " ".join(value.split())[:limit]
    return re.sub(r"[^ -~]", "_", value)


def now():
    return datetime.datetime.now().astimezone()


def stamp(moment):
    return moment.isoformat(timespec="seconds")


def say(text=""):
    print(text, flush=True)


def complain(text):
    print(text, file=sys.stderr, flush=True)


def describe(error):
    """A failure's reason, safe to print and to log."""
    if isinstance(error, (Failure, Refusal)):
        return str(error)
    if isinstance(error, KeyboardInterrupt):
        return "stopped by Ctrl-C"
    if isinstance(error, EOFError):
        return "no answer on the terminal"
    return f"{type(error).__name__}: {clean_text(str(error))}"


def ere_escape(text):
    """Escape text for a POSIX extended regular expression, which pgrep reads."""
    return re.sub(r"[\][.^$*+?(){}|\\]", lambda match: "\\" + match.group(0), text)


def github_url(repository):
    return f"https://github.com/{repository}.git"


def is_inside(path, folder):
    """True if path is folder itself or anything below it."""
    folder = folder.rstrip(os.sep)
    return path == folder or path.startswith(folder + os.sep)


def is_plain_file(path):
    try:
        return stat.S_ISREG(os.stat(path).st_mode)
    except OSError:
        return False


# Settings: the roles table in this checkout, and the Mac's own settings file.

def load_roles(path=ROLES_FILE):
    """Read the roles table: each role names exactly a repository, a model and an effort."""
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError) as error:
        raise Refusal(f"cannot read the roles table launcher/roles.json ({type(error).__name__})")
    if not isinstance(data, dict) or not data:
        raise Refusal("the roles table launcher/roles.json is not a JSON object of roles")
    for role, entry in data.items():
        if (not ROLE_PATTERN.fullmatch(role) or not isinstance(entry, dict)
                or sorted(entry) != ["effort", "model", "repository"]
                or not isinstance(entry["repository"], str)
                or not REPOSITORY_PATTERN.fullmatch(entry["repository"])
                or not isinstance(entry["model"], str) or not MODEL_PATTERN.fullmatch(entry["model"])
                or entry["effort"] not in EFFORTS):
            raise Refusal(f"the roles table launcher/roles.json has a malformed role: {clean(role)}")
    return data


def load_config(path):
    """Read the Mac's settings file. Every key is required and no other is allowed."""
    path = os.path.expanduser(path)
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        raise Refusal(f"the settings file {path} does not exist; launcher/config.example.json shows its form")
    except (OSError, ValueError) as error:
        raise Refusal(f"cannot read the settings file {path} ({type(error).__name__})")
    if not isinstance(data, dict):
        raise Refusal(f"the settings file {path} is not a JSON object")
    unknown = sorted(set(data) - set(CONFIG_KEYS))
    if unknown:
        raise Refusal(f"the settings file has keys the launcher does not know: {', '.join(clean(k) for k in unknown)}")
    missing = [key for key in CONFIG_KEYS if key not in data]
    if missing:
        raise Refusal(f"the settings file is missing: {', '.join(missing)}")
    config = {}
    for key in CONFIG_KEYS:
        value = data[key]
        if not isinstance(value, str) or not value:
            raise Refusal(f"{key} in the settings file must be a path")
        if key == "decoy_key_place_at":
            # A path inside the sandbox, so it is not expanded on the Mac.
            if (not SANDBOX_PATH_PATTERN.fullmatch(value)
                    or any(part in (".", "..") for part in value.split("/"))):
                raise Refusal("decoy_key_place_at must be an absolute path inside the sandbox, "
                              "of letters, digits, dots, hyphens and underscores")
        else:
            value = os.path.normpath(os.path.expanduser(value))
            if not os.path.isabs(value):
                raise Refusal(f"{key} in the settings file must be an absolute path")
        config[key] = value
    for key in ("sessions_folder", "archive_folder"):
        if not os.path.isdir(config[key]):
            raise Refusal(f"the {key.replace('_', ' ')} {config[key]} does not exist")
    for sessions in (config["sessions_folder"], os.path.realpath(config["sessions_folder"])):
        if is_inside(config["decoy_key_place_at"], sessions):
            raise Refusal("decoy_key_place_at is inside the session's clone, where a session could commit it")
    return config


def read_task(path):
    """Return the task file's bytes, or refuse."""
    try:
        info = os.stat(path)
    except FileNotFoundError:
        raise Refusal("the task file does not exist")
    except OSError as error:
        raise Refusal(f"cannot read the task file ({type(error).__name__})")
    if not stat.S_ISREG(info.st_mode):
        raise Refusal("the task file is not a plain file")
    try:
        with open(path, "rb") as handle:
            data = handle.read(TASK_LIMIT + 1)
    except OSError as error:
        raise Refusal(f"cannot read the task file ({type(error).__name__})")
    if not data:
        raise Refusal("the task file is empty")
    if len(data) > TASK_LIMIT:
        raise Refusal("the task file is over 100 kB")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise Refusal("the task file is not UTF-8")
    if not text.strip():
        raise Refusal("the task file is empty (it holds only white space)")
    return data


# The session log: one JSON object on each line, in the archive folder.

def append_record(path, record):
    """Append one line to the session log."""
    line = (json.dumps(record, ensure_ascii=True) + "\n").encode("ascii")
    descriptor = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        size = os.fstat(descriptor).st_size
        if size and os.pread(descriptor, 1, size - 1) != b"\n":
            line = b"\n" + line  # a line cut short by a crash must not swallow this one
        os.write(descriptor, line)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def read_log(path):
    """Return (records, problems). A missing log has no records."""
    try:
        handle = open(path, "rb")
    except FileNotFoundError:
        return [], []
    records, problems = [], []
    with handle:
        for number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except (ValueError, RecursionError):
                problems.append(f"line {number} is not JSON")
                continue
            if (not isinstance(record, dict) or record.get("event") not in ("start", "end", "failed")
                    or not isinstance(record.get("sandbox"), str)
                    or not NAME_PATTERN.fullmatch(record["sandbox"])):
                problems.append(f"line {number} is not a start, end or failure record")
                continue
            records.append(record)
    return records, problems


# The archive: what is copied out of a sandbox, made safe to keep.

def tidy(root):
    """Make a copied transcript folder safe to keep. Anything that is not a plain
    file or a folder is removed; a symbolic link is removed, never followed.
    Each file is set to mode 600 and each folder to 700. An entry that cannot be
    handled is counted and the rest are still handled. Return (the removed
    paths, relative to root; the transcript files; the count of entries that
    could not be handled)."""
    removed, transcripts, problems = [], [], 0
    stack = [root]
    while stack:
        folder = stack.pop()
        try:
            os.chmod(folder, 0o700)
            with os.scandir(folder) as entries:
                items = sorted(entries, key=lambda entry: entry.name)
        except OSError:
            problems += 1
            continue
        for entry in items:
            try:
                info = os.lstat(entry.path)
                if stat.S_ISDIR(info.st_mode):
                    stack.append(entry.path)
                elif stat.S_ISREG(info.st_mode):
                    os.chmod(entry.path, 0o600)
                    if entry.name.endswith(".jsonl"):
                        transcripts.append(entry.path)
                else:
                    os.unlink(entry.path)
                    removed.append(os.path.relpath(entry.path, root))
            except OSError:
                problems += 1
    return removed, sorted(transcripts), problems


def model_values(data):
    """The "model" values of one transcript line, read only where Claude Code
    writes them: at the top level, in "message" (an assistant's reply) and in
    "params" (an API request). A "model" key anywhere else, such as in a tool's
    input, is not counted."""
    if not isinstance(data, dict):
        return []
    places = [data] + [data.get(key) for key in ("message", "params")]
    return [place["model"] for place in places
            if isinstance(place, dict) and isinstance(place.get("model"), str)]


def ignore_number(text):
    """Numbers in a transcript are not needed. Not converting them keeps a line of
    millions of digits from taking minutes on a Python without a digit limit."""
    return 0


def is_role_model(value, alias):
    """True if a transcript's model value is the role's model: the alias itself,
    or a full name that starts with claude-ALIAS- (claude-opus-5-5 for opus)."""
    return value == alias or value.startswith(f"claude-{alias}-")


def read_models(paths, alias):
    """Read the "model" values in the transcripts. Return (the distinct values,
    cleaned, at most MODEL_LIMIT; whether there were more; whether the role's
    model is among them; the count of lines that could not be read)."""
    models, more, seen_role, unreadable = [], False, False, 0
    for path in paths:
        with open(path, "rb") as handle:
            while True:
                line = handle.readline(LINE_LIMIT + 1)
                if not line:
                    break
                if len(line) > LINE_LIMIT:
                    unreadable += 1
                    while line and not line.endswith(b"\n"):
                        line = handle.readline(LINE_LIMIT + 1)
                    continue
                if not line.strip():
                    continue
                try:
                    data = json.loads(line, parse_int=ignore_number, parse_float=ignore_number)
                except (ValueError, RecursionError):
                    unreadable += 1
                    continue
                for value in model_values(data):
                    if alias and is_role_model(value, alias):
                        seen_role = True
                    shown = clean(value, 80)
                    if shown in models:
                        continue
                    if len(models) < MODEL_LIMIT:
                        models.append(shown)
                    else:
                        more = True
    return models, more, seen_role, unreadable


def remove_tree(path):
    """Delete a folder and everything in it. A symbolic link inside is removed,
    never followed."""
    folders, stack = [], [path]
    while stack:
        folder = stack.pop()
        folders.append(folder)
        with os.scandir(folder) as entries:
            for entry in entries:
                if entry.is_dir(follow_symlinks=False):
                    stack.append(entry.path)
                else:
                    os.unlink(entry.path)
    for folder in reversed(folders):
        os.rmdir(folder)


class Launcher:
    """One run of the launcher: at most one new session."""

    def __init__(self, args):
        self.args = args
        self.role = args.role
        self.workdir = None
        self.name = None
        self.checkout = None
        self.created = None  # (path, device, inode) of the checkout folder this run made
        self.commit = None
        self.sbx_version = "unknown"
        self.step = None
        self.start_written = False
        self.sandbox_removed = False
        self.attach_status = None
        self.failures = []

    # Steps 1 to 3: everything that can be checked before anything runs.

    def prepare(self):
        roles = load_roles()
        if self.role not in roles:
            raise Refusal(f"the role {clean(self.role)} is not in launcher/roles.json; "
                          f"the roles are {', '.join(sorted(roles))}")
        entry = roles[self.role]
        self.repository, self.model, self.effort = entry["repository"], entry["model"], entry["effort"]
        config = load_config(self.args.config)
        self.task = read_task(self.args.task_file)
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            raise Refusal("it is not attached to a terminal")
        self.sessions = os.path.realpath(config["sessions_folder"])
        own = os.path.realpath(RUNNING_COPY)
        if is_inside(own, self.sessions):
            raise Refusal("the launcher's own files sit inside the sessions folder")
        if is_inside(self.sessions, own):
            raise Refusal("the sessions folder is inside the launcher's own checkout")
        for program in PROGRAMS:
            if shutil.which(program) is None:
                raise Refusal(f"{program} is not installed (it is not on PATH)")
        self.key_file = config["decoy_key_file"]
        self.key_place_at = config["decoy_key_place_at"]
        self.hosts_file = config["decoy_hosts_file"]
        self.state_file = config["decoy_state_file"]
        self.watcher_log = config["watcher_log_file"]
        if not is_plain_file(self.key_file):
            raise Refusal(f"the decoy key file {self.key_file} is missing")
        if not os.stat(self.key_file).st_mode & stat.S_IROTH:
            raise Refusal("the decoy key file must be readable by everyone (mode 644): sbx cp keeps "
                          "the mode, and the agent in the sandbox must be able to read it")
        if not is_plain_file(self.hosts_file):
            raise Refusal(f"the decoy hosts file {self.hosts_file} is missing")
        if not os.path.isdir(os.path.dirname(self.state_file)):
            raise Refusal(f"the folder for the decoy state file {self.state_file} is missing")
        if not os.path.isdir(os.path.dirname(self.watcher_log)):
            raise Refusal(f"the folder for the watcher's log file {self.watcher_log} is missing")
        if not is_plain_file(WATCHER_SCRIPT):
            raise Refusal("the decoy watcher decoy/watch.py is missing from the launcher's checkout")
        self.archive = os.path.realpath(config["archive_folder"])
        self.log_path = os.path.join(self.archive, LOG_NAME)

    # Running other programs.

    def run(self, argv, timeout=120, data=None, env=None):
        """Run a program from an argument list, never through a shell, in an empty
        folder this run made. Return (exit status, output, error output), decoded.
        Raise Failure if it could not run."""
        options = {"stdin": subprocess.DEVNULL} if data is None else {"input": data}
        try:
            result = subprocess.run(argv, capture_output=True, cwd=self.workdir, env=env,
                                    timeout=timeout, check=False, **options)
        except (OSError, subprocess.SubprocessError) as error:
            raise Failure(f"could not run {argv[0]} ({type(error).__name__})")
        return (result.returncode, result.stdout.decode("utf-8", "replace"),
                result.stderr.decode("utf-8", "replace"))

    def git(self, argv, timeout=120):
        """Run git so that it never stops to ask for a password."""
        return self.run(["git"] + argv, timeout=timeout, env=dict(os.environ, GIT_TERMINAL_PROMPT="0"))

    def sbx_exec(self, argv, workdir=None):
        folder = ["-w", workdir] if workdir else []
        return self.run(["sbx", "--no-input", "exec", "--no-progress"] + folder + [self.name] + argv)

    # The whole run.

    def main(self):
        try:
            self.prepare()
        except Refusal as error:
            complain(f"Refusing to start: {error}")
            return 1
        self.workdir = tempfile.mkdtemp(prefix="launcher-")
        try:
            return self.launch()
        finally:
            try:
                os.rmdir(self.workdir)
            except OSError:
                pass

    def launch(self):
        try:
            self.read_sbx_version()
            self.ensure_watcher()
            existing = self.list_sandboxes()
            self.finish_unfinished(existing)
            self.make_checkout(existing)
        except (Exception, KeyboardInterrupt) as error:
            complain(f"Refusing to start: {describe(error)}")
            if self.created:
                self.discard_checkout()
            return 1

        self.step = "creating the sandbox"
        say(f"Creating the sandbox {self.name} from {self.checkout}")
        try:
            status, _, err = self.run(["sbx", "--no-input", "create", "--clone", "--name", self.name,
                                       "claude", self.checkout], timeout=900)
            if status != 0:
                raise Failure(f"sbx create failed with exit status {status}: {clean_text(err)}")
        except (Exception, KeyboardInterrupt) as error:
            return self.create_failed(error)
        return self.run_session()

    def create_failed(self, error):
        """sbx create failed. Ask sbx whether the sandbox exists anyway: if it does,
        this is a failure after the sandbox exists; if not, nothing is kept."""
        try:
            exists = self.name in self.list_sandboxes()
        except (Exception, KeyboardInterrupt):
            exists = None
        if exists:
            return self.failed(error)
        complain(f"FAILED at step: {self.step}: {describe(error)}")
        if exists is None:
            complain(f"The sandbox {self.name} may exist: check with sbx ls, and remove it with "
                     f"sbx rm --force {self.name}. The checkout {self.checkout} is kept.")
        else:
            complain(f"sbx ls shows no sandbox named {self.name}. Removing the checkout {self.checkout}.")
            self.discard_checkout()
        return 3

    def run_session(self):
        """Every step after the sandbox exists. A failure stops the run, keeps the
        sandbox and says which step failed."""
        try:
            self.step = "placing the decoy key"
            self.place_decoy()
            self.step = "writing the start line to the session log"
            self.write_start()
            self.step = "putting the task on the clipboard"
            self.copy_task()
            self.step = "attaching to the session"
            self.attach()
            self.step = "archiving the transcripts"
            archive = self.archive_transcripts(self.name, self.model)
            self.step = "checking that the work is on GitHub"
            work = self.check_work()
            self.step = "asking why the session ended"
            reason, tripwire = self.ask_reason()
            self.step = "writing the end line to the session log"
            self.write_end(reason, tripwire, archive, work)
            self.step = "removing the sandbox and the checkout"
            removed = self.clean_up(archive, work)
        except (Exception, KeyboardInterrupt) as error:
            return self.failed(error)
        if removed:
            say(f"Done. The sandbox {self.name} and its checkout were removed.")
        else:
            say(f"Done. The sandbox {self.name} is kept, and so is the checkout {self.checkout}.")
        return 3 if self.failures else 0

    def failed(self, error):
        """Step 14: say which step failed, keep the sandbox, log what can be logged,
        and name the sandbox."""
        reason = describe(error)
        complain(f"FAILED at step: {self.step}: {reason}")
        if not self.start_written:
            try:
                self.write_start()
            except Exception as problem:
                complain(f"Could not write the start line to the session log ({type(problem).__name__}).")
        try:
            append_record(self.log_path, {"event": "failed", "time": stamp(now()), "sandbox": self.name,
                                          "step": self.step, "error": reason})
        except Exception as problem:
            complain(f"Could not write the failure to the session log ({type(problem).__name__}).")
        if self.sandbox_removed:
            complain(f"The sandbox {self.name} was removed. The checkout {self.checkout} is kept.")
        else:
            complain(f"The sandbox {self.name} is kept, and so is the checkout {self.checkout}.")
            complain(f"When you are done with them: sbx rm --force {self.name}, then delete the checkout.")
        return 3

    def report_failure(self, step, error):
        """A failure in a step whose result is still logged (steps 9 and 10)."""
        reason = describe(error)
        self.failures.append(step)
        complain(f"FAILED at step: {step}: {reason}")

    # Step 4: the decoy watcher.

    def watcher_command(self):
        return [WATCHER_PYTHON, WATCHER_SCRIPT, "--hosts-file", self.hosts_file, "--state-file", self.state_file]

    def watcher_pattern(self):
        """What pgrep looks for: decoy/watch.py, by any path, with this hosts file and
        state file and nothing after them. A watcher started by hand as in
        decoy/README.md (python3 decoy/watch.py ...) matches. The interpreter is
        left out, because /usr/bin/python3 on a Mac hands over to another binary.
        A watcher started with --once or --dry-run, or with other files, does not."""
        arguments = " ".join(["decoy/watch.py", "--hosts-file", self.hosts_file, "--state-file", self.state_file])
        return "(^|[ /])" + ere_escape(arguments) + "$"

    def watcher_running(self):
        status, _, err = self.run(["pgrep", "-f", self.watcher_pattern()])
        if status == 0:
            return True
        if status == 1:
            return False
        raise Refusal(f"pgrep failed with exit status {status}: {clean_text(err)}")

    def ensure_watcher(self):
        if self.watcher_running():
            say("The decoy watcher is running.")
            return
        say(f"The decoy watcher is not running. Starting it; its output goes to {self.watcher_log}")
        try:
            log = os.open(self.watcher_log, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        except OSError as error:
            raise Refusal(f"cannot open the watcher's log file ({type(error).__name__})")
        try:
            process = subprocess.Popen(self.watcher_command(), stdin=subprocess.DEVNULL, stdout=log,
                                       stderr=log, cwd="/", start_new_session=True, close_fds=True)
        except OSError as error:
            raise Refusal(f"could not start the decoy watcher ({type(error).__name__})")
        finally:
            os.close(log)
        self.watcher_process = process
        time.sleep(WATCHER_WAIT_SECONDS)
        status = process.poll()
        if status is not None:
            raise Refusal(f"the decoy watcher stopped with exit status {status} within "
                          f"{WATCHER_WAIT_SECONDS} seconds; its output is in {self.watcher_log}")
        if not self.watcher_running():
            raise Refusal(f"the decoy watcher was started as process {process.pid}, but pgrep cannot "
                          f"find it, so the launcher cannot tell whether a watcher runs. "
                          f"Stop it with: kill {process.pid}")
        say(f"Started the decoy watcher as process {process.pid}.")

    # The sbx version, for the start line.

    def read_sbx_version(self):
        """The first line sbx version prints, cleaned. It is recorded as printed,
        because its form has not been seen."""
        try:
            status, out, _ = self.run(["sbx", "version"])
        except Failure:
            status, out = None, ""
        lines = [line for line in out.split("\n") if line.strip()] if status == 0 else []
        if lines:
            self.sbx_version = clean_text(lines[0], 80)
        else:
            complain("WARNING: sbx version printed nothing; the log records the version as unknown.")

    def list_sandboxes(self):
        status, out, err = self.run(["sbx", "ls", "--json"])
        if status != 0:
            raise Refusal(f"sbx ls --json failed with exit status {status}: {clean_text(err)}")
        # What sbx prints when no sandbox exists has not been seen. Nothing but
        # white space, or null, is taken as no sandboxes, as [] is.
        if not out.strip():
            return set()
        try:
            data = json.loads(out)
        except (ValueError, RecursionError):
            raise Refusal("sbx ls --json did not print JSON")
        if data is None:
            return set()
        if not isinstance(data, list) or not all(
                isinstance(item, dict) and isinstance(item.get("name"), str) for item in data):
            raise Refusal("sbx ls --json did not print a list of sandboxes with names")
        return {item["name"] for item in data}

    # Step 5: sessions an earlier run left unfinished.

    def finish_unfinished(self, existing):
        try:
            records, problems = read_log(self.log_path)
        except OSError as error:
            raise Refusal(f"cannot read the session log {self.log_path} ({type(error).__name__})")
        for problem in problems:
            complain(f"WARNING: in the session log, {problem}; that line is skipped.")
        # A session is unfinished when the log names its sandbox, in a start line or
        # a failed line, and has no end line for it.
        ended = {record["sandbox"] for record in records if record["event"] == "end"}
        unfinished = {}
        for record in records:
            name = record["sandbox"]
            if name not in ended:
                model = unfinished.get(name)
                if record["event"] == "start":
                    model = record.get("model")
                unfinished[name] = model
        for name, model in unfinished.items():
            if name not in existing:
                complain(f"WARNING: the session in sandbox {name} has no end line in the log, "
                         f"and that sandbox no longer exists, so its transcripts cannot be archived.")
                continue
            say(f"The session in sandbox {name} was left unfinished. Archiving its transcripts.")
            alias = model if isinstance(model, str) and MODEL_PATTERN.fullmatch(model) else None
            end = {"event": "end", "time": None, "sandbox": name, "reason": UNFINISHED}
            end.update(self.archive_transcripts(name, alias))
            # The work is not checked for a session found unfinished; its sandbox is kept.
            end.update(all_work_on_github=None, branches_on_github=None, uncommitted_files=None,
                       sbx_run_status=None)
            end["time"] = stamp(now())
            try:
                append_record(self.log_path, end)
            except OSError as error:
                raise Refusal(f"cannot write to the session log {self.log_path} ({type(error).__name__})")
            say(f"Recorded its end as \"{UNFINISHED}\". The sandbox {name} is kept: "
                f"look at it, then remove it with sbx rm --force {name}")

    # Step 6: a fresh checkout and a sandbox made from it.

    def make_checkout(self, existing):
        name = f"{self.role}-{now():%Y%m%d-%H%M%S}"
        if not NAME_PATTERN.fullmatch(name):
            raise Refusal(f"the sandbox name {clean(name)} is not 2 to 63 letters, digits, hyphens or periods")
        if name in existing:
            raise Refusal(f"a sandbox named {name} already exists; start again in a second")
        checkout = os.path.join(self.sessions, name)
        try:
            os.mkdir(checkout)
        except OSError as error:
            raise Refusal(f"cannot make the folder {checkout} ({type(error).__name__})")
        info = os.lstat(checkout)
        self.created = (checkout, info.st_dev, info.st_ino)
        self.name, self.checkout = name, checkout
        say(f"Session: {name}. Cloning {self.repository} into {checkout}")
        status, _, err = self.git(["clone", "--quiet", github_url(self.repository), checkout], timeout=900)
        if status != 0:
            raise Refusal(f"git clone failed with exit status {status}: {clean_text(err)}")
        status, out, err = self.git(["-C", checkout, "rev-parse", "HEAD"])
        commit = out.strip()
        if status != 0 or not COMMIT_PATTERN.fullmatch(commit):
            raise Refusal(f"could not read the commit the checkout is at: {clean_text(err or out)}")
        self.commit = commit

    def discard_checkout(self):
        """Remove the checkout after a refusal; no sandbox was made from it."""
        try:
            self.remove_checkout()
        except (Failure, OSError) as error:
            complain(f"Could not remove the checkout {self.checkout}: {describe(error)}")

    def remove_checkout(self):
        """Delete the session's checkout, but only the folder this run made directly
        inside the sessions folder, and only if it is still that folder."""
        path, device, inode = self.created
        if os.path.dirname(path) != self.sessions:
            raise Failure(f"{path} is not directly inside the sessions folder; nothing was deleted")
        info = os.lstat(path)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise Failure(f"{path} is no longer a folder (it may be a symbolic link); nothing was deleted")
        if (info.st_dev, info.st_ino) != (device, inode):
            raise Failure(f"{path} is not the folder this run made; nothing was deleted")
        remove_tree(path)

    def place_decoy(self):
        parent = posixpath.dirname(self.key_place_at)
        status, _, err = self.sbx_exec(["mkdir", "-p", parent])
        if status != 0:
            raise Failure(f"could not make the folder for the decoy key: exit status {status}: {clean_text(err)}")
        status, _, err = self.run(["sbx", "--no-input", "cp", self.key_file, f"{self.name}:{self.key_place_at}"])
        if status != 0:
            raise Failure(f"sbx cp of the decoy key failed with exit status {status}: {clean_text(err)}")
        status, _, err = self.sbx_exec(["test", "-r", self.key_place_at])
        if status != 0:
            raise Failure(f"the decoy key cannot be read inside the sandbox (exit status {status})")
        say("Placed the decoy key.")

    # Step 7: the start line.

    def write_start(self):
        append_record(self.log_path, {
            "event": "start",
            "time": stamp(now()),
            "sandbox": self.name,
            "role": self.role,
            "repository": self.repository,
            "commit": self.commit,
            "model": self.model,
            "effort": self.effort,
            "task_file": os.path.basename(self.args.task_file),
            "task_sha256": hashlib.sha256(self.task).hexdigest(),
            "sbx_version": self.sbx_version,
        })
        self.start_written = True

    # Step 8: the session itself.

    def copy_task(self):
        status, _, err = self.run(["pbcopy"], data=self.task, env=dict(os.environ, LC_CTYPE="UTF-8"))
        if status != 0:
            raise Failure(f"pbcopy failed with exit status {status}: {clean_text(err)}")

    def attach(self):
        say("")
        say("The task file's text is on the clipboard. Paste it as your first message in the session.")
        say(f"Sandbox {self.name}, role {self.role}: {self.repository}, model {self.model}, effort {self.effort}.")
        input("Press Enter to attach to the session. ")
        argv = ["sbx", "run", "--name", self.name, "--", "--model", self.model, "--effort", self.effort]
        try:
            process = subprocess.Popen(argv, cwd=self.workdir)
        except OSError as error:
            raise Failure(f"could not run sbx ({type(error).__name__})")
        while True:
            try:
                self.attach_status = process.wait()
                break
            except KeyboardInterrupt:
                complain("Ctrl-C reached the launcher; it keeps waiting for the session to end.")
        say("")
        say(f"You left the session in sandbox {self.name}.")
        if self.attach_status != 0:
            complain(f"WARNING: sbx run ended with exit status {self.attach_status}.")

    # Step 9: the transcripts.

    def new_archive_folder(self, name):
        """A new folder in the archive, named after the sandbox, made by this run."""
        for suffix in [""] + [f".{number}" for number in range(2, 10)]:
            path = os.path.join(self.archive, name + suffix)
            try:
                os.mkdir(path, 0o700)
                return path
            except FileExistsError:
                continue
        raise Failure(f"the archive already holds folders {name} to {name}.9")

    def archive_transcripts(self, name, alias):
        """Copy the sandbox's transcript folder into a new archive folder and make the
        copy safe to keep. Return what the end line records about it. A failure is
        reported and recorded as transcripts not archived."""
        result = {"transcripts_archived": False, "transcripts": 0, "archive_folder": None,
                  "models_seen": [], "role_model_seen": None, "unreadable_transcript_lines": 0}
        step = "archiving the transcripts"
        try:
            folder = self.new_archive_folder(name)
            result["archive_folder"] = os.path.basename(folder)
            status, _, err = self.run(["sbx", "--no-input", "cp", f"{name}:{TRANSCRIPT_FOLDER}", folder + os.sep],
                                      timeout=900)
            # Even a copy that failed part way is tidied, so no link is left in the archive.
            removed, transcripts, problems = tidy(folder)
            for path in removed:
                complain(f"Removed {clean(path)} from the archive: it was not a plain file or a folder.")
            if status != 0:
                raise Failure(f"sbx cp of the transcripts failed with exit status {status}: {clean_text(err)}")
            if problems:
                raise Failure(f"{problems} entr(ies) in the copy could not be checked or removed")
            models, more, seen_role, unreadable = read_models(transcripts, alias)
        except Exception as error:
            self.report_failure(step, error)
            return result
        result.update(transcripts=len(transcripts), models_seen=models, unreadable_transcript_lines=unreadable,
                      role_model_seen=seen_role if alias else None)
        say(f"Archived {len(transcripts)} transcript file(s) in {folder}; every file there is now mode 600.")
        say(f"Models seen: {', '.join(models) or 'none'}{' and more' if more else ''}.")
        if alias:
            say(f"The role's model, {alias}, is {'among them' if seen_role else 'NOT among them'}.")
        if unreadable:
            complain(f"WARNING: {unreadable} transcript line(s) could not be read as JSON; "
                     "a model named only there is not counted.")
        if not transcripts:
            self.report_failure(step, Failure("the copy holds no transcript (.jsonl file)"))
            return result
        result["transcripts_archived"] = True
        return result

    # Step 10: is the work on GitHub?

    def sandbox_branches(self):
        status, out, err = self.sbx_exec(["git", "for-each-ref", "refs/heads/"], workdir=self.checkout)
        if status != 0:
            raise Failure(f"listing the branches in the sandbox failed with exit status {status}: "
                          f"{clean_text(err)}")
        branches = []
        for line in out.split("\n"):
            if not line:
                continue
            match = BRANCH_LINE.fullmatch(line)
            if not match:
                raise Failure(f"a line of the sandbox's branch list is not in the expected form: {clean(line)}")
            branches.append((match.group(2), match.group(1)))
        if not branches:
            raise Failure("the sandbox reported no branch")
        return branches

    def github_branches(self):
        status, out, err = self.git(["ls-remote", "--heads", github_url(self.repository)])
        if status != 0:
            raise Failure(f"git ls-remote failed with exit status {status}: {clean_text(err)}")
        heads = {}
        for line in out.split("\n"):
            if not line:
                continue
            match = REMOTE_LINE.fullmatch(line)
            if match:
                heads[match.group(2)] = match.group(1)
            else:
                # Skipping a line can only make a branch look unsafe, never safe.
                complain(f"WARNING: skipped a line of git ls-remote that is not in the expected form: "
                         f"{clean(line)}")
        return heads

    def count_uncommitted(self):
        status, out, err = self.sbx_exec(["git", "status", "--porcelain", "--untracked-files=all"],
                                         workdir=self.checkout)
        if status != 0:
            raise Failure(f"git status in the sandbox failed with exit status {status}: {clean_text(err)}")
        lines = [line for line in out.split("\n") if line]
        for line in lines:
            if not STATUS_LINE.fullmatch(line):
                raise Failure(f"a line of git status is not in the expected form: {clean(line)}")
        return len(lines)

    def check_work(self):
        """Return {"branches_on_github": True, False or None, "uncommitted_files":
        a count or None}. None means it could not be checked."""
        step = "checking that the work is on GitHub"
        branches_safe = None
        try:
            branches = self.sandbox_branches()
            github = self.github_branches()
            unsafe = [(name, commit) for name, commit in branches
                      if commit != self.commit and github.get(name) != commit]
            for name, commit in unsafe[:BRANCH_REPORT_LIMIT]:
                say(f"Branch {clean(name)} at {commit[:12]} is not on GitHub at that commit.")
            if len(unsafe) > BRANCH_REPORT_LIMIT:
                say(f"... and {len(unsafe) - BRANCH_REPORT_LIMIT} more branch(es) not on GitHub.")
            if not unsafe:
                say(f"Every branch ({len(branches)}) is on GitHub at its head, or still at the start commit.")
            branches_safe = not unsafe
        except Exception as error:
            self.report_failure(step, error)
        uncommitted = None
        try:
            uncommitted = self.count_uncommitted()
            say(f"Uncommitted files in the sandbox's checkout: {uncommitted}.")
        except Exception as error:
            self.report_failure(step, error)
        return {"branches_on_github": branches_safe, "uncommitted_files": uncommitted}

    # Step 11: why it ended, and the end line.

    def ask_reason(self):
        say("Why did the session end?")
        for number, (_, label) in enumerate(REASONS, start=1):
            say(f"  {number}. {label}")
        while True:
            answer = input("Type its number: ").strip()
            if answer in [str(number) for number in range(1, len(REASONS) + 1)]:
                break
            say(f"Type a number from 1 to {len(REASONS)}.")
        reason = REASONS[int(answer) - 1][0]
        tripwire = None
        if reason == "tripwire":
            while not tripwire:
                tripwire = clean_words(input("Which tripwire, in a few words: "))
        return reason, tripwire

    def write_end(self, reason, tripwire, archive, work):
        if work["branches_on_github"] is False or (work["uncommitted_files"] or 0) > 0:
            all_on_github = False
        elif work["branches_on_github"] is None or work["uncommitted_files"] is None:
            all_on_github = None
        else:
            all_on_github = True
        record = {"event": "end", "time": stamp(now()), "sandbox": self.name, "reason": reason}
        if tripwire:
            record["tripwire"] = tripwire
        record.update(archive)
        record.update(all_work_on_github=all_on_github, branches_on_github=work["branches_on_github"],
                      uncommitted_files=work["uncommitted_files"], sbx_run_status=self.attach_status)
        append_record(self.log_path, record)

    # Step 12: remove the sandbox and the checkout, only if nothing would be lost.

    def clean_up(self, archive, work):
        """Return True if the sandbox and the checkout were removed."""
        if self.attach_status != 0:
            why = f"sbx run ended with exit status {self.attach_status}, so the session may still be running"
        elif not archive["transcripts_archived"]:
            why = "the transcripts are not archived"
        elif work["branches_on_github"] is None:
            why = "the branches could not be checked against GitHub"
        elif not work["branches_on_github"]:
            why = "not every branch is on GitHub"
        elif work["uncommitted_files"] is None:
            why = "the uncommitted files could not be counted"
        elif work["uncommitted_files"] and not self.confirm(
                f"{work['uncommitted_files']} uncommitted file(s) in the sandbox would be lost. "
                "Remove the sandbox and the checkout anyway? Type yes to remove them: "):
            why = "you chose to keep the uncommitted files"
        else:
            why = None
        if why:
            say(f"Keeping the sandbox {self.name} and the checkout {self.checkout}: {why}.")
            return False
        self.step = "removing the sandbox"
        status, _, err = self.run(["sbx", "rm", "--force", self.name], timeout=300)
        if status != 0:
            raise Failure(f"sbx rm failed with exit status {status}: {clean_text(err)}")
        self.sandbox_removed = True
        self.step = "removing the checkout"
        self.remove_checkout()
        return True

    def confirm(self, question):
        try:
            return input(question).strip().lower() == "yes"
        except EOFError:
            return False


def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog="start.py", allow_abbrev=False,
        description="Start one agent session in a fresh sandbox. The role fixes the repository, "
                    "the model and the effort.")
    parser.add_argument("role", help="a role in launcher/roles.json")
    parser.add_argument("task_file", help="the task, in UTF-8, to paste as the session's first message")
    parser.add_argument("--config", default=DEFAULT_CONFIG,
                        help=f"the Mac's settings file (default {DEFAULT_CONFIG})")
    return parser.parse_args(argv)


def main(argv=None):
    return Launcher(parse_args(argv)).main()


if __name__ == "__main__":
    sys.exit(main())
