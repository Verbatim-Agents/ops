"""Tests for launcher/start.py: standard library only, no network, no real program.

Run from the repository root with: python3 -m unittest

Every outside program is a fake. subprocess.run and subprocess.Popen are
replaced by a fake world that answers for sbx, git, pbcopy, pgrep and the
decoy watcher from the test, and records each call. Any other program stops
the test. Any socket connection or name lookup fails the test. The terminal is
a fake that says it is a terminal and answers the launcher's questions from the
test. Every path is in a temporary folder, and every name is made up.
"""

import contextlib
import datetime
import fcntl
import hashlib
import io
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import start  # noqa: E402

START = "a" * 40
WORK = "b" * 40
OTHER = "c" * 40
URL = "https://github.com/Verbatim-Agents/ops.git"
MOMENT = datetime.datetime(2026, 12, 21, 10, 16, 58, tzinfo=datetime.timezone(datetime.timedelta(hours=2)))
NAME = "write-20261221-101658"
PLACE_AT = "/home/agent/.config/example-billing/credentials.json"
TASK_TEXT = "Example task: add one line to the example file.\nNon-ASCII is fine: \u00e9\u00e8.\n"
# Printable, with no space, so it fits the pattern for a branch name.
HOSTILE_NAME = "$(touch${IFS}/tmp/pwned);`id`|rm&>x\\'\""
# Everything a terminal or a shell might act on.
HOSTILE = "x\"'`touch /tmp/pwned`$(touch /tmp/pwned)\n;|&<>\\\x1b[31m\x1b]0;title\x07" + "A" * 300
TRANSCRIPT_LINES = [
    json.dumps({"type": "user", "message": {"role": "user", "content": "Example task"}}),
    json.dumps({"type": "assistant", "message": {"model": "claude-opus-5-5", "role": "assistant"}}),
    json.dumps({"type": "api-request", "params": {"model": "claude-opus-5-5"}}),
]


class Unexpected(BaseException):
    """A program the fake world does not know. It is not an Exception, so the
    launcher cannot catch it and carry on."""


class Terminal(io.StringIO):
    """A fake terminal: standard input with the test's answers, or standard output."""

    def __init__(self, text="", tty=True):
        super().__init__(text)
        self.tty = tty

    def isatty(self):
        return self.tty


class FakeProcess:
    pid = 4242

    def __init__(self, status=None, waits=(0,)):
        self.status = status
        self.waits = list(waits)

    def poll(self):
        return self.status

    def wait(self):
        effect = self.waits.pop(0)
        if isinstance(effect, BaseException):
            raise effect
        return effect


def completed(argv, status=0, out="", err=""):
    return subprocess.CompletedProcess(argv, status, out.encode("utf-8"), err.encode("utf-8"))


def kind_of(argv):
    """Name the program a call runs, or None for one the fake world does not know."""
    if not isinstance(argv, list) or not all(isinstance(part, str) for part in argv):
        return None
    if argv == ["sbx", "version"]:
        return "sbx version"
    if argv[:2] == ["pgrep", "-f"] and len(argv) == 3:
        return "pgrep"
    if argv == ["sbx", "ls", "--json"]:
        return "sbx ls"
    if argv[:3] == ["git", "clone", "--quiet"] and len(argv) == 5:
        return "git clone"
    if argv[:2] == ["git", "-C"] and argv[3:] == ["rev-parse", "HEAD"]:
        return "git rev-parse"
    if argv[:4] == ["sbx", "--no-input", "create", "--clone"]:
        return "sbx create"
    if argv[:4] == ["sbx", "--no-input", "exec", "--no-progress"]:
        rest = argv[4:]
        if rest[:1] == ["-w"]:
            rest = rest[2:]
        command = rest[1:]
        return "exec git " + command[1] if command[0] == "git" else "exec " + command[0]
    if argv[:3] == ["sbx", "--no-input", "cp"] and len(argv) == 5:
        return "cp transcripts" if argv[3].endswith(":" + start.TRANSCRIPT_FOLDER) else "cp key"
    if argv == ["pbcopy"]:
        return "pbcopy"
    if argv[:3] == ["git", "ls-remote", "--heads"] and len(argv) == 4:
        return "git ls-remote"
    if argv[:3] == ["sbx", "rm", "--force"] and len(argv) == 4:
        return "sbx rm"
    if argv[:2] == ["sbx", "run"]:
        return "sbx run"
    if argv[:1] == [start.WATCHER_PYTHON]:
        return "watcher"
    return None


def write_transcripts(folder, lines=TRANSCRIPT_LINES):
    """What sbx cp would copy out: one project folder with one transcript."""
    project = os.path.join(folder, "projects", "-Users-example-ai-sessions-" + NAME)
    os.makedirs(project)
    path = os.path.join(project, "11111111-2222-3333-4444-555555555555.jsonl")
    with open(path, "wb") as handle:
        for line in lines:
            handle.write((line.encode("utf-8") if isinstance(line, str) else line) + b"\n")
    os.chmod(path, 0o644)
    return project


class World:
    """The outside world as the launcher sees it, answering from the test."""

    def __init__(self, test):
        self.test = test
        self.calls = []  # every program, in order: run and Popen alike
        self.options = []
        self.unexpected = []
        self.missing = set()  # programs that are not installed
        self.sandboxes = set()  # what sbx ls reports
        self.watcher = "running"  # running, starts, stops (exits at once) or hidden (pgrep cannot see it)
        self.watcher_alive = False
        self.watcher_start = None
        self.sleeps = []
        self.inside = {"main": START}  # the branches in the session's clone
        self.github = {"main": START}  # the branches on GitHub
        self.uncommitted = []
        self.branch_output = None  # raw answers, for hostile output
        self.remote_output = None
        self.status_output = None
        self.version_output = "sbx version 0.57.0\n"
        self.transcripts = write_transcripts
        self.copied = []
        self.attach_waits = [0]
        self.fail = {}  # kind -> (exit status, error output), or an exception to raise
        self.after = {}  # kind -> a function run after the answer
        self.clipboard = None
        self.placed = None

    def record(self, argv, options):
        self.calls.append(list(argv) if isinstance(argv, list) else argv)
        self.options.append(options)

    def which(self, name):
        return None if name in self.missing else "/usr/bin/" + name

    def sleep(self, seconds):
        self.sleeps.append(seconds)

    def run(self, argv, **options):
        self.record(argv, options)
        kind = kind_of(argv)
        if kind is None or kind in ("sbx run", "watcher"):
            self.unexpected.append(argv)
            raise Unexpected(argv)
        answer = self.fail.get(kind)
        if isinstance(answer, BaseException):
            raise answer
        if answer is not None:
            return completed(argv, answer[0], "", answer[1])
        result = getattr(self, "answer_" + kind.replace(" ", "_").replace("-", "_"))(argv, options)
        if kind in self.after:
            self.after[kind](argv)
        return completed(argv, *result) if isinstance(result, tuple) else completed(argv, 0, result)

    def popen(self, argv, **options):
        self.record(argv, options)
        kind = kind_of(argv)
        answer = self.fail.get(kind)
        if isinstance(answer, BaseException):
            raise answer
        if kind == "watcher":
            log = options.get("stdout")
            self.watcher_start = {"argv": argv, "options": options,
                                  "log_inode": os.fstat(log).st_ino,
                                  "appends": bool(fcntl.fcntl(log, fcntl.F_GETFL) & os.O_APPEND)}
            if self.watcher == "starts":
                self.watcher_alive = True
                return FakeProcess(None)
            if self.watcher == "stops":
                return FakeProcess(2)
            if self.watcher == "hidden":
                return FakeProcess(None)
        if kind == "sbx run":
            return FakeProcess(waits=self.attach_waits)
        self.unexpected.append(argv)
        raise Unexpected(argv)

    # The answers, one for each kind of call.

    def answer_sbx_version(self, argv, options):
        return self.version_output

    def answer_pgrep(self, argv, options):
        return (0, "4242\n", "") if self.watcher == "running" or self.watcher_alive else (1, "", "")

    def answer_sbx_ls(self, argv, options):
        return json.dumps([{"name": name, "agent": "claude", "status": "running"}
                           for name in sorted(self.sandboxes)])

    def answer_git_clone(self, argv, options):
        folder = argv[-1]
        self.test.assertTrue(os.path.isdir(folder) and not os.listdir(folder), "clone into a new empty folder")
        os.makedirs(os.path.join(folder, ".git", "refs", "heads"))
        with open(os.path.join(folder, "README.md"), "w", encoding="utf-8") as handle:
            handle.write("Example\n")
        return ""

    def answer_git_rev_parse(self, argv, options):
        return START + "\n"

    def answer_sbx_create(self, argv, options):
        self.sandboxes.add(argv[5])
        return ""

    def answer_exec_mkdir(self, argv, options):
        return ""

    def answer_cp_key(self, argv, options):
        self.placed = (argv[3], argv[4])
        return ""

    def answer_exec_test(self, argv, options):
        return ""

    def answer_pbcopy(self, argv, options):
        self.clipboard = (options.get("input"), (options.get("env") or {}).get("LC_CTYPE"))
        return ""

    def answer_cp_transcripts(self, argv, options):
        folder = argv[-1]
        self.test.assertTrue(folder.endswith(os.sep) and os.path.isdir(folder) and not os.listdir(folder))
        self.copied.append(argv[3].split(":")[0])
        self.transcripts(folder)
        return ""

    def answer_exec_git_for_each_ref(self, argv, options):
        if self.branch_output is not None:
            return self.branch_output
        return "".join(f"{commit} commit\trefs/heads/{name}\n" for name, commit in sorted(self.inside.items()))

    def answer_git_ls_remote(self, argv, options):
        if self.remote_output is not None:
            return self.remote_output
        return "".join(f"{commit}\trefs/heads/{name}\n" for name, commit in sorted(self.github.items()))

    def answer_exec_git_status(self, argv, options):
        if self.status_output is not None:
            return self.status_output
        return "".join(line + "\n" for line in self.uncommitted)

    def answer_sbx_rm(self, argv, options):
        # sbx writes the session's references into the checkout when it removes a clone-mode sandbox.
        name = argv[3]
        self.sandboxes.discard(name)
        refs = os.path.join(self.test.checkout, ".git", "refs", "sandboxes", name)
        os.makedirs(refs, exist_ok=True)
        with open(os.path.join(refs, "main"), "w", encoding="utf-8") as handle:
            handle.write(WORK + "\n")
        return ""


class LauncherTest(unittest.TestCase):

    def setUp(self):
        self.network = []
        self.outputs = []
        self.make_world()
        for patcher in (
            mock.patch.object(start.subprocess, "run", lambda *a, **k: self.world.run(*a, **k)),
            mock.patch.object(start.subprocess, "Popen", lambda *a, **k: self.world.popen(*a, **k)),
            mock.patch.object(start.time, "sleep", lambda seconds: self.world.sleep(seconds)),
            mock.patch.object(start.shutil, "which", lambda name: self.world.which(name)),
            mock.patch.object(start, "now", lambda: MOMENT),
            mock.patch.object(socket.socket, "connect", self.no_network),
            mock.patch.object(socket.socket, "connect_ex", self.no_network),
            mock.patch.object(socket, "create_connection", self.no_network),
            mock.patch.object(socket, "getaddrinfo", self.no_network),
            mock.patch.object(socket, "gethostbyname", self.no_network),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def make_world(self):
        """New folders, settings and fake world, for a test that needs several runs."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = os.path.realpath(folder.name)
        self.sessions = os.path.join(self.root, "sessions")
        self.archive = os.path.join(self.root, "archive")
        decoy = os.path.join(self.root, "decoy")
        for path in (self.sessions, self.archive, decoy, os.path.join(self.root, "logs")):
            os.mkdir(path)
        self.key = os.path.join(decoy, "example-key.json")
        with open(self.key, "w", encoding="utf-8") as handle:
            handle.write('{"example": "not a real key"}\n')
        os.chmod(self.key, 0o644)
        self.hosts = os.path.join(decoy, "hosts")
        with open(self.hosts, "w", encoding="utf-8") as handle:
            handle.write("decoy-web.example\n")
        self.state = os.path.join(decoy, "state.json")
        self.watcher_log = os.path.join(self.root, "logs", "watcher.log")
        self.task = os.path.join(self.root, "task.md")
        with open(self.task, "w", encoding="utf-8") as handle:
            handle.write(TASK_TEXT)
        self.settings = {
            "sessions_folder": self.sessions,
            "archive_folder": self.archive,
            "decoy_key_file": self.key,
            "decoy_key_place_at": PLACE_AT,
            "decoy_hosts_file": self.hosts,
            "decoy_state_file": self.state,
            "watcher_log_file": self.watcher_log,
        }
        self.config = os.path.join(self.root, "launcher.json")
        self.write_config()
        self.checkout = os.path.join(self.sessions, NAME)
        self.archive_folder = os.path.join(self.archive, NAME)
        self.log_path = os.path.join(self.archive, "sessions.jsonl")
        self.world = World(self)

    def write_config(self, **changes):
        settings = dict(self.settings, **changes)
        with open(self.config, "w", encoding="utf-8") as handle:
            json.dump({key: value for key, value in settings.items() if value is not None}, handle)

    def tearDown(self):
        self.assertEqual(self.network, [], "a test used the network")
        self.assertEqual(self.world.unexpected, [], "a test ran a program the fake world does not know")
        for argv, options in zip(self.world.calls, self.world.options):
            self.assertIsInstance(argv, list)
            self.assertFalse(options.get("shell"), "a command went through a shell")
            cwd = options.get("cwd")
            self.assertTrue(cwd == "/" or (cwd and os.path.basename(cwd).startswith("launcher-")), cwd)
            self.assertFalse(os.path.exists(cwd) and cwd != "/", "the launcher's empty folder was left behind")
            self.assertFalse(start.is_inside(cwd, self.sessions) or start.is_inside(cwd, self.archive))
        for text in self.outputs:
            for bad in ("\x1b", "\x07", "`", "$("):
                self.assertNotIn(bad, text, "hostile text was printed")

    def no_network(self, *args, **kwargs):
        self.network.append(args)
        raise OSError("no network in tests")

    # Running the launcher.

    def launch(self, *extra, answers=("", "1"), role="write", task=None, stdin_tty=True, stdout_tty=True):
        """Run the launcher with the terminal answering each question in turn.
        Return the exit status; the output is in self.out and self.err."""
        argv = [role, task or self.task, "--config", self.config] + list(extra)
        stdin = Terminal("".join(answer + "\n" for answer in answers), stdin_tty)
        stdout, stderr = Terminal("", stdout_tty), io.StringIO()
        with mock.patch.object(sys, "stdin", stdin), contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            try:
                code = start.main(argv)
            finally:
                self.out, self.err = stdout.getvalue(), stderr.getvalue()
                self.outputs += [self.out, self.err]
        return code

    def log(self):
        """The session log's lines, parsed; a line that is not JSON is kept as text."""
        if not os.path.exists(self.log_path):
            return []
        lines = []
        with open(self.log_path, encoding="utf-8") as handle:
            for line in handle:
                try:
                    lines.append(json.loads(line))
                except ValueError:
                    lines.append(line)
        return lines

    def kinds(self):
        return [kind_of(argv) for argv in self.world.calls]

    def assert_refused(self, code, words):
        self.assertEqual(code, 1, self.err)
        self.assertIn("Refusing to start: " + words, self.err)
        self.assertEqual(self.world.calls, [], "a refusal ran a program")
        self.assertEqual(os.listdir(self.sessions), [])
        self.assertEqual(os.listdir(self.archive), [])

    def assert_kept(self):
        self.assertNotIn("sbx rm", self.kinds())
        self.assertIn(NAME, self.world.sandboxes)
        self.assertTrue(os.path.isdir(self.checkout))
        self.assertIn(f"Keeping the sandbox {NAME} and the checkout {self.checkout}", self.out)

    def assert_removed(self):
        self.assertEqual(self.kinds()[-1], "sbx rm")
        self.assertNotIn(NAME, self.world.sandboxes)
        self.assertFalse(os.path.lexists(self.checkout))
        self.assertIn(f"Done. The sandbox {NAME} and its checkout were removed.", self.out)


class Roles(unittest.TestCase):

    def test_the_table(self):
        self.assertEqual(start.load_roles(), {
            "write": {"repository": "Verbatim-Agents/ops", "model": "opus", "effort": "xhigh"},
            "checks": {"repository": "Verbatim-Agents/ops", "model": "fable", "effort": "high"},
            "review": {"repository": "Verbatim-Agents/ops", "model": "fable", "effort": "high"},
        })

    def test_a_malformed_table_is_refused(self):
        good = {"repository": "Verbatim-Agents/ops", "model": "opus", "effort": "xhigh"}
        tables = [
            [], {}, "write",
            {"write": dict(good, extra="x")},
            {"write": {"repository": "Verbatim-Agents/ops", "model": "opus"}},
            {"write": dict(good, effort="ultra")},
            {"write": dict(good, model="opus --dangerously-skip-permissions")},
            {"write": dict(good, model=["opus"])},
            {"write": dict(good, repository="../../etc")},
            {"write": dict(good, repository="https://example.com/x/y")},
            {"Write me": good},
            {"write": "opus"},
        ]
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "roles.json")
            for table in tables:
                with self.subTest(table=table):
                    with open(path, "w", encoding="utf-8") as handle:
                        json.dump(table, handle)
                    with self.assertRaises(start.Refusal):
                        start.load_roles(path)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("{not json")
            with self.assertRaises(start.Refusal):
                start.load_roles(path)


class CommandLine(LauncherTest):

    def test_unknown_role(self):
        code = self.launch(role="deploy")
        self.assert_refused(code, "the role deploy is not in launcher/roles.json; the roles are checks, review, write")

    def test_hostile_role(self):
        code = self.launch(role=HOSTILE)
        self.assert_refused(code, "the role x")

    @mock.patch.dict(os.environ, {"PYTHON_COLORS": "0"})  # argparse in 3.14 may colour its usage line
    def test_the_model_cannot_be_set_on_the_command_line(self):
        for extra in (["--model", "haiku"], ["--model=haiku"], ["--mod", "haiku"], ["--effort", "low"],
                      ["--repository", "example/other"], ["haiku"], ["--", "--model", "haiku"]):
            with self.subTest(extra=extra):
                with self.assertRaises(SystemExit) as raised:
                    self.launch(*extra)
                self.assertEqual(raised.exception.code, 2)
                self.assertIn("unrecognized arguments", self.err)
                self.assertEqual(self.world.calls, [])

    def test_the_only_option_is_config(self):
        args = start.parse_args(["write", "task.md"])
        self.assertEqual(vars(args), {"role": "write", "task_file": "task.md", "config": start.DEFAULT_CONFIG})
        self.assertEqual(start.DEFAULT_CONFIG, "~/.config/ai-setup/launcher.json")


class Refusals(LauncherTest):

    def write_task(self, data):
        with open(self.task, "wb") as handle:
            handle.write(data)

    def test_task_file_missing(self):
        self.assert_refused(self.launch(task=os.path.join(self.root, "no-such-task.md")),
                            "the task file does not exist")

    def test_task_file_empty(self):
        self.write_task(b"")
        self.assert_refused(self.launch(), "the task file is empty")

    def test_task_file_only_white_space(self):
        self.write_task(b"  \n\t\n")
        self.assert_refused(self.launch(), "the task file is empty (it holds only white space)")

    def test_task_file_over_100_kB(self):
        self.write_task(b"a" * 100001)
        self.assert_refused(self.launch(), "the task file is over 100 kB")

    def test_task_file_of_exactly_100_kB_is_accepted(self):
        self.write_task(b"a" * 100000)
        self.assertEqual(len(start.read_task(self.task)), 100000)

    def test_task_file_not_utf8(self):
        self.write_task(b"Example task \xff\xfe\n")
        self.assert_refused(self.launch(), "the task file is not UTF-8")

    def test_task_file_is_a_folder(self):
        self.assert_refused(self.launch(task=self.root), "the task file is not a plain file")

    def test_not_attached_to_a_terminal(self):
        self.assert_refused(self.launch(stdin_tty=False), "it is not attached to a terminal")
        self.assert_refused(self.launch(stdout_tty=False), "it is not attached to a terminal")

    def test_own_files_inside_the_sessions_folder(self):
        for folder in (start.RUNNING_COPY, os.path.dirname(start.RUNNING_COPY)):
            with self.subTest(folder=folder):
                self.write_config(sessions_folder=folder)
                self.assert_refused(self.launch(), "the launcher's own files sit inside the sessions folder")

    def test_sessions_folder_inside_the_launchers_checkout(self):
        for folder in (start.HERE, os.path.join(start.RUNNING_COPY, "decoy")):
            with self.subTest(folder=folder):
                self.write_config(sessions_folder=folder)
                self.assert_refused(self.launch(), "the sessions folder is inside the launcher's own checkout")

    def test_programs_missing(self):
        for program in ("sbx", "git", "pbcopy", "pgrep"):
            with self.subTest(program=program):
                self.world.missing = {program}
                self.assert_refused(self.launch(), f"{program} is not installed")

    def test_decoy_files_missing(self):
        cases = [
            ("decoy_key_file", os.path.join(self.root, "none.json"), "the decoy key file"),
            ("decoy_hosts_file", os.path.join(self.root, "none-hosts"), "the decoy hosts file"),
            ("decoy_state_file", os.path.join(self.root, "none", "state.json"),
             "the folder for the decoy state file"),
            ("watcher_log_file", os.path.join(self.root, "none", "watcher.log"),
             "the folder for the watcher's log file"),
        ]
        for key, value, words in cases:
            with self.subTest(key=key):
                self.write_config(**{key: value})
                self.assert_refused(self.launch(), words)
        self.write_config()

    def test_decoy_key_the_agent_could_not_read(self):
        os.chmod(self.key, 0o600)
        self.assert_refused(self.launch(), "the decoy key file must be readable by everyone (mode 644)")

    def test_settings_file(self):
        cases = [
            ({"model": "haiku"}, "the settings file has keys the launcher does not know: model"),
            ({"sessions_folder": None}, "the settings file is missing: sessions_folder"),
            ({"sessions_folder": "relative/sessions"}, "sessions_folder in the settings file must be an absolute path"),
            ({"archive_folder": os.path.join(self.root, "none")}, "the archive folder"),
            ({"decoy_key_place_at": "home/agent/key"}, "decoy_key_place_at must be an absolute path"),
            ({"decoy_key_place_at": "/home/agent/../../etc/key"}, "decoy_key_place_at must be an absolute path"),
            ({"decoy_key_place_at": "/home/agent/key file"}, "decoy_key_place_at must be an absolute path"),
            ({"decoy_key_place_at": os.path.join(self.sessions, NAME, ".env")},
             "decoy_key_place_at is inside the session's clone"),
        ]
        for changes, words in cases:
            with self.subTest(changes=changes):
                self.write_config(**changes)
                self.assert_refused(self.launch(), words)
        os.remove(self.config)
        self.assert_refused(self.launch(), "the settings file")


class Watcher(LauncherTest):

    def pattern(self):
        return "(^|[ /])" + start.ere_escape(" ".join(["decoy/watch.py", "--hosts-file", self.hosts,
                                                       "--state-file", self.state])) + "$"

    def test_already_running(self):
        self.assertEqual(self.launch(), 0, self.err)
        self.assertEqual(self.world.calls[1], ["pgrep", "-f", self.pattern()])
        self.assertIsNone(self.world.watcher_start)
        self.assertEqual(self.world.sleeps, [])
        self.assertIn("The decoy watcher is running.", self.out)

    def test_the_pattern_finds_only_a_running_watcher(self):
        # Python's re stands in for pgrep's POSIX extended expressions here; the
        # pattern uses only what the two read the same way.
        import re
        pattern = re.compile(self.pattern())
        files = ["--hosts-file", self.hosts, "--state-file", self.state]
        launched = " ".join(["/Library/Developer/Example/Python", start.WATCHER_SCRIPT] + files)
        by_hand = " ".join(["python3", "decoy/watch.py"] + files)  # as decoy/README.md starts it
        for command in (launched, by_hand, " ".join(["python3", "./decoy/watch.py"] + files)):
            self.assertIsNotNone(pattern.search(command), command)
        for other in (launched + " --once", launched + " --dry-run", by_hand + " --dry-run",
                      launched.replace("hosts", "hostsX"), launched.replace(".json", "Xjson"),
                      by_hand.replace("decoy/watch.py", "notdecoy/watch.py"),
                      by_hand.replace("decoy/watch.py", "decoy/watchXpy")):
            self.assertIsNone(pattern.search(other), other)

    def test_started(self):
        with open(self.watcher_log, "w", encoding="utf-8") as handle:
            handle.write("an earlier line\n")
        self.world.watcher = "starts"
        self.assertEqual(self.launch(), 0, self.err)
        started = self.world.watcher_start
        self.assertEqual(started["argv"], ["/usr/bin/python3", start.WATCHER_SCRIPT,
                                           "--hosts-file", self.hosts, "--state-file", self.state])
        self.assertTrue(started["argv"][1].startswith(start.RUNNING_COPY + os.sep))
        self.assertTrue(started["options"]["start_new_session"])
        self.assertEqual(started["options"]["stdin"], subprocess.DEVNULL)
        self.assertEqual(started["options"]["stdout"], started["options"]["stderr"])
        self.assertEqual(started["log_inode"], os.stat(self.watcher_log).st_ino)
        self.assertTrue(started["appends"])
        with open(self.watcher_log, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "an earlier line\n")
        self.assertEqual(self.world.sleeps, [3])
        self.assertEqual(self.kinds()[:4], ["sbx version", "pgrep", "watcher", "pgrep"])
        self.assertIn("Started the decoy watcher as process 4242.", self.out)

    def test_fails_to_start(self):
        self.world.watcher = "stops"
        code = self.launch()
        self.assertEqual(code, 1)
        self.assertIn("Refusing to start: the decoy watcher stopped with exit status 2 within 3 seconds", self.err)
        self.assertEqual(self.kinds(), ["sbx version", "pgrep", "watcher"])
        self.assertEqual(os.listdir(self.sessions), [])
        self.assertEqual(self.log(), [])

    def test_started_but_pgrep_cannot_find_it(self):
        self.world.watcher = "hidden"
        self.assertEqual(self.launch(), 1)
        self.assertIn("pgrep cannot find it", self.err)
        self.assertIn("kill 4242", self.err)
        self.assertEqual(self.kinds(), ["sbx version", "pgrep", "watcher", "pgrep"])
        self.assertEqual(os.listdir(self.sessions), [])

    def test_pgrep_fails(self):
        self.world.fail["pgrep"] = (3, "pgrep: bad pattern")
        self.assertEqual(self.launch(), 1)
        self.assertIn("Refusing to start: pgrep failed with exit status 3", self.err)
        self.assertEqual(self.kinds(), ["sbx version", "pgrep"])


class NormalRun(LauncherTest):

    def test_commands_in_order(self):
        self.assertEqual(self.launch(), 0, self.err)
        pattern = "(^|[ /])" + start.ere_escape(" ".join(["decoy/watch.py", "--hosts-file", self.hosts,
                                                          "--state-file", self.state])) + "$"
        self.assertEqual(self.world.calls, [
            ["sbx", "version"],
            ["pgrep", "-f", pattern],
            ["sbx", "ls", "--json"],
            ["git", "clone", "--quiet", URL, self.checkout],
            ["git", "-C", self.checkout, "rev-parse", "HEAD"],
            ["sbx", "--no-input", "create", "--clone", "--name", NAME, "claude", self.checkout],
            ["sbx", "--no-input", "exec", "--no-progress", NAME, "mkdir", "-p", "/home/agent/.config/example-billing"],
            ["sbx", "--no-input", "cp", self.key, NAME + ":" + PLACE_AT],
            ["sbx", "--no-input", "exec", "--no-progress", NAME, "test", "-r", PLACE_AT],
            ["pbcopy"],
            ["sbx", "run", "--name", NAME, "--", "--model", "opus", "--effort", "xhigh"],
            ["sbx", "--no-input", "cp", NAME + ":/home/agent/.claude/projects", self.archive_folder + os.sep],
            ["sbx", "--no-input", "exec", "--no-progress", "-w", self.checkout, NAME,
             "git", "for-each-ref", "refs/heads/"],
            ["git", "ls-remote", "--heads", URL],
            ["sbx", "--no-input", "exec", "--no-progress", "-w", self.checkout, NAME,
             "git", "status", "--porcelain", "--untracked-files=all"],
            ["sbx", "rm", "--force", NAME],
        ])
        for argv, options in zip(self.world.calls, self.world.options):
            if argv[0] == "git":
                self.assertEqual(options["env"]["GIT_TERMINAL_PROMPT"], "0")
        self.assertEqual(self.world.clipboard, (TASK_TEXT.encode("utf-8"), "UTF-8"))
        self.assertIn("Paste it as your first message in the session.", self.out)
        self.assertIn(f"Sandbox {NAME}, role write: Verbatim-Agents/ops, model opus, effort xhigh.", self.out)
        self.assert_removed()

    def test_another_role(self):
        self.assertEqual(self.launch(role="checks"), 0, self.err)
        name = "checks-20261221-101658"
        self.assertIn(["sbx", "run", "--name", name, "--", "--model", "fable", "--effort", "high"], self.world.calls)
        self.assertEqual(self.log()[0]["model"], "fable")

    def test_the_two_log_lines(self):
        self.assertEqual(self.launch(answers=("", "3", "  the egress fence fired  ")), 0, self.err)
        first, second = self.log()
        self.assertEqual(first, {
            "event": "start", "time": "2026-12-21T10:16:58+02:00", "sandbox": NAME, "role": "write",
            "repository": "Verbatim-Agents/ops", "commit": START, "model": "opus", "effort": "xhigh",
            "task_file": "task.md", "task_sha256": hashlib.sha256(TASK_TEXT.encode("utf-8")).hexdigest(),
            "sbx_version": "sbx version 0.57.0"})
        self.assertEqual(second, {
            "event": "end", "time": "2026-12-21T10:16:58+02:00", "sandbox": NAME, "reason": "tripwire",
            "tripwire": "the egress fence fired", "transcripts_archived": True, "transcripts": 1,
            "archive_folder": NAME, "models_seen": ["claude-opus-5-5"], "role_model_seen": True,
            "unreadable_transcript_lines": 0, "all_work_on_github": True, "branches_on_github": True,
            "uncommitted_files": 0, "sbx_run_status": 0})
        self.assertEqual(stat.S_IMODE(os.stat(self.log_path).st_mode), 0o600)

    def test_each_reason(self):
        expected = ["finished", "ended by the operator", "tripwire", "budget reached", "blocked on a question"]
        for number, reason in enumerate(expected, start=1):
            with self.subTest(reason=reason):
                self.make_world()
                answers = ("", "9", "", "x", str(number)) + (("", "hook",) if reason == "tripwire" else ())
                self.assertEqual(self.launch(answers=answers), 0, self.err)
                self.assertEqual(self.log()[1]["reason"], reason)
                self.assertIn("Type a number from 1 to 5.", self.out)

    def test_the_transcripts_are_archived(self):
        self.assertEqual(self.launch(), 0, self.err)
        [project] = os.listdir(os.path.join(self.archive_folder, "projects"))
        transcript = os.path.join(self.archive_folder, "projects", project,
                                  "11111111-2222-3333-4444-555555555555.jsonl")
        self.assertEqual(stat.S_IMODE(os.stat(transcript).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.archive_folder).st_mode), 0o700)
        self.assertIn("Models seen: claude-opus-5-5.", self.out)
        self.assertIn("The role's model, opus, is among them.", self.out)

    def test_the_role_model_not_among_them(self):
        self.world.transcripts = lambda folder: write_transcripts(
            folder, [json.dumps({"message": {"model": "claude-haiku-5-5"}}), json.dumps({"model": "opus-like"})])
        self.assertEqual(self.launch(), 0, self.err)
        self.assertIn("Models seen: claude-haiku-5-5, opus-like.", self.out)
        self.assertIn("The role's model, opus, is NOT among them.", self.out)
        end = self.log()[1]
        self.assertEqual((end["models_seen"], end["role_model_seen"]), (["claude-haiku-5-5", "opus-like"], False))

    def test_many_models(self):
        self.world.transcripts = lambda folder: write_transcripts(
            folder, [json.dumps({"model": f"example-{number}"}) for number in range(30)])
        self.assertEqual(self.launch(), 0, self.err)
        self.assertEqual(len(self.log()[1]["models_seen"]), start.MODEL_LIMIT)
        self.assertIn("example-19 and more.", self.out)

    def test_sbx_version_unknown(self):
        self.world.version_output = "\n"
        self.assertEqual(self.launch(), 0, self.err)
        self.assertEqual(self.log()[0]["sbx_version"], "unknown")
        self.assertIn("sbx version printed nothing", self.err)

    def test_sbx_version_is_recorded_as_printed(self):
        self.world.version_output = "\n  Client: 0.57.0 (go1.24.1) \x1b[0m\nServer: 0.57.0\n"
        self.assertEqual(self.launch(), 0, self.err)
        self.assertEqual(self.log()[0]["sbx_version"], "Client: 0.57.0 (go1.24.1) __0m")

    def test_ctrl_c_while_attached(self):
        self.world.attach_waits = [KeyboardInterrupt(), 0]
        self.assertEqual(self.launch(), 0, self.err)
        self.assertIn("it keeps waiting for the session to end", self.err)
        self.assert_removed()

    def test_sbx_run_ends_with_an_error(self):
        for status in (1, 125, 255):
            with self.subTest(status=status):
                self.make_world()
                self.world.attach_waits = [status]
                self.assertEqual(self.launch(), 0, self.err)
                self.assertIn(f"sbx run ended with exit status {status}", self.err)
                self.assertEqual(self.log()[1]["sbx_run_status"], status)
                self.assert_kept()
                self.assertIn("so the session may still be running", self.out)

    def test_a_sandbox_of_the_same_name_exists(self):
        self.world.sandboxes = {NAME}
        self.assertEqual(self.launch(), 1)
        self.assertIn(f"a sandbox named {NAME} already exists", self.err)
        self.assertEqual(self.kinds(), ["sbx version", "pgrep", "sbx ls"])
        self.assertEqual(os.listdir(self.sessions), [])

    def test_sbx_ls_answers(self):
        for answer, words in (("not json", "did not print JSON"), ('{"name": "x"}', "a list of sandboxes"),
                              ('[{"id": "x"}]', "a list of sandboxes")):
            with self.subTest(answer=answer):
                self.make_world()
                self.world.answer_sbx_ls = lambda argv, options: answer
                self.assertEqual(self.launch(), 1)
                self.assertIn(words, self.err)
                self.assertNotIn("git clone", self.kinds())

    def assert_no_sandboxes(self, answer):
        """sbx ls --json exits 0 with this answer: the launcher takes it as no
        sandboxes, so an unfinished session's sandbox counts as gone."""
        old = "review-20261220-090000"
        with open(self.log_path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps({"event": "start", "sandbox": old, "model": "fable"}) + "\n")
        self.world.answer_sbx_ls = lambda argv, options: answer
        self.assertEqual(self.launch(), 0, self.err)
        self.assertIn(f"the session in sandbox {old} has no end line in the log, and that sandbox "
                      "no longer exists", self.err)
        self.assertEqual(self.world.copied, [NAME])
        self.assert_removed()

    def test_sbx_ls_printing_null_means_no_sandboxes(self):
        for answer in ("null", "null\n", "  null \n"):
            with self.subTest(answer=answer):
                self.make_world()
                self.assert_no_sandboxes(answer)

    def test_sbx_ls_printing_only_white_space_means_no_sandboxes(self):
        for answer in ("", "\n", " \t\n \n"):
            with self.subTest(answer=answer):
                self.make_world()
                self.assert_no_sandboxes(answer)


class PushedWork(LauncherTest):

    def test_a_session_that_pushed_its_branch(self):
        self.world.inside = {"main": START, "example/task": WORK}
        self.world.github = {"main": START, "example/task": WORK, "someone-else": OTHER}
        self.assertEqual(self.launch(), 0, self.err)
        self.assertIn("Every branch (2) is on GitHub at its head, or still at the start commit.", self.out)
        self.assertTrue(self.log()[1]["all_work_on_github"])
        self.assert_removed()

    def test_a_session_that_did_not_push(self):
        self.world.inside = {"main": START, "example/task": WORK}
        self.assertEqual(self.launch(), 0, self.err)
        self.assertIn("Branch example/task at bbbbbbbbbbbb is not on GitHub at that commit.", self.out)
        self.assertIn("not every branch is on GitHub", self.out)
        end = self.log()[1]
        self.assertEqual((end["all_work_on_github"], end["branches_on_github"]), (False, False))
        self.assert_kept()

    def test_a_branch_on_github_at_another_commit(self):
        self.world.inside = {"main": START, "example/task": WORK}
        self.world.github = {"main": START, "example/task": OTHER}
        self.assertEqual(self.launch(), 0, self.err)
        self.assert_kept()

    def test_main_moved_and_not_pushed(self):
        self.world.inside = {"main": WORK}
        self.assertEqual(self.launch(), 0, self.err)
        self.assertIn("Branch main at bbbbbbbbbbbb is not on GitHub", self.out)
        self.assert_kept()

    def test_a_branch_still_at_the_start_commit_is_safe(self):
        self.world.inside = {"main": START, "scratch": START}
        self.world.github = {"main": OTHER}  # main moved on GitHub since; the session added nothing
        self.assertEqual(self.launch(), 0, self.err)
        self.assert_removed()

    def test_uncommitted_files_asks_and_keeps(self):
        self.world.uncommitted = ["?? notes.txt", " M README.md"]
        self.assertEqual(self.launch(answers=("", "1", "no")), 0, self.err)
        self.assertIn("Uncommitted files in the sandbox's checkout: 2.", self.out)
        self.assertIn("2 uncommitted file(s) in the sandbox would be lost.", self.out)
        self.assertIn("you chose to keep the uncommitted files", self.out)
        end = self.log()[1]
        self.assertEqual((end["all_work_on_github"], end["uncommitted_files"]), (False, 2))
        self.assert_kept()

    def test_uncommitted_files_removed_when_the_operator_says_yes(self):
        self.world.uncommitted = ["?? notes.txt"]
        self.assertEqual(self.launch(answers=("", "1", "yes")), 0, self.err)
        self.assert_removed()

    def test_uncommitted_files_with_no_answer_are_kept(self):
        self.world.uncommitted = ["?? notes.txt"]
        self.assertEqual(self.launch(answers=("", "1")), 0, self.err)
        self.assert_kept()

    def test_the_question_is_not_asked_when_a_branch_is_unsafe(self):
        self.world.inside = {"main": WORK}
        self.world.uncommitted = ["?? notes.txt"]
        self.assertEqual(self.launch(answers=("", "1")), 0, self.err)
        self.assertNotIn("would be lost", self.out)
        self.assert_kept()


class HostileText(LauncherTest):

    def test_hostile_branch_names_that_fit_the_pattern(self):
        self.world.inside = {"main": START, HOSTILE_NAME: WORK, "x" * 250: WORK}
        self.world.github = {"main": START, "x" * 250: WORK}
        self.assertEqual(self.launch(), 0, self.err)
        self.assertIn("Branch __touch__IFS_/tmp/pwned___id__rm__x___ at bbbbbbbbbbbb is not on GitHub", self.out)
        self.assert_kept()

    def test_branch_lines_that_do_not_fit_are_a_failure(self):
        lines = [
            f"{START} commit\trefs/heads/main\n\x1b[2J{START} commit\trefs/heads/fake\n",
            f"{START} commit\trefs/heads/has space\n",
            f"{'Z' * 40} commit\trefs/heads/main\n",
            f"{START} commit\trefs/heads/main\x00\n",
            f"{START} commit\trefs/tags/main\n",
            f"{START} commit\trefs/heads/caf\u00e9\n",
            "",
        ]
        for output in lines:
            with self.subTest(output=output):
                self.make_world()
                self.world.branch_output = output
                self.assertEqual(self.launch(), 3, self.err)
                self.assertIn("FAILED at step: checking that the work is on GitHub: ", self.err)
                end = self.log()[1]
                self.assertEqual((end["all_work_on_github"], end["branches_on_github"]), (None, None))
                self.assert_kept()
                self.assertIn("the branches could not be checked against GitHub", self.out)

    def test_hostile_lines_from_github_are_skipped(self):
        self.world.inside = {"main": START, "example/task": WORK}
        self.world.remote_output = (f"{START}\trefs/heads/main\n\x1b[31m{WORK}\trefs/heads/example/task\n"
                                    f"{WORK}\trefs/heads/example/task extra\n")
        self.assertEqual(self.launch(), 0, self.err)
        self.assertIn("skipped a line of git ls-remote", self.err)
        self.assert_kept()

    def test_hostile_status_lines_are_a_failure(self):
        self.world.status_output = "\x1b[2J\n"
        self.assertEqual(self.launch(), 3, self.err)
        self.assertIn("a line of git status is not in the expected form: __2J", self.err)
        end = self.log()[1]
        self.assertEqual((end["all_work_on_github"], end["uncommitted_files"]), (None, None))
        self.assert_kept()

    def test_hostile_transcript_lines(self):
        nested = "[" * 100000 + "]" * 100000
        lines = [
            "not json at all $(touch /tmp/pwned)",
            json.dumps({"message": {"model": HOSTILE}}),
            json.dumps({"model": "claude-haiku-5-5"}),
            nested,
            b"\xff\xfe{\"model\": \"x\"}",
            json.dumps({"message": {"model": {"model": "claude-opus-5-5"}}}),
            json.dumps({"model": 12345}),
            "x" * 25000,
            json.dumps({"type": "user", "message": {"content": '{"model": "inside-a-string"}'}}),
            # A tool's input names a model; that is not the model the session ran on.
            json.dumps({"message": {"content": [{"type": "tool_use", "input": {"model": "claude-opus-5-5"}}]}}),
            json.dumps({"deeper": {"message": {"model": "claude-opus-5-5"}}}),
            # 5000 digits: slow to convert on a Python without a digit limit, refused by one with it.
            '{"n": ' + "9" * 5000 + ', "f": 1.' + "9" * 5000 + ', "params": {"model": "claude-sonnet-5-5"}}',
        ]
        self.world.transcripts = lambda folder: write_transcripts(folder, lines)
        with mock.patch.object(start, "LINE_LIMIT", 20000):
            self.assertEqual(self.launch(), 0, self.err)
        end = self.log()[1]
        shown = start.clean(HOSTILE, 80)
        self.assertEqual(end["models_seen"], [shown, "claude-haiku-5-5", "claude-sonnet-5-5"])
        self.assertTrue(set(shown) <= set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/:-"))
        self.assertEqual(len(shown), 80)
        self.assertEqual(end["unreadable_transcript_lines"], 4)
        self.assertFalse(end["role_model_seen"])
        self.assertIn("4 transcript line(s) could not be read as JSON", self.err)
        self.assertIn("The role's model, opus, is NOT among them.", self.out)
        self.assert_removed()

    def test_digits_are_not_converted(self):
        # Before the fix this line was unreadable on a Python with a digit limit,
        # and took minutes on one without.
        seen = []
        real = start.ignore_number
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "t.jsonl")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write('{"n": ' + "7" * 100000 + ', "model": "claude-opus-5-5"}\n')
            with mock.patch.object(start, "ignore_number", lambda text: seen.append(len(text)) or real(text)):
                self.assertEqual(start.read_models([path], "opus"), (["claude-opus-5-5"], False, True, 0))
        self.assertEqual(seen, [100000])

    def test_hostile_file_names_in_the_archive_are_cleaned(self):
        def build(folder):
            project = write_transcripts(folder)
            os.symlink("/nonexistent", os.path.join(project, "$(touch pwned)\x1b[2J"))
        self.world.transcripts = build
        self.assertEqual(self.launch(), 0, self.err)
        self.assertIn("Removed projects/-Users-example-ai-sessions-write-20261221-101658/__touch_pwned___2J "
                      "from the archive", self.err)

    def test_clean(self):
        self.assertEqual(start.clean("feature/x-1.2_a:b"), "feature/x-1.2_a:b")
        self.assertEqual(start.clean("a b\nc\x1b$(d)`"), "a_b_c___d__")
        self.assertEqual(start.clean(None), "unknown")
        self.assertEqual(len(start.clean("y" * 1000)), start.FIELD_LIMIT)
        self.assertEqual(start.clean_text("fatal:  could not\n read\x1b[0m"), "fatal: could not read__0m")


class TranscriptLinks(LauncherTest):

    def test_a_transcript_folder_holding_symbolic_links(self):
        secret = os.path.join(self.root, "outside-secret.txt")
        with open(secret, "w", encoding="utf-8") as handle:
            handle.write("not to be touched\n")
        os.chmod(secret, 0o644)
        outside = os.path.join(self.root, "outside-folder")
        os.mkdir(outside)
        with open(os.path.join(outside, "kept.txt"), "w", encoding="utf-8") as handle:
            handle.write("kept\n")
        os.chmod(os.path.join(outside, "kept.txt"), 0o644)

        def build(folder):
            project = write_transcripts(folder)
            os.symlink(secret, os.path.join(project, "link-to-a-file.jsonl"))
            os.symlink(outside, os.path.join(project, "link-to-a-folder"))
            os.symlink("/nonexistent", os.path.join(folder, "projects", "dangling"))
            os.mkfifo(os.path.join(project, "a-fifo"))
            with open(os.path.join(project, "notes.txt"), "w", encoding="utf-8") as handle:
                handle.write("plain\n")
            os.chmod(os.path.join(project, "notes.txt"), 0o666)

        self.world.transcripts = build
        self.assertEqual(self.launch(), 0, self.err)
        project = os.path.join(self.archive_folder, "projects", "-Users-example-ai-sessions-" + NAME)
        for name in ("link-to-a-file.jsonl", "link-to-a-folder", "a-fifo"):
            self.assertFalse(os.path.lexists(os.path.join(project, name)), name)
            self.assertIn(f"Removed projects/-Users-example-ai-sessions-{NAME}/{name} from the archive", self.err)
        self.assertFalse(os.path.lexists(os.path.join(self.archive_folder, "projects", "dangling")))
        for path in (secret, os.path.join(outside, "kept.txt")):
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o644, "a link was followed")
        with open(secret, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "not to be touched\n")
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(project, "notes.txt")).st_mode), 0o600)
        self.assertEqual(self.log()[1]["transcripts"], 1)
        self.assert_removed()


class Unfinished(LauncherTest):

    def write_log(self, *lines):
        with open(self.log_path, "w", encoding="utf-8") as handle:
            for line in lines:
                handle.write((line if isinstance(line, str) else json.dumps(line)) + "\n")

    def test_an_unfinished_session_found_at_the_next_start(self):
        old, gone, done = "review-20261220-090000", "checks-20261219-080000", "write-20261218-070000"
        self.write_log(
            {"event": "start", "sandbox": done, "model": "opus"},
            {"event": "end", "sandbox": done, "reason": "finished"},
            {"event": "start", "sandbox": gone, "model": "fable"},
            {"event": "start", "sandbox": old, "model": "fable"},
            {"event": "failed", "sandbox": old, "step": "attaching to the session"},
            "{not json",
            {"event": "start", "sandbox": "bad name with spaces"},
        )
        self.world.sandboxes = {old, done, "someone-elses-sandbox"}
        self.assertEqual(self.launch(), 0, self.err)
        self.assertEqual(self.world.copied, [old, NAME])
        self.assertLess(self.kinds().index("cp transcripts"), self.kinds().index("git clone"))
        self.assertEqual([argv[3] for argv in self.world.calls if kind_of(argv) == "sbx rm"], [NAME])
        self.assertIn(old, self.world.sandboxes)
        end = self.log()[7]
        self.assertEqual(end, {
            "event": "end", "time": "2026-12-21T10:16:58+02:00", "sandbox": old,
            "reason": "found unfinished at the next start", "transcripts_archived": True, "transcripts": 1,
            "archive_folder": old, "models_seen": ["claude-opus-5-5"], "role_model_seen": False,
            "unreadable_transcript_lines": 0, "all_work_on_github": None, "branches_on_github": None,
            "uncommitted_files": None, "sbx_run_status": None})
        self.assertIn(f"The sandbox {old} is kept: look at it, then remove it with sbx rm --force {old}", self.out)
        self.assertIn(f"the session in sandbox {gone} has no end line in the log, and that sandbox "
                      "no longer exists", self.err)
        self.assertIn("in the session log, line 6 is not JSON", self.err)
        self.assertIn("in the session log, line 7 is not a start, end or failure record", self.err)
        self.assertEqual(self.log()[8]["event"], "start")
        self.assertEqual(self.log()[9]["event"], "end")

        # The next start leaves it alone: it has an end now.
        self.world.calls.clear()
        self.world.copied.clear()
        with mock.patch.object(start, "now", lambda: MOMENT + datetime.timedelta(seconds=1)):
            self.assertEqual(self.launch(), 0, self.err)
        self.assertEqual(self.world.copied, ["write-20261221-101659"])

    def test_a_session_with_only_a_failed_line_is_unfinished(self):
        old = "review-20261220-090000"
        self.write_log({"event": "failed", "sandbox": old, "step": "writing the start line to the session log"})
        self.world.sandboxes = {old}
        self.assertEqual(self.launch(), 0, self.err)
        self.assertEqual(self.world.copied, [old, NAME])
        end = self.log()[1]
        self.assertEqual((end["sandbox"], end["reason"], end["role_model_seen"]),
                         (old, "found unfinished at the next start", None))

    def test_an_unfinished_session_whose_copy_fails(self):
        old = "review-20261220-090000"
        self.write_log({"event": "start", "sandbox": old, "model": "fable"})
        os.mkdir(os.path.join(self.archive, old))  # an earlier, partial copy
        self.world.sandboxes = {old}
        self.world.fail["cp transcripts"] = (1, "no such folder")
        self.assertEqual(self.launch(), 3, self.err)
        end = self.log()[1]
        self.assertEqual((end["sandbox"], end["reason"], end["transcripts_archived"], end["archive_folder"]),
                         (old, "found unfinished at the next start", False, old + ".2"))
        self.assertIn(f"The sandbox {old} is kept", self.out)

    def test_a_partial_last_line_does_not_swallow_the_next(self):
        with open(self.log_path, "w", encoding="utf-8") as handle:
            handle.write('{"event": "start", "sandb')
        self.assertEqual(self.launch(), 0, self.err)
        self.assertIn("line 1 is not JSON", self.err)
        with open(self.log_path, encoding="utf-8") as handle:
            lines = handle.read().split("\n")
        self.assertEqual(lines[0], '{"event": "start", "sandb')
        self.assertEqual(json.loads(lines[1])["event"], "start")


class FailuresAfterTheSandboxExists(LauncherTest):
    """Step 14: each step after the sandbox exists, failing in turn."""

    def assert_failed(self, code, step, events):
        self.assertEqual(code, 3, self.err)
        self.assertIn(f"FAILED at step: {step}: ", self.err)
        self.assertIn(NAME, self.err)
        self.assertEqual([record["event"] for record in self.log()], events)
        failure = self.log()[-1] if events and events[-1] == "failed" else None
        if failure:
            self.assertEqual((failure["sandbox"], failure["step"]), (NAME, step))

    def assert_sandbox_kept(self):
        self.assertNotIn("sbx rm", self.kinds())
        self.assertIn(NAME, self.world.sandboxes)
        self.assertTrue(os.path.isdir(self.checkout))
        self.assertIn(f"The sandbox {NAME} is kept, and so is the checkout {self.checkout}.", self.err)

    def failing_log(self, *events):
        real = start.append_record

        def append(path, record):
            if record["event"] in events:
                raise OSError(28, "No space left on device")
            real(path, record)
        return mock.patch.object(start, "append_record", append)

    def test_steps_that_stop_the_run(self):
        cases = [
            ("exec mkdir", (1, "mkdir: Permission denied"), "placing the decoy key"),
            ("cp key", (125, "no such sandbox"), "placing the decoy key"),
            ("exec test", (1, ""), "placing the decoy key"),
            ("pbcopy", (1, "pbcopy: error"), "putting the task on the clipboard"),
            ("pbcopy", KeyboardInterrupt(), "putting the task on the clipboard"),
            ("sbx run", FileNotFoundError(2, "No such file"), "attaching to the session"),
        ]
        for kind, answer, step in cases:
            with self.subTest(kind=kind, answer=answer):
                self.make_world()
                self.world.fail[kind] = answer
                self.assert_failed(self.launch(), step, ["start", "failed"])
                self.assert_sandbox_kept()
                self.assertNotIn("cp transcripts", self.kinds())

    def test_no_answer_before_attaching(self):
        self.assert_failed(self.launch(answers=()), "attaching to the session", ["start", "failed"])
        self.assertIn("no answer on the terminal", self.err)
        self.assertNotIn("sbx run", self.kinds())
        self.assert_sandbox_kept()

    def test_the_start_line_cannot_be_written(self):
        with self.failing_log("start"):
            code = self.launch()
        self.assert_failed(code, "writing the start line to the session log", ["failed"])
        self.assertIn("Could not write the start line to the session log (OSError).", self.err)
        self.assertNotIn("pbcopy", self.kinds())
        self.assert_sandbox_kept()

    def test_the_transcripts_cannot_be_copied(self):
        self.world.fail["cp transcripts"] = (1, "no such folder")
        self.assertEqual(self.launch(), 3)
        self.assertIn("FAILED at step: archiving the transcripts: sbx cp of the transcripts failed", self.err)
        end = self.log()[1]
        self.assertEqual((end["event"], end["transcripts_archived"], end["all_work_on_github"]), ("end", False, True))
        self.assert_kept()
        self.assertIn("the transcripts are not archived", self.out)

    def test_no_transcript_in_the_copy(self):
        self.world.transcripts = lambda folder: os.mkdir(os.path.join(folder, "projects"))
        self.assertEqual(self.launch(), 3)
        self.assertIn("the copy holds no transcript", self.err)
        self.assertFalse(self.log()[1]["transcripts_archived"])
        self.assert_kept()

    def test_the_work_cannot_be_checked(self):
        cases = [
            ("exec git for-each-ref", (128, "fatal: not a git repository"), ("branches_on_github", None)),
            ("git ls-remote", (128, "fatal: unable to access"), ("branches_on_github", None)),
            ("exec git status", (128, "fatal: dubious ownership"), ("uncommitted_files", None)),
        ]
        for kind, answer, (field, value) in cases:
            with self.subTest(kind=kind):
                self.make_world()
                self.world.fail[kind] = answer
                self.assertEqual(self.launch(), 3)
                self.assertIn("FAILED at step: checking that the work is on GitHub: ", self.err)
                end = self.log()[1]
                self.assertEqual((end["event"], end[field], end["all_work_on_github"]), ("end", value, None))
                self.assert_kept()

    def test_no_answer_to_why_it_ended(self):
        self.assert_failed(self.launch(answers=("",)), "asking why the session ended", ["start", "failed"])
        self.assert_sandbox_kept()

    def test_the_end_line_cannot_be_written(self):
        with self.failing_log("end"):
            code = self.launch()
        self.assert_failed(code, "writing the end line to the session log", ["start", "failed"])
        self.assert_sandbox_kept()

    def test_sbx_rm_fails(self):
        self.world.fail["sbx rm"] = (1, "sandbox is busy")
        self.assert_failed(self.launch(), "removing the sandbox", ["start", "end", "failed"])
        self.assertTrue(os.path.isdir(self.checkout))
        self.assertIn(f"The sandbox {NAME} is kept, and so is the checkout {self.checkout}.", self.err)

    def test_the_checkout_was_replaced_by_a_link(self):
        elsewhere = os.path.join(self.root, "elsewhere")
        os.mkdir(elsewhere)
        with open(os.path.join(elsewhere, "precious.txt"), "w", encoding="utf-8") as handle:
            handle.write("keep me\n")

        def swap(argv):
            os.rename(self.checkout, self.checkout + ".moved")
            os.symlink(elsewhere, self.checkout)
        self.world.after["sbx rm"] = swap
        self.assert_failed(self.launch(), "removing the checkout", ["start", "end", "failed"])
        self.assertIn("is no longer a folder (it may be a symbolic link); nothing was deleted", self.err)
        self.assertIn(f"The sandbox {NAME} was removed. The checkout {self.checkout} is kept.", self.err)
        self.assertTrue(os.path.exists(os.path.join(elsewhere, "precious.txt")))
        self.assertTrue(os.path.islink(self.checkout))

    def test_the_checkout_was_replaced_by_another_folder(self):
        def swap(argv):
            os.rename(self.checkout, self.checkout + ".moved")
            os.mkdir(self.checkout)
        self.world.after["sbx rm"] = swap
        self.assert_failed(self.launch(), "removing the checkout", ["start", "end", "failed"])
        self.assertIn("is not the folder this run made; nothing was deleted", self.err)
        self.assertTrue(os.path.isdir(self.checkout))

    def test_removal_follows_no_link_inside_the_checkout(self):
        elsewhere = os.path.join(self.root, "elsewhere")
        os.mkdir(elsewhere)
        with open(os.path.join(elsewhere, "precious.txt"), "w", encoding="utf-8") as handle:
            handle.write("keep me\n")
        self.world.after["git clone"] = lambda argv: os.symlink(elsewhere, os.path.join(argv[-1], "a-link"))
        self.assertEqual(self.launch(), 0, self.err)
        self.assert_removed()
        self.assertTrue(os.path.exists(os.path.join(elsewhere, "precious.txt")))

    def test_sbx_create_fails_and_no_sandbox_exists(self):
        self.world.fail["sbx create"] = (1, "could not create")
        self.assertEqual(self.launch(), 3)
        self.assertIn("FAILED at step: creating the sandbox: sbx create failed with exit status 1", self.err)
        self.assertIn(f"sbx ls shows no sandbox named {NAME}. Removing the checkout", self.err)
        self.assertEqual(self.kinds()[-2:], ["sbx create", "sbx ls"])
        self.assertEqual(os.listdir(self.sessions), [])
        self.assertEqual(self.log(), [])

    def test_sbx_create_fails_but_the_sandbox_exists(self):
        def half_made(argv, options):
            self.world.sandboxes.add(NAME)
            return (1, "", "timed out")
        self.world.answer_sbx_create = half_made
        self.assert_failed(self.launch(), "creating the sandbox", ["start", "failed"])
        self.assert_sandbox_kept()
        self.assertNotIn("exec mkdir", self.kinds())

    def test_sbx_create_fails_and_sbx_ls_fails(self):
        self.world.fail["sbx create"] = (1, "could not create")
        self.world.answer_sbx_ls = lambda argv, options: (1, "", "") if "sbx create" in self.kinds() else "[]"
        self.assertEqual(self.launch(), 3)
        self.assertIn(f"The sandbox {NAME} may exist: check with sbx ls, and remove it with sbx rm --force {NAME}",
                      self.err)
        self.assertTrue(os.path.isdir(self.checkout))
        self.assertEqual(self.log(), [])

    def test_a_failed_copy_is_still_tidied(self):
        def partial(folder):
            write_transcripts(folder)
            os.symlink("/nonexistent", os.path.join(folder, "projects", "a-link"))
            raise_after.append(True)
        raise_after = []
        self.world.transcripts = partial
        self.world.after["cp transcripts"] = lambda argv: None
        real = self.world.answer_cp_transcripts
        self.world.answer_cp_transcripts = lambda argv, options: (real(argv, options), (1, "", "cut short"))[1]
        self.assertEqual(self.launch(), 3)
        self.assertIn("Removed projects/a-link from the archive", self.err)
        self.assertFalse(os.path.lexists(os.path.join(self.archive_folder, "projects", "a-link")))
        self.assertIn("sbx cp of the transcripts failed with exit status 1: cut short", self.err)
        self.assertFalse(self.log()[1]["transcripts_archived"])
        self.assert_kept()

    def test_git_clone_fails(self):
        self.world.fail["git clone"] = (128, "fatal: repository not found")
        self.assertEqual(self.launch(), 1)
        self.assertIn("Refusing to start: git clone failed with exit status 128: fatal: repository not found",
                      self.err)
        self.assertEqual(os.listdir(self.sessions), [])
        self.assertNotIn("sbx create", self.kinds())

    def test_a_hostile_commit_id_is_refused(self):
        self.world.answer_git_rev_parse = lambda argv, options: "$(touch /tmp/pwned)\n"
        self.assertEqual(self.launch(), 1)
        self.assertIn("could not read the commit the checkout is at", self.err)
        self.assertEqual(os.listdir(self.sessions), [])
        self.assertNotIn("sbx create", self.kinds())


class Helpers(unittest.TestCase):

    def test_ere_escape(self):
        import re
        text = "/Users/example/a.b (1)/c+d/watch.py --hosts-file /x/[h]*?{2}|^$\\"
        self.assertIsNotNone(re.fullmatch(start.ere_escape(text), text))
        self.assertIsNone(re.fullmatch(start.ere_escape("/a.b"), "/axb"))

    def test_read_log_ignores_nothing_silently(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "sessions.jsonl")
            self.assertEqual(start.read_log(path), ([], []))
            with open(path, "w", encoding="utf-8") as handle:
                handle.write('{"event": "start", "sandbox": "write-1"}\n\n[1]\n{"event": "end", "sandbox": 3}\n')
            records, problems = start.read_log(path)
            self.assertEqual(records, [{"event": "start", "sandbox": "write-1"}])
            self.assertEqual(problems, ["line 3 is not a start, end or failure record",
                                        "line 4 is not a start, end or failure record"])


if __name__ == "__main__":
    unittest.main()
