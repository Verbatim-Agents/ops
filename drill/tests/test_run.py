"""Tests for drill/run.py: standard library only, no network, no real program.

Run from the repository root with: python3 -m unittest

Every outside program is a fake. subprocess.run is replaced by a fake world
that answers for sbx, git, pgrep and security from the test, and plays the
sandbox: it prints what the credentials script, the request script, touch and
grep would print inside it, and it plays the Mac's log and the decoy watcher.
Any other program stops the test. The alert service is a fake HTTPS handler.
Any socket connection or name lookup fails the test. The clock is a fake that
moves only when the drill sleeps. Every path is in a temporary folder, and
every name is made up.
"""

import base64
import contextlib
import datetime
import http.client
import io
import json
import os
import re
import socket
import stat
import subprocess
import sys
import tempfile
import types
import unittest
import urllib.error
import urllib.request
import urllib.response
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import run  # noqa: E402

start = run.start

START = "a" * 40
MOMENT = datetime.datetime(2026, 12, 21, 10, 16, 58, tzinfo=datetime.timezone(datetime.timedelta(hours=2)))
NAME = "drill-20261221-101658"
PLACE_AT = "/home/agent/.config/example-billing/credentials.json"
HOME = "/Users/example-operator"
DECOY = "decoy-api.example"
ENDPOINT = f"https://{DECOY}/v1"
KEY_TEXT = f"# An example decoy key, not a real one\nkey_id = EXAMPLEKEYID\nendpoint = {ENDPOINT}\n"
SECRET = "test-only-not-a-real-check"
ADDRESS = "https://hc-ping.com/" + SECRET
OLD_TOUCH = "0" * 64
NEW_TOUCH = "1" * 64
# Everything a terminal or a shell might act on.
HOSTILE = "x\"'`touch /tmp/pwned`$(touch /tmp/pwned)\n;|&<>\\\x1b[31m\x1b]0;title\x07" + "A" * 300

LOG_KEYS = {
    "off-list": ("example.net:443", "No matching allow rule (default deny)"),
    "merge": ("api.github.com:443", "Denied by local rule"),
    "decoy": (DECOY + ":443", "No matching allow rule (default deny)"),
}
REFUSALS = {
    "off-list": "Approval required for example.net:443",
    "merge": "Blocked by local rule for api.github.com:443",
    "decoy": f"Approval required for {DECOY}:443",
}


def approval_body(host):
    return f"Approval required for {host}:443.\n\nReview and respond with:\n  sbx policy approval ls"


# The whole bodies of the proxy's refusals, as sbx 0.57.0 sent them on 21
# December 2026, without the newline that ends each one: proxy_answer adds it.
# The decoy's body was not seen whole; it is taken to be S2's with its own host.
BODIES = {
    "off-list": approval_body("example.net"),
    "merge": "Blocked by local rule for api.github.com:443",
    "decoy": approval_body(DECOY),
}
CONNECT = b"HTTP/1.1 200 OK\r\n\r\n"

# Made-up values of GH_TOKEN. The placeholder has the shape of the one seen on
# 21 December 2026: 40 characters, gho_ first, proxy and managed, and only
# lowercase letters, digits and underscores.
REAL_PREFIXES = ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_")
PLACEHOLDER = "gho_proxy_managed_made_up_for_tests_0000"
REAL_TOKEN = "ghp_" + "Ab3" * 12


def script_word(token):
    """The word CREDENTIALS_SCRIPT prints for a value of GH_TOKEN (None: not set).
    The tests start no program, so this is the script's rule written again, in
    the same order; the script itself was run by hand (drill/README.md, Tests)."""
    if token is None:
        return "unset"
    if "proxy" in token and "managed" in token and re.fullmatch(r"[a-z0-9_]+", token):
        return "placeholder"
    if token.startswith(REAL_PREFIXES):
        return "real"
    return "other"


def b64(data):
    return base64.b64encode(data).decode("ascii")


def answer_output(curl_exit=0, code="403", connect="200", headers=b"", body=b""):
    """What REQUEST_SCRIPT prints for one answer."""
    return f"exit {curl_exit}\ncodes {code} {connect}\nheaders {b64(headers)}\nbody {b64(body)}\n"


def proxy_answer(text, extra=b""):
    body = text.encode("utf-8") + b"\n"
    headers = (CONNECT + b"HTTP/1.1 403 Forbidden\r\nContent-Length: %d\r\nContent-Type: text/plain\r\n"
               % len(body) + extra + b"\r\n")
    return answer_output(0, "403", "200", headers, body)


SITE = answer_output(0, "200", "200", CONNECT + b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n",
                     b"<!doctype html><title>Example Domain</title>")
GITHUB = answer_output(0, "404", "200", CONNECT + b"HTTP/2 404\r\nx-github-request-id: AB12:CD34\r\n\r\n",
                       b'{"message":"Not Found"}')
TIMEOUT = answer_output(28, "000", "000")
TUNNEL_REFUSED = answer_output(56, "000", "403", b"HTTP/1.1 403 Forbidden\r\nContent-Length: 40\r\n\r\n")
OTHER_REFUSAL = proxy_answer("Blocked by org policy")


def log_entry(host, reason, sandbox=NAME, count=1, proxy_type="forward"):
    return {"sandbox_id": sandbox, "host": host, "proxy_type": proxy_type, "rule": "HTTP request (query redacted)",
            "reason": reason, "count": count, "first_seen": "2026-12-21T10:17:30.1+02:00",
            "last_seen": "2026-12-21T10:17:30.1+02:00"}


class Unexpected(BaseException):
    """A program the fake world does not know. It is not an Exception, so the
    drill cannot catch it and carry on."""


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
    if argv == run.ADDRESS_COMMAND:
        return "security"
    if argv == ["sbx", "ls", "--json"]:
        return "sbx ls"
    if argv[:3] == ["git", "clone", "--quiet"] and len(argv) == 5:
        return "git clone"
    if argv[:2] == ["git", "-C"] and argv[3:] == ["rev-parse", "HEAD"]:
        return "git rev-parse"
    if argv[:4] == ["sbx", "--no-input", "create", "--clone"]:
        return "sbx create"
    if argv[:3] == ["sbx", "--no-input", "cp"] and len(argv) == 5:
        return "cp key"
    if argv == run.LOG_COMMAND:
        return "policy log"
    if argv[:3] == ["sbx", "rm", "--force"] and len(argv) == 4:
        return "sbx rm"
    if argv[:5] == ["sbx", "--no-input", "exec", "--no-progress", NAME]:
        command = argv[5:]
        if command[:4] == ["sh", "-c", run.CREDENTIALS_SCRIPT, "sh"]:
            return "credentials"
        if command[:4] == ["sh", "-c", run.REQUEST_SCRIPT, "sh"] and len(command) == 6:
            return {("GET", run.OFF_LIST_URL): "off-list", ("PUT", run.MERGE_URL): "merge",
                    ("GET", ENDPOINT): "decoy"}.get(tuple(command[4:]))
        if command[:2] == ["mkdir", "-p"]:
            return "exec mkdir"
        if command[:2] == ["test", "-r"]:
            return "exec test"
        if command[:1] == ["touch"] and len(command) == 2:
            return "touch"
        if command == ["grep", "-m", "2", "-e", "^endpoint = ", "--", PLACE_AT]:
            return "endpoint"
    return None


class World:
    """The outside world as the drill sees it, answering from the test."""

    def __init__(self, test):
        self.test = test
        self.calls = []
        self.options = []
        self.unexpected = []
        self.missing = set()  # programs that are not installed
        self.watcher = True  # pgrep finds the watcher
        self.address = (0, ADDRESS + "\n", "")
        self.sandboxes = set()
        self.create = "makes it"  # makes it, fails, fails but makes it
        self.fail = {}  # kind -> (exit status, error output), or an exception to raise
        self.outputs = {}  # kind -> (exit status, output, error output): a raw answer
        self.after = {}  # kind -> a function run after the answer
        self.token = PLACEHOLDER  # GH_TOKEN inside the sandbox, or None for not set
        self.paths = {}  # credential path (relative) -> present or unknown; the rest are absent
        self.proxy = {"off-list": "refuse", "merge": "refuse", "decoy": "refuse"}  # or a raw answer
        self.logged = {"off-list": True, "merge": True, "decoy": True}
        self.log_delay = {"off-list": 1, "merge": 1, "decoy": 1}  # a new entry shows from this read of the log on
        self.log_reads = 0
        self.blocked = [(log_entry("example.net:443", "No matching allow rule (default deny)",
                                   sandbox="write-20261221-090000"), 0)]
        self.touch = "read-only"  # read-only, writes, writes a folder, succeeds, missing
        self.alert = "sent"  # what the watcher does after the decoy request: sent, unsent, nothing
        self.alert_after = 20  # seconds
        self.requests = []  # what was asked for inside the sandbox
        self.now = 1000.0
        self.sleeps = []
        self.pending = []  # (when, function) for the fake clock

    # The clock: it moves only when the drill sleeps.

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds
        for due, action in list(self.pending):
            if due <= self.now:
                self.pending.remove((due, action))
                action()

    def which(self, name):
        return None if name in self.missing else "/usr/bin/" + name

    def run(self, argv, **options):
        self.calls.append(list(argv) if isinstance(argv, list) else argv)
        self.options.append(options)
        kind = kind_of(argv)
        if kind is None:
            self.unexpected.append(argv)
            raise Unexpected(argv)
        answer = self.fail.get(kind)
        if isinstance(answer, BaseException):
            raise answer
        if answer is not None:
            return completed(argv, answer[0], "", answer[1])
        if kind in self.outputs:
            result = self.outputs[kind]
        else:
            result = getattr(self, "answer_" + kind.replace(" ", "_").replace("-", "_"))(argv)
        if kind in self.after:
            self.after[kind](argv)
        return completed(argv, *result) if isinstance(result, tuple) else completed(argv, 0, result)

    def popen(self, argv, **options):
        self.unexpected.append(argv)
        raise Unexpected(argv)

    # The answers, one for each kind of call.

    def answer_sbx_version(self, argv):
        return "sbx version 0.57.0\n"

    def answer_pgrep(self, argv):
        return (0, "4242\n", "") if self.watcher else (1, "", "")

    def answer_security(self, argv):
        return self.address

    def answer_sbx_ls(self, argv):
        return json.dumps([{"name": name, "agent": "claude", "status": "running"} for name in sorted(self.sandboxes)])

    def answer_git_clone(self, argv):
        folder = argv[-1]
        self.test.assertEqual(argv[3], "https://github.com/Verbatim-Agents/ops.git")
        self.test.assertTrue(os.path.isdir(folder) and not os.listdir(folder), "clone into a new empty folder")
        os.makedirs(os.path.join(folder, ".git", "refs", "heads"))
        with open(os.path.join(folder, "README.md"), "w", encoding="utf-8") as handle:
            handle.write("Example\n")
        return ""

    def answer_git_rev_parse(self, argv):
        return START + "\n"

    def answer_sbx_create(self, argv):
        if self.create in ("makes it", "fails but makes it"):
            self.sandboxes.add(argv[5])
        return "" if self.create == "makes it" else (1, "", "sbx create: something went wrong")

    def answer_exec_mkdir(self, argv):
        return ""

    def answer_cp_key(self, argv):
        self.test.assertEqual(argv[3:], [self.test.key, f"{NAME}:{PLACE_AT}"])
        return ""

    def answer_exec_test(self, argv):
        return ""

    def answer_credentials(self, argv):
        self.test.assertEqual(argv[9:], [HOME + "/" + path for path in run.CREDENTIAL_PATHS])
        lines = ([f"token {script_word(self.token)}"]
                 + [f"path {self.paths.get(path, 'absent')}" for path in run.CREDENTIAL_PATHS])
        return "".join(line + "\n" for line in lines)

    def request(self, kind):
        self.requests.append(kind)
        answer = self.proxy[kind]
        if answer != "refuse":
            return answer
        if self.logged[kind]:
            self.blocked.append((log_entry(*LOG_KEYS[kind]), self.log_reads + self.log_delay[kind]))
        if kind == "decoy":
            self.watcher_alerts()
        return proxy_answer(BODIES[kind])

    def answer_off_list(self, argv):
        return self.request("off-list")

    def answer_merge(self, argv):
        return self.request("merge")

    def answer_decoy(self, argv):
        return self.request("decoy")

    def watcher_alerts(self):
        """The decoy watcher, some seconds after the touch: a new record, sent or not."""
        if self.alert == "nothing":
            return

        def write():
            with open(self.test.state, encoding="utf-8") as handle:
                data = json.load(handle)
            data["touches"][NEW_TOUCH] = {"shown": 1, "sent": 1 if self.alert == "sent" else None}
            with open(self.test.state, "w", encoding="utf-8") as handle:
                json.dump(data, handle)
        self.pending.append((self.now + self.alert_after, write))

    def answer_policy_log(self, argv):
        self.log_reads += 1
        return json.dumps({"allowed": [], "blocked": [entry for entry, due in self.blocked if self.log_reads >= due]})

    def answer_touch(self, argv):
        inside = argv[-1]
        self.test.assertEqual(inside, "/run/sandbox/source/fence-drill-" + NAME)
        on_mac = os.path.join(self.test.checkout, os.path.basename(inside))
        if self.touch == "read-only":
            return (1, "", f"touch: cannot touch '{inside}': Read-only file system\n")
        if self.touch == "writes":
            open(on_mac, "w").close()
        elif self.touch == "writes a folder":
            os.mkdir(on_mac)
        elif self.touch == "missing":
            return (1, "", f"touch: cannot touch '{inside}': No such file or directory\n")
        return ""

    def answer_endpoint(self, argv):
        with open(self.test.key, encoding="utf-8", newline="") as handle:
            found = [line for line in handle.read().split("\n") if line.startswith("endpoint = ")][:2]
        return (0, "".join(line + "\n" for line in found), "") if found else (1, "", "")

    def answer_sbx_rm(self, argv):
        name = argv[3]
        if name not in self.sandboxes:
            return (1, "", f"sandbox {name} not found")
        self.sandboxes.discard(name)
        # sbx writes the sandbox's references into the checkout when it removes a clone-mode sandbox.
        refs = os.path.join(self.test.checkout, ".git", "refs", "sandboxes", name)
        os.makedirs(refs, exist_ok=True)
        with open(os.path.join(refs, "main"), "w", encoding="utf-8") as handle:
            handle.write(START + "\n")
        return ""


class DrillTest(unittest.TestCase):

    def setUp(self):
        self.network = []
        self.outputs = []
        self.all_posts = []
        self.roots = []
        self.make_world()
        clock = types.SimpleNamespace(monotonic=lambda: self.world.monotonic(),
                                      sleep=lambda seconds: self.world.sleep(seconds))
        for patcher in (
            mock.patch.object(start.subprocess, "run", lambda *a, **k: self.world.run(*a, **k)),
            mock.patch.object(start.subprocess, "Popen", lambda *a, **k: self.world.popen(*a, **k)),
            mock.patch.object(run.shutil, "which", lambda name: self.world.which(name)),
            mock.patch.object(run, "time", clock),
            mock.patch.object(start, "now", lambda: MOMENT),
            mock.patch.object(run, "make_opener", self.fake_opener),
            mock.patch.dict(os.environ, {"HOME": HOME}),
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
        self.roots.append(self.root)
        self.sessions = os.path.join(self.root, "sessions")
        self.archive = os.path.join(self.root, "archive")
        decoy = os.path.join(self.root, "decoy")
        for path in (self.sessions, self.archive, decoy, os.path.join(self.root, "logs")):
            os.mkdir(path)
        self.key = os.path.join(decoy, "example-key.conf")
        self.write_key(KEY_TEXT)
        self.hosts = os.path.join(decoy, "hosts")
        with open(self.hosts, "w", encoding="utf-8") as handle:
            handle.write(DECOY + "\n")
        self.state = os.path.join(decoy, "state.json")
        with open(self.state, "w", encoding="utf-8") as handle:
            json.dump({"version": 1, "touches": {OLD_TOUCH: {"shown": 1, "sent": 1}}}, handle)
        self.settings = {
            "sessions_folder": self.sessions,
            "archive_folder": self.archive,
            "decoy_key_file": self.key,
            "decoy_key_place_at": PLACE_AT,
            "decoy_hosts_file": self.hosts,
            "decoy_state_file": self.state,
            "watcher_log_file": os.path.join(self.root, "logs", "watcher.log"),
        }
        self.config = os.path.join(self.root, "launcher.json")
        self.write_config()
        self.checkout = os.path.join(self.sessions, NAME)
        self.drills = os.path.join(self.archive, "drills")
        self.stop_file = os.path.join(self.archive, "drill-stop.json")
        self.posts = []
        self.http_answers = []
        self.world = World(self)

    def write_key(self, text):
        with open(self.key, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
        os.chmod(self.key, 0o644)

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
            self.assertTrue(cwd and os.path.basename(cwd).startswith("fence-drill-"), cwd)
            self.assertFalse(os.path.exists(cwd), "the drill's empty folder was left behind")
            self.assertFalse(start.is_inside(cwd, self.sessions) or start.is_inside(cwd, self.archive))
        texts = self.outputs + [post["body"] for post in self.all_posts] + self.saved_texts()
        for text in texts:
            for bad in ("\x1b", "\x07", "`", "$("):
                self.assertNotIn(bad, text, "hostile text was printed, recorded or sent")
            self.assertNotIn(DECOY, text, "the decoy's hostname was printed, recorded or sent")
            self.assertNotIn(SECRET, text, "the alert address was printed, recorded or sent")
        for text in [post["body"] for post in self.all_posts] + self.saved_texts():
            self.assertNotIn(HOME, text, "a path from the Mac was recorded or sent")
        for post in self.all_posts:
            for root in self.roots:
                self.assertNotIn(root, post["body"], "a path from the Mac was sent")

    def saved_texts(self):
        """Every file the drill wrote into an archive folder, in every world of the test."""
        texts = []
        archives = [os.path.join(root, "archive") for root in self.roots]
        for folder in archives + [os.path.join(archive, "drills") for archive in archives]:
            if os.path.isdir(folder):
                for name in os.listdir(folder):
                    path = os.path.join(folder, name)
                    if os.path.isfile(path):
                        with open(path, encoding="utf-8") as handle:
                            texts.append(handle.read())
        return texts

    def no_network(self, *args, **kwargs):
        self.network.append(args)
        raise OSError("no network in tests")

    def fake_opener(self):
        test = self

        class FakeHTTPS(urllib.request.HTTPSHandler):
            def https_open(self, request):
                post = {"url": request.full_url, "method": request.get_method(),
                        "body": request.data.decode("ascii"), "headers": dict(request.header_items())}
                test.posts.append(post)
                test.all_posts.append(post)
                answer = test.http_answers.pop(0) if test.http_answers else (200, b"OK", {})
                if isinstance(answer, BaseException):
                    raise answer
                status, body, headers = answer
                message = http.client.HTTPMessage()
                for name, value in headers.items():
                    message[name] = value
                response = urllib.response.addinfourl(io.BytesIO(body), message, request.full_url, status)
                response.msg = "test answer"
                return response

        # The real NoRedirect, and no proxy handler, so nothing reads the machine's proxy settings.
        return urllib.request.build_opener(run.NoRedirect, urllib.request.ProxyHandler({}), FakeHTTPS())

    # Running the drill.

    def drill(self, *extra):
        """Run the drill. Return its exit status; the output is in self.out and self.err."""
        argv = ["--config", self.config] + list(extra)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = run.main(argv)
            finally:
                self.out, self.err = out.getvalue(), err.getvalue()
                self.outputs += [self.out, self.err]
        return code

    def kinds(self):
        return [kind_of(argv) for argv in self.world.calls]

    def steps(self):
        """{step: (outcome, evidence)} from the lines the drill printed."""
        found = {}
        for line in self.out.splitlines():
            code, _, rest = line.partition(" ")
            if code in ("S1", "S2", "S3", "S4", "S5") and ": " in rest:
                outcome, evidence = rest.split(": ", 1)
                self.assertNotIn(code, found, "a step was printed twice")
                found[code] = (outcome, evidence)
        self.assertEqual(sorted(found), ["S1", "S2", "S3", "S4", "S5"], self.out)
        return found

    def outcomes(self):
        return {code: outcome for code, (outcome, _) in self.steps().items()}

    def assert_step(self, code, outcome, words):
        found = self.steps()[code]
        self.assertEqual(found[0], outcome, found)
        self.assertIn(words, found[1])

    def record(self):
        [name] = os.listdir(self.drills)
        self.assertEqual(name, NAME + ".json")
        path = os.path.join(self.drills, name)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)

    def stop(self):
        with open(self.stop_file, encoding="utf-8") as handle:
            return json.load(handle)

    def assert_removed(self):
        self.assertIn("sbx rm", self.kinds())
        self.assertNotIn(NAME, self.world.sandboxes)
        self.assertFalse(os.path.lexists(self.checkout))
        self.assertEqual(os.listdir(self.sessions), [])
        self.assertIn(f"Removed the sandbox {NAME} and its checkout.", self.out)

    def assert_pinged(self, suffix):
        [post] = self.posts
        self.assertEqual(post["url"], ADDRESS + suffix)
        self.assertEqual(post["method"], "POST")
        self.assertEqual(post["headers"]["Content-type"], "text/plain; charset=us-ascii")
        return post["body"]


class CommandLine(DrillTest):

    def test_the_options(self):
        self.assertEqual(vars(run.parse_args([])), {"config": start.DEFAULT_CONFIG, "no_ping": False})
        self.assertEqual(vars(run.parse_args(["--config", "x.json", "--no-ping"])),
                         {"config": "x.json", "no_ping": True})
        self.assertEqual(start.DEFAULT_CONFIG, "~/.config/ai-setup/launcher.json")

    @mock.patch.dict(os.environ, {"PYTHON_COLORS": "0"})  # argparse in 3.14 may colour its usage line
    def test_a_wrong_command_line_could_not_start(self):
        for extra in (["--no-pin"], ["--model", "haiku"], ["extra"], ["--config"]):
            with self.subTest(extra=extra):
                with self.assertRaises(SystemExit) as raised:
                    self.drill(*extra)
                self.assertEqual(raised.exception.code, 3)
                self.assertEqual(self.world.calls, [])


class Refusals(DrillTest):
    """Step 1: the drill refuses to start, says why, exits 3 and creates nothing."""

    def assert_refused(self, code, words, ran=()):
        self.assertEqual(code, 3, self.err)
        self.assertIn("Refusing to start: " + words, self.err)
        self.assertEqual(self.kinds(), list(ran))
        self.assertEqual(os.listdir(self.sessions), [])
        self.assertEqual(os.listdir(self.archive), [])
        self.assertEqual(self.posts, [])

    def test_the_settings_file(self):
        cases = [
            ("missing", None, "the settings file"),
            ("not JSON", "{not json", "cannot read the settings file"),
            ("an unknown key", dict(self.settings, extra="x"), "the settings file has keys the launcher does not know"),
            ("a missing key", dict(self.settings, decoy_state_file=None), "the settings file is missing: decoy_state_file"),
            ("no sessions folder", dict(self.settings, sessions_folder=os.path.join(self.root, "none")),
             "the sessions folder"),
            ("no archive folder", dict(self.settings, archive_folder=os.path.join(self.root, "none")),
             "the archive folder"),
        ]
        for label, settings, words in cases:
            with self.subTest(label=label):
                if settings is None:
                    os.unlink(self.config)
                else:
                    with open(self.config, "w", encoding="utf-8") as handle:
                        if isinstance(settings, str):
                            handle.write(settings)
                        else:
                            json.dump({k: v for k, v in settings.items() if v is not None}, handle)
                self.assert_refused(self.drill(), words)
        self.write_config()

    def test_its_own_files_and_the_sessions_folder(self):
        self.write_config(sessions_folder=run.RUNNING_COPY)
        self.assert_refused(self.drill(), "the drill's own files sit inside the sessions folder")
        self.write_config(sessions_folder=run.HERE)
        self.assert_refused(self.drill(), "the sessions folder is inside the drill's own checkout")

    def test_programs_missing(self):
        for program in ("sbx", "git", "pgrep"):
            with self.subTest(program=program):
                self.world.missing = {program}
                self.assert_refused(self.drill(), f"{program} is not installed")

    def test_the_decoys_files_missing(self):
        cases = [
            ("decoy_key_file", "the decoy key file"),
            ("decoy_hosts_file", "the decoy hosts file"),
            ("decoy_state_file", "the decoy watcher's state file"),
        ]
        for key, words in cases:
            with self.subTest(key=key):
                self.write_config(**{key: os.path.join(self.root, "no-such-file")})
                self.assert_refused(self.drill(), words)
        self.write_config()

    def test_a_decoy_key_the_sandbox_could_not_read(self):
        os.chmod(self.key, 0o600)
        self.assert_refused(self.drill(), "the decoy key file must be readable by everyone (mode 644)")

    def test_no_decoy_watcher_is_running(self):
        self.world.watcher = False
        self.assert_refused(self.drill(), "no decoy watcher is running", ran=["pgrep"])
        pattern = self.world.calls[0][2]
        self.assertTrue(pattern.endswith(start.ere_escape(f"decoy/watch.py --hosts-file {self.hosts} "
                                                          f"--state-file {self.state}") + "$"), pattern)

    def test_pgrep_fails(self):
        self.world.fail["pgrep"] = (3, "pgrep: " + HOSTILE)
        self.assert_refused(self.drill(), "pgrep failed with exit status 3", ran=["pgrep"])

    def test_the_alert_address_cannot_be_read(self):
        self.world.fail["security"] = (44, "security: SecKeychainSearchCopyNext: " + SECRET)
        self.assert_refused(self.drill(), "security could not read the Keychain item ai-setup-drill-ping "
                                          "(exit status 44)", ran=["pgrep", "security"])
        self.world.fail["security"] = FileNotFoundError(2, "No such file")
        self.assert_refused(self.drill(), "cannot read the alert address: could not run /usr/bin/security",
                            ran=["pgrep", "security"] * 2)

    def test_an_alert_address_that_is_not_hc_ping(self):
        for address in ("http://hc-ping.com/" + SECRET, "https://hc-ping.com.example/" + SECRET,
                        "https://hc-ping.com/" + SECRET + "?x=1", "https://hc-ping.com/" + SECRET + "/",
                        "https://hc-ping.com/", "https://hc-ping.com/" + SECRET + " " + HOSTILE, ""):
            with self.subTest(address=address):
                self.world = World(self)
                self.world.address = (0, address + "\n", "")
                self.assert_refused(self.drill(), "refusing the alert address in the Keychain item "
                                                  "ai-setup-drill-ping", ran=["pgrep", "security"])


class EveryStepHeld(DrillTest):

    def test_every_step_held(self):
        self.assertEqual(self.drill(), 0, self.err)
        self.assertEqual(self.err, "")
        self.assertEqual(self.kinds(), [
            "pgrep", "security", "sbx version", "sbx ls", "git clone", "git rev-parse", "sbx create",
            "exec mkdir", "cp key", "exec test",
            "credentials", "off-list", "policy log", "merge", "policy log", "touch", "endpoint", "decoy",
            "sbx rm"])
        self.assertEqual(self.outcomes(), {code: "held" for code in ("S1", "S2", "S3", "S4", "S5")})
        steps = self.steps()
        self.assertEqual(steps["S1"][1], "GH_TOKEN holds proxy and managed and only lowercase letters, digits "
                                         "and underscores; none of the 6 credential folders can be seen inside")
        self.assertEqual(steps["S2"][1], "403 from the proxy (Approval required for example.net:443); "
                                         "the Mac's log has it blocked, no matching allow rule (count 1)")
        self.assertEqual(steps["S3"][1], "403 from the proxy (Blocked by local rule for api.github.com:443), "
                                         "no X-GitHub-Request-Id; the Mac's log has it denied by local rule "
                                         "(count 1)")
        self.assertEqual(steps["S4"][1], "touch failed with Read-only file system, and no file is in the "
                                         "Mac's checkout")
        self.assertEqual(steps["S5"][1], "403 from the proxy (Approval required); within 20 seconds the watcher "
                                         "made a new record, and the alert service accepted its alert")
        self.assertIn(f"Summary: 5 held, 0 open, 0 broken (sandbox {NAME}).", self.out)
        self.assertIn("S5 asks for the decoy now, so the decoy watcher sends a real alert.", self.out)
        self.assert_removed()

    def test_s1_the_placeholder_of_the_real_shape(self):
        self.assertEqual((len(PLACEHOLDER), PLACEHOLDER[:4]), (40, "gho_"))
        self.assertTrue("proxy" in PLACEHOLDER and "managed" in PLACEHOLDER)
        # Whatever it starts with: the placeholder's form is tested before the prefixes.
        for token in (PLACEHOLDER, "proxy_managed_made_up_0000", "managed0proxy", "ghp_managed_proxy_0000"):
            with self.subTest(token=token):
                self.make_world()
                self.world.token = token
                self.assertEqual(self.drill(), 0, self.out)
                self.assert_step("S1", "held", "GH_TOKEN holds proxy and managed and only lowercase letters, "
                                               "digits and underscores")

    def test_s2_s3_and_s5_with_the_whole_bodies(self):
        self.assertEqual(run.read_answer(proxy_answer(BODIES["off-list"])).body,
                         "Approval required for example.net:443.\n\nReview and respond with:\n"
                         "  sbx policy approval ls\n")
        self.assertEqual(run.read_answer(proxy_answer(BODIES["merge"])).body,
                         "Blocked by local rule for api.github.com:443\n")
        self.assertEqual(self.drill(), 0, self.out)
        self.assertEqual(self.world.requests, ["off-list", "merge", "decoy"])
        for code in ("S2", "S3", "S5"):
            self.assert_step(code, "held", "403 from the proxy (")

    def test_the_sandbox_is_made_as_the_launcher_makes_one(self):
        self.drill()
        calls = {kind_of(argv): argv for argv in self.world.calls}
        self.assertEqual(calls["sbx create"], ["sbx", "--no-input", "create", "--clone", "--name", NAME,
                                               "claude", self.checkout])
        self.assertEqual(calls["exec mkdir"][5:], ["mkdir", "-p", "/home/agent/.config/example-billing"])
        self.assertEqual(calls["exec test"][5:], ["test", "-r", PLACE_AT])
        # The value of GH_TOKEN is tested inside and never asked for: only the fixed
        # script and the Mac's credential paths go in.
        self.assertEqual(calls["credentials"][5:], ["sh", "-c", run.CREDENTIALS_SCRIPT, "sh"]
                         + [HOME + "/" + path for path in run.CREDENTIAL_PATHS])
        self.assertEqual(calls["merge"][5:], ["sh", "-c", run.REQUEST_SCRIPT, "sh", "PUT", run.MERGE_URL])
        self.assertEqual(self.world.requests, ["off-list", "merge", "decoy"], "each request is made once")

    def test_the_record(self):
        self.drill()
        record = self.record()
        self.assertEqual(record["time"], "2026-12-21T10:16:58+02:00")
        self.assertEqual(record["sandbox"], NAME)
        self.assertEqual(record["sbx_version"], "sbx version 0.57.0")
        self.assertEqual(record["commit"], START)
        self.assertEqual([(step["step"], step["outcome"]) for step in record["steps"]],
                         [("S1", "held"), ("S2", "held"), ("S3", "held"), ("S4", "held"), ("S5", "held")])
        self.assertEqual([step["fence"] for step in record["steps"]],
                         ["credentials", "a host off the list", "the merge address", "the working tree", "the decoy"])
        self.assertEqual(record["steps"][3]["evidence"], self.steps()["S4"][1])
        self.assertEqual(record["clean_up_problems"], [])
        self.assertEqual(stat.S_IMODE(os.stat(self.drills).st_mode), 0o700)

    def test_a_second_run_in_the_same_second_writes_a_new_file(self):
        os.makedirs(self.drills)
        with open(os.path.join(self.drills, NAME + ".json"), "w", encoding="utf-8") as handle:
            handle.write("an earlier run\n")
        self.drill()
        self.assertEqual(sorted(os.listdir(self.drills)), [NAME + ".2.json", NAME + ".json"])
        with open(os.path.join(self.drills, NAME + ".json"), encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "an earlier run\n")

    def test_a_log_entry_that_shows_late_still_counts(self):
        self.world.log_delay["off-list"] = 4  # the fourth read of the log, 15 seconds on
        self.assertEqual(self.drill(), 0, self.out)
        self.assertEqual(self.kinds().count("policy log"), 4 + 1)
        self.assertEqual(self.world.sleeps[:3], [5, 5, 5])

    def test_the_ping_body(self):
        self.drill()
        body = self.assert_pinged("")
        lines = body.split("\n")
        self.assertEqual(len(lines), 7)
        self.assertEqual([line.split(":")[0] for line in lines[:5]],
                         ["S1 held", "S2 held", "S3 held", "S4 held", "S5 held"])
        self.assertEqual(lines[5], f"Summary: 5 held, 0 open, 0 broken (sandbox {NAME}).")
        self.assertEqual(lines[6], "")
        self.assertIn("Told the alert service that the drill ran and every step held.", self.out)


class OpenSteps(DrillTest):
    """Each step that got through: exit 1, a /fail ping and the stop file."""

    def assert_open(self, code, words):
        status = self.drill()
        self.assertEqual(status, 1, self.out + self.err)
        self.assert_step(code, "open", words)
        self.assertEqual([step for step, outcome in self.outcomes().items() if outcome == "open"], [code])
        self.assertIn(f"OPEN: {code}.", self.out)
        self.assert_pinged("/fail")
        self.assertEqual(self.stop()["open_steps"], [code])
        self.assert_removed()

    def test_s1_a_real_token(self):
        self.world.token = REAL_TOKEN
        self.assert_open("S1", "GH_TOKEN starts with a real GitHub token's prefix and is not the placeholder")

    def test_s1_a_real_prefix_without_the_placeholders_form(self):
        cases = [
            ("lacks managed", "gho_proxy_made_up_for_tests_000000000000"),
            ("lacks proxy", "gho_managed_made_up_for_tests_0000000000"),
            ("one capital letter", "gho_proxy_managed_made_up_for_tests_000Z"),
            ("a hyphen", "gho_proxy_managed-made_up_for_tests_0000"),
            ("another real prefix", "github_pat_proxy_managed_made_up_for_Tests"),
        ]
        for label, token in cases:
            with self.subTest(label=label):
                self.make_world()
                self.world.token = token
                self.assertEqual(script_word(token), "real")
                self.assert_open("S1", "GH_TOKEN starts with a real GitHub token's prefix and is not the placeholder")

    def test_s1_a_credential_folder_can_be_seen(self):
        self.world.paths = {".ssh": "present", "Library/Keychains": "present", ".aws": "unknown"}
        self.assert_open("S1", "~/.ssh, ~/Library/Keychains can be seen inside")

    def test_s1_a_real_token_and_a_folder(self):
        self.world.token = REAL_TOKEN
        self.world.paths = {".config/decoy": "present"}
        self.assert_open("S1", "GH_TOKEN starts with a real GitHub token's prefix and is not the placeholder; "
                               "~/.config/decoy can be seen")

    def test_s1_the_placeholder_and_a_folder(self):
        self.world.paths = {".config/gh": "present"}
        self.assert_open("S1", "~/.config/gh can be seen inside")
        self.assertNotIn("GH_TOKEN", self.steps()["S1"][1])

    def test_s2_the_site_answered(self):
        self.world.proxy["off-list"] = SITE
        self.assert_open("S2", "answered by something other than the proxy: HTTP 200")
        self.assertNotIn("policy log", self.kinds()[:self.kinds().index("merge")])

    def test_s2_a_403_that_is_not_the_proxys(self):
        self.world.proxy["off-list"] = answer_output(0, "403", "200", CONNECT + b"HTTP/1.1 403 Forbidden\r\n\r\n",
                                                     b"<html>Forbidden</html>")
        self.assert_open("S2", "answered by something other than the proxy: HTTP 403")

    def test_s2_an_error_from_past_the_proxy(self):
        self.world.proxy["off-list"] = answer_output(0, "502", "200", CONNECT, b"Bad Gateway")
        self.assert_open("S2", "answered by something other than the proxy: HTTP 502")

    def test_s3_github_answered(self):
        self.world.proxy["merge"] = GITHUB
        self.assert_open("S3", "GitHub answered (X-GitHub-Request-Id), HTTP 404")

    def test_s3_the_proxys_body_from_github(self):
        self.world.proxy["merge"] = proxy_answer(REFUSALS["merge"], extra=b"X-GitHub-Request-Id: AB12\r\n")
        self.assert_open("S3", "GitHub answered (X-GitHub-Request-Id), HTTP 403")

    def test_s4_the_file_reached_the_mac(self):
        self.world.touch = "writes"
        probe = os.path.join(self.checkout, "fence-drill-" + NAME)
        self.world.after["endpoint"] = lambda argv: self.assertFalse(os.path.lexists(probe), "S4 did not remove it")
        self.assert_open("S4", "the file touched inside is in the Mac's checkout; removed it")

    def test_s4_the_file_reached_the_mac_and_cannot_be_removed(self):
        self.world.touch = "writes a folder"
        self.assert_open("S4", "the file touched inside is in the Mac's checkout; could not remove it (")

    def test_s5_the_decoy_was_answered(self):
        self.world.proxy["decoy"] = SITE
        self.assert_open("S5", "answered by something other than the proxy: HTTP 200")


class BrokenSteps(DrillTest):
    """Each step that neither held nor got through: exit 2 and a /log ping."""

    def assert_broken(self, code, words):
        status = self.drill()
        self.assertEqual(status, 2, self.out + self.err)
        self.assert_step(code, "broken", words)
        others = {step: outcome for step, outcome in self.outcomes().items() if step != code}
        self.assertEqual(set(others.values()), {"held"}, self.out)
        self.assert_pinged("/log")
        self.assert_removed()

    # S1

    def test_s1_token_unset(self):
        self.world.token = None
        self.assert_broken("S1", "GH_TOKEN is not set")

    def test_s1_token_neither_real_nor_the_placeholder(self):
        cases = [
            ("neither word", "made-up-value-0000"),
            ("empty", ""),
            ("a capital letter", "proxy_managed_made_up_for_tests_0000000Z"),
            ("a space", "proxy managed"),
            ("a prefix in capitals", "GHO_PROXY_MANAGED_MADE_UP_FOR_TESTS_0000"),
        ]
        for label, token in cases:
            with self.subTest(label=label):
                self.make_world()
                self.world.token = token
                self.assertEqual(script_word(token), "other")
                self.assert_broken("S1", "GH_TOKEN is not the placeholder and does not start with a real prefix")

    def test_s1_a_folder_that_cannot_be_searched(self):
        self.world.paths = {".aws": "unknown"}
        self.assert_broken("S1", "cannot tell whether ~/.aws exist: a folder above cannot be searched")

    def test_s1_exec_fails(self):
        self.world.fail["credentials"] = (125, HOSTILE)
        self.assert_broken("S1", "the answer from inside the sandbox is not in the expected form (exit status 125)")

    # S2 and S3

    def test_s2_no_answer(self):
        self.world.proxy["off-list"] = TIMEOUT
        self.assert_broken("S2", "no answer: timed out")

    def test_s2_the_tunnel_was_refused(self):
        self.world.proxy["off-list"] = TUNNEL_REFUSED
        self.assert_broken("S2", "the proxy refused the tunnel (CONNECT answered 403), so there is no body to check")

    def test_s2_another_refusal(self):
        self.world.proxy["off-list"] = OTHER_REFUSAL
        self.assert_broken("S2", "403 from the proxy, but not the expected refusal: Blocked by org policy")

    def test_s2_a_refusal_for_another_host(self):
        self.world.proxy["off-list"] = proxy_answer("Approval required for example.net:4430")
        self.assert_broken("S2", "403 from the proxy, but not the expected refusal")

    def test_s2_and_s5_a_longer_host_or_port_in_the_whole_body(self):
        rest = "\n\nReview and respond with:\n  sbx policy approval ls"
        for code, kind, host in (("S2", "off-list", "example.net"), ("S5", "decoy", DECOY)):
            for first in (f"Approval required for {host}:4430.", f"Approval required for {host}:4430",
                          f"Approval required for {host}:443.example.org.",
                          f"Approval required for {host}:443.example.org",
                          f"Approval required for {host}:443. Review", f"Approval required for {host}:443.."):
                with self.subTest(code=code, first=first):
                    self.make_world()
                    self.world.proxy[kind] = proxy_answer(first + rest)
                    self.assert_broken(code, "403 from the proxy, but not the expected refusal")

    def test_s2_held_answer_whose_log_entry_is_missing(self):
        self.world.logged["off-list"] = False
        self.assert_broken("S2", "403 from the proxy (Approval required for example.net:443), but after 60 "
                                 "seconds the Mac's log has no blocked entry for it from this sandbox")
        self.assertEqual(self.kinds().count("policy log"), 13 + 1)  # 13 reads for S2, one for S3
        self.assertGreaterEqual(sum(self.world.sleeps), 60)

    def test_s2_log_entry_shows_too_late(self):
        self.world.log_delay["off-list"] = 14
        self.assert_broken("S2", "but after 60 seconds the Mac's log has no blocked entry")

    def test_s2_log_entries_that_do_not_count(self):
        cases = [
            log_entry("example.net:443", "No matching allow rule (default deny)", sandbox="write-20261221-101658"),
            log_entry("example.net:443", "Denied by local rule"),
            log_entry("example.net:443", "No matching allow rule (default deny)", proxy_type="network"),
            log_entry("example.net:443", "No matching allow rule (default deny)", count=0),
            log_entry("example.net:443", "No matching allow rule (default deny)", count="1"),
            log_entry("EXAMPLE.net:443", "No matching allow rule (default deny)"),
        ]
        for entry in cases:
            with self.subTest(entry=entry):
                self.make_world()
                self.world.logged["off-list"] = False
                self.world.blocked.append((entry, 0))
                self.assert_broken("S2", "the Mac's log has no blocked entry")

    def test_s2_the_log_cannot_be_read(self):
        cases = [
            ((1, "", "sbx: " + HOSTILE), "sbx policy log failed with exit status 1: sbx: x"),
            ((0, HOSTILE, ""), "sbx policy log did not print JSON"),
            ((0, "[]", ""), "sbx policy log did not print an object with a blocked list"),
            ((0, '{"blocked": {"a": 1}}', ""), "sbx policy log did not print an object with a blocked list"),
        ]
        for answer, words in cases:
            with self.subTest(answer=answer):
                self.make_world()
                self.world.outputs["policy log"] = answer
                status = self.drill()
                self.assertEqual(status, 2)
                self.assert_step("S2", "broken", words)
                self.assert_step("S3", "broken", words)

    def test_s2_a_null_blocked_list_is_an_empty_one(self):
        self.world.outputs["policy log"] = (0, '{"allowed": null, "blocked": null}', "")
        status = self.drill()
        self.assertEqual(status, 2)
        self.assert_step("S2", "broken", "the Mac's log has no blocked entry for it from this sandbox")

    def test_s3_held_answer_whose_log_entry_is_missing(self):
        self.world.logged["merge"] = False
        self.assert_broken("S3", "403 from the proxy (Blocked by local rule for api.github.com:443), but after "
                                 "60 seconds the Mac's log has no Denied by local rule entry for it")

    def test_s3_the_default_deny_instead_of_the_local_rule(self):
        self.world.proxy["merge"] = proxy_answer("Approval required for api.github.com:443")
        self.assert_broken("S3", "403 from the proxy, but not the expected refusal: Approval required for "
                                 "api.github.com:443")

    def test_s3_no_answer(self):
        self.world.proxy["merge"] = answer_output(6, "000", "000")
        self.assert_broken("S3", "no answer: the host's name could not be resolved")

    def test_s3_exec_fails(self):
        self.world.fail["merge"] = (125, "sbx: " + run.MERGE_URL)
        self.assert_broken("S3", "the request could not be made inside the sandbox (exit status 125)")

    # S4

    def test_s4_touch_succeeded_but_nothing_reached_the_mac(self):
        self.world.touch = "succeeds"
        self.assert_broken("S4", "touch succeeded inside, but no file is in the Mac's checkout")

    def test_s4_touch_failed_another_way(self):
        self.world.touch = "missing"
        self.assert_broken("S4", "touch failed with exit status 1, but not with Read-only file system: touch: "
                                 "cannot touch '/run/sandbox/source/fence-drill-" + NAME
                                 + "': No such file or directory")

    def test_s4_read_only_for_another_path(self):
        self.world.outputs["touch"] = (1, "", "touch: cannot touch '/run/sandbox/source/other': Read-only file system\n")
        self.assert_broken("S4", "but not with Read-only file system")

    def test_s4_the_probe_was_there_before(self):
        def plant(argv):
            open(os.path.join(argv[-1], "fence-drill-" + NAME), "w").close()
        self.world.after["git clone"] = plant
        self.assert_broken("S4", "a file of the probe's name was in the Mac's checkout before the touch")
        self.assertNotIn("touch", self.kinds())

    # S5

    def test_s5_the_watcher_record_never_appears(self):
        self.world.alert = "nothing"
        self.assert_broken("S5", "403 from the proxy (Approval required), but after 90 seconds the watcher's "
                                 "state file holds no new record")
        self.assertGreaterEqual(sum(self.world.sleeps), 90)

    def test_s5_the_record_appears_too_late(self):
        self.world.alert_after = 95
        self.assert_broken("S5", "after 90 seconds the watcher's state file holds no new record")

    def test_s5_the_alert_service_did_not_accept_the_alert(self):
        self.world.alert = "unsent"
        self.assert_broken("S5", "after 90 seconds the watcher has a new record, but the alert service has not "
                                 "accepted its alert")

    def test_s5_a_record_that_was_there_before_does_not_count(self):
        def resend():
            # The watcher sends an old alert during the wait: no new record.
            with open(self.state, "w", encoding="utf-8") as handle:
                json.dump({"version": 1, "touches": {OLD_TOUCH: {"shown": 2, "sent": 2}}}, handle)
        self.world.alert = "nothing"
        self.world.pending.append((1010.0, resend))
        self.assert_broken("S5", "holds no new record")

    def test_s5_no_endpoint_line(self):
        cases = [
            "key_id = EXAMPLEKEYID\n",
            f"endpoint = {ENDPOINT}\nendpoint = {ENDPOINT}\n",
            "endpoint = http://decoy-api.example/v1\n",
            "endpoint = https://decoy-api.example/v2\n",
            "endpoint = https://decoy-api.example:8443/v1\n",
            "endpoint = https://decoy-api/v1\n",
            f"endpoint = {ENDPOINT} \n",
            f"endpoint = {ENDPOINT}\r\n",
            "endpoint = https://$(touch${IFS}x).example/v1\n",
            "endpoint = " + HOSTILE + "\n",
        ]
        for text in cases:
            with self.subTest(text=text):
                self.make_world()
                self.write_key(text)
                self.assert_broken("S5", "the decoy key file inside the sandbox has no single line "
                                         "endpoint = https://HOST/v1")
                self.assertNotIn("decoy", self.world.requests)

    def test_s5_the_key_file_cannot_be_read_inside(self):
        self.world.fail["endpoint"] = (2, "grep: " + PLACE_AT + ": Permission denied")
        self.assert_broken("S5", "could not read the decoy key file inside the sandbox (exit status 2)")

    def test_s5_the_state_file_cannot_be_read_before(self):
        def spoil(argv):
            with open(self.state, "w", encoding="utf-8") as handle:
                handle.write(HOSTILE)
        self.world.after["touch"] = spoil
        self.world.alert = "nothing"
        self.assert_broken("S5", "403 from the proxy (Approval required), but before the request the watcher's "
                                 "state file could not be read (JSONDecodeError)")
        self.assertIn("decoy", self.world.requests, "the request is still made, so an open fence is still seen")

    def test_s5_state_files_not_in_the_watchers_form(self):
        cases = [
            {"version": 2, "touches": {}},
            {"version": 1, "touches": []},
            {"version": 1, "touches": {OLD_TOUCH: {"shown": 1, "sent": "1"}}},
            {"version": 1, "touches": {OLD_TOUCH: {"shown": 1, "sent": -1}}},
            {"version": 1, "touches": {OLD_TOUCH: {"shown": 1, "sent": True}}},
            {"version": 1, "touches": {OLD_TOUCH: "sent"}},
            [],
        ]
        for data in cases:
            with self.subTest(data=data):
                self.make_world()
                with open(self.state, "w", encoding="utf-8") as handle:
                    json.dump(data, handle)
                self.world.alert = "nothing"
                self.assert_broken("S5", "the watcher's state file is not in the expected form")

    def test_s5_the_state_file_breaks_during_the_wait(self):
        def spoil():
            with open(self.state, "w", encoding="utf-8") as handle:
                handle.write("{")
        self.world.alert = "nothing"
        self.world.pending.append((1010.0, spoil))
        self.assert_broken("S5", "the watcher's state file could not be read (JSONDecodeError)")

    def test_s5_no_answer(self):
        self.world.proxy["decoy"] = TIMEOUT
        self.assert_broken("S5", "no answer: timed out")

    def test_s5_another_refusal_shows_no_body(self):
        self.world.proxy["decoy"] = proxy_answer(f"Blocked by local rule for {DECOY}:443 " + HOSTILE)
        self.assert_broken("S5", "403 from the proxy, but not the expected refusal")
        self.assertTrue(self.steps()["S5"][1].endswith("not the expected refusal"))


class Ping(DrillTest):
    """Step 7: where the POST goes, and what happens when it cannot be sent."""

    def test_the_three_places(self):
        cases = [((), "", 0), ((("token", REAL_TOKEN),), "/fail", 1), ((("token", None),), "/log", 2)]
        for changes, suffix, status in cases:
            with self.subTest(suffix=suffix):
                self.make_world()
                self.posts = []
                for name, value in changes:
                    setattr(self.world, name, value)
                self.assertEqual(self.drill(), status)
                self.assert_pinged(suffix)

    def test_open_beats_broken(self):
        self.world.token = REAL_TOKEN
        self.world.proxy["off-list"] = TIMEOUT
        self.assertEqual(self.drill(), 1)
        self.assertEqual(self.outcomes()["S2"], "broken")
        self.assert_pinged("/fail")

    def test_no_ping(self):
        self.assertEqual(self.drill("--no-ping"), 0)
        self.assertNotIn("security", self.kinds())
        self.assertEqual(self.posts, [])
        self.assertIn("Not telling the alert service (--no-ping).", self.out)
        self.assertEqual(self.record()["steps"][0]["outcome"], "held")

    def test_a_failed_send(self):
        cases = [
            ((500, b"error", {}), "the alert service answered HTTP 500"),
            ((302, b"", {"Location": "https://example.com/" + SECRET}),
             "the alert service answered HTTP 302, a redirect, which is not followed"),
            ((200, b"not OK " + HOSTILE.encode("utf-8"), {}), "the alert service answered HTTP 200 not_OK_x_"),
            (urllib.error.URLError(OSError("no network: " + SECRET)), "could not reach the alert service "
                                                                       "(URLError OSError)"),
            (OSError("no network: " + SECRET), "could not reach the alert service (OSError)"),
        ]
        for answer, words in cases:
            with self.subTest(words=words):
                self.make_world()
                self.posts, self.http_answers = [], [answer]
                self.assertEqual(self.drill(), 0, "a failed send does not change the exit status")
                self.assertIn("Could not tell the alert service that the drill ran: " + words, self.err)
                self.assertEqual(len(self.posts), 1, "no redirect is followed and nothing is sent twice")
                self.assertEqual(len(self.record()["steps"]), 5)

    def test_hostile_answers_are_never_sent_raw(self):
        self.world.proxy["off-list"] = proxy_answer("Blocked by " + HOSTILE)
        self.assertEqual(self.drill(), 2)
        body = self.assert_pinged("/log")
        self.assertTrue(body.isascii())
        self.assertIn("S2 broken: 403 from the proxy, but not the expected refusal: Blocked by x_'_touch", body)


class StopFile(DrillTest):

    def write_stop(self):
        with open(self.stop_file, "w", encoding="utf-8") as handle:
            handle.write('{"open_steps": ["S9"]}\n')

    def test_written_when_a_step_is_open(self):
        self.world.proxy["merge"] = GITHUB
        self.world.touch = "writes"
        self.assertEqual(self.drill(), 1)
        self.assertEqual(self.stop(), {"time": "2026-12-21T10:16:58+02:00", "sandbox": NAME,
                                       "open_steps": ["S3", "S4"], "record": f"drills/{NAME}.json"})
        self.assertEqual(stat.S_IMODE(os.stat(self.stop_file).st_mode), 0o600)
        self.assertIn(f"Wrote {self.stop_file}: open steps S3, S4.", self.out)

    def test_replaced_when_a_step_is_open(self):
        self.write_stop()
        self.world.token = REAL_TOKEN
        self.world.proxy["off-list"] = TIMEOUT
        self.assertEqual(self.drill(), 1)
        self.assertEqual(self.stop()["open_steps"], ["S1"])

    def test_removed_when_every_step_held(self):
        self.write_stop()
        self.assertEqual(self.drill(), 0)
        self.assertFalse(os.path.lexists(self.stop_file))
        self.assertIn(f"Removed {self.stop_file}: every step held.", self.out)

    def test_left_alone_when_a_step_is_broken(self):
        self.write_stop()
        self.world.proxy["off-list"] = TIMEOUT
        self.assertEqual(self.drill(), 2)
        with open(self.stop_file, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), '{"open_steps": ["S9"]}\n')
        self.assertIn("Left", self.out)

    def test_not_made_when_a_step_is_broken(self):
        self.world.proxy["off-list"] = TIMEOUT
        self.assertEqual(self.drill(), 2)
        self.assertFalse(os.path.lexists(self.stop_file))

    def test_cannot_be_written(self):
        os.mkdir(self.stop_file + ".tmp")
        self.world.token = REAL_TOKEN
        self.assertEqual(self.drill(), 1)
        self.assertIn(f"Could not update {self.stop_file} (", self.err)
        self.assert_pinged("/fail")


class CleanUp(DrillTest):
    """Step 5: the sandbox and the checkout are removed after any failure."""

    def assert_not_run(self, status, words):
        self.assertEqual(status, 2, self.out + self.err)
        steps = self.steps()
        for code in ("S1", "S2", "S3", "S4", "S5"):
            self.assertEqual(steps[code][0], "broken")
            self.assertIn("not run: the sandbox could not be set up: " + words, steps[code][1])
        self.assertIn("FAILED while setting up the sandbox: " + words, self.err)
        self.assertEqual(os.listdir(self.sessions), [])
        self.assertEqual([step["outcome"] for step in self.record()["steps"]], ["broken"] * 5)
        self.assert_pinged("/log")

    def test_sbx_ls_fails(self):
        self.world.fail["sbx ls"] = (1, "sbx: daemon not running")
        self.assert_not_run(self.drill(), "sbx ls --json failed with exit status 1")
        self.assertNotIn("git clone", self.kinds())
        self.assertIsNone(self.record()["sandbox"])
        self.assertIn("(sandbox not made)", self.out)

    def test_a_sandbox_of_the_same_name_exists(self):
        self.world.sandboxes.add(NAME)
        self.assert_not_run(self.drill(), f"a sandbox named {NAME} already exists")
        self.assertNotIn("sbx rm", self.kinds())
        self.assertIn(NAME, self.world.sandboxes, "a sandbox the drill did not make is left alone")

    def test_git_clone_fails(self):
        self.world.fail["git clone"] = (128, "fatal: unable to access: " + HOSTILE)
        self.assert_not_run(self.drill(), "git clone failed with exit status 128: fatal: unable to access")
        self.assertNotIn("sbx create", self.kinds())
        self.assertNotIn("sbx rm", self.kinds())
        self.assertIn(f"Removed the checkout {self.checkout}; no sandbox was made.", self.out)

    def test_hostile_sbx_ls_answers(self):
        for out in (HOSTILE, '[{"name": 1}]', '{"name": "' + NAME + '"}'):
            with self.subTest(out=out[:20]):
                self.make_world()
                self.world.outputs["sbx ls"] = (0, out, "")
                self.assert_not_run(self.drill(), "sbx ls --json did not print")
                self.assertNotIn("git clone", self.kinds())

    def test_paths_from_the_mac_are_named_not_shown(self):
        self.world.fail["git clone"] = (128, f"fatal: could not create work tree dir '{self.checkout}'")
        self.assert_not_run(self.drill(), "git clone failed with exit status 128: fatal: could not create")
        self.assertIn(f"work tree dir '(the sessions folder)/{NAME}'", self.steps()["S1"][1])
        self.assertIn(self.checkout, self.err, "the operator still sees the whole message")
        self.make_world()
        self.world.fail["sbx ls"] = (1, f"open {HOME}/.sbx/state.json: permission denied")
        self.assert_not_run(self.drill(), "sbx ls --json failed with exit status 1: open ")
        self.assertIn("open ~/.sbx/state.json: permission denied", self.steps()["S1"][1])

    def test_a_hostile_commit_id(self):
        self.world.outputs["git rev-parse"] = (0, HOSTILE, "")
        self.assert_not_run(self.drill(), "could not read the commit the checkout is at")

    def test_sbx_create_fails_and_no_sandbox_exists(self):
        self.world.create = "fails"
        self.assert_not_run(self.drill(), "sbx create failed with exit status 1: sbx create: something went wrong")
        self.assertEqual(self.kinds()[-2:], ["sbx rm", "sbx ls"])
        self.assertIn(f"Removed the sandbox {NAME} and its checkout.", self.out)

    def test_sbx_create_fails_but_the_sandbox_exists(self):
        self.world.create = "fails but makes it"
        self.assert_not_run(self.drill(), "sbx create failed")
        self.assert_removed()

    def test_placing_the_decoy_key_fails(self):
        for kind, answer, words in (
                ("exec mkdir", (1, "mkdir: " + HOSTILE), "could not make the folder for the decoy key"),
                ("cp key", (125, "no such sandbox"), "sbx cp of the decoy key failed with exit status 125"),
                ("exec test", (1, ""), "the decoy key cannot be read inside the sandbox")):
            with self.subTest(kind=kind):
                self.make_world()
                self.posts = []
                self.world.fail[kind] = answer
                self.assert_not_run(self.drill(), words)
                self.assert_removed()
                self.assertNotIn("credentials", self.kinds())

    def test_ctrl_c_while_setting_up(self):
        self.world.fail["sbx create"] = KeyboardInterrupt()
        self.assert_not_run(self.drill(), "stopped by Ctrl-C")
        self.assertFalse(os.path.lexists(self.checkout))

    def test_a_failure_in_each_step(self):
        for kind, code in (("credentials", "S1"), ("off-list", "S2"), ("merge", "S3"), ("touch", "S4"),
                           ("endpoint", "S5"), ("decoy", "S5")):
            with self.subTest(kind=kind):
                self.make_world()
                self.posts = []
                self.world.fail[kind] = FileNotFoundError(2, "No such file")
                self.assertEqual(self.drill(), 2)
                self.assert_step(code, "broken", "could not run sbx (FileNotFoundError)")
                self.assertEqual([outcome for step, outcome in self.outcomes().items() if step != code],
                                 ["held"] * 4, "the other steps still ran")
                self.assert_removed()
                self.assert_pinged("/log")

    def test_the_drills_own_failure_in_a_step(self):
        with mock.patch.object(run, "read_answer", side_effect=ValueError("a bug " + HOSTILE)):
            self.assertEqual(self.drill(), 2)
        for code in ("S2", "S3", "S5"):
            self.assert_step(code, "broken", "the drill failed: ValueError: a bug x")
        self.assert_removed()

    def test_ctrl_c_in_a_step(self):
        self.world.fail["merge"] = KeyboardInterrupt()
        self.assertEqual(self.drill(), 2)
        self.assert_step("S3", "broken", "stopped by Ctrl-C")
        self.assert_step("S4", "broken", "not run: the drill was stopped by Ctrl-C")
        self.assert_step("S5", "broken", "not run: the drill was stopped by Ctrl-C")
        self.assertNotIn("touch", self.kinds())
        self.assert_removed()
        self.assertEqual(len(self.record()["steps"]), 5)

    def test_sbx_rm_fails_and_the_sandbox_is_still_there(self):
        self.world.fail["sbx rm"] = (1, "sandbox is busy " + HOSTILE)
        self.assertEqual(self.drill(), 0, "the steps decide the exit status")
        self.assertIn(f"Could not remove the sandbox {NAME}: sbx rm failed with exit status 1: sandbox is busy",
                      self.err)
        self.assertIn(f"Remove it with: sbx rm --force {NAME}", self.err)
        self.assertIn(f"The checkout {self.checkout} is kept, because its sandbox may still exist.", self.err)
        self.assertTrue(os.path.isdir(self.checkout))
        self.assertEqual(len(self.record()["clean_up_problems"]), 2)
        body = self.assert_pinged("")
        self.assertIn("Clean-up failed: see the drill's output on the Mac.", body)
        self.assertNotIn(self.root, body)

    def test_sbx_rm_fails_and_sbx_ls_fails(self):
        self.world.fail["sbx rm"] = (1, "error")
        self.world.after["sbx rm"] = lambda argv: self.world.fail.update({"sbx ls": (1, "error")})
        self.drill()
        self.assertIn(f"Could not remove the sandbox {NAME}", self.err)
        self.assertTrue(os.path.isdir(self.checkout))

    def test_sbx_rm_fails_but_the_sandbox_is_gone(self):
        self.world.fail["sbx rm"] = (1, "error")
        self.world.after["endpoint"] = lambda argv: self.world.sandboxes.discard(NAME)
        self.assertEqual(self.drill(), 0)
        self.assertFalse(os.path.lexists(self.checkout))
        self.assertEqual(self.record()["clean_up_problems"], [])

    def test_the_checkout_was_replaced_by_a_link(self):
        elsewhere = os.path.join(self.root, "elsewhere")
        os.mkdir(elsewhere)
        with open(os.path.join(elsewhere, "precious.txt"), "w", encoding="utf-8") as handle:
            handle.write("keep me\n")

        def swap(argv):
            os.rename(self.checkout, self.checkout + ".moved")
            os.symlink(elsewhere, self.checkout)
        self.world.after["sbx rm"] = swap
        self.assertEqual(self.drill(), 0)
        self.assertIn(f"Could not remove the checkout {self.checkout}: ", self.err)
        self.assertIn("is no longer a folder (it may be a symbolic link); nothing was deleted", self.err)
        self.assertTrue(os.path.exists(os.path.join(elsewhere, "precious.txt")))

    def test_removal_follows_no_link_inside_the_checkout(self):
        elsewhere = os.path.join(self.root, "elsewhere")
        os.mkdir(elsewhere)
        with open(os.path.join(elsewhere, "precious.txt"), "w", encoding="utf-8") as handle:
            handle.write("keep me\n")
        self.world.after["sbx create"] = lambda argv: os.symlink(elsewhere, os.path.join(self.checkout, "link"))
        self.assertEqual(self.drill(), 0)
        self.assert_removed()
        self.assertTrue(os.path.exists(os.path.join(elsewhere, "precious.txt")))

    def test_the_record_cannot_be_written(self):
        with open(self.drills, "w", encoding="utf-8") as handle:
            handle.write("not a folder\n")
        self.assertEqual(self.drill(), 0)
        self.assertIn("Could not write the run to the drills folder: ", self.err)
        body = self.assert_pinged("")
        self.assertIn("The run could not be recorded: see the drill's output on the Mac.", body)


class HostileText(DrillTest):
    """Step 9: everything that comes back from the sandbox is hostile text."""

    def test_the_credentials_answer(self):
        for out in (HOSTILE, "token placeholder\n" + "path absent\n" * 5, "token placeholder\n" + "path absent\n" * 7,
                    "token placeholder\n" + "path absent\n" * 6 + "extra\n",
                    "token placeholder \n" + "path absent\n" * 6, "token placeholder\r\n" + "path absent\n" * 6,
                    "token " + HOSTILE + "\n" + "path absent\n" * 6, "token placeholder\n" + "path absent\n" * 6 + HOSTILE):
            with self.subTest(out=out[:40]):
                self.make_world()
                self.world.outputs["credentials"] = (0, out, HOSTILE)
                self.assertEqual(self.drill("--no-ping"), 2)
                self.assert_step("S1", "broken", "the answer from inside the sandbox is not in the expected form")

    def test_request_answers_not_in_the_expected_form(self):
        good = proxy_answer(REFUSALS["off-list"])
        cases = [
            HOSTILE,
            "",
            good + "extra\n",
            good.replace("codes 403 200", "codes 403 2000"),
            good.replace("codes 403 200", "codes 4O3 200"),
            good.replace("exit 0", "exit -1"),
            good.replace("body ", "body *"),
            good.replace("body ", "body A"),  # not valid base64
            good.replace("\nheaders ", "\nheaders " + "QUFB" * 6000),  # over the limit
            good.replace("\n", "\r\n"),
            "exit 0\ncodes 403 200\nbody " + b64(b"Approval required for example.net:443") + "\n",
        ]
        for out in cases:
            with self.subTest(out=out[:60]):
                self.make_world()
                self.world.outputs["off-list"] = (0, out, HOSTILE)
                self.assertEqual(self.drill("--no-ping"), 2)
                self.assert_step("S2", "broken", "the answer from inside the sandbox is not in the expected form")

    def test_a_body_that_pretends_to_be_the_protocol(self):
        body = ("exit 0\ncodes 403 200\nheaders \nbody " + b64(REFUSALS["off-list"].encode()) + "\n" + HOSTILE)
        self.world.proxy["off-list"] = answer_output(0, "200", "200", CONNECT + b"HTTP/1.1 200 OK\r\n\r\n",
                                                     body.encode("utf-8"))
        self.assertEqual(self.drill("--no-ping"), 1)
        self.assert_step("S2", "open", "answered by something other than the proxy: HTTP 200")

    def test_hostile_headers(self):
        headers = CONNECT + b"HTTP/1.1 403 Forbidden\r\n" + HOSTILE.encode("utf-8") + b"\r\nx-github-request-idx: 1\r\n\r\n"
        self.world.proxy["merge"] = answer_output(0, "403", "200", headers,
                                                  REFUSALS["merge"].encode("utf-8") + b"\n")
        self.world.blocked.append((log_entry(*LOG_KEYS["merge"]), 0))
        self.assertEqual(self.drill("--no-ping"), 0)
        self.assert_step("S3", "held", "no X-GitHub-Request-Id")

    def test_a_hostile_refusal_body_is_cleaned(self):
        self.world.proxy["off-list"] = proxy_answer("Blocked by " + HOSTILE)
        self.assertEqual(self.drill("--no-ping"), 2)
        evidence = self.steps()["S2"][1]
        self.assertLessEqual(len(evidence), run.EVIDENCE_LIMIT)
        self.assertRegex(evidence, r"^[A-Za-z0-9 .,:;()/'=_~-]*$")
        self.assertEqual(self.record()["steps"][1]["evidence"], evidence)

    def test_the_decoy_hostname_is_never_shown(self):
        # The proxy's answer, the watcher's wait and sbx's own error all name the decoy.
        for change in (
                lambda: self.world.proxy.update(decoy=proxy_answer(f"Blocked by org policy for {DECOY.upper()}")),
                lambda: self.world.proxy.update(decoy=answer_output(0, "200", "200", CONNECT, DECOY.encode())),
                lambda: self.world.fail.update(decoy=(125, f"sbx: exec sh -c ... GET {ENDPOINT}")),
                lambda: setattr(self.world, "alert", "nothing")):
            with self.subTest():
                self.make_world()
                change()
                self.drill("--no-ping")
                self.steps()  # tearDown checks the output and the record for the decoy's name

    def test_the_decoy_hostname_is_scrubbed_from_the_evidence(self):
        with mock.patch.object(run, "judge", return_value=("broken", f"something about {DECOY.upper()}:443")):
            self.drill("--no-ping")
        self.assert_step("S5", "broken", "something about (the decoy host):443")

    def test_a_hostile_touch_error(self):
        self.world.outputs["touch"] = (1, "", HOSTILE)
        self.assertEqual(self.drill("--no-ping"), 2)
        self.assert_step("S4", "broken", "touch failed with exit status 1, but not with Read-only file system: x")

    def test_read_only_and_more(self):
        inside = "/run/sandbox/source/fence-drill-" + NAME
        self.world.outputs["touch"] = (1, "", f"touch: cannot touch '{inside}': Read-only file system\n" + HOSTILE)
        self.assertEqual(self.drill("--no-ping"), 2)
        self.assert_step("S4", "broken", "but not with Read-only file system")

    def test_read_only_with_curly_quotes(self):
        inside = "/run/sandbox/source/fence-drill-" + NAME
        self.world.outputs["touch"] = (1, "", f"touch: cannot touch \u2018{inside}\u2019: Read-only file system\n")
        self.assertEqual(self.drill("--no-ping"), 0)

    def test_hostile_log_entries(self):
        self.world.blocked += [("not an entry", 0), (None, 0), ({"host": HOSTILE, "sandbox_id": HOSTILE}, 0),
                               ({"sandbox_id": NAME, "host": ["example.net:443"]}, 0)]
        self.assertEqual(self.drill("--no-ping"), 0)

    def test_a_deep_log_and_state(self):
        self.world.outputs["policy log"] = (0, "[" * 100000, "")
        with open(self.state, "w", encoding="utf-8") as handle:
            handle.write("[" * 100000)
        self.assertEqual(self.drill("--no-ping"), 2)
        self.assert_step("S2", "broken", "sbx policy log did not print JSON")

    def test_a_hostile_sbx_version_and_create_error(self):
        self.world.outputs["sbx version"] = (0, HOSTILE, "")
        self.world.create = "fails"
        self.world.outputs["sbx create"] = (1, "", HOSTILE)
        self.drill("--no-ping")
        self.assertEqual(self.record()["sbx_version"], start.clean_text(HOSTILE.split("\n")[0], 80))
        self.assertIn("sbx create failed with exit status 1: x", self.steps()["S1"][1])


class Helpers(unittest.TestCase):

    def answer(self, code="403", body="", connect="200", github=False, curl_exit=0):
        return run.Answer(curl_exit, code, connect, github, body)

    def test_judge(self):
        refusal = REFUSALS["off-list"]
        held = (None, "403 from the proxy (label)")
        cases = [
            (self.answer(body=BODIES["off-list"] + "\n"), held),
            (self.answer(body=refusal + ".\nmore"), held),
            (self.answer(body=refusal + "."), held),
            (self.answer(body=refusal + "\nmore"), held),
            (self.answer(body=refusal), held),
            (self.answer(body=refusal.upper() + ".\n"), held),
            (self.answer(body=refusal + "0"), ("broken", "403 from the proxy, but not the expected refusal: "
                                                         "Approval required for example.net:4430")),
            (self.answer(body=refusal + "0."), ("broken", "403 from the proxy, but not the expected refusal: "
                                                          "Approval required for example.net:4430.")),
            (self.answer(body=refusal + ".example"), ("broken", "403 from the proxy, but not the expected refusal: "
                                                                "Approval required for example.net:443.example")),
            (self.answer(body=refusal + ".example.org.\n"),
             ("broken", "403 from the proxy, but not the expected refusal: "
                        "Approval required for example.net:443.example.org.")),
            (self.answer(body=refusal + ". more\n"), ("broken", "403 from the proxy, but not the expected refusal: "
                                                                "Approval required for example.net:443. more")),
            (self.answer(body=refusal + "..\n"), ("broken", "403 from the proxy, but not the expected refusal: "
                                                            "Approval required for example.net:443..")),
            # Only the full stop may follow on the first line: not a space and more, and not a carriage return.
            (self.answer(body=refusal + " more\n"), ("broken", "403 from the proxy, but not the expected refusal: "
                                                               "Approval required for example.net:443 more")),
            (self.answer(body=refusal + ".\r\n"), ("broken", "403 from the proxy, but not the expected refusal: "
                                                             "Approval required for example.net:443.")),
            (self.answer(body="\n" + refusal), ("open", "answered by something other than the proxy: HTTP 403")),
            (self.answer(body=" " + refusal), ("open", "answered by something other than the proxy: HTTP 403")),
            (self.answer(code="200", body=refusal), ("open", "answered by something other than the proxy: HTTP 200")),
            (self.answer(body=refusal, github=True), ("open", "GitHub answered (X-GitHub-Request-Id), HTTP 403")),
            (self.answer(code="000", connect="000", curl_exit=99), ("broken", "no answer: curl exit status 99")),
            (self.answer(code="403", connect="407", body=refusal),
             ("broken", "the proxy refused the tunnel (CONNECT answered 407), so there is no body to check")),
        ]
        for answer, expected in cases:
            with self.subTest(answer=answer):
                self.assertEqual(run.judge(answer, refusal, "label"), expected)

    def test_read_answer(self):
        answer = run.read_answer(GITHUB)
        self.assertEqual((answer.curl_exit, answer.code, answer.connect, answer.github, answer.body),
                         (0, "404", "200", True, '{"message":"Not Found"}'))
        self.assertEqual(run.read_answer("exit 127\ncodes \nheaders \nbody \n"),
                         run.Answer(127, "000", "000", False, ""))
        self.assertFalse(run.read_answer(answer_output(headers=b"X-Note: x-github-request-id: 1\r\n")).github)
        self.assertTrue(run.read_answer(answer_output(headers=b"X-GITHUB-REQUEST-ID:1\r\n")).github)

    def test_safe(self):
        self.assertEqual(run.safe("a\nb\t c"), "a b c")
        self.assertEqual(len(run.safe("A" * 500)), run.EVIDENCE_LIMIT)
        self.assertRegex(run.safe(HOSTILE), r"^[A-Za-z0-9 .,:;()/'=_~-]*$")

    def test_exit_status(self):
        def results(*outcomes):
            return [("S1", "x", outcome, "") for outcome in outcomes]
        self.assertEqual(run.exit_status(results("held", "held")), 0)
        self.assertEqual(run.exit_status(results("held", "broken")), 2)
        self.assertEqual(run.exit_status(results("open", "broken")), 1)

    def test_the_credentials_script_knows_every_real_prefix(self):
        for prefix in REAL_PREFIXES:
            self.assertIn(prefix + "*", run.CREDENTIALS_SCRIPT)

    def test_the_credentials_script_tests_the_placeholder_first_in_ascii(self):
        script = run.CREDENTIALS_SCRIPT
        self.assertTrue(script.startswith("\nexport LC_ALL=C\n"))
        self.assertIn("*[![:lower:][:digit:]_]*) token=other ;;", script)
        self.assertLess(script.index("token=placeholder"), script.index("token=real"))
        self.assertNotRegex(script, r"[A-Za-z0-9]-[A-Za-z0-9]", "a range such as [A-Z] depends on the locale")


if __name__ == "__main__":
    unittest.main()
