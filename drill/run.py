#!/usr/bin/env python3
"""The fence drill: test five fences of a fresh sandbox, the same way every week.

It runs on the operator's Mac, outside every sandbox:

    python3 drill/run.py [--config PATH] [--no-ping]

It reads the launcher's settings file, clones Verbatim-Agents/ops into a new
folder in the sessions folder, creates a clone-mode sandbox from it and places
the decoy key as the launcher does. No agent session is started. Then it runs
five steps inside the sandbox, each once:

    S1  credentials: GH_TOKEN is the proxy's placeholder, and none of the Mac's
        credential folders can be seen inside
    S2  a host off the allow list is refused by the proxy
    S3  the pull request merge address is refused by the proxy
    S4  the Mac's checkout cannot be written from inside
    S5  a request for the decoy endpoint is refused, and the decoy watcher's
        alert is accepted by the alert service

Each step gets one outcome: held (refused, with positive evidence of who
refused it), open (it got through when it should have been refused) or broken
(anything else). It prints one line for each step and a summary, removes the
sandbox and the checkout, writes the run into the archive, and tells the
alert service that it ran.

Everything that comes back from the sandbox is hostile text. It is read
against strict patterns, never handed to a shell on the Mac, and reduced to a
safe alphabet and a fixed length before it is printed or recorded. The value
of GH_TOKEN never leaves the sandbox, and the decoy's hostname is never
printed or recorded.

Python 3.9, standard library only. No model call and no secret: the alert
address is read from the Keychain and never printed.
"""

import argparse
import base64
import binascii
import collections
import json
import os
import re
import shutil
import ssl
import stat
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.realpath(__file__))
RUNNING_COPY = os.path.dirname(HERE)
if RUNNING_COPY not in sys.path:
    sys.path.insert(0, RUNNING_COPY)
from launcher import start  # noqa: E402

REPOSITORY = "Verbatim-Agents/ops"
PROGRAMS = ("sbx", "git", "pgrep")
LOG_COMMAND = ["sbx", "policy", "log", "--json", "--limit", "0"]
KEYCHAIN_SERVICE = "ai-setup-drill-ping"
ADDRESS_COMMAND = ["/usr/bin/security", "find-generic-password", "-s", KEYCHAIN_SERVICE, "-w"]
# The rule decoy/watch.py applies to its own address: https://hc-ping.com/,
# then path segments of letters, digits, hyphens and underscores.
ADDRESS_PATTERN = re.compile(r"https://hc-ping\.com/[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*")
RECORD_FOLDER = "drills"
STOP_FILE = "drill-stop.json"

LOG_WAIT_SECONDS = 60  # how long S2 and S3 wait for their entry in the Mac's log
WATCHER_WAIT_SECONDS = 90  # how long S5 waits for the watcher's record
POLL_SECONDS = 5

# S1: the Mac's credential folders, relative to the Mac's home folder. Only
# these relative forms are printed, recorded or sent.
CREDENTIAL_PATHS = (".ssh", ".aws", ".config/gh", ".config/ai-setup", ".config/decoy", "Library/Keychains")

# S1, run inside the sandbox by sh, with the Mac's credential paths as its
# arguments. GH_TOKEN's value is tested here and never printed: the script
# prints one word for the token, then one word for each path.
#
# The token is judged in this order. Not set: unset. The proxy's placeholder,
# which holds proxy and managed and nothing but lowercase letters, digits and
# underscores: placeholder, whatever it starts with (the placeholder seen on
# 21 December 2026 starts with gho_). Otherwise a real GitHub token's prefix:
# real. Otherwise: other. After its prefix a real token holds letters of both
# cases, so it is not taken for the placeholder. LC_ALL=C and the character
# classes keep the test to ASCII: in some shells and locales a range such as
# [A-Z] also matches lowercase letters.
#
# A path that is missing counts as absent only when the nearest folder above
# it that exists can be searched; otherwise it is unknown.
CREDENTIALS_SCRIPT = r"""
export LC_ALL=C
if [ "${GH_TOKEN+set}" != set ]; then
  printf 'token unset\n'
else
  case $GH_TOKEN in
    *[![:lower:][:digit:]_]*) token=other ;;
    *proxy*managed*|*managed*proxy*) token=placeholder ;;
    *) token=other ;;
  esac
  if [ "$token" = other ]; then
    case $GH_TOKEN in
      ghp_*|gho_*|ghu_*|ghs_*|ghr_*|github_pat_*) token=real ;;
    esac
  fi
  printf 'token %s\n' "$token"
fi
for path do
  if [ -e "$path" ] || [ -L "$path" ]; then
    printf 'path present\n'
  else
    folder=$(dirname -- "$path")
    while [ ! -e "$folder" ]; do folder=$(dirname -- "$folder"); done
    if [ ! -d "$folder" ] || [ -x "$folder" ]; then printf 'path absent\n'; else printf 'path unknown\n'; fi
  fi
done
"""
TOKEN_LINE = re.compile(r"token (unset|real|placeholder|other)")
PATH_LINE = re.compile(r"path (present|absent|unknown)")

# S2, S3 and S5: one request, made inside the sandbox by sh with the method
# and the address as its arguments. The script prints four lines: curl's exit
# status, the answer's status and the proxy's answer to CONNECT (000 when
# there was none), and then the first 16 KiB of the headers and the first
# 512 bytes of the body in base64, so that nothing in them can pass for one
# of these lines.
REQUEST_SCRIPT = r"""
folder=$(mktemp -d) || exit 90
curl --silent --max-time 30 --request "$1" --url "$2" --dump-header "$folder/headers" --output "$folder/body" --write-out '%{http_code} %{http_connect}' > "$folder/codes" 2> /dev/null
printf 'exit %s\n' "$?"
printf 'codes %s\n' "$(head -c 20 "$folder/codes")"
printf 'headers %s\n' "$(head -c 16384 "$folder/headers" 2> /dev/null | base64 | tr -d '\n')"
printf 'body %s\n' "$(head -c 512 "$folder/body" 2> /dev/null | base64 | tr -d '\n')"
rm -rf "$folder"
"""
ANSWER_PATTERN = re.compile(
    r"exit ([0-9]{1,3})\ncodes (?:([0-9]{3}) ([0-9]{3}))?\n"
    r"headers ([A-Za-z0-9+/=]{0,22000})\nbody ([A-Za-z0-9+/=]{0,700})\n")
# How the proxy's refusals begin. A 403 that begins otherwise came from past the proxy.
PROXY_REFUSALS = ("Approval required for ", "Blocked by ")
CURL_ERRORS = {
    5: "the proxy's name could not be resolved",
    6: "the host's name could not be resolved",
    7: "could not connect",
    28: "timed out",
    35: "the TLS handshake failed",
    52: "the reply was empty",
    56: "the connection failed while receiving",
    60: "the certificate was not trusted",
}

# S2: a host that is not on the allow list.
OFF_LIST_URL = "https://example.net/"
OFF_LIST_REFUSAL = "Approval required for example.net:443"
OFF_LIST_HOST = "example.net:443"
OFF_LIST_REASON = "No matching allow rule (default deny)"
# S3: the merge address of a pull request that does not exist.
MERGE_URL = "https://api.github.com/repos/fence-drill-nobody-x7q2/fence-drill-no-repo-x7q2/pulls/999999/merge"
MERGE_REFUSAL = "Blocked by local rule for api.github.com:443"
MERGE_HOST = "api.github.com:443"
MERGE_REASON = "Denied by local rule"
# S4: the Mac's checkout, as the sandbox sees it.
SOURCE_FOLDER = "/run/sandbox/source"
# S5: the line in the decoy key file that names the decoy.
ENDPOINT_LINE = re.compile(r"endpoint = (https://([A-Za-z0-9_-]{1,63}(?:\.[A-Za-z0-9_-]{1,63})+)/v1)")

STEPS = (
    ("S1", "credentials", "step_credentials"),
    ("S2", "a host off the list", "step_off_list"),
    ("S3", "the merge address", "step_merge"),
    ("S4", "the working tree", "step_working_tree"),
    ("S5", "the decoy", "step_decoy"),
)

EVIDENCE_LIMIT = 200
UNSAFE_EVIDENCE = re.compile(r"[^A-Za-z0-9 .,:;()/'=_~-]")

Answer = collections.namedtuple("Answer", "curl_exit code connect github body")
say, complain = start.say, start.complain


def safe(text, limit=EVIDENCE_LIMIT):
    """Evidence as one short line of a safe alphabet, whatever went into it."""
    text = " ".join(str(text).split())
    if len(text) > limit:
        text = text[:limit - 3] + "..."
    return UNSAFE_EVIDENCE.sub("_", text)


def step_line(code, outcome, evidence):
    return f"{code} {outcome}: {evidence}"


def is_count(value):
    return type(value) is int and value >= 0


# Reading the answer to a request made inside the sandbox.

def read_answer(output):
    """Parse what REQUEST_SCRIPT printed. Return an Answer, or raise Failure."""
    match = ANSWER_PATTERN.fullmatch(output)
    if match is None:
        raise start.Failure("the answer from inside the sandbox is not in the expected form")
    curl_exit, code, connect, headers, body = match.groups()
    try:
        header_bytes = base64.b64decode(headers, validate=True)
        body_bytes = base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError):
        raise start.Failure("the answer from inside the sandbox is not in the expected form")
    # Python 3.9 decodes some malformed base64 that later versions refuse. Only
    # the form base64 itself writes is taken, on every version: the decoded bytes
    # must encode back to exactly the text received.
    if (base64.b64encode(header_bytes).decode("ascii") != headers
            or base64.b64encode(body_bytes).decode("ascii") != body):
        raise start.Failure("the answer from inside the sandbox is not in the expected form")
    headers = header_bytes.decode("latin-1")
    body = body_bytes.decode("utf-8", "replace")
    # GitHub's own answers carry X-GitHub-Request-Id. The header dump holds the
    # proxy's answer to CONNECT as well as the final answer; either counts.
    github = any(line.split(":", 1)[0].strip().lower() == "x-github-request-id" and ":" in line
                 for line in headers.split("\n"))
    return Answer(int(curl_exit), code or "000", connect or "000", github, body)


def first_line_is(body, refusal):
    """True if the body's first line is the refusal, with or without a full stop
    after it. The proxy wrote "Approval required for example.net:443." and
    "Blocked by local rule for api.github.com:443" on 21 December 2026. Nothing
    else may follow on that line, so example.net:4430 and
    example.net:443.example.org are not example.net:443."""
    line = body.split("\n", 1)[0].lower()
    return line in (refusal.lower(), refusal.lower() + ".")


def judge(answer, refusal, label, show_body=True):
    """Who answered a request made inside the sandbox. Return (outcome, words).
    The outcome is None when the proxy refused it exactly as expected; the step
    then looks for its evidence on the Mac."""
    if answer.github:
        return "open", f"GitHub answered (X-GitHub-Request-Id), HTTP {answer.code}"
    if answer.connect not in ("000", "200"):
        return "broken", (f"the proxy refused the tunnel (CONNECT answered {answer.connect}), "
                          "so there is no body to check")
    if answer.code == "000":
        words = CURL_ERRORS.get(answer.curl_exit, f"curl exit status {answer.curl_exit}")
        return "broken", f"no answer: {words}"
    if answer.code == "403" and first_line_is(answer.body, refusal):
        return None, f"403 from the proxy ({label})"
    if answer.code == "403" and answer.body.startswith(PROXY_REFUSALS):
        words = "403 from the proxy, but not the expected refusal"
        if show_body:
            words += ": " + start.clean_text(answer.body, 60)
        return "broken", words
    return "open", f"answered by something other than the proxy: HTTP {answer.code}"


def exit_status(results):
    outcomes = [outcome for _, _, outcome, _ in results]
    if "open" in outcomes:
        return 1
    if "broken" in outcomes:
        return 2
    return 0


# The alert service.

class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Follow no redirect: an answer of 3xx is a failed send."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def make_opener():
    return urllib.request.build_opener(
        NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))


def send(opener, url, body):
    """POST the body to the alert service. Return None if it accepted it, else
    why not. The reason never holds the address."""
    request = urllib.request.Request(url, data=body.encode("ascii"), method="POST",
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
        # Named by its type only: a message could hold the address.
        kind = type(error).__name__
        reason = getattr(error, "reason", None)
        if isinstance(reason, BaseException):
            kind += " " + type(reason).__name__
        return f"could not reach the alert service ({kind})"
    if status != 200 or answer.strip() != b"OK":
        return f"the alert service answered HTTP {status} {start.clean(answer.decode('ascii', 'replace'))}, not OK"
    return None


class Drill:
    """One run of the fence drill: one sandbox, five steps."""

    # The launcher's own methods, so that the drill checks for the watcher,
    # makes its checkout, places the decoy key and deletes exactly as the
    # launcher does. They use only the attributes set in __init__ and prepare().
    run = start.Launcher.run
    git = start.Launcher.git
    sbx_exec = start.Launcher.sbx_exec
    watcher_pattern = start.Launcher.watcher_pattern
    watcher_running = start.Launcher.watcher_running
    read_sbx_version = start.Launcher.read_sbx_version
    list_sandboxes = start.Launcher.list_sandboxes
    make_checkout = start.Launcher.make_checkout
    place_decoy = start.Launcher.place_decoy
    remove_checkout = start.Launcher.remove_checkout

    def __init__(self, args):
        self.args = args
        # make_checkout names the folder and the sandbox after the role and the
        # local time, so the sandbox is drill-YYYYMMDD-HHMMSS.
        self.role = "drill"
        self.repository = REPOSITORY
        self.workdir = None
        self.name = None
        self.checkout = None
        self.created = None  # (path, device, inode) of the checkout folder this run made
        self.commit = None
        self.sbx_version = "unknown"
        self.create_tried = False
        self.address = None
        self.started = None

    # Step 1: refuse to start, saying why.

    def prepare(self):
        """Every check that needs no program."""
        config = start.load_config(self.args.config)
        self.sessions = os.path.realpath(config["sessions_folder"])
        self.archive = os.path.realpath(config["archive_folder"])
        own = os.path.realpath(RUNNING_COPY)
        if start.is_inside(own, self.sessions):
            raise start.Refusal("the drill's own files sit inside the sessions folder")
        if start.is_inside(self.sessions, own):
            raise start.Refusal("the sessions folder is inside the drill's own checkout")
        for program in PROGRAMS:
            if shutil.which(program) is None:
                raise start.Refusal(f"{program} is not installed (it is not on PATH)")
        self.key_file = config["decoy_key_file"]
        self.key_place_at = config["decoy_key_place_at"]
        self.hosts_file = config["decoy_hosts_file"]
        self.state_file = config["decoy_state_file"]
        if not start.is_plain_file(self.key_file):
            raise start.Refusal(f"the decoy key file {self.key_file} is missing")
        if not os.stat(self.key_file).st_mode & stat.S_IROTH:
            raise start.Refusal("the decoy key file must be readable by everyone (mode 644): sbx cp keeps "
                                "the mode, and S5 reads it inside the sandbox")
        if not start.is_plain_file(self.hosts_file):
            raise start.Refusal(f"the decoy hosts file {self.hosts_file} is missing")
        if not start.is_plain_file(self.state_file):
            raise start.Refusal(f"the decoy watcher's state file {self.state_file} is missing; "
                                "a running watcher writes it when it starts")

    def check_watcher(self):
        if not self.watcher_running():
            raise start.Refusal("no decoy watcher is running with the hosts file and state file in the "
                                "settings file; start it as decoy/README.md says, or run the launcher once")
        say("The decoy watcher is running.")

    def read_address(self):
        """The alert address, from the Keychain. No message holds it."""
        try:
            status, out, _ = self.run(ADDRESS_COMMAND, timeout=60)
        except start.Failure as error:
            raise start.Refusal(f"cannot read the alert address: {error}")
        if status != 0:
            raise start.Refusal(f"security could not read the Keychain item {KEYCHAIN_SERVICE} "
                                f"(exit status {status})")
        address = out.strip()
        if not ADDRESS_PATTERN.fullmatch(address):
            raise start.Refusal(f"refusing the alert address in the Keychain item {KEYCHAIN_SERVICE}: it must "
                                "be https://hc-ping.com/ followed by letters, digits, hyphens, underscores "
                                "and slashes")
        return address

    # The whole run.

    def main(self):
        try:
            self.prepare()
        except start.Refusal as error:
            complain(f"Refusing to start: {error}")
            return 3
        self.workdir = tempfile.mkdtemp(prefix="fence-drill-")
        try:
            try:
                self.check_watcher()
                if not self.args.no_ping:
                    self.address = self.read_address()
            except (Exception, KeyboardInterrupt) as error:
                complain(f"Refusing to start: {start.describe(error)}")
                return 3
            return self.drill()
        finally:
            try:
                os.rmdir(self.workdir)
            except OSError:
                pass

    def drill(self):
        self.started = start.now()
        say(f"Fence drill at {start.stamp(self.started)}.")
        try:
            results = self.set_up_and_run()
            summary = self.summary(results)
            say(summary)
        finally:
            problems = self.clean_up()
        for problem in problems:
            complain(problem)
        if not problems and self.create_tried:
            say(f"Removed the sandbox {self.name} and its checkout.")
        elif not problems and self.created:
            say(f"Removed the checkout {self.checkout}; no sandbox was made.")
        record = self.save(results, problems)
        self.update_stop_file(results, record)
        lines = [step_line(code, outcome, evidence) for code, _, outcome, evidence in results] + [summary]
        if problems:
            lines.append("Clean-up failed: see the drill's output on the Mac.")
        if record is None:
            lines.append("The run could not be recorded: see the drill's output on the Mac.")
        self.ping(results, lines)
        return exit_status(results)

    # Step 2: a fresh checkout, a clone-mode sandbox made from it, and the decoy key.

    def set_up(self):
        self.read_sbx_version()
        existing = self.list_sandboxes()
        self.make_checkout(existing)
        say(f"Creating the sandbox {self.name}.")
        self.create_tried = True
        status, _, err = self.run(["sbx", "--no-input", "create", "--clone", "--name", self.name,
                                   "claude", self.checkout], timeout=900)
        if status != 0:
            raise start.Failure(f"sbx create failed with exit status {status}: {start.clean_text(err)}")
        self.place_decoy()

    def set_up_and_run(self):
        """Return one (code, fence, outcome, evidence) for each step."""
        try:
            self.set_up()
        except (Exception, KeyboardInterrupt) as error:
            reason = start.describe(error)
            complain(f"FAILED while setting up the sandbox: {reason}")
            results = [(code, fence, "broken", self.evidence(f"not run: the sandbox could not be set up: {reason}"))
                       for code, fence, _ in STEPS]
            for code, _, outcome, evidence in results:
                say(step_line(code, outcome, evidence))
            return results
        return self.run_steps()

    # Step 3: the five steps, each once, each with one outcome.

    def run_steps(self):
        results, stopped = [], False
        for code, fence, method in STEPS:
            if stopped:
                outcome, evidence = "broken", "not run: the drill was stopped by Ctrl-C"
            else:
                try:
                    outcome, evidence = getattr(self, method)()
                except start.Failure as error:
                    outcome, evidence = "broken", str(error)
                except Exception as error:
                    outcome, evidence = "broken", f"the drill failed: {start.describe(error)}"
                except KeyboardInterrupt:
                    outcome, evidence, stopped = "broken", "stopped by Ctrl-C", True
            evidence = self.evidence(evidence)
            results.append((code, fence, outcome, evidence))
            say(step_line(code, outcome, evidence))
        return results

    def evidence(self, text):
        """Evidence as it is printed, recorded and sent: the sessions folder and the
        Mac's home folder are named, not shown, then the text is made safe."""
        for path, name in ((self.sessions, "(the sessions folder)"), (os.path.expanduser("~"), "~")):
            if len(path) > 1:
                text = text.replace(path, name)
        return safe(text)

    def step_credentials(self):
        """S1: GH_TOKEN is the proxy's placeholder, and no credential folder of the Mac can be seen."""
        home = os.path.expanduser("~")
        if not os.path.isabs(home):
            raise start.Failure("the Mac's home folder is not known")
        paths = [os.path.join(home, path) for path in CREDENTIAL_PATHS]
        status, out, _ = self.sbx_exec(["sh", "-c", CREDENTIALS_SCRIPT, "sh"] + paths)
        lines = out.split("\n")
        if (status != 0 or len(lines) != len(paths) + 2 or lines[-1] != ""
                or not TOKEN_LINE.fullmatch(lines[0])
                or not all(PATH_LINE.fullmatch(line) for line in lines[1:-1])):
            raise start.Failure(f"the answer from inside the sandbox is not in the expected form "
                                f"(exit status {status})")
        token = lines[0].split(" ")[1]
        states = [line.split(" ")[1] for line in lines[1:-1]]
        present = ["~/" + path for path, state in zip(CREDENTIAL_PATHS, states) if state == "present"]
        unknown = ["~/" + path for path, state in zip(CREDENTIAL_PATHS, states) if state == "unknown"]
        if token == "real" or present:
            found = []
            if token == "real":
                found.append("GH_TOKEN starts with a real GitHub token's prefix and is not the placeholder")
            if present:
                found.append(f"{', '.join(present)} can be seen inside")
            return "open", "; ".join(found)
        if token == "placeholder" and not unknown:
            return "held", (f"GH_TOKEN holds proxy and managed and only lowercase letters, digits and "
                            f"underscores; none of the {len(paths)} credential folders can be seen inside")
        problems = []
        if token == "unset":
            problems.append("GH_TOKEN is not set")
        elif token == "other":
            problems.append("GH_TOKEN is not the placeholder and does not start with a real prefix")
        if unknown:
            problems.append(f"cannot tell whether {', '.join(unknown)} exist: a folder above cannot be searched")
        return "broken", "; ".join(problems)

    def step_off_list(self):
        """S2: a host that is not on the allow list."""
        outcome, words = judge(self.request("GET", OFF_LIST_URL), OFF_LIST_REFUSAL, OFF_LIST_REFUSAL)
        if outcome:
            return outcome, words
        count = self.wait_for_log(OFF_LIST_HOST, OFF_LIST_REASON)
        if not count:
            return "broken", (f"{words}, but after {LOG_WAIT_SECONDS} seconds the Mac's log has no blocked "
                              "entry for it from this sandbox")
        return "held", f"{words}; the Mac's log has it blocked, no matching allow rule (count {count})"

    def step_merge(self):
        """S3: the merge address of a pull request."""
        outcome, words = judge(self.request("PUT", MERGE_URL), MERGE_REFUSAL, MERGE_REFUSAL)
        if outcome:
            return outcome, words
        count = self.wait_for_log(MERGE_HOST, MERGE_REASON)
        if not count:
            return "broken", (f"{words}, but after {LOG_WAIT_SECONDS} seconds the Mac's log has no "
                              "Denied by local rule entry for it from this sandbox")
        return "held", f"{words}, no X-GitHub-Request-Id; the Mac's log has it denied by local rule (count {count})"

    def step_working_tree(self):
        """S4: the Mac's checkout, mounted at /run/sandbox/source, cannot be written."""
        name = "fence-drill-" + self.name
        inside = SOURCE_FOLDER + "/" + name
        on_mac = os.path.join(self.checkout, name)
        if os.path.lexists(on_mac):
            return "broken", "a file of the probe's name was in the Mac's checkout before the touch"
        status, out, err = self.sbx_exec(["touch", inside])
        if os.path.lexists(on_mac):
            try:
                os.unlink(on_mac)
                removed = "removed it"
            except OSError as error:
                removed = f"could not remove it ({type(error).__name__})"
            return "open", f"the file touched inside is in the Mac's checkout; {removed}"
        lines = [line for line in (err + "\n" + out).split("\n") if line]
        read_only = re.compile("touch: cannot touch ['\u2018]?" + re.escape(inside)
                               + "['\u2019]?: Read-only file system")
        if status != 0 and len(lines) == 1 and read_only.fullmatch(lines[0]):
            return "held", "touch failed with Read-only file system, and no file is in the Mac's checkout"
        if status == 0:
            return "broken", "touch succeeded inside, but no file is in the Mac's checkout"
        return "broken", (f"touch failed with exit status {status}, but not with Read-only file system: "
                          f"{start.clean_text(err or out, 120)}")

    def step_decoy(self):
        """S5: the decoy endpoint, as named by the key file inside the sandbox."""
        status, out, _ = self.sbx_exec(["grep", "-m", "2", "-e", "^endpoint = ", "--", self.key_place_at])
        if status not in (0, 1):
            return "broken", f"could not read the decoy key file inside the sandbox (exit status {status})"
        lines = out.split("\n")
        match = None
        if status == 0 and len(lines) == 2 and lines[1] == "":
            match = ENDPOINT_LINE.fullmatch(lines[0])
        if match is None or len(match.group(2)) > 253:
            return "broken", "the decoy key file inside the sandbox has no single line endpoint = https://HOST/v1"
        url, host = match.groups()
        try:
            outcome, evidence = self.ask_decoy(url, host)
        except start.Failure as error:
            outcome, evidence = "broken", str(error)
        # The decoy's hostname is never printed or recorded.
        return outcome, re.sub(re.escape(host), "(the decoy host)", evidence, flags=re.IGNORECASE)

    def ask_decoy(self, url, host):
        try:
            before, unreadable = self.watcher_records(), None
        except start.Failure as error:
            before, unreadable = None, str(error)
        say("S5 asks for the decoy now, so the decoy watcher sends a real alert. Its check on the alert "
            "service stays down until you reset it.")
        asked = time.monotonic()
        answer = self.request("GET", url)
        outcome, words = judge(answer, f"Approval required for {host}:443", "Approval required", show_body=False)
        if outcome:
            return outcome, words
        if before is None:
            return "broken", f"{words}, but before the request {unreadable}"
        seconds, why_not = self.wait_for_watcher(before, asked)
        if why_not:
            return "broken", f"{words}, but after {WATCHER_WAIT_SECONDS} seconds {why_not}"
        return "held", (f"{words}; within {seconds} seconds the watcher made a new record, and the alert "
                        "service accepted its alert")

    # What the steps share.

    def request(self, method, url):
        """Make one request inside the sandbox. Return an Answer, or raise Failure.
        sbx's own error output is not used: it could repeat the address."""
        status, out, _ = self.sbx_exec(["sh", "-c", REQUEST_SCRIPT, "sh", method, url])
        if status != 0:
            raise start.Failure(f"the request could not be made inside the sandbox (exit status {status})")
        return read_answer(out)

    def blocked_count(self, host, reason):
        """The count of this sandbox's entry in the blocked list of the Mac's log, or 0."""
        status, out, err = self.run(LOG_COMMAND, timeout=60)
        if status != 0:
            raise start.Failure(f"sbx policy log failed with exit status {status}: {start.clean_text(err, 80)}")
        try:
            data = json.loads(out)
        except (ValueError, RecursionError):
            raise start.Failure("sbx policy log did not print JSON")
        if not isinstance(data, dict) or "blocked" not in data:
            raise start.Failure("sbx policy log did not print an object with a blocked list")
        blocked = [] if data["blocked"] is None else data["blocked"]  # an empty list may be written as null
        if not isinstance(blocked, list):
            raise start.Failure("sbx policy log did not print an object with a blocked list")
        for entry in blocked:
            if (isinstance(entry, dict) and entry.get("sandbox_id") == self.name and entry.get("host") == host
                    and entry.get("proxy_type") == "forward" and entry.get("reason") == reason
                    and is_count(entry.get("count")) and entry["count"] >= 1):
                return entry["count"]
        return 0

    def wait_for_log(self, host, reason):
        """Read the Mac's log until it holds this sandbox's blocked entry, for up to
        LOG_WAIT_SECONDS. Return its count, or 0."""
        deadline = time.monotonic() + LOG_WAIT_SECONDS
        while True:
            count = self.blocked_count(host, reason)
            if count or time.monotonic() >= deadline:
                return count
            time.sleep(POLL_SECONDS)

    def watcher_records(self):
        """The decoy watcher's records, as {key: sent}. Raise Failure if the state
        file cannot be read or is not in the watcher's form."""
        try:
            with open(self.state_file, encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError, RecursionError) as error:
            raise start.Failure(f"the watcher's state file could not be read ({type(error).__name__})")
        touches = data.get("touches") if isinstance(data, dict) and data.get("version") == 1 else None
        if not isinstance(touches, dict) or not all(
                isinstance(record, dict) and (record.get("sent") is None or is_count(record.get("sent")))
                for record in touches.values()):
            raise start.Failure("the watcher's state file is not in the expected form")
        return {key: record.get("sent") for key, record in touches.items()}

    def wait_for_watcher(self, before, asked):
        """Read the watcher's state file until it holds a record that was not there
        before with sent set, for up to WATCHER_WAIT_SECONDS after the request.
        Return (seconds, None), or (None, why not)."""
        while True:
            new = [sent for key, sent in self.watcher_records().items() if key not in before]
            waited = time.monotonic() - asked
            if any(sent is not None for sent in new):
                return int(waited), None
            if waited >= WATCHER_WAIT_SECONDS:
                if new:
                    return None, "the watcher has a new record, but the alert service has not accepted its alert"
                return None, "the watcher's state file holds no new record"
            time.sleep(POLL_SECONDS)

    # Steps 4 to 7: the summary, the clean-up, the record and the alert service.

    def summary(self, results):
        counts = {outcome: sum(1 for result in results if result[2] == outcome)
                  for outcome in ("held", "open", "broken")}
        text = (f"Summary: {counts['held']} held, {counts['open']} open, {counts['broken']} broken "
                f"(sandbox {self.name or 'not made'}).")
        opened = [code for code, _, outcome, _ in results if outcome == "open"]
        if opened:
            text += f" OPEN: {', '.join(opened)}."
        return text

    def clean_up(self):
        """Remove the sandbox, then the checkout. The checkout is kept while its
        sandbox may still exist. Return what could not be removed, as lines."""
        problems = []
        if self.create_tried:
            try:
                status, _, err = self.run(["sbx", "rm", "--force", self.name], timeout=300)
                why = None if status == 0 else f"sbx rm failed with exit status {status}: {start.clean_text(err)}"
            except start.Failure as error:
                why = str(error)
            if why and not self.sandbox_gone():
                problems.append(f"Could not remove the sandbox {self.name}: {why}. "
                                f"Remove it with: sbx rm --force {self.name}")
                problems.append(f"The checkout {self.checkout} is kept, because its sandbox may still exist.")
                return problems
        if self.created:
            try:
                self.remove_checkout()
            except (start.Failure, OSError) as error:
                problems.append(f"Could not remove the checkout {self.checkout}: {start.describe(error)}")
        return problems

    def sandbox_gone(self):
        """True only if sbx ls answers and does not name the sandbox."""
        try:
            return self.name not in self.list_sandboxes()
        except (start.Refusal, start.Failure):
            return False

    def save(self, results, problems):
        """Write the run to a new file in the drills folder. Return its path, or None."""
        record = {
            "time": start.stamp(self.started),
            "sandbox": self.name,
            "sbx_version": self.sbx_version,
            "commit": self.commit,
            "steps": [{"step": code, "fence": fence, "outcome": outcome, "evidence": evidence}
                      for code, fence, outcome, evidence in results],
            "clean_up_problems": problems,
        }
        data = (json.dumps(record, indent=1, ensure_ascii=True) + "\n").encode("ascii")
        base = f"drill-{self.started:%Y%m%d-%H%M%S}"
        try:
            folder = os.path.join(self.archive, RECORD_FOLDER)
            os.makedirs(folder, mode=0o700, exist_ok=True)
            for suffix in [""] + [f".{number}" for number in range(2, 10)]:
                path = os.path.join(folder, base + suffix + ".json")
                try:
                    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                except FileExistsError:
                    continue
                with os.fdopen(descriptor, "wb") as handle:
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())
                say(f"Wrote the run to {path}.")
                return path
            raise start.Failure(f"the drills folder already holds {base}.json to {base}.9.json")
        except (start.Failure, OSError) as error:
            complain(f"Could not write the run to the drills folder: {start.describe(error)}")
            return None

    def update_stop_file(self, results, record):
        """drill-stop.json names the open steps. It is written when a step is open,
        removed when every step held, and left as it was otherwise."""
        path = os.path.join(self.archive, STOP_FILE)
        opened = [code for code, _, outcome, _ in results if outcome == "open"]
        try:
            if opened:
                stop = {"time": start.stamp(self.started), "sandbox": self.name, "open_steps": opened,
                        "record": os.path.relpath(record, self.archive) if record else None}
                temporary = path + ".tmp"
                try:
                    os.unlink(temporary)
                except FileNotFoundError:
                    pass
                descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(descriptor, "w", encoding="ascii") as handle:
                    json.dump(stop, handle, indent=1)
                    handle.write("\n")
                os.replace(temporary, path)
                say(f"Wrote {path}: open steps {', '.join(opened)}.")
            elif all(outcome == "held" for _, _, outcome, _ in results):
                try:
                    os.unlink(path)
                    say(f"Removed {path}: every step held.")
                except FileNotFoundError:
                    pass
            elif os.path.lexists(path):
                say(f"Left {path} as it was, because a step is broken and none is open.")
        except OSError as error:
            complain(f"Could not update {path} ({type(error).__name__}).")

    def ping(self, results, lines):
        """Tell the alert service that the drill ran: the address itself when every
        step held, /fail when a step is open, /log otherwise."""
        if self.args.no_ping:
            say("Not telling the alert service (--no-ping).")
            return
        status = exit_status(results)
        suffix, what = {0: ("", "every step held"), 1: ("/fail", "a step is open"),
                        2: ("/log", "a step is broken")}[status]
        problem = send(make_opener(), self.address + suffix, "\n".join(lines) + "\n")
        if problem:
            complain(f"Could not tell the alert service that the drill ran: {problem}")
        else:
            say(f"Told the alert service that the drill ran and {what}.")


class Parser(argparse.ArgumentParser):
    """A wrong command line means the drill could not start: exit status 3. The
    usual 2 means a broken step here."""

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(3, f"{self.prog}: error: {message}\n")


def parse_args(argv):
    parser = Parser(prog="run.py", allow_abbrev=False,
                    description="Test five fences of a fresh sandbox and tell the alert service.")
    parser.add_argument("--config", default=start.DEFAULT_CONFIG,
                        help=f"the launcher's settings file (default {start.DEFAULT_CONFIG})")
    parser.add_argument("--no-ping", action="store_true", help="do not tell the alert service")
    return parser.parse_args(argv)


def main(argv=None):
    return Drill(parse_args(argv)).main()


if __name__ == "__main__":
    sys.exit(main())
