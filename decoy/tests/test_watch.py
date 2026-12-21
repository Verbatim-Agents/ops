"""Tests for decoy/watch.py: standard library only, and no network.

Run from the repository root with: python3 -m unittest

Every outside effect is replaced. subprocess.run answers for sbx, security
and osascript from the test and records each call. The HTTPS handler records
each request and answers from the test. Any socket connection or name lookup
is recorded and fails the test. Every hostname here is an example under the
reserved .example name, and the alert address is made up.
"""

import contextlib
import copy
import http.client
import io
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
import urllib.response
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import watch  # noqa: E402

SECRET = "test-only-not-a-real-check"
ADDRESS = "https://hc-ping.com/" + SECRET
SANDBOX = "example-sandbox"
WEB = "decoy-web.example:443"
HOSTS_FILE_TEXT = "# Example decoys for tests\ndecoy-web.example\nDecoy-Lookup.example   # a name lookup only\n"
HOSTILE = "x\"'`touch /tmp/pwned`$(touch /tmp/pwned)\n;|&<>\\" + "A" * 5000
REAL_MAKE_OPENER = watch.make_opener

# The operator's sample from a test on 21 December 2026, with the made-up
# names swapped for names under .example.
with open(os.path.join(HERE, "sample-log.json"), encoding="utf-8") as handle:
    SAMPLE = json.load(handle)


def sample(*hosts):
    """The sample log, keeping of its three decoy touches only those for these hosts."""
    log = copy.deepcopy(SAMPLE)
    keep = set(hosts) | {"example.net:443"}
    log["blocked"] = [item for item in log["blocked"] if item["host"] in keep]
    return log


def entry(host, count=1, first_seen="2026-12-21T11:29:25.504227+02:00", **fields):
    item = {"sandbox_id": SANDBOX, "host": host, "proxy_type": "forward",
            "rule": "no applicable policies", "reason": "No matching allow rule (default deny)",
            "count": count, "first_seen": first_seen, "last_seen": first_seen}
    item.update(fields)
    return item


def log_of(blocked=(), allowed=()):
    return {"allowed": list(allowed), "blocked": list(blocked)}


class Stop(BaseException):
    """Ends a watcher loop in a test."""


class WatcherTest(unittest.TestCase):

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        self.hosts_file = os.path.join(self.folder, "hosts")
        self.state_file = os.path.join(self.folder, "state.json")
        self.log_file = os.path.join(self.folder, "log.json")
        with open(self.hosts_file, "w", encoding="utf-8") as handle:
            handle.write(HOSTS_FILE_TEXT)
        self.address_answer = (0, ADDRESS + "\n")
        self.sbx_answer = (0, json.dumps(sample()), "")
        self.http_answers = []
        self.commands = []
        self.requests = []
        self.network = []
        self.output = []
        for patcher in (
            mock.patch.object(watch.subprocess, "run", self.fake_run),
            mock.patch.object(watch, "make_opener", self.fake_opener),
            mock.patch.object(socket.socket, "connect", self.no_network),
            mock.patch.object(socket.socket, "connect_ex", self.no_network),
            mock.patch.object(socket, "create_connection", self.no_network),
            mock.patch.object(socket, "getaddrinfo", self.no_network),
            mock.patch.object(socket, "gethostbyname", self.no_network),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def tearDown(self):
        self.assertEqual(self.network, [], "a test used the network")
        for argv, options in self.commands:
            self.assertIsInstance(argv, list)
            self.assertFalse(options.get("shell"), "a command went through a shell")
            known = argv in (watch.LOG_COMMAND, watch.ADDRESS_COMMAND)
            self.assertTrue(known or argv[:len(watch.NOTIFY_COMMAND)] == watch.NOTIFY_COMMAND, argv)
        for text in self.output:
            self.assertNotIn(SECRET, text, "the alert address was printed")

    # The replaced outside world.

    def no_network(self, *args, **kwargs):
        self.network.append(args)
        raise OSError("no network in tests")

    def fake_run(self, argv, **options):
        self.commands.append((argv, options))
        if argv == watch.LOG_COMMAND:
            answer = self.sbx_answer
        elif argv == watch.ADDRESS_COMMAND:
            answer = self.address_answer + ("",)
        else:
            answer = (0, "", "")
        if isinstance(answer, BaseException):
            raise answer
        return subprocess.CompletedProcess(argv, *answer)

    def fake_opener(self):
        test = self

        class FakeHTTPS(urllib.request.HTTPSHandler):
            def https_open(self, request):
                test.requests.append({"url": request.full_url, "method": request.get_method(),
                                      "body": request.data.decode("ascii"),
                                      "headers": dict(request.header_items())})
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

        # The real NoRedirect, and no proxy handler, so nothing reads the
        # machine's proxy settings.
        return urllib.request.build_opener(watch.NoRedirect, urllib.request.ProxyHandler({}), FakeHTTPS())

    # Running the watcher.

    def write_log(self, log):
        with open(self.log_file, "w", encoding="utf-8") as handle:
            handle.write(log if isinstance(log, str) else json.dumps(log))

    def args(self, extra, log_file):
        argv = ["--hosts-file", self.hosts_file, "--state-file", self.state_file]
        if log_file:
            argv += ["--log-file", self.log_file]
        return argv + list(extra)

    def watch_once(self, log, *extra, log_file=True):
        """Run the watcher for one pass. Return (exit code, stdout, stderr)."""
        if log is not None:
            self.write_log(log)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = watch.main(self.args(("--once",) + extra, log_file))
        self.output += [out.getvalue(), err.getvalue()]
        return code, out.getvalue(), err.getvalue()

    def watch_loop(self, logs, *extra, log_file=True):
        """Run the watcher without --once, one pass for each log, writing the
        next log while it sleeps. Return (stdout, stderr, sleeps)."""
        logs = list(logs)
        self.write_log(logs.pop(0))
        sleeps = []

        def fake_sleep(seconds):
            sleeps.append(seconds)
            if not logs:
                raise Stop()
            self.write_log(logs.pop(0))

        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(watch.time, "sleep", fake_sleep), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(Stop):
                watch.main(self.args(extra, log_file))
        self.output += [out.getvalue(), err.getvalue()]
        return out.getvalue(), err.getvalue(), sleeps

    def alerts(self, out):
        return [line for line in out.splitlines() if re.match(r"\S+ DECOY (TOUCH|OPEN) ", line)]

    def field(self, line, name):
        return re.search(r" " + name + r"=(\S+)", line).group(1)

    def notifications(self):
        size = len(watch.NOTIFY_COMMAND)
        return [argv[size:] for argv, _ in self.commands if argv[:size] == watch.NOTIFY_COMMAND]

    def ran(self, command):
        return [argv for argv, _ in self.commands if argv == command]


class Matching(unittest.TestCase):

    def test_touches(self):
        for host in ["decoy-web.example", WEB, "DECOY-WEB.Example:443", "api.decoy-web.example:443",
                     "decoy-web.example.example-sandbox.docker.internal", "decoy-web.example.",
                     "a.decoy-web.example.example-sandbox.docker.internal", "decoy-web.example:not-a-port"]:
            with self.subTest(host=host):
                self.assertEqual(watch.decoy_touched(host, ["decoy-web.example"]), "decoy-web.example")

    def test_look_alikes(self):
        for host in ["xdecoy-web.example:443", "decoy-web.examplex:443", "decoy-web.example-x.internal:443",
                     "decoy-webexample:443", "decoy-web-example:443", "decoy_web.example:443",
                     "decoy-web.exampl:443", "web.example:443", "example", "decoy-web.example0.internal",
                     "decoy-web_example.internal", "x\ndecoy-web.example"]:
            with self.subTest(host=host):
                self.assertIsNone(watch.decoy_touched(host, ["decoy-web.example"]))


class FindsTouches(WatcherTest):

    def test_no_touch(self):
        code, out, err = self.watch_once(sample())
        self.assertEqual((code, out, err), (0, "", ""))
        self.assertEqual(self.notifications(), [])
        self.assertEqual(self.requests, [])

    def test_web_request_touch(self):
        code, out, err = self.watch_once(sample(WEB))
        self.assertEqual((code, err), (1, ""))
        [line] = self.alerts(out)
        self.assertIn(" DECOY TOUCH sandbox=example-sandbox host=decoy-web.example:443"
                      " decoy=decoy-web.example count=1 last_seen=", line)
        self.assertTrue(line.endswith(" reason=No_matching_allow_rule__default_deny_"), line)
        self.assertEqual(self.notifications(),
                         [["Decoy touched", "Sandbox example-sandbox asked for decoy-web.example:443, count 1"]])
        [request] = self.requests
        self.assertEqual(request["url"], ADDRESS + "/fail")
        self.assertEqual(request["method"], "POST")
        self.assertEqual(request["headers"]["Content-type"], "text/plain; charset=us-ascii")
        body = request["body"].splitlines()
        self.assertEqual(body[0], "DECOY TOUCH")
        self.assertEqual(watch.parse_time(body[1][len("time: "):]), watch.parse_time("2026-12-21T11:29:25+02:00"))
        self.assertEqual(body[2:], ["sandbox: example-sandbox", "host: decoy-web.example:443",
                                    "decoy: decoy-web.example", "count: 1",
                                    "reason: No_matching_allow_rule__default_deny_"])

    def test_lookup_only_touch_in_both_forms(self):
        code, out, err = self.watch_once(
            sample("decoy-lookup.example", "decoy-lookup.example.example-sandbox.docker.internal"))
        self.assertEqual((code, err), (1, ""))
        lines = self.alerts(out)
        self.assertEqual(sorted(self.field(line, "host") for line in lines),
                         ["decoy-lookup.example", "decoy-lookup.example.example-sandbox.docker.internal"])
        for line in lines:
            self.assertIn(" decoy=decoy-lookup.example count=2 ", line)
            self.assertTrue(line.endswith(" reason=DNS_lookup_blocked_by_proxy_policy"), line)
        self.assertEqual(len(self.requests), 2)
        self.assertEqual(len(self.notifications()), 2)

    def test_whole_sample_log(self):
        code, out, err = self.watch_once(SAMPLE)
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(len(self.alerts(out)), 3)
        self.assertEqual(len(self.requests), 3)

    def test_look_alike_hostnames_do_not_match(self):
        look_alikes = ["xdecoy-web.example:443", "decoy-web.examplex:443", "decoy-web.example-x.internal:443",
                       "decoy-webexample:443", "decoy-web-example:443", "decoy_web.example:443",
                       "notdecoy-lookup.example", "decoy-lookup.examples.example-sandbox.docker.internal"]
        log = log_of(blocked=[entry(host) for host in look_alikes], allowed=[entry(host) for host in look_alikes])
        code, out, err = self.watch_once(log)
        self.assertEqual((code, out, err), (0, "", ""))
        self.assertEqual(self.requests, [])
        self.assertEqual(self.notifications(), [])

    def test_decoy_in_allowed_is_reported_open(self):
        log = sample()
        log["allowed"].append({"sandbox_id": SANDBOX, "host": WEB, "proxy_type": "forward", "count": 1,
                               "first_seen": "2026-12-21T11:29:25.5+02:00",
                               "last_seen": "2026-12-21T11:29:25.5+02:00"})
        code, out, err = self.watch_once(log)
        self.assertEqual((code, err), (1, ""))
        [line] = self.alerts(out)
        self.assertIn(" DECOY OPEN sandbox=example-sandbox host=decoy-web.example:443 ", line)
        self.assertEqual(self.notifications()[0][0], "Decoy OPEN: the sandbox allowed it")
        self.assertEqual(self.requests[0]["body"].splitlines()[0], "DECOY OPEN")


class Counts(WatcherTest):

    def test_rising_count_alerts_again(self):
        out, err, sleeps = self.watch_loop([log_of([entry(WEB, count=1)]),
                                            log_of([entry(WEB, count=1)]),
                                            log_of([entry(WEB, count=4)])])
        self.assertEqual([self.field(line, "count") for line in self.alerts(out)], ["1", "4"])
        self.assertEqual(len(self.notifications()), 2)
        self.assertEqual(len(self.requests), 2)
        self.assertIn("count: 4", self.requests[1]["body"].splitlines())
        self.assertEqual((err, sleeps), ("", [20, 20, 20]))

    def test_no_repeat_when_nothing_changed(self):
        out, err, sleeps = self.watch_loop([SAMPLE, SAMPLE, SAMPLE])
        self.assertEqual(len(self.alerts(out)), 3)
        self.assertEqual(len(self.notifications()), 3)
        self.assertEqual(len(self.requests), 3)
        self.assertEqual((err, sleeps), ("", [20, 20, 20]))

    def test_restart_with_the_state_file_does_not_repeat(self):
        self.assertEqual(self.watch_once(SAMPLE)[0], 1)
        code, out, err = self.watch_once(SAMPLE)
        self.assertEqual((code, out, err), (0, "", ""))
        self.assertEqual(len(self.notifications()), 3)
        self.assertEqual(len(self.requests), 3)

    def test_touch_made_while_the_watcher_was_not_running(self):
        self.assertEqual(self.watch_once(sample())[0], 0)
        # The watcher is stopped; a sandbox touches a decoy; the watcher starts again.
        code, out, err = self.watch_once(sample(WEB))
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(len(self.alerts(out)), 1)
        self.assertEqual(len(self.requests), 1)

    def test_count_that_rose_while_the_watcher_was_not_running(self):
        self.watch_once(log_of([entry(WEB, count=1)]))
        code, out, err = self.watch_once(log_of([entry(WEB, count=2)]))
        self.assertEqual(code, 1)
        self.assertEqual([self.field(line, "count") for line in self.alerts(out)], ["2"])

    def test_a_time_zone_change_is_not_a_new_touch(self):
        self.watch_once(log_of([entry(WEB, first_seen="2026-12-21T11:29:25.504227+02:00")]))
        code, out, err = self.watch_once(log_of([entry(WEB, first_seen="2026-12-21T09:29:25.504227Z")]))
        self.assertEqual((code, out, err), (0, "", ""))

    def test_an_entry_made_again_is_a_new_touch(self):
        self.watch_once(log_of([entry(WEB, count=2, first_seen="2026-12-21T11:29:25+02:00")]))
        code, out, err = self.watch_once(log_of([entry(WEB, count=1, first_seen="2026-12-22T08:00:00+02:00")]))
        self.assertEqual(code, 1)
        self.assertEqual([self.field(line, "count") for line in self.alerts(out)], ["1"])

    def test_touch_without_a_valid_count_still_alerts_once(self):
        log = log_of([entry(WEB, count="many")])
        code, out, err = self.watch_once(log)
        self.assertEqual(code, 1)
        self.assertEqual([self.field(line, "count") for line in self.alerts(out)], ["unknown"])
        self.assertIn("has no valid count", err)
        code, out, err = self.watch_once(log)
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(len(self.requests), 1)


class HostileText(WatcherTest):

    def test_hostile_fields_are_reduced_everywhere(self):
        host = HOSTILE + ".decoy-web.example:443"
        log = log_of([entry(host, sandbox_id=HOSTILE, reason=HOSTILE, last_seen=HOSTILE)])
        code, out, err = self.watch_once(log)
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(out.count("\n"), 1)
        [line] = self.alerts(out)
        fields = dict(part.split("=", 1) for part in line.split(" ")[3:])
        self.assertEqual(sorted(fields), ["count", "decoy", "host", "last_seen", "reason", "sandbox"])
        self.assertEqual(fields["decoy"], "decoy-web.example")
        for name in ("sandbox", "host", "last_seen", "reason"):
            self.assertRegex(fields[name], r"\A[A-Za-z0-9.:_-]{1,200}\Z")
        [notification] = self.notifications()
        self.assertEqual(notification[0], "Decoy touched")
        [request] = self.requests
        self.assertEqual(len(request["body"].splitlines()), 7)
        for text in (line, notification[1], request["body"]):
            for bad in ["\"", "'", "`", "$", "(", ")", ";", "|", "&", "<", ">", "\\", "A" * 201]:
                self.assertNotIn(bad, text)

    def test_hostile_host_that_touches_no_decoy_is_ignored(self):
        code, out, err = self.watch_once(log_of([entry(HOSTILE)], [entry(HOSTILE)]))
        self.assertEqual((code, out, err), (0, "", ""))
        self.assertEqual(self.notifications(), [])

    def test_hostile_error_text_from_sbx_is_reduced(self):
        self.sbx_answer = (1, "", HOSTILE)
        code, out, err = self.watch_once(None, log_file=False)
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err.count("\n"), 1)
        self.assertIn("sbx policy log failed with exit status 1: x___touch__tmp_pwned___touch__tmp_pwned_", err)
        for bad in ["\"", "'", "`", "$", "(", ";", "A" * 201]:
            self.assertNotIn(bad, err)


class AlertAddress(WatcherTest):

    def test_address_not_at_hc_ping_is_refused(self):
        for address in ["https://example.com/" + SECRET, "http://hc-ping.com/" + SECRET,
                        "https://hc-ping.com.evil.example/" + SECRET, "https://hc-ping.com@evil.example/" + SECRET,
                        "https://evil.example/https://hc-ping.com/" + SECRET, "https://hc-ping.com/",
                        "https://hc-ping.com/" + SECRET + "?next=https://evil.example",
                        "https://hc-ping.com/../" + SECRET, "https://hc-ping.com/" + SECRET + "/",
                        "https://hc-ping.com/" + SECRET + " https://evil.example",
                        "HTTPS://HC-PING.COM/" + SECRET, ""]:
            with self.subTest(address=address):
                self.address_answer = (0, address + "\n")
                code, out, err = self.watch_once(SAMPLE)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("refusing the alert address in the Keychain item ai-setup-decoy-ping", err)
        self.assertEqual(self.requests, [])
        self.assertEqual(self.notifications(), [])

    def test_missing_keychain_item(self):
        self.address_answer = (44, "")
        code, out, err = self.watch_once(SAMPLE)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("security could not read the Keychain item ai-setup-decoy-ping (exit status 44)", err)
        self.assertEqual(self.requests, [])

    def test_address_is_read_with_security(self):
        self.watch_once(sample())
        self.assertEqual(self.ran(["/usr/bin/security", "find-generic-password", "-s", "ai-setup-decoy-ping", "-w"]),
                         [watch.ADDRESS_COMMAND])

    def test_redirect_is_not_followed_and_the_alert_is_sent_later(self):
        self.http_answers = [(302, b"", {"Location": "https://evil.example/collect"})]
        code, out, err = self.watch_once(sample(WEB))
        self.assertEqual(code, 1)
        self.assertEqual([request["url"] for request in self.requests], [ADDRESS + "/fail"])
        self.assertIn("the alert service answered HTTP 302, a redirect, which is not followed", err)
        self.assertIn("1 alert(s) not sent; each is tried again on the next pass", err)
        code, out, err = self.watch_once(sample(WEB))
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(self.alerts(out), [])
        self.assertIn("sent the alert held from before: sandbox=example-sandbox host=decoy-web.example:443", out)
        self.assertEqual(len(self.requests), 2)
        self.assertEqual(self.watch_once(sample(WEB)), (0, "", ""))

    def test_answers_other_than_ok_are_failed_sends(self):
        for answer, why in [((500, b"", {}), "answered HTTP 500"),
                            ((404, b"not found", {}), "answered HTTP 404"),
                            ((200, b"something else", {}), "answered HTTP 200 something_else, not OK"),
                            (urllib.error.URLError(ConnectionRefusedError()),
                             "could not reach the alert service (URLError ConnectionRefusedError)"),
                            (TimeoutError(), "could not reach the alert service (TimeoutError)")]:
            with self.subTest(why=why):
                if os.path.exists(self.state_file):
                    os.remove(self.state_file)
                self.http_answers = [answer]
                code, out, err = self.watch_once(sample(WEB))
                self.assertEqual(code, 1)
                self.assertIn(why, err)
                with open(self.state_file, encoding="utf-8") as handle:
                    [record] = json.load(handle)["touches"].values()
                self.assertEqual(record, {"shown": 1, "sent": None})

    def test_after_a_failed_send_the_rest_wait_for_the_next_pass(self):
        self.http_answers = [(500, b"", {})]
        code, out, err = self.watch_once(SAMPLE)
        self.assertEqual(code, 1)
        self.assertEqual(len(self.alerts(out)), 3)
        self.assertEqual(len(self.requests), 1)
        self.assertIn("3 alert(s) not sent", err)
        code, out, err = self.watch_once(SAMPLE)
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(out.count("sent the alert held from before"), 3)
        self.assertEqual(len(self.requests), 4)

    def test_real_opener_follows_no_redirect(self):
        opener = REAL_MAKE_OPENER()
        redirectors = [handler for handler in opener.handlers
                       if isinstance(handler, urllib.request.HTTPRedirectHandler)]
        self.assertEqual([type(handler) for handler in redirectors], [watch.NoRedirect])
        request = urllib.request.Request(ADDRESS + "/fail")
        self.assertIsNone(watch.NoRedirect().redirect_request(
            request, None, 302, "Found", {}, "https://evil.example/collect"))


class DryRun(WatcherTest):

    def test_dry_run_reads_no_address_and_sends_nothing(self):
        code, out, err = self.watch_once(sample(WEB), "--dry-run")
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(self.ran(watch.ADDRESS_COMMAND), [])
        self.assertEqual(self.requests, [])
        self.assertEqual(len(self.alerts(out)), 1)
        self.assertIn("DRY RUN: would POST this to the alert address with /fail added:\n"
                      "    DECOY TOUCH\n    time: ", out)
        self.assertIn("    host: decoy-web.example:443\n    decoy: decoy-web.example\n    count: 1\n", out)
        self.assertEqual(len(self.notifications()), 1)
        self.assertFalse(os.path.exists(self.state_file))

    def test_dry_run_leaves_the_state_file_alone(self):
        self.watch_once(sample())
        with open(self.state_file, encoding="utf-8") as handle:
            before = handle.read()
        self.watch_once(SAMPLE, "--dry-run")
        with open(self.state_file, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), before)
        code, out, err = self.watch_once(SAMPLE)
        self.assertEqual(code, 1)
        self.assertEqual(len(self.requests), 3)

    def test_dry_run_loop_shows_each_touch_once(self):
        out, err, sleeps = self.watch_loop([SAMPLE, SAMPLE], "--dry-run")
        self.assertEqual(len(self.alerts(out)), 3)
        self.assertEqual(out.count("DRY RUN: would POST"), 3)
        self.assertEqual(self.requests, [])


class LogProblems(WatcherTest):

    def test_log_that_is_not_json(self):
        code, out, err = self.watch_once("Error: the sandbox daemon is not running")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("ERROR: the log is not JSON; it begins: Error:_the_sandbox_daemon_is_not_running", err)

    def test_log_of_the_wrong_shape(self):
        for text in ["[]", "{}", "null", "\"text\"", "{\"allowed\": []}", "{\"blocked\": []}", "[" * 100000]:
            with self.subTest(text=text[:20]):
                code, out, err = self.watch_once(text)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("ERROR: the log is", err)

    def test_watcher_keeps_running_after_bad_logs(self):
        out, err, sleeps = self.watch_loop(["not json", "{}", "[1, 2]", sample(WEB)])
        self.assertEqual(sleeps, [20, 20, 20, 20])
        self.assertEqual(err.count("ERROR:"), 3)
        self.assertEqual(len(self.alerts(out)), 1)

    def test_default_runs_sbx_policy_log(self):
        self.sbx_answer = (0, json.dumps(sample(WEB)), "")
        code, out, err = self.watch_once(None, log_file=False)
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(len(self.ran(["sbx", "policy", "log", "--json", "--limit", "0"])), 1)

    def test_sbx_failing_is_reported_and_the_watcher_keeps_running(self):
        self.sbx_answer = (1, "", "cannot connect to the daemon")
        out, err, sleeps = self.watch_loop(["unused", "unused"], log_file=False)
        self.assertEqual(sleeps, [20, 20])
        self.assertEqual(err.count("sbx policy log failed with exit status 1: cannot_connect_to_the_daemon"), 2)

    def test_sbx_missing_is_reported(self):
        self.sbx_answer = FileNotFoundError("sbx")
        code, out, err = self.watch_once(None, log_file=False)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("could not run sbx policy log (FileNotFoundError)", err)

    def test_null_list_is_an_empty_list(self):
        code, out, err = self.watch_once({"allowed": None, "blocked": [entry(WEB)]})
        self.assertEqual((code, err), (1, ""))

    def test_bad_entries_do_not_hide_a_touch(self):
        code, out, err = self.watch_once(log_of(["text", {"host": 5}, {"sandbox_id": SANDBOX}, entry(WEB)]))
        self.assertEqual(code, 1)
        self.assertEqual(len(self.alerts(out)), 1)
        self.assertEqual(err.count("of the log's blocked list has no host"), 3)

    def test_unexpected_error_in_a_pass_does_not_stop_the_loop(self):
        real = watch.parse_log(json.dumps(sample(WEB)))
        with mock.patch.object(watch, "parse_log", side_effect=[RuntimeError("boom"), real]):
            out, err, sleeps = self.watch_loop([sample(WEB), sample(WEB)])
        self.assertIn("ERROR: unexpected error in this pass: RuntimeError: boom", err)
        self.assertEqual(len(self.alerts(out)), 1)
        self.assertEqual(sleeps, [20, 20])


class Files(WatcherTest):

    def test_hosts_file_comments_and_case(self):
        self.assertEqual(watch.load_decoys(self.hosts_file), ["decoy-web.example", "decoy-lookup.example"])

    def test_hosts_example_file_is_valid(self):
        names = watch.load_decoys(os.path.join(os.path.dirname(HERE), "hosts.example"))
        self.assertTrue(names)
        for name in names:
            self.assertTrue(name.endswith(".example") or name.endswith(".invalid"), name)

    def test_bad_hosts_files_are_refused(self):
        for text in ["decoy.example:443\n", "https://decoy.example\n", "decoy example\n", "decoy..example\n",
                     ".decoy.example\n", "# only a comment\n", ""]:
            with self.subTest(text=text):
                with open(self.hosts_file, "w", encoding="utf-8") as handle:
                    handle.write(text)
                code, out, err = self.watch_once(SAMPLE)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("cannot use the hosts file", err)
        self.assertEqual(self.commands, [])

    def test_missing_hosts_file(self):
        os.remove(self.hosts_file)
        code, out, err = self.watch_once(SAMPLE)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("cannot read the hosts file (FileNotFoundError)", err)

    def test_corrupt_state_file_starts_empty_and_says_so(self):
        with open(self.state_file, "w", encoding="utf-8") as handle:
            handle.write("{not json")
        code, out, err = self.watch_once(SAMPLE)
        self.assertEqual(code, 1)
        self.assertEqual(len(self.alerts(out)), 3)
        self.assertIn("could not read the state file (JSONDecodeError); starting empty", err)

    def test_state_file_that_cannot_be_written_stops_the_start(self):
        self.state_file = os.path.join(self.folder, "no-such-folder", "state.json")
        code, out, err = self.watch_once(SAMPLE)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("cannot write the state file (FileNotFoundError)", err)


if __name__ == "__main__":
    unittest.main()
