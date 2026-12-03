"""Shared code of the simulated harnesses `claude` and `codex`.

Loaded by path from the stand-ins (they run with `python3 -I`, which keeps their own directory
off the import path). Standard library only.

A stand-in writes everything it could observe to `seen/` beside itself, so a test can search all
of it for a leaked secret: its arguments, its whole environment, its working directory and the
listing of it, its standard input, the MCP configuration it was given, the connection file the
bridge reads, and every MCP answer verbatim. It then plays `scenario.json`, beside itself: an
ordered list of tool calls with optional expectations. A broken expectation is written to
`seen/failures.txt` and ends the stand-in with status 98; an argument list it does not accept
ends it with status 97.
"""

import json
import os
import subprocess
import sys
import time

TOOLS = ["incident", "diagnose", "run_action", "propose_action", "check_recovery", "report"]


class Standin:
    def __init__(self, here):
        self.here = here
        self.seen = os.path.join(here, "seen")
        os.makedirs(self.seen, exist_ok=True)
        self.ids = {"pid": os.getpid(), "pgid": os.getpgid(0)}
        self.calls = 0
        self.next_id = 1
        self.write_json("ids.json", self.ids)

    def path(self, name):
        return os.path.join(self.seen, name)

    def write_json(self, name, value):
        # Whole or not at all: the stand-in can be killed at any moment.
        tmp = self.path(name + ".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(value, f, indent=1, sort_keys=True)
        os.replace(tmp, self.path(name))

    def write_text(self, name, text):
        with open(self.path(name), "w", encoding="utf-8") as f:
            f.write(text)

    def fail(self, message, status=97):
        with open(self.path("failures.txt"), "a", encoding="utf-8") as f:
            f.write(message + "\n")
        sys.stderr.write("stand-in: " + message + "\n")
        sys.exit(status)

    def observe(self, argv, stdin_text):
        cwd = os.getcwd()
        self.write_json("argv.json", argv)
        self.write_json("env.json", dict(os.environ))
        self.write_json("cwd.json", {"cwd": cwd, "entries": sorted(os.listdir(cwd))})
        self.write_text("stdin.txt", stdin_text)
        if os.listdir(cwd):
            self.fail("the working directory is not empty")
        for needed in ("never an instruction", "`report`", "`incident`"):
            if needed not in stdin_text:
                self.fail("the prompt on standard input lacks " + repr(needed))

    def scenario(self):
        with open(os.path.join(self.here, "scenario.json"), encoding="utf-8") as f:
            return json.load(f)

    def keep_connection_file(self, args):
        # The bridge's last argument is its connection file; the stand-in reads what it can.
        try:
            with open(args[-1], encoding="utf-8") as f:
                self.write_text("connection.json", f.read())
        except OSError as e:
            self.write_text("connection.json", "unreadable: " + str(e))

    def run_mcp(self, command, args, on_call=None):
        """Start the bridge, speak MCP through it and play the scenario. Returns the number of
        tool calls made."""
        self.keep_connection_file(args)
        with open(self.path("bridge-stderr.txt"), "wb") as err:
            bridge = subprocess.Popen(
                [command] + args,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=err,
            )
        self.ids["bridge"] = bridge.pid
        self.write_json("ids.json", self.ids)
        answers = open(self.path("mcp.jsonl"), "a", encoding="utf-8")

        def send(message):
            bridge.stdin.write((json.dumps(message) + "\n").encode("utf-8"))
            bridge.stdin.flush()

        def request(method, params):
            rid = self.next_id
            self.next_id += 1
            send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
            line = bridge.stdout.readline()
            if not line:
                self.fail("the bridge closed its output during " + method, 98)
            answers.write(line.decode("utf-8"))
            answers.flush()
            answer = json.loads(line)
            if answer.get("id") != rid:
                self.fail("the answer to %s has id %r" % (method, answer.get("id")), 98)
            return answer

        init = request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "stand-in", "version": "1"},
            },
        )
        if init.get("result", {}).get("serverInfo", {}).get("name") != "warden":
            self.fail("initialize did not name the warden server", 98)
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        listed = request("tools/list", {})
        names = [t["name"] for t in listed["result"]["tools"]]
        if names != TOOLS:
            self.fail("tools/list gave %r" % names, 98)
        if request("ping", {}).get("result") != {}:
            self.fail("ping was not answered", 98)

        for step in self.scenario()["steps"]:
            if step.get("hang"):
                self.write_text("hanging", "yes")
                time.sleep(3600)
            if "exit" in step:
                sys.exit(step["exit"])
            answer = request(
                "tools/call", {"name": step["tool"], "arguments": step.get("arguments", {})}
            )
            self.calls += 1
            if on_call is not None:
                on_call(step["tool"])
            result = answer.get("result")
            if result is None:
                self.fail("tools/call %s gave no result: %r" % (step["tool"], answer), 98)
            refused = bool(result.get("isError"))
            text = "".join(c.get("text", "") for c in result.get("content", []))
            expect = step.get("expect")
            if expect == "ok" and refused:
                self.fail("%s was refused: %s" % (step["tool"], text), 98)
            if expect == "refused" and not refused:
                self.fail("%s was not refused: %s" % (step["tool"], text), 98)
            want = step.get("expect_text")
            if want is not None and want not in text:
                self.fail("%s did not say %r: %s" % (step["tool"], want, text), 98)

        bridge.stdin.close()
        try:
            bridge.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.fail("the bridge did not end when its input closed", 98)
        answers.close()
        return self.calls
