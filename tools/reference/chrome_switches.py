#!/usr/bin/env python3
"""Write tests/golden/phash/chromedriver_command_line.json: the command line
chromedriver gives Chrome for upstream's HeadlessBrowser (L427-500), so that
the port can launch Chrome with the same switches over a DevTools pipe
(deviation 23).

Usage (from the repository root, with the venvs built by setup.sh; opt-in,
run once per selenium pin):

    DEST/venv-phash/bin/python tools/reference/chrome_switches.py \\
        --upstream DEST tests/golden/phash/chromedriver_command_line.json

NETWORK: Selenium Manager may download a chromedriver matching the installed
Chrome from Google's Chrome for Testing site. Nothing else here reaches the
network: Selenium Manager's usage statistics are turned off
(SE_AVOID_STATS), urllib's getproxies() is stubbed to {} (no --proxy-server)
and Chrome only ever shows data:, about:blank and chrome://version.

How the switches are read:
- `Browser.getBrowserCommandLine` answers only when Chrome runs with
  --enable-automation, which upstream excludes (`excludeSwitches`); the
  tool still calls it through `execute_cdp_cmd` and records its error.
- So the command line is read from chrome://version (`#command_line`),
  which Chrome joins with spaces. Every recorded token must start with
  `--` except the last (chromedriver's `data:,`), or the tool fails.
- Chrome appends switches of its own (`--noerrdialogs`, the
  `--flag-switches-*` markers). To tell them from chromedriver's, the tool
  also launches the same Chrome directly over a DevTools pipe with
  upstream's WEBDRIVER_ARGUMENTS only and records what Chrome added there
  (`chrome_own`).
- chromedriver's `--user-data-dir` value is recorded as `<temporary>`.
- `chromedriver_switches` is the chromedriver-launched command line minus
  upstream's WEBDRIVER_ARGUMENTS and minus `chrome_own`, in recorded order.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

NOTICE = (
    "chrome_switches.py: Selenium Manager may download a chromedriver matching "
    "the installed Chrome from Google's Chrome for Testing site "
    "(googlechromelabs.github.io / storage.googleapis.com)."
)


def split_command_line(text):
    """chrome://version's command line: the program, then the tokens."""
    at = text.find(" --")
    if at < 0:
        raise SystemExit("no switches in the command line: %r" % text)
    program, rest = text[:at], text[at + 1:]
    tokens = rest.split(" ")
    for i, t in enumerate(tokens):
        if not t.startswith("--") and i != len(tokens) - 1:
            raise SystemExit("ambiguous command line token %r in %r" % (t, text))
    return program, tokens


def read_command_line_selenium(driver):
    driver.get("chrome://version")
    deadline = time.time() + 10
    while time.time() < deadline:
        text = driver.execute_script(
            "var e = document.getElementById('command_line');"
            "return e ? e.innerText : null;")
        if text:
            return text
        time.sleep(0.1)
    raise SystemExit("chrome://version showed no command line")


class Pipe:
    """A minimal DevTools pipe client (fd 3 in, fd 4 out, NUL-delimited)."""

    def __init__(self, program, args):
        self.profile = tempfile.mkdtemp(prefix="dnstwist-switches-")
        r_cmd, w_cmd = os.pipe()
        r_rep, w_rep = os.pipe()
        # Move the child's ends above 3/4 so the dup2s below cannot clobber.
        child_in, child_out = os.dup2(r_cmd, 20), os.dup2(w_rep, 21)
        os.close(r_cmd)
        os.close(w_rep)

        def pre():
            os.dup2(child_in, 3, inheritable=True)
            os.dup2(child_out, 4, inheritable=True)

        self.argv = [program] + list(args) + [
            "--remote-debugging-pipe", "--user-data-dir=" + self.profile, "about:blank"]
        self.proc = subprocess.Popen(
            self.argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, preexec_fn=pre, close_fds=False,
            start_new_session=True)
        os.close(child_in)
        os.close(child_out)
        self.w, self.r = w_cmd, r_rep
        self.buf = b""
        self.next = 0

    def call(self, method, params=None, session=None):
        self.next += 1
        msg = {"id": self.next, "method": method, "params": params or {}}
        if session:
            msg["sessionId"] = session
        os.write(self.w, json.dumps(msg).encode() + b"\0")
        while True:
            while b"\0" not in self.buf:
                chunk = os.read(self.r, 65536)
                if not chunk:
                    raise SystemExit("Chrome closed the DevTools pipe")
                self.buf += chunk
            raw, self.buf = self.buf.split(b"\0", 1)
            reply = json.loads(raw)
            if reply.get("id") == self.next:
                if "error" in reply:
                    raise SystemExit("%s: %s" % (method, reply["error"]))
                return reply["result"]

    def close(self):
        try:
            os.killpg(self.proc.pid, 9)
        except ProcessLookupError:
            pass
        self.proc.wait()
        os.close(self.w)
        os.close(self.r)
        shutil.rmtree(self.profile, ignore_errors=True)


def chrome_own_switches(program, upstream_args):
    """The switches Chrome adds itself, from a direct pipe launch."""
    pipe = Pipe(program, upstream_args)
    try:
        target = pipe.call("Target.createTarget", {"url": "about:blank"})["targetId"]
        session = pipe.call("Target.attachToTarget",
                            {"targetId": target, "flatten": True})["sessionId"]
        pipe.call("Page.navigate", {"url": "chrome://version"}, session)
        deadline = time.time() + 10
        text = None
        while time.time() < deadline and not text:
            time.sleep(0.1)
            text = pipe.call("Runtime.evaluate", {
                "expression": "(document.getElementById('command_line') || {}).innerText",
                "returnByValue": True}, session)["result"].get("value")
        if not text:
            raise SystemExit("chrome://version showed no command line (pipe launch)")
        _, tokens = split_command_line(text)
        given = set(pipe.argv[1:])
        return [t for t in tokens if t.startswith("--") and t not in given]
    finally:
        pipe.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--upstream", required=True, help="the reference DEST (setup.sh)")
    ap.add_argument("out", help="the JSON to write")
    a = ap.parse_args()
    print(NOTICE, file=sys.stderr, flush=True)

    import golden
    import selenium
    assert selenium.__version__ == "4.54.0", selenium.__version__
    os.environ["SE_AVOID_STATS"] = "true"
    M, _ = golden.load_upstream(a.upstream)
    # Hermetic: no --proxy-server from this machine's settings.
    M.urllib.request.getproxies = lambda: {}

    browser = M.HeadlessBrowser()
    try:
        driver = browser.driver
        try:
            driver.execute_cdp_cmd("Browser.getBrowserCommandLine", {})
            cdp_error = None
        except Exception as e:  # selenium's WebDriverException
            cdp_error = getattr(e, "msg", None) or str(e)
        chrome_version = driver.capabilities.get("browserVersion")
        chromedriver_version = driver.capabilities.get("chrome", {}).get("chromedriverVersion")
        program, tokens = split_command_line(read_command_line_selenium(driver))
    finally:
        browser.stop()

    upstream = list(M.HeadlessBrowser.WEBDRIVER_ARGUMENTS)
    own = chrome_own_switches(program, upstream)
    # chromedriver's temporary profile has a random name.
    tokens = ["--user-data-dir=<temporary>" if t.startswith("--user-data-dir=") else t
              for t in tokens]
    switches = [t for t in tokens if t.startswith("--") and t not in upstream and t not in own]
    record = {
        "selenium": selenium.__version__,
        "chrome": chrome_version,
        "chromedriver": chromedriver_version,
        "get_browser_command_line_error": cdp_error,
        "webdriver_arguments": upstream,
        "command_line": tokens,
        "chrome_own": own,
        "chromedriver_switches": switches,
    }
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(record, indent=1) + "\n")
    print("%d switches from chromedriver" % len(switches))


if __name__ == "__main__":
    main()
