"""`eva serve --engine strix`: one scan per child process, its result mapped for the
service loop, and a stop that reaches the scan. The child here is a stand-in script
that prints what `eva strix` prints, so no Strix, Docker or model is involved."""

import json
import logging
import os
import stat
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from eva import strixserve  # noqa: E402
from eva.service import classify  # noqa: E402

FAKE = r"""#!/bin/sh
printf '%s\n' "$@" > "$FAKE_ARGS"
case "$FAKE_MODE" in
  done) echo "Strix finished with code 0; bringing its findings into Eva"
        echo "3 Strix report(s); 1 validated by Eva and drafted in review/. Eva never submits."; exit 0;;
  refused) echo "refused: the gateway has no go for this program"; exit 1;;
  cap) echo "provider claude: daily cap of 5.00 USD reached"; exit 1;;
  crash) echo "Traceback: boom"; exit 3;;
  hang) trap 'echo got TERM; exit 143' TERM; echo started; while :; do sleep 0.2; done;;
esac
"""


class Control:
    def __init__(self, after: float | None = None) -> None:
        self.t0, self.after = time.time(), after

    @property
    def stop_requested(self) -> bool:
        return self.after is not None and time.time() - self.t0 > self.after


class StrixServeRun(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.fake = os.path.join(self.tmp.name, "fake.sh")
        with open(self.fake, "w") as fh:
            fh.write(FAKE)
        os.chmod(self.fake, os.stat(self.fake).st_mode | stat.S_IEXEC)
        self.args_file = os.path.join(self.tmp.name, "args.txt")
        os.environ["FAKE_ARGS"] = self.args_file
        os.environ.pop("EVA_TOOLS_NETWORK", None)
        self.rt = strixserve.StrixRuntime(self.tmp.name, "demo", "http://127.0.0.1:9")
        self.log = logging.getLogger("test-strixserve")
        self.lines: list[str] = []
        handler = logging.Handler()
        handler.emit = lambda rec: self.lines.append(rec.getMessage())
        self.log.addHandler(handler)
        self.log.setLevel(logging.INFO)
        self.addCleanup(self.log.removeHandler, handler)

    def run_mode(self, mode: str, control=None, extra=None) -> dict:
        os.environ["FAKE_MODE"] = mode
        return strixserve.run(self.rt, control, self.log, extra, python=self.fake)

    def test_done_counts_and_args(self) -> None:
        s = self.run_mode("done", extra=["--scan-mode", "deep"])
        print("   ", json.dumps(s))
        self.assertEqual(s["status"], "done")
        self.assertEqual(s["measures"], {"promoted": 1, "strix_reports": 3})
        self.assertTrue(s["report"].endswith(os.path.join("programs", "demo", "review")))
        with open(self.args_file) as fh:
            args = fh.read().split("\n")
        self.assertEqual(args[:8], ["-m", "eva", "--root", self.tmp.name, "strix", "demo",
                                    "--gateway", "http://127.0.0.1:9"])
        self.assertEqual(args[8:11], ["--", "--scan-mode", "deep"])
        self.assertTrue(any(ln.startswith("strix: 3 Strix report(s)") for ln in self.lines))

    def test_refused_cap_crash(self) -> None:
        for mode, status, word in (("refused", "refused", "no go"), ("cap", "error", "spend cap"),
                                   ("crash", "error", "code 3")):
            s = self.run_mode(mode)
            print("   ", mode, json.dumps({k: s[k] for k in ("status", "reason")}))
            self.assertEqual(s["status"], status)
            self.assertIn(word, s["reason"])
            self.assertIsNone(s["report"])

    def test_stop_reaches_the_scan(self) -> None:
        t0 = time.time()
        s = self.run_mode("hang", control=Control(after=1.0))
        took = time.time() - t0
        print("    stop:", json.dumps({k: s[k] for k in ("status", "reason")}), f"after {took:.1f}s")
        self.assertEqual(s["status"], "stopped")
        self.assertLess(took, 10)
        self.assertIn("strix: got TERM", self.lines)

    def test_classify_maps_statuses(self) -> None:
        for status in ("done", "refused", "stopped", "error"):
            print("    classify", status, "->", classify({"status": status, "reason": "x"}))

    def test_build_needs_gateway(self) -> None:
        from eva.app import AppError
        with self.assertRaises(AppError):
            strixserve.build(self.tmp.name, "demo", None)


if __name__ == "__main__":
    unittest.main()
