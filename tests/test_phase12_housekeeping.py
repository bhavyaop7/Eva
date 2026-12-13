"""Phase 12: housekeeping for a long-running program: old raw Strix runs are
removed, and a scan waits while the data disk is nearly full. Run from tests/:

    python -m unittest test_phase12_housekeeping -v
"""

import os
import shutil
import tempfile
import time
import unittest

from test_phase10_service import make

from eva import housekeeping as HK


def make_runs(pdir, n):
    root = HK.strix_runs_dir(pdir)
    names = []
    for i in range(n):
        p = os.path.join(root, f"run-{i:02d}")
        os.makedirs(p)
        with open(os.path.join(p, "vulnerabilities.json"), "w") as fh:
            fh.write("[]")
        t = time.time() - (n - i) * 60
        os.utime(p, (t, t))
        names.append(f"run-{i:02d}")
    return root, names


class Housekeeping(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="eva-hk-")
        self.pdir = os.path.join(self.tmp, "programs", "p")
        os.makedirs(self.pdir)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_keeps_the_newest_runs_and_leaves_links_alone(self):
        root, names = make_runs(self.pdir, 6)
        outside = os.path.join(self.tmp, "outside")
        os.makedirs(outside)
        open(os.path.join(outside, "keep.txt"), "w").close()
        os.symlink(outside, os.path.join(root, "a-link"))
        removed = HK.prune_strix_runs(self.pdir, keep=3)
        left = sorted(os.listdir(root))
        print("\n    removed:", removed, "| left:", left)
        self.assertEqual(sorted(removed), names[:3])
        self.assertEqual(left, ["a-link", *names[3:]])
        self.assertTrue(os.path.isfile(os.path.join(outside, "keep.txt")))
        self.assertEqual(HK.prune_strix_runs(self.pdir, keep=3), [])

    def test_no_runs_yet(self):
        self.assertEqual(HK.prune_strix_runs(self.pdir), [])

    def test_low_disk_waits_then_runs_once_space_is_back(self):
        free = {"gb": 1.2}
        svc, calls, clock = make(self.tmp, [{"status": "done", "run_id": "r1", "measures": {}}],
                                 disk_usage=lambda p: free["gb"])
        svc.program_dir = os.path.join(self.tmp, "programs", "p")
        waits = []
        orig = svc._wait

        def spy(seconds, why):
            waits.append(why)
            if len(waits) == 1:
                self.assertEqual(svc.state["status"], "waiting_for_you")
                print("\n    with 1.2 GB free:", svc.state["reason"])
                free["gb"] = 50.0
            orig(seconds, why)
        svc._wait = spy
        svc.serve(max_cycles=2)
        print("    waits:", waits, "| scans run:", len(calls))
        self.assertEqual(waits[0], "re-checking free disk space")
        self.assertEqual(len(calls), 1)
        svc.close()


if __name__ == "__main__":
    unittest.main()
