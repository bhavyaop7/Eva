"""The seeded IDOR lab lives in hackbot/eval/idor_lab.py so the eval can run
it; tests import it from here."""
from hackbot.eval.idor_lab import *  # noqa: F401,F403
from hackbot.eval.idor_lab import ATTACKER_TOKEN, GROUND_TRUTH, TRAPS, VICTIM_TOKEN, Lab  # noqa: F401
