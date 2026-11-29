"""Shared set-up for the adv12 probes. Works only against the frozen copy."""
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", ".."))
import copy, struct
import l5, mc
import test_l5 as T
from test_l5 import (world5, witness, roster, next_manifest, seal_of, publish, new_site, announce, objected,
                     head_of, new_roster, sibling, envelope, reader_of, why, validator, args, shows, NAME, SITE_ID)
from l5 import DAY, WAIT, SKEW, SITES, Z32, Z64
from mc import Env, Reject, rand, H

def seq_of(x, cid):
    return x.last[cid]["seq"] if cid in x.last else 0

def accepted(w, snap, wsigs=None):
    """None if a reader that needs witnesses takes it, else the reason."""
    return why(lambda: reader_of(w).accept_snapshot(envelope(snap, wsigs)))

def who(e, names):
    return names.get(e, e.hex()[:8] if isinstance(e, bytes) else e)
