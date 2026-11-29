"""Shared set-up for the adv11 probes. Changes nothing in the repository."""
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", ".."))
import copy, struct
import l5, mc
import test_l5 as T
from test_l5 import (world5, witness, roster, next_manifest, seal_of, publish, new_site, announce, objected,
                     head_of, new_roster, sibling, envelope, reader_of, why, validator, NAME, SITE_ID)
from l5 import DAY, WAIT, SKEW, SITES
from mc import Env, Reject, rand, H

def args(s):
    return s["bytes"], s["sig"], s["leaves"]

def ident(snap, site_id=SITE_ID):
    """The identity hash and the announcement a snapshot's registry shows for a site."""
    for r, k, v in snap["leaves"]:
        if r == SITES and k == site_id:
            e = l5.parse_entry(v)
            return e["identity_hash"].hex()[:8], (e["pending"].hex()[:8] if e["pending"] != l5.Z32 else None), e["pending_from"]
    return None
