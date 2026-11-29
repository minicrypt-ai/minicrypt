//! Layer 4: trust policy (7.1), leg claims (9.3) and evaluation (9.5).
//!
//! Everything here is a function of a record, a policy and what layer 5 supplies. Nothing here
//! holds a key.

use minicrypt_core::structs::{AssuranceRecord, LegClaim};

pub const PROFILE_F: u8 = 1;
pub const PROFILE_T: u8 = 2;

/// 9.5: "A breach that began more than 1,200 seconds after `established_at` does not touch the
/// leg."
pub const BREACH_REACH: u64 = 1200;
/// 9.5: `renewed = E_eff is known, and asked_from > end + 300`.
pub const BREACH_SKEW: u64 = 300;
/// 10.2: "The end of a breach that has not ended is written as the largest value its field
/// holds."
pub const NOT_ENDED: u64 = u64::MAX;

/// One row of the policy table: a breach of one centre (12.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Breach {
    pub centre_id: u16,
    pub start: u64,
    pub end: u64,
}

/// What layer 5 supplies to layers 2 to 4: the policy table held, and who runs each centre in
/// the manifest held (10.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct View {
    /// The version of the policy table held. Zero while none is.
    pub policy_version: u32,
    /// Bit `i` is set if key-exchange identifier `i` of 5.9 is trusted.
    pub kex_trusted: u16,
    /// Bit 0 is set while a break is declared (11.1).
    pub flags: u8,
    pub breaches: Vec<Breach>,
    /// `(centre_id, operator_id)` for each centre the manifest held names.
    pub operators: Vec<(u16, u16)>,
    /// The centres the site does not use: those the manifest held names as suspended, and
    /// those shown to keep two histories (10.3).
    pub stopped: Vec<u16>,
}

/// 10.3: "A reader that has taken no table holds number 0: no centre is compromised, no break
/// is declared, and of the key exchanges of section 5.9 only identifier 1 is trusted."
impl Default for View {
    fn default() -> View {
        View { policy_version: 0, kex_trusted: 1 << 1, flags: 0, breaches: Vec::new(), operators: Vec::new(), stopped: Vec::new() }
    }
}

impl View {
    /// The trusted key exchanges. 5.9: "Bit 15 is never trusted." 11.1: "A break is declared
    /// when the policy table sets bit 0 of its `flags`. While it is set, no key exchange is
    /// trusted: a reader takes the trusted set of such a table as empty, whatever its
    /// `kex_trusted` says."
    pub fn trusted(&self) -> u16 {
        if self.break_declared() {
            return 0;
        }
        self.kex_trusted & 0x7FFF
    }

    pub fn break_declared(&self) -> bool {
        self.flags & 1 == 1
    }

    /// 7.1: "Who runs a centre is read from the manifest held. A centre the manifest does not
    /// name has no operator known". `None` is that case.
    pub fn operator(&self, centre_id: u16) -> Option<u16> {
        self.operators.iter().find(|(c, _)| *c == centre_id).map(|(_, o)| *o)
    }

    /// 7.1: how many contributions these centres are, "counted by operator". "A centre the
    /// manifest does not name has no operator known, and all such centres count as one."
    pub fn contributions(&self, centres: impl IntoIterator<Item = u16>) -> usize {
        let mut seen: Vec<Option<u16>> = Vec::new();
        for c in centres {
            let o = self.operator(c);
            if !seen.contains(&o) {
                seen.push(o);
            }
        }
        seen.len()
    }

    /// 9.5: whether a breach that the table lists touches a centre's leg in a record. "It is
    /// asked in three places: by a site admitting a ticket, by a device building a request,
    /// and by either end scoring a stored record."
    pub fn touches(&self, centre_id: u16, established_at: u64, g: u32, e_eff: u32) -> bool {
        self.breaches.iter().filter(|b| b.centre_id == centre_id).any(|b| {
            // "A breach that began more than 1,200 seconds after `established_at` does not
            // touch the leg."
            if u128::from(b.start) > u128::from(established_at) + u128::from(BREACH_REACH) {
                return false;
            }
            // "A breach that has not ended touches it."
            if b.end == NOT_ENDED {
                return true;
            }
            // "A breach that has ended touches it unless the site's key at that centre has
            // been renewed since."
            !renewed(g, e_eff, b.end)
        })
    }
}

/// 9.5:
///
/// ```text
/// asked_from = (E_eff - 1) * 3600          for generation 1
///            = (E_eff - 3) * 3600          for a later generation
/// renewed    = E_eff is known, and asked_from > end + 300
/// ```
///
/// "A `g` that is not 1 is a later generation, zero included." "An `E_eff` of zero is not
/// known."
pub fn renewed(g: u32, e_eff: u32, end: u64) -> bool {
    if e_eff == 0 {
        return false;
    }
    let back: i128 = if g == 1 { 1 } else { 3 };
    let asked_from = (i128::from(e_eff) - back) * 3600;
    asked_from > i128::from(end) + i128::from(BREACH_SKEW)
}

/// 9.3:
///
/// ```text
/// eval(claim, P) = claim.level                      if claim.level >= 2
///                = 1   if claim.level = 1 and kex_alts shares a bit with trusted(P)
///                = 0   otherwise
/// ```
pub fn eval(claim: &LegClaim, trusted: u16) -> u8 {
    match claim.level {
        l if l >= 2 => l,
        1 if claim.kex_alts & trusted != 0 => 1,
        _ => 0,
    }
}

/// 9.5: `A(record)`, under the view held now and the record's own tolerance.
pub fn score(ar: &AssuranceRecord, view: &View) -> u8 {
    let trusted = view.trusted();
    // v_o: the largest v_c among the centres of operator o. Centres with no operator known
    // "are scored as one operator's".
    let mut by_operator: Vec<(Option<u16>, u8)> = Vec::new();
    for leg in &ar.legs {
        let v_c = if view.touches(leg.centre_id, ar.established_at, leg.g, leg.e_eff) {
            0
        } else {
            eval(&leg.device_claim, trusted).min(eval(&leg.site_claim, trusted))
        };
        let o = view.operator(leg.centre_id);
        match by_operator.iter_mut().find(|(known, _)| *known == o) {
            Some((_, v)) => *v = (*v).max(v_c),
            None => by_operator.push((o, v_c)),
        }
    }
    let mut values: Vec<u8> = by_operator.into_iter().map(|(_, v)| v).collect();
    values.sort_unstable_by(|a, b| b.cmp(a));
    // "A_centres = the (f+1)-th largest v_o, or 0 if there are fewer than f+1 operators".
    let a_centres = values.get(usize::from(ar.tolerance)).copied().unwrap_or(0);
    // "v_x = 1 if hybrid_flag is set and kex_bit is trusted in P, else 0".
    let v_x = u8::from(ar.hybrid_flag == 1 && ar.kex_bit < 15 && trusted & (1u16 << ar.kex_bit) != 0);
    a_centres.max(v_x)
}

/// 9.5: whether a record still counts at `now`, under the pairing's `max_age_days`. "With
/// `max_age_days` zero, the default, every record counts for the life of the pairing."
// 9.5: "A record counts while fewer than `max_age_days` times 86,400 seconds have passed since
// its `established_at`."
pub fn counts(ar: &AssuranceRecord, max_age_days: u16, now: u64) -> bool {
    if max_age_days == 0 {
        return true;
    }
    u128::from(now) < u128::from(ar.established_at) + u128::from(max_age_days) * 86_400
}

/// A site's published policy (7.1, 12.10): "a tolerance for each profile, `min_centres`,
/// `min_assurance` and `max_age_days`".
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SitePolicy {
    pub tolerance_f: u8,
    pub tolerance_t: u8,
    pub min_centres: u8,
    pub min_assurance: u8,
    pub max_age_days: u16,
}

impl SitePolicy {
    /// The site's settings for a request under `profile`.
    pub fn under(&self, profile: u8) -> Policy {
        Policy {
            profile,
            tolerance: if profile == PROFILE_F { self.tolerance_f } else { self.tolerance_t },
            min_centres: self.min_centres,
            min_assurance: self.min_assurance,
            max_age_days: self.max_age_days,
        }
    }
}

/// The settings of 7.1, as an assurance record carries them (9.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub profile: u8,
    pub tolerance: u8,
    pub min_centres: u8,
    pub min_assurance: u8,
    pub max_age_days: u16,
}

/// 7.1: "The effective policy of a pairing is the stricter of the two in every setting."
///
/// | Setting | The stricter value |
/// | --- | --- |
/// | `profile` | F |
/// | `min_centres`, `tolerance`, `min_assurance` | The larger |
/// | `max_age_days` | The smaller of those that are not zero. Zero only if all are zero. |
///
/// "Under F a value below 2 is read as 2, and under T a value below 1 as 1."
// The value goes into the assurance record, so a site and a device must read it alike.
pub fn stricter(a: Policy, b: Policy) -> Policy {
    let profile = if a.profile == PROFILE_F || b.profile == PROFILE_F { PROFILE_F } else { PROFILE_T };
    let max_age_days = match (a.max_age_days, b.max_age_days) {
        (0, d) | (d, 0) => d,
        (x, y) => x.min(y),
    };
    let floor = if profile == PROFILE_F { 2 } else { 1 };
    let min_centres = a.min_centres.max(b.min_centres).max(floor);
    Policy { profile, tolerance: a.tolerance.max(b.tolerance), min_centres, min_assurance: a.min_assurance.max(b.min_assurance), max_age_days }
}
