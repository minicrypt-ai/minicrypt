//! Trust policy (7.1), what a device's own records support (9.3), and evaluation (9.5).
//!
//! What layer 5 (section 10) supplies is an input here: the policy table with its breaches,
//! who operates each centre, a site's published policy and the version of its record, and
//! whether the check of 6.3 passed for a component. The reader of `layer5` gives the first
//! four, and a caller that reads layer 5 itself hands them in.

use minicrypt_core::layer5;
use minicrypt_core::structs::{channel, ArLeg, ComponentRecord, LegClaim};

pub const FEDERATED: u8 = 1;
pub const TRUSTED: u8 = 2;

/// 7.3: a ticket lives exactly 600 seconds.
pub const TICKET_LIFE: u64 = 600;
/// 9.5: no two tickets of one request were issued more than 1,200 seconds apart.
pub const SPREAD: u64 = 1_200;
/// 9.5: an asker's clock may run 300 seconds ahead of governance's.
pub const SKEW: u64 = 300;
/// 6.10: an epoch is 3,600 seconds.
pub const EPOCH: u64 = 3_600;
/// The end of a breach that has not ended, as a policy table writes it.
pub const OPEN: u64 = u64::MAX;

/// The device's own policy (7.1). It changes only when the device's owner changes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DevicePolicy {
    /// The weakest profile the owner accepts: 2 allows profile T, 1 demands profile F.
    pub profile_floor: u8,
    pub min_centres: u8,
    /// `tolerance` under profile F. Default 1.
    pub tolerance_f: u8,
    /// `tolerance` under profile T. Default 0.
    pub tolerance_t: u8,
    pub min_assurance: u8,
    pub max_age_days: u16,
}

impl Default for DevicePolicy {
    /// The defaults of the table in 7.1.
    fn default() -> Self {
        DevicePolicy { profile_floor: TRUSTED, min_centres: 1, tolerance_f: 1, tolerance_t: 0, min_assurance: 1, max_age_days: 0 }
    }
}

/// A site's published policy (7.1), which a device MUST take from the site's record (10.8).
/// The caller reads the record and supplies these settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SitePolicy {
    pub min_centres: u8,
    pub tolerance_f: u8,
    pub tolerance_t: u8,
    pub min_assurance: u8,
    pub max_age_days: u16,
}

impl Default for SitePolicy {
    fn default() -> Self {
        SitePolicy { min_centres: 1, tolerance_f: 1, tolerance_t: 0, min_assurance: 1, max_age_days: 0 }
    }
}

impl From<&layer5::SiteRecord> for SitePolicy {
    /// The five settings of a site's record (12.10). The caller has verified the record.
    fn from(r: &layer5::SiteRecord) -> Self {
        SitePolicy { min_centres: r.min_centres, tolerance_f: r.tolerance_f, tolerance_t: r.tolerance_t, min_assurance: r.min_assurance, max_age_days: r.max_age_days }
    }
}

/// One whole policy: the five settings of 7.1. An assurance record carries all of them (9.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub profile: u8,
    pub min_centres: u8,
    pub tolerance: u8,
    pub min_assurance: u8,
    pub max_age_days: u16,
}

/// 7.1: under F a `min_centres` below 2 is read as 2.
fn floor_centres(profile: u8, min_centres: u8) -> u8 {
    min_centres.max(if profile == FEDERATED { 2 } else { 1 })
}

impl DevicePolicy {
    /// The device's settings for a request under `profile`. This is what the sealed part of a
    /// first contact carries (12.7).
    pub fn under(&self, profile: u8) -> Policy {
        Policy {
            profile,
            min_centres: floor_centres(profile, self.min_centres),
            tolerance: if profile == FEDERATED { self.tolerance_f } else { self.tolerance_t },
            min_assurance: self.min_assurance,
            max_age_days: self.max_age_days,
        }
    }
}

impl SitePolicy {
    pub fn under(&self, profile: u8) -> Policy {
        Policy {
            profile,
            min_centres: floor_centres(profile, self.min_centres),
            tolerance: if profile == FEDERATED { self.tolerance_f } else { self.tolerance_t },
            min_assurance: self.min_assurance,
            max_age_days: self.max_age_days,
        }
    }
}

/// 7.1: the stricter of two policies in every setting. Profile F, which is 1, is the stricter.
/// `max_age_days` is the smaller of those that are not zero, and zero only if both are.
pub fn stricter(a: Policy, b: Policy) -> Policy {
    let max_age_days = match (a.max_age_days, b.max_age_days) {
        (0, x) | (x, 0) => x,
        (x, y) => x.min(y),
    };
    Policy {
        profile: a.profile.min(b.profile),
        min_centres: a.min_centres.max(b.min_centres),
        tolerance: a.tolerance.max(b.tolerance),
        min_assurance: a.min_assurance.max(b.min_assurance),
        max_age_days,
    }
}

/// Who runs each centre, as the manifest held names them (9.5, 10.3): `(centre_id,
/// operator_id)`. A centre that is not here has no operator known.
///
/// And which of them the manifest has as active. 12.10: "`status` of a centre is 1 for active
/// and 2 for suspended." 12.1: "A reader treats every value but 1 as not active".
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Operators {
    pairs: Vec<(u16, u16)>,
    /// The centres named with a status other than 1, in ascending order.
    not_active: Vec<u16>,
}

impl Operators {
    /// From pairs `(centre_id, operator_id)`, each an active centre of the manifest. A centre
    /// named twice keeps its last operator.
    pub fn new(pairs: &[(u16, u16)]) -> Operators {
        Operators::with_status(&pairs.iter().map(|(c, o)| (*c, *o, 1)).collect::<Vec<_>>())
    }

    /// From `(centre_id, operator_id, status)`, as a manifest has its centres (12.10). A
    /// centre named twice keeps its last entry.
    pub fn with_status(entries: &[(u16, u16, u8)]) -> Operators {
        let mut out: Vec<(u16, u16, u8)> = Vec::new();
        for entry in entries {
            out.retain(|(c, _, _)| *c != entry.0);
            out.push(*entry);
        }
        out.sort_unstable();
        let not_active = out.iter().filter(|(_, _, status)| *status != 1).map(|(c, _, _)| *c).collect();
        Operators { pairs: out.iter().map(|(c, o, _)| (*c, *o)).collect(), not_active }
    }

    pub fn pairs(&self) -> &[(u16, u16)] {
        &self.pairs
    }

    /// The centres the manifest held names and does not have as active, in ascending order.
    pub fn not_active(&self) -> &[u16] {
        &self.not_active
    }

    /// Whether the manifest held names this centre as active. With no manifest held, none is.
    pub fn active(&self, centre_id: u16) -> bool {
        self.of(centre_id).is_some() && !self.not_active.contains(&centre_id)
    }

    /// The operator of a centre, or `None` if the manifest held does not name the centre.
    pub fn of(&self, centre_id: u16) -> Option<u16> {
        self.pairs.iter().find(|(c, _)| *c == centre_id).map(|(_, o)| *o)
    }

    /// 7.1: how many contributions these centres make. Two centres with one operator make
    /// one. 9.5: all centres with no operator known are taken as one operator's.
    pub fn contributions(&self, centre_ids: impl IntoIterator<Item = u16>) -> usize {
        let mut seen: Vec<Option<u16>> = Vec::new();
        for c in centre_ids {
            let who = self.of(c);
            if !seen.contains(&who) {
                seen.push(who);
            }
        }
        seen.len()
    }
}

impl From<&layer5::Manifest> for Operators {
    /// Every centre the manifest names, with its status. A suspended centre has an operator
    /// all the same. The caller has verified the manifest (10.3).
    fn from(m: &layer5::Manifest) -> Self {
        Operators::with_status(&m.centres.iter().map(|c| (c.centre_id, c.operator_id, c.status)).collect::<Vec<_>>())
    }
}

/// What the device holds of the policy table of layer 5.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyTable {
    /// The newest version held. 7.3: a ticket made under an older one is refused.
    pub version: u32,
    /// The key-exchange identifiers policy trusts, as bit positions (5.9). 12.10: "Bit 15 is
    /// never trusted, whatever a table sets."
    pub trusted_kex: u16,
    /// 11.1: the table sets bit 0 of its `flags`, and a break is declared. "While it is set,
    /// no key exchange is trusted: a reader takes the trusted set of such a table as empty,
    /// whatever its `kex_trusted` says."
    pub declared_break: bool,
    /// 9.5: for a centre, the time a breach began and the time it ended: `(centre_id, start,
    /// end)`. An `end` of `OPEN` is a breach that has not ended.
    pub breaches: Vec<(u16, u64, u64)>,
}

impl Default for PolicyTable {
    /// Hybrid mode is the default from first deployment (4.4), so the hybrid exchange, bit 1,
    /// is trusted until a table says otherwise.
    fn default() -> Self {
        PolicyTable { version: 0, trusted_kex: 0b10, declared_break: false, breaches: Vec::new() }
    }
}

impl From<&layer5::PolicyTable> for PolicyTable {
    /// The version, the trusted exchanges, whether a break is declared and the breaches of a
    /// policy table (12.10). The caller has verified the table.
    fn from(t: &layer5::PolicyTable) -> Self {
        // 12.10: "`flags` bit 0 is set while a break is declared (section 11.1)."
        let declared_break = t.flags & 1 != 0;
        PolicyTable { version: t.version, trusted_kex: t.kex_trusted, declared_break, breaches: t.rows.iter().map(|r| (r.centre_id, r.start, r.end)).collect() }
    }
}

/// 9.5: has the site's key been renewed since a breach that ended at `end`? `g` is the
/// generation of the site's key at that centre, and `e_eff` the epoch it took effect.
pub fn renewed(end: u64, g: u32, e_eff: u32) -> bool {
    // "An `E_eff` of zero is not known", and a key whose `E_eff` is not known is never taken
    // as renewed (9.4).
    if e_eff == 0 {
        return false;
    }
    // "A `g` that is not 1 is a later generation, zero included."
    let back: i128 = if g == 1 { 1 } else { 3 };
    let asked_from = (i128::from(e_eff) - back) * i128::from(EPOCH);
    asked_from > i128::from(end) + i128::from(SKEW)
}

/// 9.5: does a breach from `start` to `end` touch a leg of a record established at
/// `established_at`, whose site key has generation `g` since epoch `e_eff`?
pub fn touches(start: u64, end: u64, established_at: u64, g: u32, e_eff: u32) -> bool {
    // "A breach that began more than 1,200 seconds after `established_at` does not touch the leg."
    if u128::from(start) > u128::from(established_at) + u128::from(SPREAD) {
        return false;
    }
    // "A breach that has not ended touches it."
    if end == OPEN {
        return true;
    }
    // "A breach that has ended touches it unless the site's key at that centre has been
    // renewed since."
    !renewed(end, g, e_eff)
}

impl PolicyTable {
    /// The key exchanges this table trusts, as a reader takes them.
    pub fn trusted(&self) -> u16 {
        // 12.10: "A reader takes no key exchange as trusted from a table that sets it."
        if self.declared_break {
            return 0;
        }
        self.trusted_kex & 0x7FFF // 5.9: bit 15 is always treated as broken
    }

    /// `eval(claim, P)` of 9.3.
    pub fn eval(&self, claim: &LegClaim) -> u8 {
        if claim.level >= 2 {
            claim.level
        } else if claim.level == 1 && claim.kex_alts & self.trusted() != 0 {
            1
        } else {
            0
        }
    }

    /// 9.5: a breach of the leg's centre that this table lists touches the leg.
    pub fn touched(&self, leg: &ArLeg, established_at: u64) -> bool {
        self.breaches.iter().any(|(c, start, end)| *c == leg.centre_id && touches(*start, *end, established_at, leg.g, leg.e_eff))
    }

    /// `A(record)` of 9.5, for the legs of one record under tolerance `f`. `operators` is who
    /// runs each centre, as the manifest held now names them.
    pub fn level(&self, legs: &[ArLeg], established_at: u64, hybrid_flag: u8, kex_bit: u8, f: u8, operators: &Operators) -> u8 {
        // v_o: the largest v_c among the centres of operator o. `None` is the one operator of
        // every centre the manifest does not name.
        let mut best: Vec<(Option<u16>, u8)> = Vec::new();
        for l in legs {
            let v_c = if self.touched(l, established_at) { 0 } else { self.eval(&l.device_claim).min(self.eval(&l.site_claim)) };
            let who = operators.of(l.centre_id);
            match best.iter_mut().find(|(o, _)| *o == who) {
                Some((_, v_o)) => *v_o = (*v_o).max(v_c),
                None => best.push((who, v_c)),
            }
        }
        let mut values: Vec<u8> = best.into_iter().map(|(_, v_o)| v_o).collect();
        values.sort_unstable_by(|a, b| b.cmp(a));
        // The (f+1)-th largest, or 0 if there are fewer than f+1 operators.
        let a_centres = values.get(f as usize).copied().unwrap_or(0);
        let kex_trusted = kex_bit < 16 && self.trusted() & (1 << kex_bit) != 0;
        let v_x = u8::from(hybrid_flag == 1 && kex_trusted);
        a_centres.max(v_x)
    }
}

/// One component of an association, as the device keeps it (6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Component {
    /// The permanent record `R`.
    pub record: ComponentRecord,
    /// `C = MAC(s, "MC1 commit" || centre_id || enrol_id)`, computed before `s` was deleted, so
    /// that the check of 6.3 can still be made.
    pub commit: [u8; 32],
    /// The local flag of 6.1, set by the check of 6.3. That check needs a certificate chain,
    /// which is layer 5's, so the caller makes it and says so.
    pub verified: bool,
    /// For a transfer component: what the old device said its records supported, a level and
    /// its `kex_alts` (6.7, step 3). `None` if it said nothing, and for every other channel.
    pub source: Option<(u8, u16)>,
}

/// What a device's own records support (9.3): the level of its leg, and the key exchanges its
/// network components rode on. 6.3: until the check of the introducer succeeds, an optical or
/// a direct component supports nothing.
pub fn supported(components: &[Component]) -> (u8, u16) {
    let (mut level, mut kex_alts) = (0u8, 0u16);
    for c in components {
        match c.record.channel {
            // "Network: Level 1, and the bit of `kex_alts` for the key exchange it rode on."
            channel::NETWORK => {
                level = level.max(1);
                if c.record.kex_bit < 16 {
                    kex_alts |= 1 << c.record.kex_bit;
                }
            }
            // "Transfer: What the old device said its records supported. Nothing, if it said
            // nothing."
            channel::TRANSFER => {
                if let Some((l, alts)) = c.source {
                    level = level.max(l);
                    kex_alts |= alts;
                }
            }
            _ => {}
        }
    }
    let verified = |ch: u8| components.iter().filter(move |c| c.verified && c.record.channel == ch);
    if verified(channel::DIRECT).next().is_some() {
        return (3, kex_alts);
    }
    let optical: Vec<&Component> = verified(channel::OPTICAL).collect();
    // Two verified optical components from different introducers under different roots.
    let independent = optical.iter().any(|a| {
        optical.iter().any(|b| a.record.introducer_id != b.record.introducer_id && a.record.root_id != b.record.root_id)
    });
    if independent {
        return (3, kex_alts);
    }
    if !optical.is_empty() {
        level = level.max(2);
    }
    (level, kex_alts)
}

/// 9.3: "A device MUST refuse a `device_claim` above the level its records support, and at
/// level 1 one that names a key exchange they do not."
pub fn claim_supported(claim: &LegClaim, components: &[Component]) -> bool {
    let (level, kex_alts) = supported(components);
    if claim.level > level {
        return false;
    }
    // "The second holds whatever level the records support: a centre may say less than the
    // truth of a level, and may not name an exchange that no record of the device does."
    if claim.level == 1 && claim.kex_alts & !kex_alts != 0 {
        return false;
    }
    true
}
