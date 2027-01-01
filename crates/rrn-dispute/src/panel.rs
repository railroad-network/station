//! Calling the jury, counting rulings, and tallying a majority (ADR-0043).
//!
//! The panel is *derived*, deterministically, from the calling order (who is
//! called, in what sequence), the rulings on the log in log order, and the
//! admission clock (ADR-0022). [`resolve_panel`] replays it forward from the
//! moment the jury is first called: the first
//! [`panel_size`](crate::DisputeParams::panel_size) members are called at once,
//! and one more for each called juror whose time to rule runs out. Being late
//! loses nobody the right to rule. The first `panel_size` rulings from anyone
//! called are the jury, and a majority of them decides.

use rrn_identity::address::Address;

use crate::DisputeParams;

/// A juror's first ruling on a case, as the log admitted it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ruling {
    /// Who signed it.
    pub juror: Address,
    /// `true` upholds, `false` rejects.
    pub uphold: bool,
    /// Its log position, which orders it among the rulings.
    pub seq: u64,
    /// Its admission time, never a juror-signed timestamp.
    pub admitted_at: i64,
}

/// When a jury is first called.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Start {
    /// The admission-clock instant.
    pub at: i64,
    /// Only rulings after this log position count.
    pub after_seq: u64,
}

/// A member who has been called to a case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CalledJuror {
    /// The member.
    pub juror: Address,
    /// When they were called: when the jury started, or when the time of an
    /// earlier juror ran out.
    pub called_at: i64,
    /// Their ruling, if it is one of the jury's: `Some(true)` upholds,
    /// `Some(false)` rejects.
    pub ruling: Option<bool>,
}

/// A terminal ruling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DisputeOutcome {
    /// A majority upheld the dispute: the confirmation was false, the transfer is
    /// voided.
    Upheld,
    /// A majority rejected the dispute: the confirmation stands, the transaction
    /// settles as proposed.
    Rejected,
}

/// The jury's ruling, once a majority agrees.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decision {
    /// What the majority ruled.
    pub outcome: DisputeOutcome,
    /// The admission time of the ruling that made the majority: when the jury's
    /// ruling becomes appealable and its appeal window starts (ADR-0014 §5).
    pub at: i64,
}

/// A case's jury as of a moment in time.
#[derive(Clone, Debug)]
pub struct Panel {
    /// Everyone called so far, in the order they were called.
    pub called: Vec<CalledJuror>,
    /// The ruling, if a majority has formed.
    pub decision: Option<Decision>,
    size: usize,
}

impl Panel {
    /// Whether `juror` has been called, has not ruled, and the jury still has
    /// room for their ruling.
    pub fn may_rule(&self, juror: &Address) -> bool {
        self.ruled() < self.size
            && self
                .called
                .iter()
                .any(|c| c.juror == *juror && c.ruling.is_none())
    }

    /// The jurors a reader lists: those who ruled and, while the jury has room,
    /// those still awaited.
    pub fn sitting(&self) -> impl Iterator<Item = &CalledJuror> {
        let room = self.ruled() < self.size;
        self.called
            .iter()
            .filter(move |c| room || c.ruling.is_some())
    }

    /// How many of the called jurors ruled `uphold`.
    pub fn count(&self, uphold: bool) -> usize {
        self.called
            .iter()
            .filter(|c| c.ruling == Some(uphold))
            .count()
    }

    /// How many more rulings the jury can take from those called.
    pub fn awaiting(&self) -> usize {
        let silent = self.called.len() - self.ruled();
        silent.min(self.size - self.ruled())
    }

    fn ruled(&self) -> usize {
        self.count(true) + self.count(false)
    }

    /// Records `ruling` if its juror was called and has not ruled, and notes the
    /// majority the first time one forms.
    fn take(&mut self, ruling: &Ruling) {
        let Some(juror) = self
            .called
            .iter_mut()
            .find(|c| c.juror == ruling.juror && c.ruling.is_none())
        else {
            return;
        };
        juror.ruling = Some(ruling.uphold);
        if self.decision.is_none() && self.count(ruling.uphold) > self.size / 2 {
            self.decision = Some(Decision {
                outcome: if ruling.uphold {
                    DisputeOutcome::Upheld
                } else {
                    DisputeOutcome::Rejected
                },
                at: ruling.admitted_at,
            });
        }
    }
}

pub(crate) fn can_decide(pool_size: usize, params: &DisputeParams) -> bool {
    pool_size > params.panel_size / 2
}

/// Derives a case's jury as of `now` from its calling `order` and its `rulings`,
/// which must be in log order, one per juror.
///
/// A ruling counts only if its juror had been called when it was admitted, it
/// was admitted at or before `until` (the case's last instant), and the jury
/// still had room. A juror's time runs out once their call is more than
/// [`juror_response_seconds`](DisputeParams::juror_response_seconds) old, and
/// the next member in `order` is called from that moment, until a majority forms
/// or the order runs out.
pub fn resolve_panel(
    order: &[Address],
    rulings: &[Ruling],
    start: Start,
    until: i64,
    params: &DisputeParams,
    now: i64,
) -> Panel {
    let mut panel = Panel {
        called: Vec::new(),
        decision: None,
        size: params.panel_size,
    };
    let horizon = now.min(until);
    if horizon < start.at {
        return panel;
    }
    let mut queue = order.iter().copied();
    let call = |juror, called_at| CalledJuror {
        juror,
        called_at,
        ruling: None,
    };
    panel.called = queue
        .by_ref()
        .take(params.panel_size)
        .map(|juror| call(juror, start.at))
        .collect();

    // The next called juror whose time has not yet been judged. Calls are made
    // in the order their predecessors' times run out, so one pass serves.
    let mut unjudged = 0;
    let mut call_reserves = |panel: &mut Panel, before: i64| {
        while panel.decision.is_none() {
            let Some(juror) = panel.called.get(unjudged).copied() else {
                break;
            };
            let deadline = juror
                .called_at
                .saturating_add(params.juror_response_seconds);
            if deadline >= before {
                break;
            }
            if juror.ruling.is_none() {
                panel
                    .called
                    .extend(queue.next().map(|next| call(next, deadline)));
            }
            unjudged += 1;
        }
    };

    for ruling in rulings {
        if ruling.seq <= start.after_seq
            || ruling.admitted_at < start.at
            || ruling.admitted_at > horizon
        {
            continue;
        }
        call_reserves(&mut panel, ruling.admitted_at);
        if panel.ruled() == panel.size {
            break;
        }
        panel.take(ruling);
    }
    call_reserves(&mut panel, horizon);
    panel
}
