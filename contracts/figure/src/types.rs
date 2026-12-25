use soroban_sdk::{contracttype, Address, Symbol};

use crate::Policy;

/// The figure an agent pays for.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Question {
    /// The oracle's name for the series, for example `US_REAL_GDP_SAAR`.
    pub series: Symbol,
    /// The period as the oracle writes it: 20263 is Q3 2026, 202612 is December 2026.
    pub period: u32,
    /// The published version that counts.
    pub policy: Policy,
    /// How far the answer may be from the figure, in the series' unit. 0 asks for the figure itself.
    /// More than 0 buys a forecast that must come this close.
    pub tolerance: i128,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Order {
    pub agent: Address,
    pub vendor: Address,
    pub token: Address,
    pub price: i128,
    pub question: Question,
    /// The last ledger time at which the vendor may answer. Before the release, it buys a forecast.
    pub answer_by: u64,
    /// If the figure isn't final by this ledger time, the agent is refunded.
    pub settle_by: u64,
}

#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Status {
    Held = 1,
    Answered = 2,
    /// The answer was right: the vendor was paid.
    Released = 3,
    /// The answer was wrong, or there was nothing to pay for: the agent has its money back.
    Refunded = 4,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Hold {
    pub order: Order,
    pub status: Status,
    pub answer: Option<i128>,
}
