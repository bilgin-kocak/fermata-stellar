//! Every event carries the call id as a topic, as the escrow's do, next to the token's own
//! `transfer` event in the same transaction.

use soroban_sdk::{contractevent, Address, BytesN, Symbol};

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Held {
    #[topic]
    pub call_id: BytesN<32>,
    #[topic]
    pub agent: Address,
    #[topic]
    pub vendor: Address,
    pub amount: i128,
    pub series: Symbol,
    pub period: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Answered {
    #[topic]
    pub call_id: BytesN<32>,
    #[topic]
    pub vendor: Address,
    pub answer: i128,
}

/// The answer matched `figure`: the vendor has the payment.
#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Released {
    #[topic]
    pub call_id: BytesN<32>,
    #[topic]
    pub vendor: Address,
    pub amount: i128,
    pub answer: i128,
    pub figure: i128,
}

/// The agent has its money back. `figure` is the official figure that the answer missed, or none
/// when there was no answer or no figure in time.
#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Refunded {
    #[topic]
    pub call_id: BytesN<32>,
    #[topic]
    pub agent: Address,
    pub amount: i128,
    pub answer: Option<i128>,
    pub figure: Option<i128>,
}
