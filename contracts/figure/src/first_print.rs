//! First Print's oracle, as far as this contract calls it: one function and its two types. The
//! originals are in github.com/bilgin-kocak/first-print, `crates/fp-types/src/lib.rs`.

use soroban_sdk::{contractclient, contracttype, Env, Symbol};

/// Which published version of a figure counts.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Policy {
    /// The first version the agency published.
    FirstPrint,
    /// The version with this label, for example `SECOND` for BEA's second estimate.
    Label(Symbol),
    /// The version in force at this time (Unix seconds).
    AsOf(u64),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Resolution {
    /// The figure as a scaled integer (43 is 4.3 % in US_REAL_GDP_SAAR), its label and its release
    /// time.
    Ready(i128, Symbol, u64),
    /// Not published yet, or still open to challenge.
    Pending,
    /// The agency cancelled the release that the policy names.
    Unavailable,
}

#[allow(dead_code)]
#[contractclient(name = "FirstPrintClient")]
pub trait FirstPrint {
    fn resolve(env: Env, series: Symbol, period: u32, policy: Policy) -> Resolution;
}
