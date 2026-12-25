#![no_std]
//! FermataFigure on Stellar: pay for an official figure, if the answer is right.
//!
//! An agent asks a vendor for a number, such as US GDP growth in Q3 2026, and its payment waits
//! here. The vendor answers on chain. Then anyone may settle: the contract asks First Print
//! (github.com/bilgin-kocak/first-print), an oracle that keeps every published version of an
//! official figure, and compares. A right answer pays the vendor. A wrong one, or none in time,
//! refunds the agent.
//!
//! The escrow trusts a verifier's signature. Here the contract reads the proof itself, so there is
//! no verifier key. Agencies revise their figures, so every question names the version that counts.
//!
//! Unaudited. No owner, no fee and no upgrade entry point.

mod errors;
mod events;
mod first_print;
mod types;

#[cfg(test)]
extern crate std;
#[cfg(test)]
mod tests;

pub use errors::Error;
pub use events::{Answered, Held, Refunded, Released};
pub use first_print::{FirstPrintClient, Policy, Resolution};
pub use types::{Hold, Order, Question, Status};

use soroban_sdk::{contract, contractimpl, contracttype, token::TokenClient, Address, BytesN, Env};

/// 60 days, in seconds: long enough for a forecast of next month's figure and its first revision.
pub const MAX_WINDOW: u64 = 60 * 24 * 60 * 60;
const LEDGER_SECONDS: u64 = 5;
const DAY_IN_LEDGERS: u32 = 17_280;
/// How long a hold stays live after `settle_by`, so that someone can settle it. After that it is
/// archived, never deleted, and a transaction that touches it restores it.
const GRACE_LEDGERS: u32 = 7 * DAY_IN_LEDGERS;

#[contracttype]
#[derive(Clone)]
enum DataKey {
    Oracle,
    Hold(BytesN<32>),
}

#[contract]
pub struct FermataFigure;

#[contractimpl]
impl FermataFigure {
    /// `oracle`: First Print's oracle, which decides every call. It can't be changed.
    pub fn __constructor(env: Env, oracle: Address) {
        env.storage().instance().set(&DataKey::Oracle, &oracle);
        extend_instance(&env);
    }

    /// Takes the price from the agent, who must authorize this call, for one question.
    ///
    /// The oracle is asked once now, so a series or an estimate that it doesn't know fails here and
    /// not when the payment is due.
    pub fn hold(env: Env, call_id: BytesN<32>, order: Order) -> Result<(), Error> {
        order.agent.require_auth();
        let here = env.current_contract_address();
        let now = env.ledger().timestamp();
        if call_id == BytesN::from_array(&env, &[0; 32])
            || order.price <= 0
            || order.question.tolerance < 0
            || order.vendor == here
            || order.vendor == order.token
        {
            return Err(Error::InvalidOrder);
        }
        if order.answer_by < now
            || order.settle_by < order.answer_by
            || order.settle_by - now > MAX_WINDOW
        {
            return Err(Error::InvalidWindow);
        }
        let key = DataKey::Hold(call_id.clone());
        if env.storage().persistent().has(&key) {
            return Err(Error::CallIdUsed);
        }
        resolve(&env, &order.question);

        Held {
            call_id,
            agent: order.agent.clone(),
            vendor: order.vendor.clone(),
            amount: order.price,
            series: order.question.series.clone(),
            period: order.question.period,
        }
        .publish(&env);
        let ttl = hold_ttl(order.settle_by - now).min(env.storage().max_ttl());
        let (token, agent, price) = (order.token.clone(), order.agent.clone(), order.price);
        env.storage().persistent().set(
            &key,
            &Hold {
                order,
                status: Status::Held,
                answer: None,
            },
        );
        env.storage().persistent().extend_ttl(&key, ttl, ttl);
        extend_instance(&env);
        TokenClient::new(&env, &token).transfer(&agent, &here, &price);
        Ok(())
    }

    /// The vendor's answer, in the series' unit (43 is 4.3 %). Needs the vendor's authorization, and
    /// can't be changed.
    pub fn answer(env: Env, call_id: BytesN<32>, value: i128) -> Result<(), Error> {
        let mut hold = load(&env, &call_id)?;
        hold.order.vendor.require_auth();
        if hold.status != Status::Held {
            return Err(Error::AlreadyAnswered);
        }
        if env.ledger().timestamp() > hold.order.answer_by {
            return Err(Error::TooLate);
        }
        hold.status = Status::Answered;
        hold.answer = Some(value);
        env.storage()
            .persistent()
            .set(&DataKey::Hold(call_id.clone()), &hold);
        Answered {
            call_id,
            vendor: hold.order.vendor,
            answer: value,
        }
        .publish(&env);
        Ok(())
    }

    /// Compares the answer with the official figure and pays the vendor or refunds the agent. Anyone
    /// may call it.
    pub fn settle(env: Env, call_id: BytesN<32>) -> Result<Status, Error> {
        let hold = load(&env, &call_id)?;
        let now = env.ledger().timestamp();
        let answer = match (hold.status, hold.answer) {
            (Status::Answered, Some(answer)) => answer,
            (Status::Held, _) if now <= hold.order.answer_by => return Err(Error::AwaitingAnswer),
            (Status::Held, _) => return Ok(refund(&env, call_id, hold, None)),
            _ => return Err(Error::AlreadySettled),
        };
        let question = &hold.order.question;
        match resolve(&env, question) {
            Resolution::Ready(figure, _, _)
                if figure.abs_diff(answer) <= question.tolerance.unsigned_abs() =>
            {
                Ok(release(&env, call_id, hold, answer, figure))
            }
            Resolution::Ready(figure, _, _) => Ok(refund(&env, call_id, hold, Some(figure))),
            Resolution::Unavailable => Ok(refund(&env, call_id, hold, None)),
            Resolution::Pending if now > hold.order.settle_by => {
                Ok(refund(&env, call_id, hold, None))
            }
            Resolution::Pending => Err(Error::FigureNotFinal),
        }
    }

    pub fn get_hold(env: Env, call_id: BytesN<32>) -> Option<Hold> {
        env.storage().persistent().get(&DataKey::Hold(call_id))
    }

    pub fn oracle(env: Env) -> Address {
        oracle(&env)
    }
}

/// The ledgers a hold must stay live: until `settle_by`, rounded up, plus the grace period. `hold`
/// limits the time to `MAX_WINDOW`, so this fits.
fn hold_ttl(seconds_to_settle_by: u64) -> u32 {
    seconds_to_settle_by.div_ceil(LEDGER_SECONDS) as u32 + GRACE_LEDGERS
}

fn extend_instance(env: &Env) {
    let to = (120 * DAY_IN_LEDGERS).min(env.storage().max_ttl());
    env.storage().instance().extend_ttl(to / 2, to);
}

fn oracle(env: &Env) -> Address {
    env.storage()
        .instance()
        .get(&DataKey::Oracle)
        .expect("set at construction")
}

/// What First Print says now about the version of the figure that the question names.
fn resolve(env: &Env, question: &Question) -> Resolution {
    FirstPrintClient::new(env, &oracle(env)).resolve(
        &question.series,
        &question.period,
        &question.policy,
    )
}

fn load(env: &Env, call_id: &BytesN<32>) -> Result<Hold, Error> {
    env.storage()
        .persistent()
        .get(&DataKey::Hold(call_id.clone()))
        .ok_or(Error::UnknownCall)
}

fn release(env: &Env, call_id: BytesN<32>, hold: Hold, answer: i128, figure: i128) -> Status {
    let (vendor, amount) = (hold.order.vendor.clone(), hold.order.price);
    Released {
        call_id: call_id.clone(),
        vendor: vendor.clone(),
        amount,
        answer,
        figure,
    }
    .publish(env);
    close(env, call_id, hold, Status::Released, &vendor)
}

fn refund(env: &Env, call_id: BytesN<32>, hold: Hold, figure: Option<i128>) -> Status {
    let (agent, amount) = (hold.order.agent.clone(), hold.order.price);
    Refunded {
        call_id: call_id.clone(),
        agent: agent.clone(),
        amount,
        answer: hold.answer,
        figure,
    }
    .publish(env);
    close(env, call_id, hold, Status::Refunded, &agent)
}

/// Records the outcome before the payment leaves, so a call settles once.
fn close(env: &Env, call_id: BytesN<32>, mut hold: Hold, status: Status, to: &Address) -> Status {
    hold.status = status;
    env.storage()
        .persistent()
        .set(&DataKey::Hold(call_id), &hold);
    extend_instance(env);
    TokenClient::new(env, &hold.order.token).transfer(
        &env.current_contract_address(),
        to,
        &hold.order.price,
    );
    status
}
