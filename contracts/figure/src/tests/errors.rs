//! One test per error, and that a refused call moves no money.

use soroban_sdk::{symbol_short, BytesN};

use super::setup::*;
use crate::{Error, Order, Policy, MAX_WINDOW};

/// `hold` refuses `order` with `error` and leaves the agent's money alone.
#[track_caller]
fn refused(f: &Fixture, order: &Order, error: Error) {
    assert_eq!(f.figure.try_hold(&f.id(1), order), Err(Ok(error)));
    assert_eq!(f.balances(), (FUNDS, 0, 0));
}

#[test]
fn invalid_order() {
    let f = Fixture::new();
    let order = f.order(f.second());
    let zero = BytesN::from_array(&f.env, &[0; 32]);
    assert_eq!(
        f.figure.try_hold(&zero, &order),
        Err(Ok(Error::InvalidOrder))
    );
    for price in [0, -1] {
        refused(
            &f,
            &Order {
                price,
                ..order.clone()
            },
            Error::InvalidOrder,
        );
    }
    let mut negative = order.clone();
    negative.question.tolerance = -1;
    refused(&f, &negative, Error::InvalidOrder);
    for vendor in [&f.figure.address, &f.token.address] {
        let vendor = vendor.clone();
        refused(
            &f,
            &Order {
                vendor,
                ..order.clone()
            },
            Error::InvalidOrder,
        );
    }
}

#[test]
fn invalid_window() {
    let f = Fixture::new();
    let order = f.order(f.second());
    for (answer_by, settle_by) in [
        (START - 1, START + DAY),
        (START + HOUR, START + HOUR - 1),
        (START + HOUR, START + MAX_WINDOW + 1),
        (START + HOUR, u64::MAX),
    ] {
        let order = Order {
            answer_by,
            settle_by,
            ..order.clone()
        };
        refused(&f, &order, Error::InvalidWindow);
    }
    // Both limits are allowed: an answer at once, and the longest window.
    let (answer_by, settle_by) = (START, START + MAX_WINDOW);
    f.figure.hold(
        &f.id(1),
        &Order {
            answer_by,
            settle_by,
            ..order
        },
    );
}

#[test]
fn call_id_used() {
    let f = Fixture::new();
    let order = f.order(f.second());
    let id = f.answered(1, &order, SECOND);
    assert_eq!(f.figure.try_hold(&id, &order), Err(Ok(Error::CallIdUsed)));
    f.figure.settle(&id);
    assert_eq!(f.figure.try_hold(&id, &order), Err(Ok(Error::CallIdUsed)));
    assert_eq!(f.balances(), (FUNDS - PRICE, PRICE, 0));
}

#[test]
fn unknown_call() {
    let f = Fixture::new();
    let id = f.id(1);
    assert_eq!(f.figure.try_answer(&id, &1), Err(Ok(Error::UnknownCall)));
    assert_eq!(f.figure.try_settle(&id), Err(Ok(Error::UnknownCall)));
}

#[test]
fn already_answered() {
    let f = Fixture::new();
    let id = f.answered(1, &f.order(f.second()), ADVANCE);
    let again = f.figure.try_answer(&id, &SECOND);
    assert_eq!(again, Err(Ok(Error::AlreadyAnswered)));
    f.figure.settle(&id);
    let after = f.figure.try_answer(&id, &SECOND);
    assert_eq!(after, Err(Ok(Error::AlreadyAnswered)));
}

#[test]
fn too_late() {
    let f = Fixture::new();
    let id = f.id(1);
    f.figure.hold(&id, &f.order(f.second()));
    f.set_time(START + HOUR + 1);
    assert_eq!(f.figure.try_answer(&id, &SECOND), Err(Ok(Error::TooLate)));
    // The last second still counts.
    f.set_time(START + HOUR);
    f.figure.answer(&id, &SECOND);
}

#[test]
fn awaiting_answer() {
    let f = Fixture::new();
    let id = f.id(1);
    f.figure.hold(&id, &f.order(f.second()));
    f.set_time(START + HOUR);
    assert_eq!(f.figure.try_settle(&id), Err(Ok(Error::AwaitingAnswer)));
}

#[test]
fn figure_not_final() {
    let f = Fixture::new();
    let id = f.answered(1, &f.order(f.third()), SECOND);
    f.set_time(START + DAY);
    assert_eq!(f.figure.try_settle(&id), Err(Ok(Error::FigureNotFinal)));
    assert_eq!(f.balances(), (FUNDS - PRICE, 0, PRICE));
}

#[test]
fn already_settled() {
    let f = Fixture::new();
    let released = f.answered(1, &f.order(f.second()), SECOND);
    let refunded = f.answered(2, &f.order(f.second()), ADVANCE);
    for id in [released, refunded] {
        f.figure.settle(&id);
        assert_eq!(f.figure.try_settle(&id), Err(Ok(Error::AlreadySettled)));
    }
    assert_eq!(f.balances(), (FUNDS - PRICE, PRICE, 0));
}

/// An estimate that the series doesn't have fails when the question is asked, with the money still
/// in the agent's account.
#[test]
fn a_question_the_oracle_does_not_know_is_refused_at_once() {
    let f = Fixture::new();
    let order = f.order(Policy::Label(symbol_short!("FOURTH")));
    assert!(f.figure.try_hold(&f.id(1), &order).is_err());
    assert_eq!(f.balances(), (FUNDS, 0, 0));
}

#[test]
fn an_agent_without_the_money_cannot_ask() {
    let f = Fixture::new();
    let mut order = f.order(f.second());
    order.price = FUNDS + 1;
    assert!(f.figure.try_hold(&f.id(1), &order).is_err());
    assert_eq!(f.figure.get_hold(&f.id(1)), None);
}
