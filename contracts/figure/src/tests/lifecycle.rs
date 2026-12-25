//! What each answer leads to, who must authorize each step, and what is published.

use soroban_sdk::{
    testutils::{AuthorizedFunction, AuthorizedInvocation},
    IntoVal, Symbol,
};

use super::setup::*;
use crate::{Answered, Held, Policy, Refunded, Released, Resolution, Status};

#[test]
fn a_right_answer_pays_the_vendor() {
    let f = Fixture::new();
    let (id, order) = (f.id(1), f.order(f.second()));

    f.figure.hold(&id, &order);
    f.assert_event(Held {
        call_id: id.clone(),
        agent: f.agent.clone(),
        vendor: f.vendor.clone(),
        amount: PRICE,
        series: order.question.series.clone(),
        period: PERIOD,
    });
    assert_eq!(f.balances(), (FUNDS - PRICE, 0, PRICE));

    f.figure.answer(&id, &SECOND);
    f.assert_event(Answered {
        call_id: id.clone(),
        vendor: f.vendor.clone(),
        answer: SECOND,
    });

    assert_eq!(f.figure.settle(&id), Status::Released);
    f.assert_event(Released {
        call_id: id.clone(),
        vendor: f.vendor.clone(),
        amount: PRICE,
        answer: SECOND,
        figure: SECOND,
    });
    assert_eq!(f.balances(), (FUNDS - PRICE, PRICE, 0));
    let hold = f.figure.get_hold(&id).unwrap();
    assert_eq!((hold.status, hold.answer), (Status::Released, Some(SECOND)));
}

#[test]
fn the_figure_of_an_earlier_estimate_refunds_the_agent() {
    let f = Fixture::new();
    let id = f.answered(1, &f.order(f.second()), ADVANCE);
    assert_eq!(f.figure.settle(&id), Status::Refunded);
    f.assert_event(Refunded {
        call_id: id,
        agent: f.agent.clone(),
        amount: PRICE,
        answer: Some(ADVANCE),
        figure: Some(SECOND),
    });
    assert_eq!(f.balances(), (FUNDS, 0, 0));
}

/// The same answer about the same quarter is right or wrong by the version the question names.
#[test]
fn the_question_decides_which_version_counts() {
    let f = Fixture::new();
    for (n, policy, paid) in [
        (1, Policy::FirstPrint, true),
        (2, f.second(), false),
        (3, Policy::AsOf(START), false),
    ] {
        let id = f.answered(n, &f.order(policy), ADVANCE);
        let expected = if paid {
            Status::Released
        } else {
            Status::Refunded
        };
        assert_eq!(f.figure.settle(&id), expected);
    }
    assert_eq!(f.balances(), (FUNDS - PRICE, PRICE, 0));
}

#[test]
fn a_forecast_waits_for_the_release_and_is_paid_when_it_is_close_enough() {
    let f = Fixture::new();
    let mut order = f.order(f.third());
    order.question.tolerance = 3;
    let close = f.answered(1, &order, 46);
    let far = f.answered(2, &order, 47);
    f.oracle
        .set_third(&Resolution::Ready(43, "THIRD".into_val(&f.env), START + 9));
    assert_eq!(f.figure.settle(&close), Status::Released);
    assert_eq!(f.figure.settle(&far), Status::Refunded);
    assert_eq!(f.balances(), (FUNDS - PRICE, PRICE, 0));
}

#[test]
fn no_answer_in_time_refunds_the_agent() {
    let f = Fixture::new();
    let id = f.id(1);
    f.figure.hold(&id, &f.order(f.second()));
    f.set_time(START + HOUR + 1);
    assert_eq!(f.figure.settle(&id), Status::Refunded);
    f.assert_event(Refunded {
        call_id: id,
        agent: f.agent.clone(),
        amount: PRICE,
        answer: None,
        figure: None,
    });
    assert_eq!(f.balances(), (FUNDS, 0, 0));
}

#[test]
fn a_cancelled_release_refunds_the_agent() {
    let f = Fixture::new();
    let id = f.answered(1, &f.order(f.third()), SECOND);
    f.oracle.set_third(&Resolution::Unavailable);
    assert_eq!(f.figure.settle(&id), Status::Refunded);
    assert_eq!(f.balances(), (FUNDS, 0, 0));
}

#[test]
fn a_figure_that_never_becomes_final_refunds_the_agent_after_settle_by() {
    let f = Fixture::new();
    let id = f.answered(1, &f.order(f.third()), SECOND);
    f.set_time(START + DAY + 1);
    assert_eq!(f.figure.settle(&id), Status::Refunded);
    assert_eq!(f.balances(), (FUNDS, 0, 0));
}

/// Late is fine as long as the figure is there: only an unknown figure runs out of time.
#[test]
fn a_late_settlement_still_pays_a_right_answer() {
    let f = Fixture::new();
    let id = f.answered(1, &f.order(f.second()), SECOND);
    f.set_time(START + 5 * DAY);
    assert_eq!(f.figure.settle(&id), Status::Released);
}

#[test]
fn the_agent_pays_the_vendor_answers_and_anyone_settles() {
    let f = Fixture::new();
    let (id, order) = (f.id(1), f.order(f.second()));
    let call = |function: &str, args| {
        AuthorizedFunction::Contract((
            f.figure.address.clone(),
            Symbol::new(&f.env, function),
            args,
        ))
    };

    // The agent's authorization covers the order and the transfer of exactly its price.
    f.figure.hold(&id, &order);
    let transfer = AuthorizedInvocation {
        function: AuthorizedFunction::Contract((
            f.token.address.clone(),
            Symbol::new(&f.env, "transfer"),
            (&f.agent, &f.figure.address, PRICE).into_val(&f.env),
        )),
        sub_invocations: [].into(),
    };
    assert_eq!(
        f.env.auths(),
        [(
            f.agent.clone(),
            AuthorizedInvocation {
                function: call("hold", (&id, &order).into_val(&f.env)),
                sub_invocations: [transfer].into(),
            }
        )]
    );

    f.figure.answer(&id, &SECOND);
    assert_eq!(
        f.env.auths(),
        [(
            f.vendor.clone(),
            AuthorizedInvocation {
                function: call("answer", (&id, SECOND).into_val(&f.env)),
                sub_invocations: [].into(),
            }
        )]
    );

    f.figure.settle(&id);
    assert_eq!(f.env.auths(), []);
}

#[test]
fn without_their_authorization_nothing_is_held_or_answered() {
    let f = Fixture::new();
    let (id, order) = (f.id(1), f.order(f.second()));
    f.figure.hold(&id, &order);
    f.env.set_auths(&[]);
    assert!(f.figure.try_hold(&f.id(2), &order).is_err());
    assert!(f.figure.try_answer(&id, &SECOND).is_err());
    assert_eq!(f.balances(), (FUNDS - PRICE, 0, PRICE));
    assert_eq!(f.figure.get_hold(&id).unwrap().status, Status::Held);
}

#[test]
fn the_oracle_is_public_and_an_unknown_call_has_no_hold() {
    let f = Fixture::new();
    assert_eq!(f.figure.oracle(), f.oracle.address);
    assert_eq!(f.figure.get_hold(&f.id(9)), None);
}
