//! A hold stays live until it can be settled, and the contract with it.

use soroban_sdk::testutils::storage::{Instance as _, Persistent as _};

use super::setup::*;
use crate::{DataKey, Order, DAY_IN_LEDGERS, GRACE_LEDGERS, MAX_WINDOW};

#[test]
fn a_hold_lives_until_settle_by_and_a_grace_period() {
    let f = Fixture::new();
    // The rounded-up ledgers of a day and one second, and of the longest window.
    for (n, seconds, ledgers) in [
        (1, DAY, DAY_IN_LEDGERS),
        (2, DAY + 1, DAY_IN_LEDGERS + 1),
        (3, MAX_WINDOW, 60 * DAY_IN_LEDGERS),
    ] {
        let id = f.id(n);
        let settle_by = START + seconds;
        f.figure.hold(
            &id,
            &Order {
                settle_by,
                ..f.order(f.second())
            },
        );
        let ttl = f.env.as_contract(&f.figure.address, || {
            f.env.storage().persistent().get_ttl(&DataKey::Hold(id))
        });
        assert_eq!(ttl, ledgers + GRACE_LEDGERS);
    }
}

#[test]
fn every_payment_keeps_the_contract_live_for_120_days() {
    let f = Fixture::new();
    f.answered(1, &f.order(f.second()), SECOND);
    let ttl = f
        .env
        .as_contract(&f.figure.address, || f.env.storage().instance().get_ttl());
    assert_eq!(ttl, 120 * DAY_IN_LEDGERS);
}
