//! For any figure, answer and tolerance: the price goes to one side, whole, and to the vendor only
//! for an answer within the tolerance.

use proptest::prelude::*;
use soroban_sdk::symbol_short;

use super::setup::*;
use crate::{Resolution, Status};

/// Small numbers, where answers are often near the figure, and the ends of the range, where a
/// difference doesn't fit in an i128.
fn number() -> impl Strategy<Value = i128> {
    prop_oneof![4 => -60i128..60, 1 => any::<i128>(), 1 => Just(i128::MIN), 1 => Just(i128::MAX)]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn the_whole_price_goes_to_the_side_that_is_right(
        figure in number(),
        answer in number(),
        tolerance in prop_oneof![4 => 0i128..40, 1 => 0..=i128::MAX],
        price in 1i128..=FUNDS,
    ) {
        let f = Fixture::new();
        f.oracle.set_third(&Resolution::Ready(figure, symbol_short!("THIRD"), START));
        let mut order = f.order(f.third());
        order.price = price;
        order.question.tolerance = tolerance;
        let id = f.answered(1, &order, answer);
        let status = f.figure.settle(&id);

        let near = match figure.checked_sub(answer) {
            Some(difference) => difference.checked_abs().is_some_and(|d| d <= tolerance),
            None => false,
        };
        prop_assert_eq!(status == Status::Released, near);
        let expected = if near { (FUNDS - price, price, 0) } else { (FUNDS, 0, 0) };
        prop_assert_eq!(f.balances(), expected);
    }
}
