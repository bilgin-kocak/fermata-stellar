use soroban_sdk::contracterror;

/// Contract errors. Codes start at 301, apart from the escrow's (101 and up), the session
/// contract's (201 and up) and the Stellar Asset Contract's own, which a failed transfer returns
/// unchanged.
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    /// A zero call id, a price that isn't positive, a negative tolerance, or a vendor that would
    /// lock the payment (this contract or the token).
    InvalidOrder = 301,
    /// `answer_by` is past, `settle_by` is before it, or `settle_by` is more than `MAX_WINDOW` away.
    InvalidWindow = 302,
    CallIdUsed = 303,
    UnknownCall = 304,
    /// The vendor has already answered, or the call is settled.
    AlreadyAnswered = 305,
    /// `answer_by` has passed.
    TooLate = 306,
    /// The vendor may still answer.
    AwaitingAnswer = 307,
    /// The oracle has no final figure yet, and `settle_by` hasn't passed.
    FigureNotFinal = 308,
    AlreadySettled = 309,
}
