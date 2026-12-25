//! Shared fixture: a Stellar Asset Contract, a stand-in for First Print's oracle with the figures
//! that its live one holds for Q3 2026, and this contract next to them. The real oracle is in the
//! testnet runs (`scripts/figure-cases.sh`).

use soroban_sdk::{
    contract, contractimpl, symbol_short,
    testutils::{Address as _, Events as _, Ledger as _},
    token::{StellarAssetClient, TokenClient},
    Address, BytesN, Env, Event, Symbol,
};

use crate::{FermataFigure, FermataFigureClient, Order, Policy, Question, Resolution};

pub const PRICE: i128 = 100_000;
pub const FUNDS: i128 = 10_000_000;
pub const START: u64 = 1_800_000_000;
pub const HOUR: u64 = 3_600;
pub const DAY: u64 = 24 * HOUR;
/// Q3 2026.
pub const PERIOD: u32 = 20263;
/// BEA's advance estimate, 3.4 %, and its second estimate, 4.3 %, a month later.
pub const ADVANCE: i128 = 34;
pub const SECOND: i128 = 43;

/// Answers `resolve` as First Print does for one series. The third estimate starts as `Pending`.
#[contract]
pub struct Oracle;

#[contractimpl]
impl Oracle {
    pub fn set_third(env: Env, to: Resolution) {
        env.storage().instance().set(&symbol_short!("THIRD"), &to);
    }

    pub fn resolve(env: Env, series: Symbol, period: u32, policy: Policy) -> Resolution {
        assert_eq!(series, Symbol::new(&env, "US_REAL_GDP_SAAR"));
        assert_eq!(period, PERIOD);
        let (advance, second, third) = (
            symbol_short!("ADV"),
            symbol_short!("SECOND"),
            symbol_short!("THIRD"),
        );
        let label = match policy {
            Policy::FirstPrint => advance.clone(),
            Policy::Label(label) => label,
            Policy::AsOf(_) => second.clone(),
        };
        if label == advance {
            Resolution::Ready(ADVANCE, label, START - 60 * DAY)
        } else if label == second {
            Resolution::Ready(SECOND, label, START - 30 * DAY)
        } else if label == third {
            env.storage()
                .instance()
                .get(&third)
                .unwrap_or(Resolution::Pending)
        } else {
            panic!("the series has no such estimate")
        }
    }
}

pub struct Fixture {
    pub env: Env,
    pub figure: FermataFigureClient<'static>,
    pub oracle: OracleClient<'static>,
    pub token: TokenClient<'static>,
    pub agent: Address,
    pub vendor: Address,
}

impl Fixture {
    pub fn new() -> Self {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().set_timestamp(START);
        let agent = Address::generate(&env);
        let vendor = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(Address::generate(&env));
        StellarAssetClient::new(&env, &sac.address()).mint(&agent, &FUNDS);
        let oracle = env.register(Oracle, ());
        let figure = env.register(FermataFigure, (oracle.clone(),));
        Self {
            figure: FermataFigureClient::new(&env, &figure),
            oracle: OracleClient::new(&env, &oracle),
            token: TokenClient::new(&env, &sac.address()),
            agent,
            vendor,
            env,
        }
    }

    pub fn id(&self, n: u8) -> BytesN<32> {
        BytesN::from_array(&self.env, &[n; 32])
    }

    /// A question about Q3 2026 with no tolerance, an hour to answer it and a day to settle it.
    pub fn order(&self, policy: Policy) -> Order {
        Order {
            agent: self.agent.clone(),
            vendor: self.vendor.clone(),
            token: self.token.address.clone(),
            price: PRICE,
            question: Question {
                series: Symbol::new(&self.env, "US_REAL_GDP_SAAR"),
                period: PERIOD,
                policy,
                tolerance: 0,
            },
            answer_by: START + HOUR,
            settle_by: START + DAY,
        }
    }

    pub fn second(&self) -> Policy {
        Policy::Label(symbol_short!("SECOND"))
    }

    pub fn third(&self) -> Policy {
        Policy::Label(symbol_short!("THIRD"))
    }

    /// A hold for `order`, answered with `value`.
    pub fn answered(&self, n: u8, order: &Order, value: i128) -> BytesN<32> {
        let id = self.id(n);
        self.figure.hold(&id, order);
        self.figure.answer(&id, &value);
        id
    }

    pub fn set_time(&self, timestamp: u64) {
        self.env.ledger().set_timestamp(timestamp);
    }

    /// What the agent, the vendor and the contract hold.
    pub fn balances(&self) -> (i128, i128, i128) {
        (
            self.token.balance(&self.agent),
            self.token.balance(&self.vendor),
            self.token.balance(&self.figure.address),
        )
    }

    /// Asserts that the last call published exactly this event, besides the token's.
    #[track_caller]
    pub fn assert_event(&self, event: impl Event) {
        let id = &self.figure.address;
        assert_eq!(
            self.env.events().all().filter_by_contract(id),
            [event.to_xdr(&self.env, id)]
        );
    }
}
