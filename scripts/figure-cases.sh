#!/usr/bin/env bash
# Pays for figures on Stellar testnet and lets First Print's live oracle decide each payment:
#
#   1. the right figure     → paid      US growth in Q3 2026, second estimate: 4.3 %
#   2. an outdated figure   → refunded  the same question, answered with the first estimate: 3.4 %
#   3. a forecast           → waiting   US jobs added in December 2026, out on January 8, 2027
#
#   scripts/figure-cases.sh
#
# First Print (https://github.com/bilgin-kocak/first-print) is this author's oracle for official
# figures. It keeps every version that the agency published, so each question here names the one that
# counts. The vendor's answers are written below: this shows the payment, not a data API.
#
# Needs the Stellar CLI (25.2 or newer), cargo with the pinned toolchain, jq and openssl. Payments
# are in testnet XLM. Every run deploys a new contract and overwrites deployments/figure-testnet.json.

# shellcheck source=scripts/lib.sh
source "$(dirname "$0")/lib.sh"
need stellar cargo jq openssl date
[ "$NETWORK" = testnet ] || die "First Print's live oracle is on testnet only"

ORACLE="${FIRST_PRINT_ORACLE:-CBVSDUQG4T45LL46AL756NC4YGAOAWGSFBERFBLZ3JL2EF2F3HO4ADVR}"
FIGURE_WASM="$ROOT/target/wasm32v1-none/release/fermata_figure.wasm"
FIGURE_DEPLOYMENT="${FIGURE_DEPLOYMENT:-$ROOT/deployments/figure-testnet.json}"
PRICE=10000000 # 1 XLM
STATUS_NAMES=([1]=held [2]=answered [3]=released [4]=refunded)

log "building the contract"
(cd "$ROOT" && stellar contract build --package fermata-figure) >/dev/null 2>&1 ||
  die "contract build failed (fermata-figure)"

log "identities"
for role in owner vendor agent relayer; do ensure_key "$role" fund; done
AGENT="$(address_of agent)"
VENDOR="$(address_of vendor)"
TOKEN_SAC="$(stellar contract id asset --asset native "${NET[@]}")"

log "deploying the contract on First Print's oracle $ORACLE"
submit stellar contract deploy --wasm "$FIGURE_WASM" --source "$(key owner)" "${NET[@]}" \
  -- --oracle "$ORACLE"
FIGURE="$OUT"
DEPLOY_TX="$LAST_TX"
[ "$(view "$FIGURE" oracle | tr -d '"')" = "$ORACLE" ] || die "the contract reads another oracle"
CASES='[]'

# ask SERIES PERIOD POLICY TOLERANCE ANSWER ANSWER_BY SETTLE_BY: the agent pays, the vendor
# answers. Sets CALL, HOLD_TX and ANSWER_TX.
ask() {
  local question order
  CALL="$(openssl rand -hex 32)"
  question="$(jq -nc --arg series "$1" --argjson period "$2" --argjson policy "$3" --arg tolerance "$4" \
    '{series: $series, period: $period, policy: $policy, tolerance: $tolerance}')"
  order="$(jq -nc --arg agent "$AGENT" --arg vendor "$VENDOR" --arg token "$TOKEN_SAC" --arg price "$PRICE" \
    --argjson question "$question" --argjson answer_by "$6" --argjson settle_by "$7" \
    '{$agent, $vendor, $token, $price, $question, $answer_by, $settle_by}')"
  invoke_at "$FIGURE" agent hold --call_id "$CALL" --order "$order"
  HOLD_TX="$LAST_TX"
  invoke_at "$FIGURE" vendor answer --call_id "$CALL" --value "$5"
  ANSWER_TX="$LAST_TX"
}

status_of() {
  local s
  s="$(view "$FIGURE" get_hold --call_id "$CALL" | jq -r .status)"
  printf '%s' "${STATUS_NAMES[$s]:-$s}"
}

# record NAME QUESTION ANSWER EXPECTED [SETTLE_TX]: checks the outcome on chain and keeps it.
record() {
  local status
  status="$(status_of)"
  [ "$status" = "$4" ] || die "case '$1' ended as $status, expected $4"
  CASES="$(jq -c --arg name "$1" --arg question "$2" --arg answer "$3" --arg status "$status" \
    --arg call "$CALL" --arg hold "$HOLD_TX" --arg answered "$ANSWER_TX" --arg settle "${5:-}" \
    '. + [{name: $name, question: $question, answer: $answer, status: $status, call_id: $call,
           hold_tx: $hold, answer_tx: $answered, settle_tx: (if $settle == "" then null else $settle end)}]' <<<"$CASES")"
  log "  $1: $status"
  log "    hold    $(tx_link "$HOLD_TX")"
  log "    answer  $(tx_link "$ANSWER_TX")"
  if [ -n "${5:-}" ]; then log "    settle  $(tx_link "$5")"; fi
}

NOW="$(date -u +%s)"
SECOND='{"Label":"SECOND"}'
QUESTION="US real GDP growth in Q3 2026, second estimate"

log "case 1: the right figure"
ask US_REAL_GDP_SAAR 20263 "$SECOND" 0 43 $((NOW + 600)) $((NOW + 3600))
invoke_at "$FIGURE" relayer settle --call_id "$CALL"
record "right figure" "$QUESTION" "4.3 %" released "$LAST_TX"

log "case 2: an outdated figure"
ask US_REAL_GDP_SAAR 20263 "$SECOND" 0 34 $((NOW + 600)) $((NOW + 3600))
invoke_at "$FIGURE" relayer settle --call_id "$CALL"
record "outdated figure" "$QUESTION" "3.4 %" refunded "$LAST_TX"

log "case 3: a forecast"
# The Bureau of Labor Statistics publishes at 13:30 UTC on January 8. The vendor may answer until 13:00.
ask US_PAYEMS_CHG 202612 '"FirstPrint"' 50 75 1799413200 1801353600
if view "$FIGURE" settle --call_id "$CALL" >/dev/null; then
  die "the forecast could be settled before the figure exists"
fi
record "forecast" "US jobs added in December 2026, first report, within 50,000" "75,000" answered

[ "$(balance "$FIGURE")" = "$PRICE" ] || die "the contract should hold the forecast's price and nothing else"

mkdir -p "$(dirname "$FIGURE_DEPLOYMENT")"
jq -n --arg contract "$FIGURE" --arg wasm_hash "$(sha256_hex <"$FIGURE_WASM")" --arg deploy_tx "$DEPLOY_TX" \
  --arg oracle "$ORACLE" --arg token "$TOKEN_SAC" --arg price "$PRICE" --arg agent "$AGENT" --arg vendor "$VENDOR" \
  --arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --argjson cases "$CASES" \
  '{network: "testnet", deployed_at: $at, figure: {contract_id: $contract, wasm_hash: $wasm_hash, deploy_tx: $deploy_tx},
    first_print_oracle: $oracle, token: $token, price: $price, agent: $agent, vendor: $vendor, cases: $cases}' \
  >"$FIGURE_DEPLOYMENT"
log "wrote ${FIGURE_DEPLOYMENT#"$ROOT"/}"
log "contract: $(contract_link "$FIGURE")"
