#!/bin/bash
# Buy opcode budget with --op-budget, instead of padding a group with inner app
# calls just to raise the pooled budget.

filename=$(basename "$0")
scriptname="${filename%.*}"
date "+${scriptname} start %Y%m%d_%H%M%S"

set -e
set -x
set -o pipefail
export SHELLOPTS

WALLET=$1

TEAL=test/scripts/e2e_subs/tealprogs

gcmd="goal -w ${WALLET}"

ACCOUNT=$(${gcmd} account list|awk '{ print $3 }')

# When called (not created), this burns about 800 units, past the 700 an app call
# is granted by default, but inside the 1000 bought below.
cat > "${TEMPDIR}/hungry.teal" <<EOF
#pragma version 6
 txn ApplicationID
 bz end
 int 200
top:
 int 1
 -
 dup
 bnz top
 pop
end:
 int 1
EOF

APPID=$(${gcmd} app create --creator "$ACCOUNT" --approval-prog="${TEMPDIR}/hungry.teal" --clear-prog="${TEMPDIR}/hungry.teal" | grep Created | awk '{ print $6 }')

# The default grant is not enough for this program
${gcmd} app call --app-id="$APPID" --from="$ACCOUNT" && exit 1

# Buying budget lets the very same call succeed. goal works out the fee, which is
# the 1000 min fee plus 300 extra units at .0005 of a min fee each, so 1150.
${gcmd} app call --app-id="$APPID" --from="$ACCOUNT" --op-budget 1000

# The budget is not free: a bare min fee does not cover the purchase
${gcmd} app call --app-id="$APPID" --from="$ACCOUNT" --op-budget 1000 --fee 1000 && exit 1
# But the exact surcharge does
${gcmd} app call --app-id="$APPID" --from="$ACCOUNT" --op-budget 1000 --fee 1150

# No group may buy more than 16*(1+16)*700 = 190400
${gcmd} app call --app-id="$APPID" --from="$ACCOUNT" --op-budget 190401 && exit 1

# Asking for less than the default earns no discount: a min fee is still owed.
CHEAP=$(${gcmd} app create --creator "$ACCOUNT" --approval-prog=${TEAL}/approve-all.teal --clear-prog=${TEAL}/approve-all.teal | grep Created | awk '{ print $6 }')
${gcmd} app call --app-id="$CHEAP" --from="$ACCOUNT" --op-budget 350 --fee 999 && exit 1
${gcmd} app call --app-id="$CHEAP" --from="$ACCOUNT" --op-budget 350 --fee 1000

date "+${scriptname} OK %Y%m%d_%H%M%S"
