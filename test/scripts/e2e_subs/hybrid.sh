#!/bin/bash

filename=$(basename "$0")
scriptname="${filename%.*}"
date "+${scriptname} start %Y%m%d_%H%M%S"

set -exo pipefail
export SHELLOPTS

WALLET=$1
gcmd() { goal -w "$WALLET" "$@"; }
hybrid() { algokey hybrid "$@"; }

ACCOUNT=$(gcmd account list | awk '{ print $3 }')
cd "$TEMPDIR"

expect_rejection() {
    local reason=$1
    shift
    if "$@" > rejected.log 2>&1; then
        echo "Expected rejection: $reason"
        exit 1
    fi
    cat rejected.log
    grep -Fq -- "$reason" rejected.log
}

balance() {
    gcmd account balance -a "$1" | awk '{ print $1 }'
}

plan_fee() {
    hybrid plan -P treasury.policy "$@" | awk '/^Required fee:/ { print $3 }'
}

# Prepare payments at the quoted fee and one microAlgo below it.
prepare_payment() {
    local sender=$1 amount=$2 tx=$3
    shift 3
    local payment=(clerk send -f "$sender" -t "$ACCOUNT" -a "$amount")
    gcmd "${payment[@]}" --fee 1000 -o draft.tx
    FEE=$(plan_fee -t draft.tx "$@")
    [ "$FEE" -gt 1000 ]
    gcmd "${payment[@]}" --fee "$((FEE - 1))" -o "low-$tx"
    gcmd "${payment[@]}" --fee "$FEE" -o "$tx"
    [ "$(plan_fee -t "$tx" "$@")" = "$FEE" ]
}

# Ed25519 and ML-DSA-44 reach the threshold together. Falcon-1024 can sign alone.
ED=$(algokey salted generate -S ed -k ed.sk | awk '/^Address:/ { print $2 }')
F1=$(algokey salted generate -S f1 -k f1.sk | awk '/^Address:/ { print $2 }')
M4=$(algokey salted generate -S m4 -k m4.sk | awk '/^Address:/ { print $2 }')
hybrid new -T 2 "$ED" "${F1}:2" "$M4" -o treasury.policy
hybrid new -T 2 "$M4" "$ED" "${F1}:2" -o reordered.policy
cmp treasury.policy reordered.policy

# Slots follow raw address order, which varies with the generated keys.
hybrid info -P treasury.policy > treasury.info
slot() { awk -v addr="$1" '$3 == addr { print $1 }' treasury.info; }
ED_SLOT=$(slot "$ED")
F1_SLOT=$(slot "$F1")
M4_SLOT=$(slot "$M4")
HYBRID_ADDR=$(awk '/^Address:/ { print $2 }' treasury.info)
algokey salted check-address "$HYBRID_ADDR"

# Stay below one reward unit so balance changes reflect only payments and fees.
FUNDING=900000
gcmd clerk send -a "$FUNDING" -f "$ACCOUNT" -t "$HYBRID_ADDR"
prepare_payment "$HYBRID_ADDR" 5555 pay.tx "$ED_SLOT:ed" "$M4_SLOT:m4"
DIRECT_FEE=$FEE

hybrid sign -P treasury.policy -t low-pay.tx --slot "$ED_SLOT" -k ed.sk -o low-ed.tx
hybrid sign -P treasury.policy -t low-ed.tx --slot "$M4_SLOT" -k m4.sk -o low-signed.tx
expect_rejection "fees is less than" gcmd clerk rawsend -f low-signed.tx

# Independent approvals must merge in either order. Pruning Falcon restores its blank slot.
hybrid sign -P treasury.policy -t pay.tx --slot "$ED_SLOT" -k ed.sk -o ed.tx
expect_rejection "hs weight 1 below threshold 2" gcmd clerk rawsend -f ed.tx
hybrid sign -P treasury.policy -t pay.tx --slot "$M4_SLOT" -k m4.sk -o m4.tx
hybrid merge ed.tx m4.tx -o ed-m4.tx
hybrid merge m4.tx ed.tx -o m4-ed.tx
cmp ed-m4.tx m4-ed.tx
hybrid sign -P treasury.policy -t pay.tx --slot "$F1_SLOT" -k f1.sk -o f1.tx
hybrid merge ed-m4.tx f1.tx -o all.tx
hybrid prune -t all.tx --keep "$ED_SLOT,$M4_SLOT" -o pruned.tx | grep -Fx "Required fee: $DIRECT_FEE microAlgos"
cmp ed-m4.tx pruned.tx
gcmd clerk rawsend -f pruned.tx
EXPECTED=$((FUNDING - 5555 - DIRECT_FEE))
[ "$(balance "$HYBRID_ADDR")" -eq "$EXPECTED" ]

# Delegate to a program that checks the payment amount and argument length.
cat > approve.teal <<'EOF'
#pragma version 10
txn Amount
int 7777
==
arg 0
len
int 2000
==
&&
EOF
PROGRAM=$(gcmd clerk compile approve.teal -o approve.tok | awk '{ print $2 }')
ARG=$(head -c 2000 /dev/zero | base64 | tr -d '\n')
prepare_payment "$HYBRID_ADDR" 7777 delegated.tx -p approve.tok --argb64 "$ARG" "$ED_SLOT:ed" "$M4_SLOT:m4"
# With the same signers, the 1,000 argument bytes above the free allowance add 100 microAlgos.
[ "$FEE" -eq "$((DIRECT_FEE + 100))" ]
hybrid sign-program -P treasury.policy -p approve.tok --slot "$ED_SLOT" -k ed.sk -o ed.lsig 2>&1 | tee program.log
grep -Fx "Program $PROGRAM: hybrid address $HYBRID_ADDR" program.log
hybrid sign-program -P treasury.policy -p approve.tok --slot "$M4_SLOT" -k m4.sk -o m4.lsig
hybrid merge --program ed.lsig m4.lsig -o approve.lsig
gcmd clerk sign -i low-delegated.tx -L approve.lsig --argb64 "$ARG" -o low-delegated-signed.tx
expect_rejection "fees is less than" gcmd clerk rawsend -f low-delegated-signed.tx
expect_rejection "rejected by logic" gcmd clerk send -f "$HYBRID_ADDR" -t "$ACCOUNT" -a 7778 --fee "$FEE" -L approve.lsig --argb64 "$ARG"
gcmd clerk sign -i delegated.tx -L approve.lsig --argb64 "$ARG" -o delegated-signed.tx
gcmd clerk rawsend -f delegated-signed.tx
EXPECTED=$((EXPECTED - 7777 - FEE))
[ "$(balance "$HYBRID_ADDR")" -eq "$EXPECTED" ]

# A rekeyed sender must be named explicitly. The sender pays the fee.
REKEYED=$(gcmd account new | awk '{ print $6 }')
gcmd clerk send -a "$FUNDING" -f "$ACCOUNT" -t "$REKEYED"
gcmd clerk send -a 0 -f "$REKEYED" -t "$REKEYED" --fee 1000 --rekey-to "$HYBRID_ADDR"
prepare_payment "$REKEYED" 8888 rekeyed.tx --rekeyed "$REKEYED" "$F1_SLOT:f1"
expect_rejection "no transaction authorized by hybrid address $HYBRID_ADDR" \
    hybrid sign -P treasury.policy -t rekeyed.tx --slot "$F1_SLOT" -k f1.sk -o refused.tx
[ ! -e refused.tx ]
hybrid sign --rekeyed "$REKEYED" -P treasury.policy -t low-rekeyed.tx --slot "$F1_SLOT" -k f1.sk -o low-rekeyed-signed.tx
expect_rejection "fees is less than" gcmd clerk rawsend -f low-rekeyed-signed.tx
hybrid sign --rekeyed "$REKEYED" -P treasury.policy -t rekeyed.tx --slot "$F1_SLOT" -k f1.sk -o rekeyed-signed.tx
gcmd clerk rawsend -f rekeyed-signed.tx
[ "$(balance "$REKEYED")" -eq "$((FUNDING - 1000 - 8888 - FEE))" ]
[ "$(balance "$HYBRID_ADDR")" -eq "$EXPECTED" ]

date "+${scriptname} OK %Y%m%d_%H%M%S"
