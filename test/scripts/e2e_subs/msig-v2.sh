#!/bin/bash

filename=$(basename "$0")
scriptname="${filename%.*}"
date "+${scriptname} start %Y%m%d_%H%M%S"

set -exo pipefail
export SHELLOPTS

WALLET=$1

gcmd="goal -w ${WALLET}"

ACCOUNT=$(${gcmd} account list|awk '{ print $3 }')

# Easier than prefixing all of the generated files.
cd "$TEMPDIR"

# A version 2 multisig of three members with keys of three schemes. The
# Falcon-1024 member weighs 2 and reaches the threshold alone. The Ed25519 and
# ML-DSA-44 members weigh 1 each and reach it together.
for SCHEME in ed25519 falcon-1024 ml-dsa-44; do
    algokey salted generate -S "${SCHEME}" -k "${SCHEME}.sk" > "generate-${SCHEME}.out"
done
ED=$(grep 'Address:' < generate-ed25519.out | sed 's/Address: //')
F1=$(grep 'Address:' < generate-falcon-1024.out | sed 's/Address: //')
M4=$(grep 'Address:' < generate-ml-dsa-44.out | sed 's/Address: //')

algokey multisig salted new -T 2 "${ED}" "${F1}:2" "${M4}" -o treasury.msig > new.out
MSIG=$(grep 'Address:' < new.out | sed 's/Address: //')
echo "$MSIG"

# No Ed25519 key can claim the address of the multisig.
algokey salted check-address "$MSIG"

# Fund accounts below one reward unit to avoid unexpected balance drift from rewards.
FUNDING=900000
${gcmd} clerk send -a "${FUNDING}" -f "${ACCOUNT}" -t "${MSIG}"

# plan tells, before anyone signs, the most that a payment can need with the
# signatures of the named schemes. The payments below pay what it says, so
# that they do not depend on what each scheme costs. Both signing paths hold a
# post-quantum signature and cost more than the usual min fee.
plan_fee() {
    algokey multisig salted plan -P treasury.msig "$@" | sed -n 's/^Fee: at most \([0-9]*\) microAlgos.*/\1/p'
}
FEE_LIGHT=$(plan_fee ed m4)
FEE_HEAVY=$(plan_fee f1)
[ "$FEE_LIGHT" -gt 1000 ]
[ "$FEE_HEAVY" -gt 1000 ]

## Show that one member of weight 1 is below the threshold
${gcmd} clerk send -a 5555 -f "${MSIG}" -t "${ACCOUNT}" --fee "${FEE_LIGHT}" -o pay.tx
algokey multisig salted sign -k ed25519.sk -P treasury.msig -t pay.tx -o pay-ed.tx
set +o pipefail
${gcmd} clerk rawsend -f pay-ed.tx 2>&1 | grep "signed weight below the multisig threshold" || exit 1
set -o pipefail

## Show that signatures made apart, on copies of the transaction, can be
## merged, and that the two members of weight 1 are enough once the signature
## of the third is pruned.
algokey multisig salted sign -k ml-dsa-44.sk -P treasury.msig -t pay.tx -o pay-m4.tx
algokey multisig salted sign -k falcon-1024.sk -P treasury.msig -t pay.tx -o pay-f1.tx
algokey multisig salted merge pay-ed.tx pay-m4.tx pay-f1.tx -o pay-merged.tx
algokey multisig salted prune "${ED}" "${M4}" -t pay-merged.tx -o pay-pruned.tx > prune.out
grep "signed weight 2 (threshold 2), fee ${FEE_LIGHT} microAlgos" < prune.out
${gcmd} clerk rawsend -f pay-pruned.tx

## Show the usual min fee is insufficient. Here the members sign in turn, into
## the same file, and only the first one gives the multisig.
${gcmd} clerk send -a 5555 -f "${MSIG}" -t "${ACCOUNT}" --fee 1000 -o low.tx
algokey multisig salted sign -k ed25519.sk -P treasury.msig -t low.tx -o low.tx
algokey multisig salted sign -k ml-dsa-44.sk -t low.tx -o low.tx
set +o pipefail
${gcmd} clerk rawsend -f low.tx 2>&1 | grep "1mA fees is less than" || exit 1
algokey multisig salted prune "${ED}" "${M4}" -t low.tx -o low-pruned.tx 2>&1 | grep "fee of 1000 microAlgos is below the" || exit 1
set -o pipefail

## Show that the member of weight 2 is enough alone
${gcmd} clerk send -a 6666 -f "${MSIG}" -t "${ACCOUNT}" --fee "${FEE_HEAVY}" -o heavy.tx
algokey multisig salted sign -k falcon-1024.sk -P treasury.msig -t heavy.tx -o heavy.tx
${gcmd} clerk rawsend -f heavy.tx

## Show that a delegated LogicSig can authorize a txn once the two members of
## weight 1 have signed its program, and not before
echo "int 1" > approve.teal
${gcmd} clerk compile approve.teal -o approve.tok
algokey multisig salted sign-program -k ed25519.sk -P treasury.msig -p approve.tok -o approve.lsig
set +o pipefail
${gcmd} clerk send -a 7777 -f "${MSIG}" -t "${ACCOUNT}" --fee "${FEE_LIGHT}" -L approve.lsig 2>&1 | grep "signed weight below the multisig threshold" || exit 1
set -o pipefail
algokey multisig salted sign-program -k ml-dsa-44.sk -L approve.lsig -o approve.lsig
${gcmd} clerk send -a 7777 -f "${MSIG}" -t "${ACCOUNT}" --fee "${FEE_LIGHT}" -L approve.lsig

BALANCE=$(${gcmd} account balance -a "${MSIG}" | awk '{ print $1 }')
EXPECT=$((FUNDING - 5555 - FEE_LIGHT - 6666 - FEE_HEAVY - 7777 - FEE_LIGHT))
if [ "$BALANCE" -ne "$EXPECT" ]; then
    date "+${scriptname} FAIL wanted balance=${EXPECT} but got ${BALANCE} %Y%m%d_%H%M%S"
    false
fi

## Show that the multisig can authorize a txn of an account rekeyed to it, and
## that a member signs for a sender that is not the multisig only when it asks
## to with --rekeyed
REKEYED=$(${gcmd} account new|awk '{ print $6 }')
${gcmd} clerk send -a "${FUNDING}" -f "${ACCOUNT}" -t "${REKEYED}"
${gcmd} clerk send -a 0 -f "${REKEYED}" -t "${REKEYED}" --fee 1000 --rekey-to "${MSIG}"
${gcmd} clerk send -a 8888 -f "${REKEYED}" -t "${ACCOUNT}" --fee "${FEE_HEAVY}" -o rekeyed.tx
set +o pipefail
algokey multisig salted sign -k falcon-1024.sk -P treasury.msig -t rekeyed.tx -o rekeyed-refused.tx 2>&1 | grep "sender ${REKEYED} is not multisig ${MSIG}" || exit 1
set -o pipefail
algokey multisig salted sign --rekeyed -k falcon-1024.sk -P treasury.msig -t rekeyed.tx -o rekeyed.tx
${gcmd} clerk rawsend -f rekeyed.tx

BALANCEREKEYED=$(${gcmd} account balance -a "${REKEYED}" | awk '{ print $1 }')
EXPECTREKEYED=$((FUNDING - 1000 - 8888 - FEE_HEAVY))
if [ "$BALANCEREKEYED" -ne "$EXPECTREKEYED" ]; then
    date "+${scriptname} FAIL wanted rekeyed balance=${EXPECTREKEYED} but got ${BALANCEREKEYED} %Y%m%d_%H%M%S"
    false
fi

date "+${scriptname} OK %Y%m%d_%H%M%S"
