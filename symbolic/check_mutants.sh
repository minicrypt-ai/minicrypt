#!/bin/sh
# Each deliberately broken theory must fail in the way stated. Usage: ./check_mutants.sh
#   TAMARIN and MAUDE may point at the binaries if they are not on the PATH.
#   THREADS caps the prover's threads (default 4) and MEM its heap (default 8g).
#   MUTANT_TIMEOUT is the limit for one variant, in seconds (default 3600).
export LC_ALL=C.UTF-8 LANG=C.UTF-8
T="${TAMARIN:-tamarin-prover}"
M="${MAUDE:+--with-maude=$MAUDE}"
R="+RTS -N${THREADS:-4} -M${MEM:-8g} -RTS"
mkdir -p results
prove() {   # theory, then the prover's --prove flags
  name=$1; shift
  timeout "${MUTANT_TIMEOUT:-3600}" $T $M --auto-sources --derivcheck-timeout=240 "$@" "spthy/$name.spthy" $R > "results/mutant_$name.log" 2>&1
  echo "exit $?" >> "results/mutant_$name.log"
}
result() { sed -n '/summary of summaries/,$p' "results/mutant_$1.log" | grep "^  $2 (" | sed 's/^ *//'; }
counts() {  # theory: sets $all and $good, the lemmas in the summary and those verified
  tail=$(sed -n '/summary of summaries/,$p' "results/mutant_$1.log")
  all=$(echo "$tail" | grep -c "^  [A-Za-z_]* (\(all-traces\|exists-trace\)):")
  good=$(echo "$tail" | grep -c "^  [A-Za-z_]* (\(all-traces\|exists-trace\)): verified")
}

# check THEORY LEMMA=EXPECTED ...
#   Proves the lemmas named and nothing else. A trace the prover finds, for an attack or
#   against a lemma, is a trace of the theory whatever it assumed on the way.
check() {
  name=$1; shift; flags=""; out=""; ok=yes
  for p in "$@"; do flags="$flags --prove=${p%%=*}"; done
  prove "$name" $flags
  for p in "$@"; do
    got=$(result "$name" "${p%%=*}")
    case "$got" in *": ${p#*=}"*) ;; *) ok=no ;; esac
    out="$out${out:+; }${got:-${p%%=*}: no result}"
  done
  if [ $ok = yes ]; then echo "caught      $name: $out"; else echo "NOT CAUGHT  $name: $out"; fi
}

# two_part THEORY
#   The theory holds the helpers, the attack and the weaker agreement, and nothing else. Every
#   lemma in it is proved in one run, so the proof of the weaker agreement assumes nothing.
two_part() {
  prove "$1" --prove
  counts "$1"; a=$(result "$1" attack); b=$(result "$1" agreement_needs_unbroken_exchange)
  if [ "$all" -gt 0 ] && [ "$all" = "$good" ] && [ -n "$a" ] && [ -n "$b" ]; then echo "caught      $1: $a; $b; $good of $all lemmas verified"
  else echo "NOT CAUGHT  $1: ${a:-no attack result}; ${b:-no agreement result}; $good of $all lemmas verified"; fi
}

# intact THEORY
#   A variant that removes a binding which nothing in the model depends on. Every lemma must
#   still be verified. It shows that the model cannot test that binding, and nothing else.
intact() {
  prove "$1" --prove
  counts "$1"
  if [ "$all" -gt 0 ] && [ "$all" = "$good" ]; then echo "no attack   $1: $good of $all lemmas verified"
  else echo "UNEXPECTED  $1: $good of $all lemmas verified"; fi
}

check T_sym_MUT_nosig       attack=verified             # a trace of the attack exists
check T_sym_MUT_noreqhash   attack=verified
check T_sym_MUT_noarsig     attack=verified
check T_sym_MUT_arnopolicy  attack=verified
check T_hyb_MUT_noshare     attack=verified
check T_hyb_MUT_nosig       attack=verified
check F_sym_MUT_dropsecond  root_secret=falsified       # the helper lemma itself fails
# Tickets sealed under a constant. Two attacks, and the first helper fails. The attacks stand
# before the helpers in this theory, so no false lemma is assumed on the way to them.
check T_sym_MUT_openticket  attack=verified attack_site_secrecy=verified contribution_secret=falsified
# Hybrid mode with the request hash, or the record's hash, left out of the signature. The attack
# needs the key exchange broken as well. Each is shown in two parts: the attack trace, and a
# proof that agreement holds in the variant with that one extra exception, which the unbroken
# theory does not need.
two_part T_hyb_MUT_noarsig
two_part T_hyb_MUT_noreqhash
# identity_hash left out of ctx_pair. In this model a device's pin is always the site's own key
# (A4), so nothing can depend on it.
intact T_sym_MUT_noidctx
intact T_hyb_MUT_noidctx
