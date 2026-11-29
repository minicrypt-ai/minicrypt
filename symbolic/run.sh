#!/bin/sh
# Prove every lemma of one theory. Usage: ./run.sh NAME [timeout seconds]
#   TAMARIN and MAUDE may point at the binaries if they are not on the PATH.
#   THREADS caps the prover's threads (default 4) and MEM its heap (default 8g).
export LC_ALL=C.UTF-8 LANG=C.UTF-8
T="${TAMARIN:-tamarin-prover}"
M="${MAUDE:+--with-maude=$MAUDE}"
mkdir -p results
timeout "${2:-7200}" $T $M --auto-sources --derivcheck-timeout=240 --prove "spthy/$1.spthy" +RTS -N"${THREADS:-4}" -M"${MEM:-8g}" -RTS > "results/$1.log" 2>&1
echo "exit $?" >> "results/$1.log"
