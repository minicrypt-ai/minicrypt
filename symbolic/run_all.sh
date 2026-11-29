#!/bin/sh
# Generate the theories, prove the four, and check that each broken variant fails.
# Usage: TAMARIN=/path/to/tamarin-prover MAUDE=/path/to/maude ./run_all.sh
# At most two provers run at a time, each with THREADS threads (default 4). A run needs up to
# 7 GB. The two-centre hybrid theory is by far the slowest, so it has one stream to itself.
# Old logs are removed first: every result in results/ comes from the gen.py that is here now.
python3 gen.py || exit 1
mkdir -p results
rm -f results/*.log results/*.log.gz results/summary.txt results/mutants.txt
( ./run.sh F_hyb 14400 ) &
( ./run.sh T_sym 7200; ./run.sh T_hyb 7200; ./run.sh F_sym 7200; ./check_mutants.sh > results/mutants.txt ) &
wait
cat results/mutants.txt
python3 summary.py | tee results/summary.txt
gzip -f results/*.log
