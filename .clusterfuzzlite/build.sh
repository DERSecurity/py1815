#!/bin/bash -eu
# Build the fuzz targets in fuzz/ for ClusterFuzzLite, with a seed corpus for each.
pip3 install .

for target in fuzz_link fuzz_transport fuzz_application fuzz_session; do
  compile_python_fuzzer "fuzz/$target.py"
done

# Writes $OUT/<target>_seed_corpus.zip, which libFuzzer starts from.
python3 fuzz/make_seed_corpus.py "$OUT"
