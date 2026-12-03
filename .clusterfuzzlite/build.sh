#!/bin/bash -eu
# Build the fuzz targets in fuzz/ for ClusterFuzzLite, with a seed corpus for each.
# py1815 has no runtime dependencies, so installing its wheel with --no-deps
# leaves nothing out. The wheel is built without build isolation, with the
# build tools from requirements/build.txt checked against their hashes.
pip3 install --require-hashes -r requirements/build.txt
python3 -m build --wheel --no-isolation --outdir /tmp/py1815-wheel
pip3 install --no-deps /tmp/py1815-wheel/*.whl

for target in fuzz_link fuzz_transport fuzz_application fuzz_session; do
  compile_python_fuzzer "fuzz/$target.py"
done

# Writes $OUT/<target>_seed_corpus.zip, which libFuzzer starts from.
python3 fuzz/make_seed_corpus.py "$OUT"
