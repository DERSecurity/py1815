# The image ClusterFuzzLite builds the fuzz targets in. See fuzz/ and docs/testing.md.
# Pinned by digest so every build uses the same image. The digest is the one the
# latest tag pointed to on 2026-12-02; Dependabot opens a pull request when that
# tag moves.
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:14e5e4959046013b03dd824d214812310842f5850604970781c59c7bdcb4082a
COPY . $SRC/py1815
WORKDIR $SRC/py1815
COPY .clusterfuzzlite/build.sh $SRC/
