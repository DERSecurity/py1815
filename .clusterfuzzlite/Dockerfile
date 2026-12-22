# The image ClusterFuzzLite builds the fuzz targets in. See fuzz/ and docs/testing.md.
# Pinned by digest so every build uses the same image. The digest is the one the
# latest tag pointed to on 2026-12-02; Dependabot opens a pull request when that
# tag moves.
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:4b1ece46fb65c8cf16b8bcb5231bdc7b07f81f842efe9cc3fa9f451501b8e5d6
COPY . $SRC/py1815
WORKDIR $SRC/py1815
COPY .clusterfuzzlite/build.sh $SRC/
