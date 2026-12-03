# The image ClusterFuzzLite builds the fuzz targets in. See fuzz/ and docs/testing.md.
# Pinned by digest so every build uses the same image. The digest is the one the
# latest tag pointed to on 2026-12-02; Dependabot opens a pull request when that
# tag moves.
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:ddef36ee22c7f36b3e0782a4c336cd863d9f13a276c0c2dc57e42dc06e2e842b
COPY . $SRC/py1815
WORKDIR $SRC/py1815
COPY .clusterfuzzlite/build.sh $SRC/
