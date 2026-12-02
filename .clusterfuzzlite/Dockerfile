# The image ClusterFuzzLite builds the fuzz targets in. See fuzz/ and docs/testing.md.
FROM gcr.io/oss-fuzz-base/base-builder-python
COPY . $SRC/py1815
WORKDIR $SRC/py1815
COPY .clusterfuzzlite/build.sh $SRC/
