# opendnp3 2.1.0-RC5, the last opendnp3 release carrying its Secure Authentication
# module (2.1.0 moved it out of the release), with a small master driver.
# Ubuntu 16.04 for the OpenSSL 1.0 API and the standalone asio that module needs.
FROM ubuntu:16.04
RUN apt-get update \
    && apt-get install -y --no-install-recommends g++ cmake make libssl-dev libasio-dev git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN git clone --depth 1 --branch 2.1.0-RC5 https://github.com/dnp3/opendnp3.git /opendnp3
WORKDIR /opendnp3/build
RUN cmake .. -DSECAUTH=ON -DCMAKE_BUILD_TYPE=Release && make -j4 asiodnp3 secauth osslcrypto
COPY master.cpp /driver/master.cpp
RUN g++ -std=c++11 -O2 -DASIO_STANDALONE -DOPENDNP3_USE_SECAUTH \
        -I/opendnp3/cpp/libs/include -I/opendnp3/cpp/libs/src \
        /driver/master.cpp -o /usr/local/bin/sav5-master \
        -L/opendnp3/build -lasiodnp3 -lsecauth -losslcrypto -lopendnp3 -lasiopal -lopenpal \
        -lssl -lcrypto -lpthread \
    && cp /opendnp3/build/*.so* /usr/local/lib/ && ldconfig
ENTRYPOINT ["/usr/local/bin/sav5-master"]
LABEL project="py1815-sav5-interop"
