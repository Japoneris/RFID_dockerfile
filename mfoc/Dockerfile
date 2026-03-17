FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    make \
    autoconf \
    automake \
    libtool \
    pkg-config \
    libnfc-dev \
    libnfc-bin \
    git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
RUN git clone https://github.com/nfc-tools/mfoc .

RUN autoreconf -is \
    && ./configure \
    && make \
    && make install \
    && ldconfig

# Directory where the user will mount their host output folder
WORKDIR /dumps

ENTRYPOINT ["mfoc"]
CMD ["-h"]
