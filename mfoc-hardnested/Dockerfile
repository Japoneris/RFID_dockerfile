FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    gcc \
    make \
    file \
    autoconf \
    automake \
    libtool \
    pkg-config \
    libnfc-dev \
    libnfc-bin \
    liblzma-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
RUN git clone https://github.com/nfc-tools/mfoc-hardnested.git .

RUN autoreconf -vis \
    && ./configure \
    && make \
    && make install \
    && ldconfig

# Directory where the user will mount their host output folder
WORKDIR /dumps

ENTRYPOINT ["mfoc-hardnested"]
CMD ["-h"]
