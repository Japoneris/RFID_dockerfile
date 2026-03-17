FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    autoconf \
    automake \
    libtool \
    pkg-config \
    libnfc-dev \
    libnfc-bin \
    usbutils \
    git \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN git clone https://github.com/nfc-tools/mfcuk.git /mfcuk

WORKDIR /mfcuk

RUN autoreconf -is \
    && ./configure \
    && make \
    && make install

# Default: show help
ENTRYPOINT ["mfcuk"]
CMD ["-h"]
