FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    make \
    autoconf \
    automake \
    libtool \
    pkg-config \
    libusb-dev \
    libreadline-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY . .

RUN autoreconf -is \
    && ./configure \
    && make \
    && make install \
    && ldconfig

RUN mkdir -p /etc/nfc
COPY libnfc.conf.sample /etc/nfc/libnfc.conf
COPY docker/motd /etc/motd

WORKDIR /data
CMD ["cat", "/etc/motd"]
