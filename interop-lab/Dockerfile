FROM ubuntu:26.04@sha256:d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db AS packages
ARG SNAPSHOT=20261201T000000Z
# The minimal base lacks a CA bundle. Bootstrap HTTPS from a hash-pinned Ubuntu package.
ADD --checksum=sha256:f7025ab9b24cd73215510931037b02d6960d89584d0d00afba81851abdbe6ef1 \
    https://snapshot.ubuntu.com/ubuntu/20261201T000000Z/pool/main/c/ca-certificates/ca-certificates_20260223_all.deb /tmp/roots.deb
RUN dpkg-deb -x /tmp/roots.deb /tmp/roots && mkdir -p /etc/ssl/certs \
    && cat /tmp/roots/usr/share/ca-certificates/mozilla/*.crt > /etc/ssl/certs/ca-certificates.crt \
    && echo 'Acquire::https::CaInfo "/etc/ssl/certs/ca-certificates.crt";' > /etc/apt/apt.conf.d/99lab-ca \
    && rm -rf /tmp/roots /tmp/roots.deb
RUN apt-get -o APT::Update::Error-Mode=any -S "$SNAPSHOT" update \
    && DEBIAN_FRONTEND=noninteractive apt-get -S "$SNAPSHOT" install -y --no-install-recommends \
    apache2 curl ethtool gcc iproute2 iputils-ping libc6-dev libcurl4-openssl-dev \
    libssl-dev openssl openvpn python3 && rm -rf /var/lib/apt/lists/*

FROM packages AS plotter
RUN apt-get -o APT::Update::Error-Mode=any -S "$SNAPSHOT" update \
    && DEBIAN_FRONTEND=noninteractive apt-get -S "$SNAPSHOT" install -y --no-install-recommends \
    python3-matplotlib && rm -rf /var/lib/apt/lists/*
COPY report.py /opt/lab/report.py

FROM packages AS lab
COPY peer/ /opt/lab/
RUN cc -std=c11 -O2 -Wall -Wextra -Werror /opt/lab/bench.c -o /usr/local/bin/lab-bench -lcurl -lssl -lcrypto
ENV OPENSSL_CONF=/run/lab/openssl.cnf OPENSSL_MODULES=/run/lab
WORKDIR /run/lab
CMD ["sleep", "infinity"]
