FROM ubuntu:22.04


USER root

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    autoconf \
    automake \
    bash \
    build-essential \
    cargo \
    cbindgen \
    git \
    iproute2 \
    iptables \
    libdpdk-dev \
    libgeoip-dev \
    libjansson-dev \
    libmagic-dev \
    libcap-ng-dev \
    libmaxminddb-dev \
    libnetfilter-queue-dev \
    libnfnetlink-dev \
    libpcap-dev \
    libpcre2-dev \
    libpcre3-dev \
    libtool \
    libunwind-dev \
    libyaml-dev \
    make \
    neovim \
    net-tools \
    pkg-config \
    python3 \
    python3-pip \
    ranger \
    rustc \
    software-properties-common \
    sudo \
    vim \
    wget \
    zlib1g-dev 


# Create the suricaty user and its home directory
RUN useradd -m -s /bin/bash suricaty
# Add suricaty to the sudoers file
RUN echo "suricaty ALL=(ALL) NOPASSWD:ALL" >> /etc/sudoers

# WORKDIR /home/suricaty

WORKDIR /tmp
ARG SURICATA_VERSION=8.0.2
ARG SURICATA_LOCATION=/usr
# install | install-conf | install-rules | install-full
ARG SURICATA_INSTALL_MODE="install-full"


# https://github.com/OISF/suricata/archive/refs/tags/suricata-$SURICATA_VERSION.tar.gz && \

RUN wget https://www.openinfosecfoundation.org/download/suricata-${SURICATA_VERSION}.tar.gz && \
    tar -xvf suricata-${SURICATA_VERSION}.tar.gz && \
    cd suricata-${SURICATA_VERSION} && \
    ./configure \
        --prefix=${SURICATA_LOCATION} \
        --sysconfdir=/etc/suricata \
        --localstatedir=/var \
        --enable-nfqueue \
        --enable-af-packet \
        # --enable-lua \
        # --enable-dpdk \
        --enable-geoip && \
    make -j$(nproc) && \
    make install && \
    ldconfig


# Set capabilities for suricata binary
RUN setcap cap_net_raw,cap_net_admin=eip ${SURICATA_LOCATION}/bin/suricata


COPY volumes/scripts /home/suricaty/scripts
RUN chmod +x /home/suricaty/scripts/entrypoint.sh /home/suricaty/scripts/run_suricata.sh


USER suricaty 
WORKDIR /home/suricaty

ENTRYPOINT [  "/home/suricaty/scripts/entrypoint.sh" ]
