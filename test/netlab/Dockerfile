FROM alpine:3.21

RUN apk add --no-cache \
    bash \
    ca-certificates \
    iproute2 \
    iptables \
    iputils-ping \
    jq

COPY bin/aethermesh /usr/local/bin/aethermesh
COPY bin/aethermesh-router /usr/local/bin/aethermesh-router
COPY scripts/nat-gateway.sh /usr/local/bin/nat-gateway.sh
COPY scripts/node-entry.sh /usr/local/bin/node-entry.sh

RUN chmod +x /usr/local/bin/aethermesh \
    /usr/local/bin/aethermesh-router \
    /usr/local/bin/nat-gateway.sh \
    /usr/local/bin/node-entry.sh

WORKDIR /tmp
