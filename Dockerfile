# One command, on a Mac or a Linux box, arm64 or amd64:
#   docker build -t qday-machine . && docker run --rm -it --cap-add=NET_ADMIN --cap-add=NET_RAW qday-machine
#
# The runtime is Debian 13 (trixie): OpenSSL 3.5 and OpenSSH 10, which can
# actually negotiate ML-KEM. The Go toolchain is only used to compile; the
# binaries are static.

FROM golang:1.27.4 AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY . .
RUN CGO_ENABLED=0 go build -o /out/qday ./cmd/qday \
 && CGO_ENABLED=0 go build -o /out/pq-gate ./cmd/pq-gate \
 && CGO_ENABLED=0 go build -o /out/pqup ./cmd/pqup

FROM debian:trixie
RUN apt-get update && apt-get install -y --no-install-recommends \
      nftables iproute2 iptables curl ca-certificates git openssh-client \
      python3 python3-pip python3-venv openssl nodejs npm tmux asciinema \
      jq procps iputils-ping gcc libc6-dev \
 && rm -rf /var/lib/apt/lists/*
COPY c/mark.c /tmp/mark.c
RUN gcc -shared -fPIC -O2 -o /usr/local/lib/libqdaymark.so /tmp/mark.c -ldl && rm /tmp/mark.c
COPY --from=build /out/qday /out/pq-gate /out/pqup /usr/local/bin/
COPY show /opt/qday/show
ENV QDAY_LIBMARK=/usr/local/lib/libqdaymark.so \
    QDAY_DRIVE=/opt/qday/show/drive.sh \
    QDAY_STATE=/var/lib/qday \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8
RUN chmod +x /opt/qday/show/drive.sh
WORKDIR /opt/qday
ENTRYPOINT ["/usr/local/bin/qday"]
CMD ["show"]
