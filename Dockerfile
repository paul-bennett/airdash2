# Multi-stage Dockerfile for Airdash (Issue #179)
# Produces a minimal, non-root Debian runtime image containing:
#   - /usr/local/bin/airdash-server
#   - /usr/local/bin/airdash-client
#   - /usr/local/bin/airdash-ctl
#   - /usr/share/airdash/dictionaries/radius/* (via proto_dict_datadir)

FROM haskell:9.10.3-bookworm AS builder

WORKDIR /build

# Cache Hackage index and dependency compilation separately from source edits
COPY cabal.project ./
COPY packages/proto-dict/proto-dict.cabal packages/proto-dict/
COPY packages/radius-prime/radius-prime.cabal packages/radius-prime/
COPY packages/airdash-common/airdash-common.cabal packages/airdash-common/
COPY packages/airdash-client/airdash-client.cabal packages/airdash-client/
COPY packages/airdash-ctl/airdash-ctl.cabal packages/airdash-ctl/
COPY packages/airdash-server/airdash-server.cabal packages/airdash-server/

RUN cabal update && \
    cabal build --only-dependencies \
      exe:airdash-server exe:airdash-client exe:airdash-ctl exe:airdash-bench

COPY packages/ packages/

RUN cabal build --ghc-options="-Werror" \
      exe:airdash-server exe:airdash-client exe:airdash-ctl exe:airdash-bench && \
    mkdir -p /out/bin && \
    cp "$(cabal list-bin exe:airdash-server)" /out/bin/airdash-server && \
    cp "$(cabal list-bin exe:airdash-client)" /out/bin/airdash-client && \
    cp "$(cabal list-bin exe:airdash-ctl)" /out/bin/airdash-ctl && \
    cp "$(cabal list-bin exe:airdash-bench)" /out/bin/airdash-bench && \
    strip /out/bin/airdash-server /out/bin/airdash-client /out/bin/airdash-ctl /out/bin/airdash-bench

FROM debian:bookworm-slim AS runtime

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      ca-certificates \
      libgmp10 \
      libffi8 \
      zlib1g \
      openssl && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --system --gid 10001 airdash && \
    useradd --system --uid 10001 --gid airdash --home-dir /var/lib/airdash --shell /usr/sbin/nologin airdash && \
    mkdir -p /etc/airdash /var/lib/airdash/acct-wal /usr/share/airdash && \
    chown -R airdash:airdash /var/lib/airdash

COPY --from=builder /out/bin/airdash-server /usr/local/bin/airdash-server
COPY --from=builder /out/bin/airdash-client /usr/local/bin/airdash-client
COPY --from=builder /out/bin/airdash-ctl /usr/local/bin/airdash-ctl
COPY packages/proto-dict/dictionaries /usr/share/airdash/dictionaries
COPY examples/ /usr/share/airdash/examples/

ENV proto_dict_datadir=/usr/share/airdash

# UDP Auth/Acct/CoA, TCP RFC 6613, RadSec RFC 6614/9765, Prometheus, Admin API
EXPOSE 1812/udp 1813/udp 3799/udp 2082/tcp 2083/tcp 9090/tcp 9091/tcp

USER airdash:airdash
WORKDIR /var/lib/airdash

ENTRYPOINT ["/usr/local/bin/airdash-server"]
CMD ["--config", "/etc/airdash/airdash.yaml"]

# Lightweight benchmark runner stage (docker build --target bench -t airdash-bench:local .)
FROM runtime AS bench
COPY --from=builder /out/bin/airdash-bench /usr/local/bin/airdash-bench
ENTRYPOINT ["/usr/local/bin/airdash-bench"]
CMD ["--help"]
