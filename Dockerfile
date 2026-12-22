# syntax=docker/dockerfile:1
FROM rust:1.100.1-alpine@sha256:1906bb6dd3d6de828a5b0707f06fb35c1f1de4e79c3bceb0193df54e7caa6d32 AS build
RUN apk add --no-cache build-base
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
# Dependencies in a layer of their own, built once per lockfile.
RUN mkdir src && touch src/lib.rs && echo 'fn main() {}' > src/main.rs \
    && cargo build --release --locked && rm -r src
COPY src src
RUN touch src/lib.rs src/main.rs && cargo build --release --locked && mkdir /data

FROM scratch
COPY --from=build /src/target/release/flectar-mail-sync-server /flectar-mail-sync-server
COPY --from=build --chown=65532:65532 /data /data
USER 65532:65532
ENV FLECTAR_MAIL_SYNC_LISTEN=0.0.0.0:8080 \
    FLECTAR_MAIL_SYNC_DATABASE=/data/sync.db \
    FLECTAR_MAIL_SYNC_FILES_DIR=/data/files
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["/flectar-mail-sync-server", "healthcheck"]
ENTRYPOINT ["/flectar-mail-sync-server"]
