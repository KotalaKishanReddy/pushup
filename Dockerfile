FROM rust:1.89-bookworm AS builder
WORKDIR /app
COPY . .
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 10001 pushup \
    && mkdir -p /data \
    && chown -R pushup:pushup /data
COPY --from=builder /app/target/release/pushup /usr/local/bin/pushup
LABEL org.opencontainers.image.source="https://github.com/KotalaKishanReddy/pushup"
LABEL org.opencontainers.image.description="Offline-first, low-memory Rust web/API security proxy, replayer, and unthrottled fuzzer"
LABEL org.opencontainers.image.licenses="MIT"
USER pushup
VOLUME ["/data"]
EXPOSE 8080 8081
ENTRYPOINT ["pushup"]
CMD ["start", "--data-dir", "/data"]
