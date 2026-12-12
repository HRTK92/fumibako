# syntax=docker/dockerfile:1
FROM rust:1.97-bookworm AS build
WORKDIR /src
# aws-lc-rs のビルドに cmake と clang が要る
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang && rm -rf /var/lib/apt/lists/*
COPY . .
RUN cargo build --release --locked && strip target/release/fumibako

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/fumibako /usr/local/bin/fumibako
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/fumibako"]
CMD ["serve"]
