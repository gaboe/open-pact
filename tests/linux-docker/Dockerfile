FROM rust:1.100.0-slim-bookworm AS tools
RUN rustup component add rustfmt clippy

FROM tools AS build
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends git jq && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock clippy.toml PAPER.md README.md ./
COPY crates crates
COPY docs docs
COPY examples examples
COPY desktop/Cargo.toml desktop/Cargo.toml
COPY desktop/crates/client/tests/gui_check desktop/crates/client/tests/gui_check
COPY desktop/scripts/install-desktop.ps1 desktop/scripts/install-desktop.ps1
COPY desktop/scripts/sign-macos.sh desktop/scripts/build-macos-pkg.sh desktop/scripts/macos-pkg-postinstall desktop/scripts/
COPY scripts/verify-client-release.sh scripts/verify-client-release.sh
COPY scripts/packaging/install-wix.ps1 scripts/packaging/install-wix.ps1
COPY .github/workflows .github/workflows
COPY desktop/crates/runner/src/update.rs desktop/crates/runner/src/client.rs desktop/crates/runner/src/
COPY packaging/windows/open-pact-client.wxs packaging/windows/open-pact-client.wxs
COPY packaging/windows/tests/fail-late.wxs packaging/windows/tests/fail-late.wxs
COPY deploy/compose/demo-witness.key deploy/compose/demo-witness.key
COPY tests/linux/expected.txt tests/linux/expected.txt
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && \
    cargo test --workspace && cargo test -p open-pact-client --lib --no-run 2>/tmp/client-test.log && \
    binary=$(sed -n 's/.*Executable unittests src\/lib.rs (\(.*\)).*/\1/p' /tmp/client-test.log) && \
    test -n "$binary" && cp "$binary" /open-pact-checks && \
    cargo build -p open-pact-client && cp target/debug/open-pact-client /open-pact-client && \
    cargo build -p xtask --bin linux-scenarios && cp target/debug/linux-scenarios /linux-scenarios

FROM ubuntu:24.04 AS ubuntu
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    systemd systemd-sysv dbus dbus-user-session util-linux cryptsetup-bin \
    unattended-upgrades clamav clamav-daemon procps sudo && rm -rf /var/lib/apt/lists/*
COPY --from=build /open-pact-checks /usr/local/bin/open-pact-checks
COPY --from=build /open-pact-client /usr/local/bin/open-pact-client
COPY --from=build /linux-scenarios /usr/local/bin/linux-scenarios
CMD ["linux-scenarios"]

FROM fedora:43 AS fedora
RUN dnf install -y systemd dbus-daemon util-linux cryptsetup dnf5-plugin-automatic clamav clamd procps-ng sudo && dnf clean all
COPY --from=build /open-pact-checks /usr/local/bin/open-pact-checks
COPY --from=build /open-pact-client /usr/local/bin/open-pact-client
COPY --from=build /linux-scenarios /usr/local/bin/linux-scenarios
CMD ["linux-scenarios"]
