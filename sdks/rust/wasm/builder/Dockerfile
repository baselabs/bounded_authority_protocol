# Docker Hub registry API: bookworm-slim index, then its linux/amd64 manifest.
FROM debian:bookworm-slim@sha256:c67e92c8099ba22853ab4cfda7cfb494d253d6012ca82dee98ba8976772af018

SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

# Immutable Debian snapshots pin the complete dependency closure. APT verifies
# signed indices and package checksums; no live mirror remains configured.
# hadolint ignore=DL3008
RUN rm -f /etc/apt/sources.list /etc/apt/sources.list.d/* \
    && printf '%s\n' \
      'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20261119T000000Z bookworm main' \
      'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/20261119T000000Z bookworm-security main' \
      > /etc/apt/sources.list \
    && apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends \
      build-essential ca-certificates curl git pkg-config python3 xz-utils \
    && rm -rf /var/lib/apt/lists/*

ENV RUSTUP_HOME=/opt/rustup \
    CARGO_HOME=/opt/cargo \
    RUSTUP_TOOLCHAIN=1.99.1 \
    RUSTUP_AUTO_INSTALL=0 \
    PATH=/opt/cargo/bin:${PATH} \
    PYTHONDONTWRITEBYTECODE=1 \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8

# SHA-256 values are from the corresponding static.rust-lang.org .sha256
# release files. Install only these verified archives, never a rustup download.
RUN mkdir -p /tmp/rust-dist /opt/rustup/toolchains/1.99.1-x86_64-unknown-linux-gnu \
    && cd /tmp/rust-dist \
    && curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
      --output rustup-init \
      https://static.rust-lang.org/rustup/archive/1.29.3/x86_64-unknown-linux-gnu/rustup-init \
    && echo 'b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55  rustup-init' | sha256sum --check --strict \
    && chmod 0755 rustup-init \
    && ./rustup-init -y --no-modify-path --default-toolchain none \
    && curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
      --output rust.tar.xz \
      https://static.rust-lang.org/dist/rust-1.99.1-x86_64-unknown-linux-gnu.tar.xz \
    && echo '231fcae47ee950621374725b5fc3b5441d2fbda2955ac45dd7dc816d8876cfe7  rust.tar.xz' | sha256sum --check --strict \
    && tar -xJf rust.tar.xz \
    && ./rust-1.99.1-x86_64-unknown-linux-gnu/install.sh \
      --prefix=/opt/rustup/toolchains/1.99.1-x86_64-unknown-linux-gnu \
      --components=rustc,cargo,rust-std-x86_64-unknown-linux-gnu,rustfmt-preview,clippy-preview \
      --disable-ldconfig \
    && curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
      --output wasm-std.tar.xz \
      https://static.rust-lang.org/dist/rust-std-1.99.1-wasm32-unknown-unknown.tar.xz \
    && echo '5f628f857dd00a8aa3fcac2e275665d2782066a5795274ed124c5b560f46423c  wasm-std.tar.xz' | sha256sum --check --strict \
    && tar -xJf wasm-std.tar.xz \
    && ./rust-std-1.99.1-wasm32-unknown-unknown/install.sh \
      --prefix=/opt/rustup/toolchains/1.99.1-x86_64-unknown-linux-gnu --disable-ldconfig \
    && cd / \
    && rm -rf /tmp/rust-dist

# Assert the build.py tool paths, Python tomllib, compiler identity, target
# features and upstream library notices before this image can be pushed.
RUN python3 -c 'import tomllib' \
    && rustc +1.99.1 -vV > /tmp/rust-version \
    && grep -Fx 'release: 1.99.1' /tmp/rust-version \
    && grep -Fx 'commit-hash: 58cf8f9c35b355199727627d07ae34a4e2846d67' /tmp/rust-version \
    && grep -Fx 'host: x86_64-unknown-linux-gnu' /tmp/rust-version \
    && cargo +1.99.1 --version \
    && test -x /opt/rustup/toolchains/1.99.1-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld \
    && test -s /opt/rustup/toolchains/1.99.1-x86_64-unknown-linux-gnu/share/doc/rust/COPYRIGHT-library.html \
    && test -d /opt/rustup/toolchains/1.99.1-x86_64-unknown-linux-gnu/share/doc/rust/licenses \
    && rustc +1.99.1 --print cfg --target wasm32-unknown-unknown > /tmp/wasm-cfg \
    && grep '^target_feature=' /tmp/wasm-cfg | LC_ALL=C sort > /tmp/wasm-features \
    && printf '%s\n' 'target_feature="bulk-memory"' 'target_feature="multivalue"' \
      'target_feature="mutable-globals"' 'target_feature="nontrapping-fptoint"' \
      'target_feature="reference-types"' 'target_feature="sign-ext"' > /tmp/expected-features \
    && cmp /tmp/expected-features /tmp/wasm-features \
    && rm /tmp/rust-version /tmp/wasm-cfg /tmp/wasm-features /tmp/expected-features

# build.py remaps each same-path checkout to /bap, its dedicated Cargo home to
# /cargo, and the installed sysroot to /rustc; none needs a shared host cache.
WORKDIR /bap
CMD ["sleep", "infinity"]
