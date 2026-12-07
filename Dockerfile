FROM rust:1-slim-bookworm AS build

WORKDIR /usr/src/tarssh

# Make a blank project with our deps for Docker to cache.
# Default features include both Linux sandboxing (Landlock + seccomp) and privdrop.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src \
  && echo 'fn main() { }' >src/main.rs \
  && cargo build --release \
  && rm -r target/release/.fingerprint/tarssh-*

# Copy in the full project and build
COPY . .
RUN cargo build --release

# Use a fairly minimal environment for deployment
FROM debian:bookworm-slim

RUN mkdir /var/empty && chmod 0555 /var/empty
COPY --from=build /usr/src/tarssh/target/release/tarssh /opt/tarssh

EXPOSE 22

ENTRYPOINT [ "/opt/tarssh" ]
CMD [ "-v", "--user=nobody", "--chroot=/var/empty", "--listen=0.0.0.0:22" ]
