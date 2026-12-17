# The orchestrator and its workers in one image: the ProjectDiscovery binaries come from their official
# images; nuclei templates are baked in at build time because the lab network has no internet route.
FROM rust:1.100-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY migrations migrations
COPY src src
RUN cargo build --release --locked

FROM projectdiscovery/nuclei:v3.11.1 AS nuclei
FROM projectdiscovery/naabu:v2.8.0 AS naabu
FROM projectdiscovery/httpx:v1.13.1 AS httpx
FROM projectdiscovery/dnsx:v1.2.2 AS dnsx

FROM alpine:3.22
RUN apk add --no-cache nmap nmap-scripts libpcap ca-certificates bind-tools \
 && adduser -D -u 10001 asm
COPY --from=nuclei /usr/local/bin/nuclei /usr/local/bin/
COPY --from=naabu /usr/local/bin/naabu /usr/local/bin/
COPY --from=httpx /usr/local/bin/httpx /usr/local/bin/
COPY --from=dnsx /usr/local/bin/dnsx /usr/local/bin/
COPY --from=build /src/target/release/asm /usr/local/bin/asm
COPY wordlist.txt /app/wordlist.txt
COPY resolvers.txt /app/resolvers.txt
USER asm
# Pinned template release: "-update-templates" took whatever was newest at build time, so two builds of the same
# code scanned with different template sets and results could not be reproduced. Bump on purpose.
ARG NUCLEI_TEMPLATES=v10.5.4
RUN wget -qO- "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/${NUCLEI_TEMPLATES}.tar.gz" \
      | tar -xz -C /tmp \
 && mv /tmp/nuclei-templates-* /home/asm/nuclei-templates \
 && nuclei -templates-version 2>&1 | tail -1
ENTRYPOINT ["asm"]
CMD ["run"]
