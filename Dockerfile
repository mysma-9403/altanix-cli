FROM debian:bookworm-slim

ARG ALTANIX_VERSION=v0.2.1

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl git libssl3 \
    && curl -fsSL "https://github.com/mysma-9403/altanix-cli/releases/download/${ALTANIX_VERSION}/altanix-linux-amd64.tar.gz" -o /tmp/altanix.tar.gz \
    && tar -xzf /tmp/altanix.tar.gz -C /usr/local/bin altanix \
    && chmod +x /usr/local/bin/altanix \
    && rm -f /tmp/altanix.tar.gz \
    && apt-get purge -y --auto-remove curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 altanix

USER altanix
WORKDIR /workspace

ENTRYPOINT ["/usr/local/bin/altanix"]
CMD ["mcp"]
