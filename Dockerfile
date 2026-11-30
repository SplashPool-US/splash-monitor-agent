# Splash Monitor agent: reads your home miners (read-only) and reports to Splash Monitor.
# Multi-arch (linux/amd64, linux/arm64, linux/arm/v7). Pure JavaScript, no npm dependencies.
# Run it with host networking so it can see your home network (see deploy/docker/README.md).
FROM node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a

LABEL org.opencontainers.image.title="Splash Monitor agent" \
      org.opencontainers.image.description="Reads your home miners (read-only) and reports to Splash Monitor" \
      org.opencontainers.image.url="https://splashpool.us/monitor" \
      org.opencontainers.image.source="https://github.com/bryceeshelman-beep/splash-monitor" \
      org.opencontainers.image.licenses="NOASSERTION"

ENV NODE_ENV=production \
    SPLASH_AGENT_CONTAINER=1 \
    AGENT_URL=https://monitor.splashpool.us \
    AGENT_STATE_DIR=/data

WORKDIR /app
COPY --chown=root:root agent/ ./agent/
# /data keeps the agent's local secret (it turns MAC addresses into anonymous device IDs) and its heartbeat.
RUN mkdir -p /data && chown node:node /data && chmod 700 /data

USER node
VOLUME ["/data"]
HEALTHCHECK --interval=60s --timeout=5s --start-period=3m --retries=3 CMD ["node", "agent/healthcheck.mjs"]
ENTRYPOINT ["node", "agent/index.mjs"]
