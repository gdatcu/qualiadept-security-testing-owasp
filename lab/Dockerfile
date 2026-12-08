# FinPulse lab image. PROFILE=vulnerable (default) uses lab/package.json (old lodash/minimist on purpose),
# PROFILE=secure installs lab/profiles/secure/package.json (fixed versions).
FROM node:22-alpine
ARG PROFILE=vulnerable
ENV NODE_ENV=production \
    FINPULSE_MODE=vulnerable \
    PORT=3000 \
    HOST=0.0.0.0 \
    FINPULSE_ALLOW_REMOTE_LAB=1
WORKDIR /app/lab
COPY . .
RUN if [ "$PROFILE" = "secure" ]; then cp profiles/secure/package.json profiles/secure/package-lock.json ./ ; fi \
 && npm ci --omit=dev --ignore-scripts \
 && npm cache clean --force \
 && mkdir -p data/uploads logs \
 && chown -R node:node data logs
USER node
EXPOSE 3000
HEALTHCHECK --interval=10s --timeout=3s --retries=5 CMD wget -qO- http://127.0.0.1:3000/actuator/health || exit 1
CMD ["node", "src/server.js"]
