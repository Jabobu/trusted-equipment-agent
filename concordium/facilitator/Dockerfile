FROM node:24-slim
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts
RUN install -d -m 0700 -o node -g node /data
COPY src/config.mjs src/limits.mjs src/wallet-tools.mjs ./src/
COPY worker/src/browser/session-terms.js worker/src/browser/attestation.js ./worker/src/browser/
COPY worker/src/worker-payment.mjs ./worker/src/
COPY data/hardware-profile.cell-1.json ./data/
COPY facilitator/*.mjs ./facilitator/
USER node
ENV HOST=0.0.0.0 PORT=8080
CMD ["node", "facilitator/server.mjs"]
