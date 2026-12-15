# Build from the `server/` directory at the repo root:
#   docker build -f relay-node/Dockerfile -t tp-chat-relay .
#   docker run --rm -p 8787:8787 -e RELAY_TOKEN=<at least 16 characters> tp-chat-relay
FROM node:22-alpine
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund

COPY protocol ./protocol
COPY relay-node ./relay-node

USER node
ENV PORT=8787
EXPOSE 8787
CMD ["node", "relay-node/main.js"]
