FROM node:22-alpine AS builder
WORKDIR /app
COPY package*.json tsconfig*.json ./
RUN npm ci
COPY bin ./bin
COPY src ./src
RUN npm run build

FROM node:22-alpine AS runner
WORKDIR /app
COPY package*.json ./
COPY --from=builder /app/dist ./dist
USER node
ENTRYPOINT ["node", "dist/bin/mcp-safeproxy.js"]
CMD ["--help"]
