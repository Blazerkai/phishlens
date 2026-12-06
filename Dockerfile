# PhishLens: UI + API in one container. Works on Hugging Face Spaces (Docker),
# Render (Docker runtime), Railway, Fly.io or any Docker host.
FROM node:24-bookworm-slim AS build
WORKDIR /app
# Toolchain only in case better-sqlite3 has no prebuilt binary for this platform.
RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ && rm -rf /var/lib/apt/lists/*
COPY package.json package-lock.json ./
COPY shared/package.json shared/
COPY server/package.json server/
COPY client/package.json client/
RUN npm ci --include=dev
COPY . .
RUN npm run build && npm prune --omit=dev

FROM node:24-bookworm-slim
WORKDIR /app
ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=7860 \
    TRUST_PROXY=true \
    DATABASE_PATH=/tmp/phishlens/phishlens.db \
    BRANDS_SEED_FILE=server/config/brands.json
COPY --from=build --chown=node:node /app /app
# Hugging Face runs containers as uid 1000, which is the "node" user.
USER node
EXPOSE 7860
HEALTHCHECK --interval=30s --timeout=5s CMD node -e "fetch('http://127.0.0.1:'+process.env.PORT+'/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["npm", "start"]
