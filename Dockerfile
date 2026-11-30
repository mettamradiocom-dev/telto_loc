FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production DB_PATH=/data/telto_loc.db
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY src ./src
COPY public ./public
COPY scripts ./scripts
VOLUME ["/data"]
EXPOSE 8080 5027/tcp 5027/udp
CMD ["node", "--disable-warning=ExperimentalWarning", "src/index.js"]
