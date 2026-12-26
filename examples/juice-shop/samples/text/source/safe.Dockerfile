FROM node:22-alpine
WORKDIR /app
COPY --chown=node:node . .
RUN npm ci --omit=dev
USER node
HEALTHCHECK CMD wget -qO- http://127.0.0.1:3001/ || exit 1
EXPOSE 3001
CMD ["node", "server.js"]
