FROM node:20-alpine
WORKDIR /app
COPY package.json server.js ./
RUN mkdir -p /app/data && chown -R node:node /app
USER node
ENV PORT=3000 HOST=0.0.0.0 DATA_FILE=/app/data/db.json
EXPOSE 3000
CMD ["node", "server.js"]
