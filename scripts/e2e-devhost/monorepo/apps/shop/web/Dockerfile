# shop/web, built by BuildKit from the repository (context apps/shop; the SDK's build is staged
# in web/node_modules/@opngw/sdk).
FROM node:24-alpine
WORKDIR /app
COPY web/ ./
ENV NODE_ENV=production
USER node
EXPOSE 8080
CMD ["node", "server.mjs"]
