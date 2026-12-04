# Matrix application in TypeScript on Node (scripts/e2e-devhost.sh, ADR-0121); node_modules holds
# the SDK's build, copied there by the script's build step.
FROM node:24-alpine
ENV NODE_ENV=production
WORKDIR /app
COPY package.json app.mjs ./
COPY node_modules ./node_modules
USER 65532
EXPOSE 8080
CMD ["node", "app.mjs"]
