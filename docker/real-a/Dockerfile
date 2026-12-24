ARG NODE_IMAGE=node:24.13.1-trixie@sha256:0c36fcf0bfd7d2c60bb4615dbac143bf9d8309c9bfb13c158095602b396a0f3a
FROM ${NODE_IMAGE}
WORKDIR /opt/real-a
ENV NODE_ENV=production \
    HOME=/tmp \
    NPM_CONFIG_CACHE=/tmp/npm \
    NPM_CONFIG_UPDATE_NOTIFIER=false
COPY --chown=10001:10001 source/ /opt/real-a/
COPY --chown=10001:10001 node_modules/ /opt/real-a/node_modules/
USER 10001:10001
EXPOSE 8080
CMD ["npm", "start", "--ignore-scripts", "--", "--port", "8080"]
