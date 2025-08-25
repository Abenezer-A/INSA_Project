# Use an official lightweight Node.js runtime
FROM node:18-alpine

WORKDIR /usr/src/app
COPY oob-service/package*.json ./
RUN npm install --production
COPY oob-service/ /usr/src/app/
EXPOSE 8080
CMD [ "node", "server.js" ]