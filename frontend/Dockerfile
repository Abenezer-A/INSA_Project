# Stage 1: Build the React Application
FROM node:18-alpine AS build

WORKDIR /app
COPY frontend/package*.json ./
RUN npm install
COPY frontend/ /app/
RUN npm run build

# Stage 2: Serve the application with Nginx
FROM nginx:1.23-alpine
COPY --from=build /app/build /usr/share/nginx/html
# Remove the default Nginx configuration
RUN rm /etc/nginx/conf.d/default.conf
# Copy our custom configuration file into the container
COPY frontend/nginx.conf /etc/nginx/conf.d
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]