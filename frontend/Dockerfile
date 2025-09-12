# --- STAGE 1: Build Stage ---
# Use a Node image to install dependencies and build our static CSS
FROM node:18-alpine AS build

WORKDIR /usr/src/app

# Copy config files and install dev dependencies
COPY frontend/package*.json ./
COPY frontend/tailwind.config.js ./
RUN npm install

# Copy source files (HTML, JS, and source CSS)
COPY frontend/public/ ./public/
COPY frontend/src/ ./src/

# Run the build script to generate the final CSS file
RUN npm run build:css


# --- STAGE 2: Production Stage ---
# Use a lightweight Nginx image to serve the built assets
FROM nginx:1.23-alpine

# Copy the static assets (HTML, JS, and the BUILT CSS) from the build stage
COPY --from=build /usr/src/app/public/ /usr/share/nginx/html

# Remove the default Nginx configuration
RUN rm /etc/nginx/conf.d/default.conf

# Copy our custom Nginx configuration which handles API proxying
COPY frontend/nginx.conf /etc/nginx/conf.d/

# Expose port 80
EXPOSE 80

# Command to run Nginx in the foreground
CMD ["nginx", "-g", "daemon off;"]