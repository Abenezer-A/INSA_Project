# --- frontend/Dockerfile ---

# Use an official lightweight Nginx image
FROM nginx:1.23-alpine

# Copy the static assets from the public folder.
# This now includes index.html and our new app.js
COPY frontend/public/ /usr/share/nginx/html

# Remove the default Nginx configuration
RUN rm /etc/nginx/conf.d/default.conf

# Copy our custom Nginx configuration which handles API proxying
COPY frontend/nginx.conf /etc/nginx/conf.d/

# Expose port 80
EXPOSE 80

# Command to run Nginx in the foreground
CMD ["nginx", "-g", "daemon off;"]
