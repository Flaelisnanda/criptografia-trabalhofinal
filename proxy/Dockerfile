FROM nginx:1.27-alpine

RUN mkdir -p /etc/nginx/templates /run

COPY nginx.conf /etc/nginx/templates/nginx.conf
COPY nginx-standby.conf /etc/nginx/templates/nginx-standby.conf
COPY entrypoint.sh /entrypoint.sh

RUN sed -i 's/\r$//' /entrypoint.sh /etc/nginx/templates/*.conf && \
    chmod +x /entrypoint.sh

EXPOSE 8443
ENTRYPOINT ["/entrypoint.sh"]