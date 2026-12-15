# syntax=docker/dockerfile:1

FROM openresty/openresty:1.25.3.2-alpine AS builder

WORKDIR /build
COPY oubliette_shunt.lua /build/oubliette_shunt.lua
COPY nginx.conf /build/nginx.conf

# Verify Lua module syntax and nginx.conf structure during build
RUN /usr/local/openresty/luajit/bin/luajit -bl /build/oubliette_shunt.lua > /dev/null


FROM openresty/openresty:1.25.3.2-alpine AS runtime

RUN apk add --no-cache ca-certificates \
    && update-ca-certificates \
    && mkdir -p /etc/nginx/lua /var/run/openresty /usr/local/openresty/nginx/client_body_temp \
       /usr/local/openresty/nginx/proxy_temp /usr/local/openresty/nginx/fastcgi_temp \
       /usr/local/openresty/nginx/uwsgi_temp /usr/local/openresty/nginx/scgi_temp

COPY --from=builder /build/oubliette_shunt.lua /etc/nginx/lua/oubliette_shunt.lua
COPY --from=builder /build/nginx.conf /usr/local/openresty/nginx/conf/nginx.conf

RUN chmod 0644 /etc/nginx/lua/oubliette_shunt.lua /usr/local/openresty/nginx/conf/nginx.conf \
    && chown -R nobody:nobody /var/run/openresty /usr/local/openresty/nginx/logs \
       /usr/local/openresty/nginx/client_body_temp /usr/local/openresty/nginx/proxy_temp \
       /usr/local/openresty/nginx/fastcgi_temp /usr/local/openresty/nginx/uwsgi_temp \
       /usr/local/openresty/nginx/scgi_temp

USER nobody
EXPOSE 8080

CMD ["/usr/local/openresty/bin/openresty", "-g", "daemon off;"]
