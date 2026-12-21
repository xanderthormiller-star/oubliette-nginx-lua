# syntax=docker/dockerfile:1

FROM openresty/openresty:1.25.3.2-alpine AS builder

WORKDIR /build
COPY oubliette_shunt.lua /build/oubliette_shunt.lua
COPY nginx.conf /build/nginx.conf

# Verify LuaJIT bytecode compilation and OpenResty nginx.conf syntax during build
RUN apk add --no-cache ca-certificates \
    && update-ca-certificates \
    && mkdir -p /etc/nginx/lua \
    && cp /build/oubliette_shunt.lua /etc/nginx/lua/oubliette_shunt.lua \
    && cp /build/nginx.conf /usr/local/openresty/nginx/conf/nginx.conf \
    && /usr/local/openresty/luajit/bin/luajit -bl /build/oubliette_shunt.lua > /dev/null \
    && /usr/local/openresty/bin/openresty -t


FROM openresty/openresty:1.25.3.2-alpine AS runtime

LABEL org.opencontainers.image.title="oubliette-nginx-lua" \
      org.opencontainers.image.version="1.7.0" \
      org.opencontainers.image.description="Oubliette v1.7.0 OpenResty / NGINX Lua edge shunt (SiSu)" \
      org.opencontainers.image.licenses="MIT"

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

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/health || exit 1

CMD ["/usr/local/openresty/bin/openresty", "-g", "daemon off;"]
