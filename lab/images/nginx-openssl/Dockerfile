# nginx built against a chosen (legacy) OpenSSL, statically linked. Lab use only: never attach to a routed network.
# Sources are pinned by SHA-256.
FROM debian:12.15-slim AS build
ARG OPENSSL_VERSION
ARG OPENSSL_SHA256
ARG OPENSSL_OPTIONS=""
ARG NGINX_VERSION=1.28.3
ARG NGINX_SHA256=2c96a946bfb0882a21744ed429770a2123ae1828c7c48665092993ddee91a918
RUN apt-get update && apt-get install -y --no-install-recommends build-essential ca-certificates curl perl \
        libpcre2-dev zlib1g-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN curl -fsSLo openssl.tar.gz "https://github.com/openssl/openssl/releases/download/OpenSSL_$(echo "$OPENSSL_VERSION" | tr . _)/openssl-${OPENSSL_VERSION}.tar.gz" \
    && echo "${OPENSSL_SHA256}  openssl.tar.gz" | sha256sum -c - && tar xzf openssl.tar.gz \
    && curl -fsSLo nginx.tar.gz "https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz" \
    && echo "${NGINX_SHA256}  nginx.tar.gz" | sha256sum -c - && tar xzf nginx.tar.gz
# Legacy OpenSSL makefiles are not parallel-safe: build the OpenSSL target with -j1 first,
# then compile nginx in parallel.
RUN cd "nginx-${NGINX_VERSION}" \
    && ./configure --prefix=/etc/nginx --sbin-path=/usr/sbin/nginx --conf-path=/etc/nginx/nginx.conf \
        --pid-path=/run/nginx.pid --error-log-path=/dev/stderr --http-log-path=/dev/stdout \
        --with-http_ssl_module --with-openssl="/src/openssl-${OPENSSL_VERSION}" \
        --with-openssl-opt="${OPENSSL_OPTIONS}" \
    && make -f objs/Makefile -j1 "/src/openssl-${OPENSSL_VERSION}/.openssl/include/openssl/ssl.h" \
    && make -j"$(nproc)" && make install

FROM debian:12.15-slim
RUN apt-get update && apt-get install -y --no-install-recommends libpcre2-8-0 zlib1g && rm -rf /var/lib/apt/lists/*
COPY --from=build /usr/sbin/nginx /usr/sbin/nginx
COPY --from=build /etc/nginx /etc/nginx
CMD ["nginx", "-g", "daemon off;"]
