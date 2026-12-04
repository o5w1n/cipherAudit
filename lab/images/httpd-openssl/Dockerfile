# Apache httpd built against a chosen (legacy) OpenSSL. Lab use only: never attach to a routed network.
# Sources are pinned by SHA-256.
FROM debian:12.15-slim AS build
ARG OPENSSL_VERSION
ARG OPENSSL_SHA256
ARG OPENSSL_OPTIONS=""
ARG HTTPD_VERSION=2.4.69
ARG HTTPD_SHA256=c551b9861e26f146f57e1b1765e69c89a60b3db0ec252ccab0d36283487016bb
ARG APR_VERSION=1.7.6
ARG APR_SHA256=6a10e7f7430510600af25fabf466e1df61aaae910bf1dc5d10c44a4433ccc81d
ARG APR_UTIL_VERSION=1.6.3
ARG APR_UTIL_SHA256=2b74d8932703826862ca305b094eef2983c27b39d5c9414442e9976a9acf1983
RUN apt-get update && apt-get install -y --no-install-recommends build-essential ca-certificates curl perl \
        libpcre2-dev libexpat1-dev zlib1g-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN curl -fsSLo openssl.tar.gz "https://github.com/openssl/openssl/releases/download/OpenSSL_$(echo "$OPENSSL_VERSION" | tr . _)/openssl-${OPENSSL_VERSION}.tar.gz" \
    && echo "${OPENSSL_SHA256}  openssl.tar.gz" | sha256sum -c - && tar xzf openssl.tar.gz \
    && curl -fsSLo httpd.tar.gz "https://archive.apache.org/dist/httpd/httpd-${HTTPD_VERSION}.tar.gz" \
    && echo "${HTTPD_SHA256}  httpd.tar.gz" | sha256sum -c - && tar xzf httpd.tar.gz \
    && curl -fsSLo apr.tar.gz "https://archive.apache.org/dist/apr/apr-${APR_VERSION}.tar.gz" \
    && echo "${APR_SHA256}  apr.tar.gz" | sha256sum -c - && tar xzf apr.tar.gz \
    && curl -fsSLo apr-util.tar.gz "https://archive.apache.org/dist/apr/apr-util-${APR_UTIL_VERSION}.tar.gz" \
    && echo "${APR_UTIL_SHA256}  apr-util.tar.gz" | sha256sum -c - && tar xzf apr-util.tar.gz \
    && mv "apr-${APR_VERSION}" "httpd-${HTTPD_VERSION}/srclib/apr" \
    && mv "apr-util-${APR_UTIL_VERSION}" "httpd-${HTTPD_VERSION}/srclib/apr-util"
# Legacy OpenSSL makefiles are not parallel-safe.
RUN cd "openssl-${OPENSSL_VERSION}" \
    && ./config --prefix=/opt/openssl --openssldir=/opt/openssl shared ${OPENSSL_OPTIONS} \
    && make && make install_sw
RUN cd "httpd-${HTTPD_VERSION}" \
    && ./configure --prefix=/usr/local/apache2 --with-included-apr --enable-ssl --with-ssl=/opt/openssl \
        --enable-mods-shared=most --enable-mpms-shared=all LDFLAGS="-Wl,-rpath,/opt/openssl/lib" \
    && make -j"$(nproc)" && make install

FROM debian:12.15-slim
RUN apt-get update && apt-get install -y --no-install-recommends libpcre2-8-0 libexpat1 zlib1g && rm -rf /var/lib/apt/lists/*
COPY --from=build /opt/openssl /opt/openssl
COPY --from=build /usr/local/apache2 /usr/local/apache2
CMD ["/usr/local/apache2/bin/httpd", "-DFOREGROUND"]
