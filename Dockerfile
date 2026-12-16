# syntax=docker/dockerfile:1
# check=skip=SecretsUsedInArgOrEnv

# obtain openresty source code bundle from download site or Git
FROM alpine:3.25 AS getresty

# OPENRESTY_VERSION can be like "1.29.2.4" or "318a52b814ef903066002ffa3166b7714b3b9c6f"
ARG OPENRESTY_VERSION=1.31.9.1
ENV OPENRESTY_VERSION=$OPENRESTY_VERSION
# SHA-256 of openresty-${OPENRESTY_VERSION}.tar.gz; only used for release versions (a commit checkout is verified by git)
ARG OPENRESTY_SHA256=71d49935bdc186dafc1f4b0a8ba44dba1bf4abc8ca52d4621f2039ec8fdcc95f

RUN set -e; \
    apk update --no-cache; \
    mkdir -p /usr/local/src/openresty; \
    cd /usr/local/src/openresty; \
    if echo "${OPENRESTY_VERSION}" | grep -qE '^[0-9]+\.[0-9]+(\.[0-9]+)*$'; then \
        echo "Downloading OpenResty: ${OPENRESTY_VERSION}"; \
        for i in 1 2 3; do wget -O "./openresty.tar.gz" "https://openresty.org/download/openresty-${OPENRESTY_VERSION}.tar.gz" && break; sleep 5; done; \
        echo "${OPENRESTY_SHA256}  ./openresty.tar.gz" | sha256sum -c -; \
    elif echo "${OPENRESTY_VERSION}" | grep -qE '^[0-9a-f]{40}$'; then \
        apk add --no-cache bash dos2unix git make mercurial patch perl; \
        echo "Checking out OpenResty: ${OPENRESTY_VERSION}"; \
        git clone --no-checkout https://github.com/openresty/openresty.git; \
        cd openresty; \
        git checkout "${OPENRESTY_VERSION}"; \
        make; \
        mv openresty-*.tar.gz ../openresty.tar.gz; \
    else \
        echo "ERROR: Unrecognized OPENRESTY_VERSION format: ${OPENRESTY_VERSION}" >&2; \
        exit 1; \
    fi

# build OpenResty image
FROM alpine:3.25

LABEL maintainer="mero.mero.guero@gmail.com"
LABEL org.opencontainers.image.authors='mero.mero.guero@gmail.com'
LABEL org.opencontainers.image.url='https://github.com/mmguero/openresty-cyoa'
LABEL org.opencontainers.image.documentation='https://github.com/mmguero/openresty-cyoa/blob/main/README.md'
LABEL org.opencontainers.image.source='https://github.com/mmguero/openresty-cyoa'
LABEL org.opencontainers.image.title='ghcr.io/mmguero/openresty-cyoa'
LABEL org.opencontainers.image.description='Dockerized OpenResty with basic, LDAP, and Keycloak Authentication'

ARG DEFAULT_UID=1000
ARG DEFAULT_GID=1000
ENV DEFAULT_UID=$DEFAULT_UID
ENV DEFAULT_GID=$DEFAULT_GID
ENV PUSER="nginx"
ENV PGROUP="nginx"
# not dropping privileges globally so nginx and stunnel can bind privileged ports internally.
# nginx itself will drop privileges to "nginx" user for worker processes
ENV PUSER_PRIV_DROP=false
USER root

ENV TERM=xterm

# encryption method: HTTPS ('true') vs. unencrypted HTTP ('false')
ARG NGINX_SSL=true

# authentication method: basic|ldap|keycloak|no_authentication
ARG NGINX_AUTH_MODE=basic

# NGINX LDAP (NGINX_AUTH_MODE=ldap) can support LDAP, LDAPS, or LDAP+StartTLS.
#   For StartTLS, set NGINX_LDAP_TLS_STUNNEL=true to issue the StartTLS command
#   and use stunnel to tunnel the connection.
ARG NGINX_LDAP_TLS_STUNNEL=false

# stunnel will require and verify certificates for StartTLS when one or more
# trusted CA certificate files are placed in the ./nginx/ca-trust directory.
# For additional security, hostname or IP address checking of the associated
# CA certificate(s) can be enabled by providing these values.
# see https://www.stunnel.org/howto.html
#     https://www.openssl.org/docs/man1.1.1/man3/X509_check_host.html
ARG NGINX_LDAP_TLS_STUNNEL_CHECK_HOST=
ARG NGINX_LDAP_TLS_STUNNEL_CHECK_IP=
ARG NGINX_LDAP_TLS_STUNNEL_VERIFY_LEVEL=2

ENV NGINX_SSL=$NGINX_SSL
ENV NGINX_AUTH_MODE=$NGINX_AUTH_MODE
ENV NGINX_LDAP_TLS_STUNNEL=$NGINX_LDAP_TLS_STUNNEL
ENV NGINX_LDAP_TLS_STUNNEL_CHECK_HOST=$NGINX_LDAP_TLS_STUNNEL_CHECK_HOST
ENV NGINX_LDAP_TLS_STUNNEL_CHECK_IP=$NGINX_LDAP_TLS_STUNNEL_CHECK_IP
ENV NGINX_LDAP_TLS_STUNNEL_VERIFY_LEVEL=$NGINX_LDAP_TLS_STUNNEL_VERIFY_LEVEL

# Build OpenResty with an immutable nginx-auth-ldap revision.
# This module executes inside the authentication reverse proxy. BuildKit must
# reject changed source archives rather than building an unverified branch HEAD.
# Update the revision and SHA-256 together when upgrading the LDAP module.
ARG NGINX_AUTH_LDAP_REVISION=b5e8bce7c102588b033cf69eb349fd34bb9cd43c

# Lua modules for OpenID Connect (Keycloak auth), fetched from GitHub instead of
# opm. Each is pinned to an immutable commit and verified by BuildKit against
# the SHA-256 below; update the revision and SHA-256 together when upgrading.
#
# FIXME: the version numbers in these comments disagree with each other. The
#   dependency graph below says lua-resty-openidc 1.9.4 (which requires
#   lua-resty-session == 4.3.0-1 and lua-resty-openssl >= 1.8.0). The per-module
#   pin comments further down say openidc 1.9.3, session v4.2.0 and
#   lua-resty-openssl 1.10.0 (and also that the openssl pin "sits exactly on"
#   1.8.0), and the lua-resty-jwt floor appears as both ">= 0.4.0" and ">= 0.2.0".
#   The revisions and checksums themselves are the ones known to build and work;
#   confirm which tag each revision actually is and reconcile these comments.
#
# Dependency graph, verified against the rockspecs at the pinned revisions:
#   lua-resty-openidc 1.9.4  -> lua-resty-http    >= 0.08
#                            -> lua-resty-session == 4.3.0-1   (equality, not a floor)
#                            -> lua-resty-jwt     >= 0.4.0
#                            -> lua-resty-openssl >= 1.8.0
#   lua-resty-session 4.3.0  -> lua-ffi-zlib      >= 0.5
#                            -> lua-resty-openssl >= 1.5.0
#   lua-resty-jwt     0.4.0  -> lua-resty-openssl >= 1.1.0
#   lua-resty-openssl 1.8.0  -> (none)
#   lua-resty-http    0.17.1 -> (none)
#   lua-resty-hmac    0.06-1 -> (none)
# lua-resty-openssl 1.8.0 therefore satisfies all three openssl floors, the
#   >= 1.8.0 from openidc being the binding one.
# NOTE: lua-resty-jwt no longer declares lua-resty-hmac; it vendors its own copy
#   at third-party/lua-resty-hmac/lib/resty/hmac.lua, which the lib/-only copy
#   loop below does NOT install. The separate jkeys089 pin is what actually
#   provides resty.hmac. If jwt ever moves that file under lib/, two tarballs
#   would write the same path and glob order would decide the winner.
# Re-read every rockspec on each openidc bump: nothing in this build resolves or
#   validates these constraints at image build time.
# To get a revision and checksum for a tag:
#   pin() { local repo="$1" ref="$2" sha; \
#     sha="$(git ls-remote "https://github.com/${repo}" "refs/tags/${ref}" "refs/tags/${ref}^{}" | tail -n1 | cut -f1)"; \
#     echo "${repo} ${ref} ${sha} $(curl -fsSL "https://codeload.github.com/${repo}/tar.gz/${sha}" | sha256sum | cut -d' ' -f1)"; }
# pin ledgetech/lua-resty-http v0.17.1
# Satisfies openidc 1.9.3's ">= 0.08" with room to spare, so deliberately NOT
#   bumped here. Unlike the other Lua modules, this project calls this one directly
#   (nginx_auth_keycloak_basic.conf and nginx_auth_helpers.lua use
#   http.new/request_uri/set_keepalive), so bump it on its own commit and re-test
#   the NGINX_KEYCLOAK_BASIC_AUTH path when you do.
ARG LUA_RESTY_HTTP_REVISION=4ab4269cf442ba52507aa2c718f606054452fcad
# pin bungle/lua-resty-session v4.2.0
# openidc 1.9.3's rockspec requires EXACTLY lua-resty-session 4.2.0-1 ("=="), so
#   this is not independently upgradable -- it moves only when openidc moves.
#   openidc 1.7.x required session 3.x, so the two MUST be bumped together.
# The 4.x session_opts schema is flat (cookie_secure/cookie_same_site/...) rather
#   than 3.x's nested cookie={...} table, and 4.x silently ignores unknown keys,
#   so a stale 3.x-shaped table yields a session cookie with no Secure flag and
#   no error. See nginx/nginx_auth_keycloak.conf.
#   Background: https://github.com/zmartzone/lua-resty-openidc/issues/514
ARG LUA_RESTY_SESSION_REVISION=9c7e43735b62819b69927b3104c9e1f47696c30a
# pin fffonion/lua-resty-openssl 1.10.0
# Required directly by openidc 1.9.3 (>= 1.8.0), by session 4.2.0 (>= 1.5.0) and
#   by jwt (>= 0.6.8). 1.8.0 is the tightest floor, so this sits exactly on it.
#   Declares no dependencies of its own, but it is a LuaJIT FFI binding to
#   libssl/libcrypto: check its README compatibility matrix against the OpenSSL
#   the OpenResty build below links, since the rockspec constrains nothing there.
ARG LUA_RESTY_OPENSSL_REVISION=532e753201edf68274a3da33664fe8d7bccc5418
# pin hamishforbes/lua-ffi-zlib v0.6
# Required by lua-resty-session 4.2.0 (>= 0.5) for session payload compression.
#   Transitive via session, so openidc's own rockspec never names it. Easy to
#   miss, and if session loads it lazily a missing pin would surface on the first
#   login rather than at build time -- hence the explicit require in the smoke
#   test below.
ARG LUA_FFI_ZLIB_REVISION=61e95cb434e4047c8bc65a180c293a05bf754416
# jkeys089/lua-resty-hmac 0.06-1 (rockspec package name is lua-resty-hmac-ffi).
#   No longer declared by lua-resty-jwt, but still the only installed source of
#   resty.hmac, which jwt lists in its build.modules. Verify that
#   lib/resty/jwt.lua at LUA_RESTY_JWT_REVISION really does require it before
#   considering this pin removable.
ARG LUA_RESTY_HMAC_REVISION=23da759b69f208576526c8ac21b7c5ad66740321
# cdbattags/lua-resty-jwt v0.4.0 (satisfies openidc 1.9.3's ">= 0.2.0").
#   NB: this repo only carries a dev-0 rockspec (source = "file://."), so its
#   declared dependencies are indicative rather than release-accurate.
ARG LUA_RESTY_JWT_REVISION=28775d72c9d68042119e1c709c6a8201365ddbc3
# pin zmartzone/lua-resty-openidc v1.9.4
ARG LUA_RESTY_OPENIDC_REVISION=651f73890e7cf863a1a882bd82c9f8d81ae1f9fc

# OpenResty source
COPY --from=getresty /usr/local/src/openresty/openresty.tar.gz /openresty.tar.gz
ADD --checksum=sha256:521941ceb87a431c99576ae275fb5f92f2bcffd103ed16b3bc11021eba4b574f https://codeload.github.com/mmguero-dev/nginx-auth-ldap/tar.gz/$NGINX_AUTH_LDAP_REVISION /nginx-auth-ldap.tar.gz

# Lua module sources (see revisions above)
ADD --checksum=sha256:89384290054663289026f7072d49a670ae5be04c8c916537a6df3834bb783a61 https://codeload.github.com/ledgetech/lua-resty-http/tar.gz/$LUA_RESTY_HTTP_REVISION /lua-src/lua-resty-http.tar.gz
ADD --checksum=sha256:97f9536a3ef61a3e4a007294d5f2f9bbc566ea715689b5a5ebc2c07703516d97 https://codeload.github.com/bungle/lua-resty-session/tar.gz/$LUA_RESTY_SESSION_REVISION /lua-src/lua-resty-session.tar.gz
ADD --checksum=sha256:c51aada451c4e38778d3f06052a35c87fee0d4bf029869660a6f35b9a74871e7 https://codeload.github.com/fffonion/lua-resty-openssl/tar.gz/$LUA_RESTY_OPENSSL_REVISION /lua-src/lua-resty-openssl.tar.gz
ADD --checksum=sha256:664c5b40d4fefce3c4566f209377d23c9e42e1ac342df314944241aa8e3000bb https://codeload.github.com/hamishforbes/lua-ffi-zlib/tar.gz/$LUA_FFI_ZLIB_REVISION /lua-src/lua-ffi-zlib.tar.gz
ADD --checksum=sha256:e15c6441d29f4289ed1ec205363c19f7cce989a95a70a650b6e4d0b2a2a57126 https://codeload.github.com/jkeys089/lua-resty-hmac/tar.gz/$LUA_RESTY_HMAC_REVISION /lua-src/lua-resty-hmac.tar.gz
ADD --checksum=sha256:13d5bbad216ea30e44fd0d5024984de77c971fd656a7ee5dcdd947e4ec22de08 https://codeload.github.com/cdbattags/lua-resty-jwt/tar.gz/$LUA_RESTY_JWT_REVISION /lua-src/lua-resty-jwt.tar.gz
ADD --checksum=sha256:01040909f11c924ef662602699ef4041d49e4945ae9305f7baab72b16f5b32a5 https://codeload.github.com/zmartzone/lua-resty-openidc/tar.gz/$LUA_RESTY_OPENIDC_REVISION /lua-src/lua-resty-openidc.tar.gz

RUN set -eux; \
    CONFIG="\
    --prefix=/usr/local/openresty \
    --sbin-path=/usr/sbin/nginx \
    --modules-path=/usr/lib/nginx/modules \
    --conf-path=/etc/nginx/nginx.conf \
    --error-log-path=/var/log/nginx/error.log \
    --http-log-path=/var/log/nginx/access.log \
    --pid-path=/var/run/nginx.pid \
    --lock-path=/var/run/nginx.lock \
    --http-client-body-temp-path=/var/cache/nginx/client_temp \
    --http-proxy-temp-path=/var/cache/nginx/proxy_temp \
    --http-fastcgi-temp-path=/var/cache/nginx/fastcgi_temp \
    --http-uwsgi-temp-path=/var/cache/nginx/uwsgi_temp \
    --http-scgi-temp-path=/var/cache/nginx/scgi_temp \
    --user=${PUSER} \
    --group=${PGROUP} \
    --with-http_ssl_module \
    --with-http_realip_module \
    --with-http_addition_module \
    --with-http_sub_module \
    --with-http_dav_module \
    --with-http_gunzip_module \
    --with-http_gzip_static_module \
    --with-http_random_index_module \
    --with-http_secure_link_module \
    --with-http_stub_status_module \
    --with-http_auth_request_module \
    --with-http_xslt_module=dynamic \
    --with-http_geoip_module=dynamic \
    --with-http_perl_module=dynamic \
    --with-luajit \
    --with-threads \
    --with-stream \
    --with-stream_ssl_module \
    --with-stream_ssl_preread_module \
    --with-stream_realip_module \
    --with-stream_geoip_module=dynamic \
    --with-http_slice_module \
    --with-mail \
    --with-mail_ssl_module \
    --with-pcre-jit \
    --with-compat \
    --with-file-aio \
    --with-http_v2_module \
    --add-module=/usr/src/nginx-auth-ldap \
  " ; \
  apk update --no-cache; \
  apk upgrade --no-cache; \
  apk add --no-cache curl rsync shadow openssl; \
  addgroup -g ${DEFAULT_GID} -S ${PGROUP} ; \
  adduser -S -D -H -u ${DEFAULT_UID} -h /var/cache/nginx -s /sbin/nologin -G ${PGROUP} -g ${PUSER} ${PUSER} ; \
  addgroup ${PUSER} shadow ; \
  mkdir -p /var/cache/nginx ; \
  chown ${PUSER}:${PGROUP} /var/cache/nginx ; \
  apk add --no-cache --virtual .nginx-build-deps \
    autoconf \
    automake \
    cmake \
    g++ \
    gcc \
    geoip-dev \
    git \
    gnupg \
    libbsd-dev \
    libc-dev \
    libtool \
    libxslt-dev \
    linux-headers \
    luajit-dev \
    make \
    openldap-dev \
    openssl-dev \
    pcre-dev \
    perl-dev \
    tar \
    zlib-dev \
    ; \
    \
  mkdir -p /usr/src/openresty /usr/src/nginx-auth-ldap /www /www/logs/nginx /var/log/nginx ; \
  tar -zxC /usr/src/nginx-auth-ldap --strip=1 -f /nginx-auth-ldap.tar.gz ; \
  tar -zxC /usr/src/openresty --strip=1 -f /openresty.tar.gz ; \
  cd /usr/src/openresty ; \
  ./configure $CONFIG ; \
  make -j$(getconf _NPROCESSORS_ONLN) ; \
  make install ; \
  rm -rf /etc/nginx/html/ ; \
  mkdir -p /etc/nginx/conf.d/ /etc/nginx/templates/ /etc/nginx/auth/ /usr/share/nginx/html/ ; \
  ln -s ../../usr/lib/nginx/modules /etc/nginx/modules ; \
  strip /usr/sbin/nginx* ; \
  strip /usr/lib/nginx/modules/*.so ; \
  \
  # Bring in gettext so we can get `envsubst`, then throw
  # the rest away. To do this, we need to install `gettext`
  # then move `envsubst` out of the way so `gettext` can
  # be deleted completely, then move `envsubst` back.
  apk add --no-cache --virtual .gettext gettext ; \
  mv /usr/bin/envsubst /tmp/ ; \
  \
  runDeps="$( \
    scanelf --needed --nobanner /usr/sbin/nginx /usr/lib/nginx/modules/*.so /tmp/envsubst \
      | awk '{ gsub(/,/, "\nso:", $2); print "so:" $2 }' \
      | sort -u \
      | xargs -r apk info --installed \
      | sort -u \
  )" ; \
  apk add --no-cache --virtual .nginx-rundeps $runDeps \
    apache2-utils \
    bash \
    ca-certificates \
    jq \
    libbsd \
    luajit \
    openldap \
    shadow \
    stunnel \
    supervisor \
    tini \
    tzdata \
    wget; \
  update-ca-certificates; \
  # install OpenID Connect Lua modules from the pinned GitHub tarballs into the
  # same site/lualib tree opm would have used.
  mkdir -p /usr/local/openresty/site/lualib ; \
  # Most of these tarballs put their modules under lib/, but lua-ffi-zlib
  # publishes ffi-zlib.lua at the repo root, so a lib/-only copy would silently
  # install nothing for it. Handle both layouts.
  for t in /lua-src/*.tar.gz; do \
    d="$(mktemp -d)" ; \
    tar -xzf "$t" -C "$d" --strip-components=1 ; \
    if [ -d "$d"/lib ]; then \
      cp -rv "$d"/lib/* /usr/local/openresty/site/lualib/ ; \
    else \
      find "$d" -maxdepth 1 -name '*.lua' -exec cp -v {} /usr/local/openresty/site/lualib/ \; ; \
    fi ; \
    rm -rf "$d" ; \
  done ; \
  # Fail the build here if any module or transitive dependency is missing.
  #   Each entry is load-bearing:
  #     resty.openssl.version  - FFI entry point that actually dlopens libcrypto,
  #                              so an ABI mismatch fails here, not on first login
  #     ffi-zlib               - transitive via session 4.x; session may require it
  #                              lazily, so assert it eagerly
  #     resty.session.utils    - what drags lua-resty-openssl in under session 4.x
  /usr/local/openresty/bin/resty -e 'require "resty.http"; require "resty.openssl.version"; require "ffi-zlib"; require "resty.session"; require "resty.session.utils"; require "resty.hmac"; require "resty.jwt"; require "resty.openidc"' ; \
  apk del .nginx-build-deps ; \
  apk del .gettext ; \
  mv /tmp/envsubst /usr/local/bin/ ; \
  rm -rf /usr/src/* /var/tmp/* /var/cache/apk/* /openresty.tar.gz /nginx-auth-ldap.tar.gz /lua-src ; \
  touch /etc/nginx/nginx_ldap.conf /etc/nginx/nginx_blank.conf ; \
  find /usr/share/nginx/html/ -type d -exec chmod 755 "{}" \; ; \
  find /usr/share/nginx/html/ -type f -exec chmod 644 "{}" \;

ADD --chmod=755 scripts/*.sh /usr/local/bin/
ADD --chmod=755 https://raw.githubusercontent.com/mmguero-dev/Malcolm/refs/heads/main/shared/bin/docker-uid-gid-setup.sh /usr/local/bin/docker-uid-gid-setup.sh
ADD --chmod=644 nginx/templates/* /etc/nginx/templates/
ADD --chmod=644 nginx/lua/*.lua /usr/local/openresty/lualib/
ADD --chmod=644 nginx/*.conf /etc/nginx/
ADD --chmod=644 supervisord.conf /etc/

EXPOSE 80
EXPOSE 443

VOLUME ["/etc/nginx/certs", "/etc/nginx/dhparam"]

ENTRYPOINT ["/sbin/tini", \
            "--", \
            "/usr/local/bin/docker-uid-gid-setup.sh", \
            "/usr/local/bin/docker_entrypoint.sh"]

CMD ["/usr/bin/supervisord", "-c", "/etc/supervisord.conf", "-u", "root", "-n"]

# to be populated at build-time:
ARG BUILD_DATE
ARG VCS_REVISION
ENV BUILD_DATE=$BUILD_DATE
ENV VCS_REVISION=$VCS_REVISION

LABEL org.opencontainers.image.created=$BUILD_DATE
LABEL org.opencontainers.image.revision=$VCS_REVISION
