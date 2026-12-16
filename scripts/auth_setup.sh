#!/usr/bin/env bash

if [ -z "$BASH_VERSION" ]; then
  echo "Wrong interpreter, please run \"$0\" with bash"
  exit 1
fi

set -e

# force-navigate to base directory (parent of scripts/ directory)
[[ "$(uname -s)" = 'Darwin' ]] && REALPATH=grealpath || REALPATH=realpath
[[ "$(uname -s)" = 'Darwin' ]] && DIRNAME=gdirname || DIRNAME=dirname
if ! (type "$REALPATH" && type "$DIRNAME") > /dev/null; then
  echo "$(basename "${BASH_SOURCE[0]}") requires $REALPATH and $DIRNAME"
  exit 1
fi
SCRIPT_PATH="$($DIRNAME $($REALPATH -e "${BASH_SOURCE[0]}"))"
pushd "$SCRIPT_PATH/.." >/dev/null 2>&1

USERNAME=""
PASSWORD=""
PASSWORD_CONFIRM=""

read -p "username: " USERNAME
while true; do
    read -s -p "${USERNAME} password: " PASSWORD
    echo
    read -s -p "${USERNAME} password (again): " PASSWORD_CONFIRM
    echo
    [ "$PASSWORD" = "$PASSWORD_CONFIRM" ] && break
    echo "Passwords do not match"
done

pushd ./nginx/ >/dev/null 2>&1
# create or update the htpasswd file (password is read from stdin with -i so it
#   doesn't show up in the process list the way it would with -b)
[[ ! -f ./htpasswd ]] && HTPASSWD_CREATE_FLAG="-c" || HTPASSWD_CREATE_FLAG=""
printf '%s' "$PASSWORD" | htpasswd -i $HTPASSWD_CREATE_FLAG -B ./htpasswd "$USERNAME" >/dev/null 2>&1
unset PASSWORD PASSWORD_CONFIRM

echo ""
LDAP_DEFAULT_SERVER_TYPE=${LDAP_SERVER_TYPE:-""}
while [[ $LDAP_DEFAULT_SERVER_TYPE != "openldap" ]] && [[ $LDAP_DEFAULT_SERVER_TYPE != "winldap" ]]; do
  read -p "openldap or winldap: " LDAP_DEFAULT_SERVER_TYPE
done
LDAP_DEFAULT_PROTO=${LDAP_PROTO:-"ldap://"}
LDAP_DEFAULT_HOST=${LDAP_HOST:-"ds.example.com"}
LDAP_DEFAULT_PORT=${LDAP_PORT:-"3268"}
if [[ "$LDAP_DEFAULT_SERVER_TYPE" = 'openldap' ]]; then
  LDAP_DEFAULT_URI='DC=example,DC=com?uid?sub?(objectClass=posixAccount)'
  LDAP_DEFAULT_GROUP_ATTR=memberuid
else
  LDAP_DEFAULT_URI='DC=example,DC=com?sAMAccountName?sub?(objectClass=person)'
  LDAP_DEFAULT_GROUP_ATTR=member
fi

[[ ! -f nginx_ldap.conf ]] && cat <<EOF > nginx_ldap.conf
# This is a sample configuration for the ldap_server section of nginx.conf.
# Yours will vary depending on how your Active Directory/LDAP server is configured.
# See https://github.com/mmguero-dev/nginx-auth-ldap#available-config-parameters for options.

ldap_server ad_server {
  url "${LDAP_DEFAULT_PROTO}${LDAP_DEFAULT_HOST}:${LDAP_DEFAULT_PORT}/${LDAP_DEFAULT_URI}";

  binddn "bind_dn";
  binddn_passwd "bind_dn_password";

  referral off;

  group_attribute ${LDAP_DEFAULT_GROUP_ATTR};
  group_attribute_is_dn on;
  require group "CN=users,OU=groups,DC=example,DC=com";
  require valid_user;
  satisfy all;
}

auth_ldap_cache_enabled on;
auth_ldap_cache_expiration_time 10000;
auth_ldap_cache_size 1000;
EOF

popd >/dev/null 2>&1

# generate a stable session secret for Keycloak (OIDC) sessions if .env doesn't have one;
#   without it, sessions are invalidated every time the container restarts
ENV_FILE=./.env
if [[ ! -f "$ENV_FILE" ]] && [[ -f ./.env.example ]]; then
  cp ./.env.example "$ENV_FILE"
  echo ""
  echo "Created .env from .env.example; review it before starting the container"
fi
if [[ -f "$ENV_FILE" ]]; then
  chmod 600 "$ENV_FILE" || true
  if ! grep -qE '^NGINX_SESSION_SECRET=.+' "$ENV_FILE"; then
    SESSION_SECRET="$(openssl rand -hex 32)"
    if grep -qE '^NGINX_SESSION_SECRET=' "$ENV_FILE"; then
      sed -i.bak "s/^NGINX_SESSION_SECRET=.*/NGINX_SESSION_SECRET=${SESSION_SECRET}/" "$ENV_FILE" && rm -f "${ENV_FILE}.bak"
    else
      echo "NGINX_SESSION_SECRET=${SESSION_SECRET}" >> "$ENV_FILE"
    fi
    unset SESSION_SECRET
    echo ""
    echo "Generated NGINX_SESSION_SECRET in .env"
  fi
fi

unset CONFIRMATION
echo ""
read -p "(Re)generate self-signed certificates for HTTPS access [Y/n]? " CONFIRMATION
CONFIRMATION=${CONFIRMATION:-Y}
if [[ $CONFIRMATION =~ ^[Yy]$ ]]; then
  pushd ./nginx/certs >/dev/null 2>&1
  rm -f *.pem
  /bin/bash ./gen_self_signed_certs.sh >/dev/null 2>&1
  popd >/dev/null 2>&1
fi

popd >/dev/null 2>&1
