#!/bin/bash
. /etc/sencai-agent/scripts/op-common.sh
r=$(curl -s -m 20 -X POST "$KC_URL/realms/master/protocol/openid-connect/token" -d grant_type=password -d client_id=admin-cli -d username=admin -d password="${KC_ADMIN_PASSWORD:-ref-ls13-admin}")
case "$r" in *access_token*) echo "keycloak: login with a password grant works ($MODE)";; *) echo "keycloak: login failed"; exit 1;; esac
