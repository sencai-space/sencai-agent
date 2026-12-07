#!/bin/bash
. /etc/sencai-agent/scripts/op-common.sh
v=$(run_in mongodb mongosh --quiet --eval 'db.getSiblingDB("opgate").t.insertOne({n:1}); const c=db.getSiblingDB("opgate").t.countDocuments({}); db.getSiblingDB("opgate").dropDatabase(); c' 2>&1 | tail -1)
case "$v" in ''|*[!0-9]*) echo "smoke: mongodb write/read failed: $v"; exit 1;; esac
curl -s -m 10 -o /dev/null -w '%{http_code}' "$KC_URL/realms/master" | grep -q 200 || { echo "smoke: keycloak realm not served"; exit 1; }
echo "smoke: mongodb write+read and keycloak realm ok ($MODE)"
