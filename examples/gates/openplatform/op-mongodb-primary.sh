#!/bin/bash
. /etc/sencai-agent/scripts/op-common.sh
s=$(run_in mongodb mongosh --quiet --eval 'rs.status().members.find(m=>m.self).stateStr' 2>&1 | tail -1)
echo "mongodb state: $s ($MODE)"; [ "$s" = PRIMARY ]
