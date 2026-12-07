#!/bin/bash
. /etc/sencai-agent/scripts/op-common.sh
t=op-gate-$$; run_in kafka /opt/kafka/bin/kafka-topics.sh --bootstrap-server localhost:9092 --create --topic $t >/dev/null 2>&1 || { echo "kafka: cannot create a topic"; exit 1; }
run_in kafka /opt/kafka/bin/kafka-topics.sh --bootstrap-server localhost:9092 --delete --topic $t >/dev/null 2>&1
echo "kafka: broker answers, topic created and deleted ($MODE)"
