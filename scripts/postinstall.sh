#!/bin/bash
set -e
systemctl daemon-reload || true
systemctl enable sencai-agent || true
echo "sencai-agent installed. Run: systemctl start sencai-agent"
