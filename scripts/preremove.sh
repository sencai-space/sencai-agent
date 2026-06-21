#!/bin/bash
set -e
systemctl stop sencai-agent || true
systemctl disable sencai-agent || true
