#!/usr/bin/env bash
# Runs INSIDE a throwaway debian:13 container (started by integration-debian13.sh): builds the
# test repositories, points apt at them and runs the pre-built integration test binaries.
set -euo pipefail
[ -f /.dockerenv ] || { echo "refusing: not inside a container" >&2; exit 1; }
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
bin=${SENCAI_INTEGRATION_BIN:?directory with sencai-agent and the *.test binaries}
export SENCAI_ITEST_THROWAWAY=yes SENCAI_AGENT_BIN="$bin/sencai-agent" DEBIAN_FRONTEND=noninteractive LC_ALL=C

echo "== container: $(. /etc/os-release && echo "$PRETTY_NAME"), apt $(apt-get --version | head -1 | cut -d' ' -f2), dpkg $(dpkg --version | head -1 | sed 's/.*version //;s/ .*//'), kernel $(uname -r)"
"$here/test-apt-repo/build-repo.sh" /tmp/sencai-repo
"$here/test-apt-repo/setup-host.sh" /tmp/sencai-repo
rc=0
for t in ${SENCAI_INTEGRATION_TESTS:-patchv2 ws}; do
  echo "== $t.test"
  # Only the integration tests: the unit tests of the same package read testdata/ relative to
  # the package directory and are run by the ordinary toolchain job.
  "$bin/$t.test" -test.v -test.timeout 25m -test.run "${SENCAI_INTEGRATION_RUN:-^TestIntegration}" || rc=$?
done
exit $rc
