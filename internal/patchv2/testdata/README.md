Captured output of `apt-get -s -y --only-upgrade --no-install-recommends install ...` and friends,
taken 2026-11-09 inside throwaway containers (`debian:13` with apt 3.0.3 / dpkg 1.22.22, `ubuntu:24.04`
with apt 2.8.3) with `LC_ALL=C` after `apt-get update` against the real archives. The parser tests are
written against these files, not against the design document. Files starting `debian13_` and
`ubuntu2404_` are verbatim apart from the trailing `rc=` line, which was removed. `dpkgquery.txt` is
`dpkg-query -W -f='${Package}\t${Architecture}\t${Status}\t${Version}\n' -- libssl3t64 nosuchpkg bash dash` (stdout only).
