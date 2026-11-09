#!/usr/bin/env bash
# Builds two flat apt repositories of test packages for the integration suite of patch apply
# v2 (fix-design 8.11). It needs only bash and dpkg-deb (both are in debian:13), runs as an
# ordinary user and writes nothing outside the output directory.
#
#   build-repo.sh <outdir>
#
# creates
#   <outdir>/sec   Release: Label sencai-test, Version 13, Suite trixie-security   (apt prints the
#                  origin of a candidate as `sencai-test:13/trixie-security`, the same
#                  Label:Version/Archive shape as `Debian-Security:13/stable-security`)
#   <outdir>/upd   the same with Suite trixie-updates (a candidate that is NOT a security update)
#
# Packages (Architecture: all, so the suite does not depend on the machine it runs on). Every one
# has 1.0 and 1.1 in its repository; the setup installs the 1.0 versions with
# `apt-get install name=1.0` and apt then sees 1.1 as the candidate.
#
#   sencai-test-a, -b         plain security updates
#   sencai-test-nosec         1.1 only in `upd`: an update that is not a security update
#   sencai-test-lib/-user     user 1.1 needs lib >= 1.1; lib is installed as an AUTOMATIC dependency
#   sencai-test-dep-user      1.1 pulls in a NEW dependency, sencai-test-newdep (transaction growth)
#   sencai-test-slow          1.1 postinst sleeps N seconds (N from /tmp/sencai-test-slow-seconds, default 45)
#   sencai-test-reboot        1.1 postinst writes /var/run/reboot-required and .pkgs
#   docker-test-shim          1.0 installed; sencai-test-docker 1.1 depends on docker-test-shim >= 1.1,
#                             a name the hard deny list matches (docker-*) reached only as a dependency
#   sencai-test-old/-conflict conflict 1.1 Conflicts: sencai-test-old, so the transaction would REMOVE it
#   sencai-test-held          installed and put on hold by the setup
#   sencai-test-svc           1.1 postinst runs invoke-rc.d on its init script: shows whether restarts are deferred
#   sencai-test-fail          1.1 postinst exits 1: dpkg is left with a half-configured package
set -euo pipefail

out=${1:?usage: build-repo.sh <outdir>}
out=$(readlink -f "$out")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkpkg() { # <repo> <name> <version> <depends> [postinst-body] [extra-control] [conffile-free file spec: path=content]
  local repo=$1 name=$2 ver=$3 deps=$4 post=${5:-} extra=${6:-} files=${7:-}
  local d="$work/$name-$ver-$repo"
  mkdir -p "$d/DEBIAN" "$d/usr/share/$name"
  {
    echo "Package: $name"
    echo "Version: $ver"
    echo "Architecture: all"
    echo "Maintainer: Sencai Test <test@sencai.invalid>"
    echo "Description: test package $name $ver for the patch apply integration suite"
    [ -n "$deps" ] && echo "Depends: $deps"
    [ -n "$extra" ] && echo "$extra"
  } >"$d/DEBIAN/control"
  echo "$name $ver" >"$d/usr/share/$name/version"
  if [ -n "$post" ]; then
    printf '#!/bin/sh\nset -e\n%s\nexit 0\n' "$post" >"$d/DEBIAN/postinst"
    chmod 0755 "$d/DEBIAN/postinst"
  fi
  if [ -n "$files" ]; then
    local path=${files%%=*} content=${files#*=}
    mkdir -p "$d$(dirname "$path")"
    printf '%b' "$content" >"$d$path"
    chmod 0755 "$d$path"
  fi
  mkdir -p "$out/$repo"
  dpkg-deb --root-owner-group --build "$d" "$out/$repo/${name}_${ver}_all.deb" >/dev/null
}

index() { # <repo> <suite>
  local repo=$1 suite=$2
  (
    cd "$out/$repo"
    : >Packages
    for deb in ./*.deb; do
      dpkg-deb -f "$deb" >>Packages
      {
        echo "Filename: $deb"
        echo "Size: $(stat -c %s "$deb")"
        echo "MD5sum: $(md5sum "$deb" | cut -d' ' -f1)"
        echo "SHA256: $(sha256sum "$deb" | cut -d' ' -f1)"
        echo
      } >>Packages
    done
    {
      echo "Origin: sencai-test"
      echo "Label: sencai-test"
      echo "Suite: $suite"
      echo "Codename: $suite"
      echo "Version: 13"
      echo "Architectures: all amd64 arm64"
      echo "Date: $(date -Ru)"
      echo "SHA256:"
      printf ' %s %s Packages\n' "$(sha256sum Packages | cut -d' ' -f1)" "$(stat -c %s Packages)"
    } >Release
  )
}

rm -rf "$out/sec" "$out/upd"
for v in 1.0 1.1; do
  for repo in sec upd; do
    mkpkg $repo sencai-test-a $v ""
    mkpkg $repo sencai-test-b $v ""
    mkpkg $repo sencai-test-lib $v ""
    mkpkg $repo sencai-test-held $v ""
    mkpkg $repo sencai-test-old $v ""
    mkpkg $repo docker-test-shim $v ""
  done
done
for repo in sec upd; do
  mkpkg $repo sencai-test-user 1.0 "sencai-test-lib (>= 1.0)"
  mkpkg $repo sencai-test-user 1.1 "sencai-test-lib (>= 1.1)"
  mkpkg $repo sencai-test-dep-user 1.0 ""
  mkpkg $repo sencai-test-dep-user 1.1 "sencai-test-newdep"
  mkpkg $repo sencai-test-newdep 1.0 ""
  mkpkg $repo sencai-test-slow 1.0 ""
  mkpkg $repo sencai-test-slow 1.1 "" 'n=$(cat /tmp/sencai-test-slow-seconds 2>/dev/null || echo 45); echo "sencai-test-slow: sleeping $n s in postinst"; sleep "$n"; echo done >/var/lib/sencai-test-slow-done'
  mkpkg $repo sencai-test-reboot 1.0 ""
  mkpkg $repo sencai-test-reboot 1.1 "" 'echo "*** System restart required ***" >/var/run/reboot-required; echo sencai-test-reboot >>/var/run/reboot-required.pkgs'
  mkpkg $repo sencai-test-docker 1.0 ""
  mkpkg $repo sencai-test-docker 1.1 "docker-test-shim (>= 1.1)"
  mkpkg $repo sencai-test-conflict 1.0 ""
  mkpkg $repo sencai-test-conflict 1.1 "" "" "Conflicts: sencai-test-old"
  mkpkg $repo sencai-test-svc 1.0 ""
  mkpkg $repo sencai-test-svc 1.1 "" 'rm -f /tmp/sencai-svc-restarted /tmp/sencai-svc-rc; rc=0; invoke-rc.d sencai-test-svc restart || rc=$?; echo $rc >/tmp/sencai-svc-rc' "" '/etc/init.d/sencai-test-svc=#!/bin/sh\ncase "$1" in restart|start) echo restarted >/tmp/sencai-svc-restarted;; esac\nexit 0\n'
  mkpkg $repo sencai-test-fail 1.0 ""
  mkpkg $repo sencai-test-fail 1.1 "" 'echo "sencai-test-fail: postinst failing on purpose" >&2; exit 1'
done
# `nosec` exists in `upd` only at 1.1 (and in both at 1.0 so that it can be installed).
mkpkg sec sencai-test-nosec 1.0 ""
mkpkg upd sencai-test-nosec 1.0 ""
mkpkg upd sencai-test-nosec 1.1 ""

index sec trixie-security
index upd trixie-updates
echo "built repositories in $out (sec: $(ls "$out/sec"/*.deb | wc -l) packages, upd: $(ls "$out/upd"/*.deb | wc -l))"
