package patchv2

import "path"

// denyGlobs is the compiled-in hard deny list (fix-design 8.3, decision D07). It is matched
// with path.Match on the package NAME of every package in the simulated transaction, items
// and dependencies alike. The signed `exclude` list can only add globs; nothing signed can
// remove one, and there is no override in v2: kernel, Docker, k3s and database upgrades are
// manual plan steps, never an automatic OS patch.
//
// The globs are the design's, verbatim. Some are wider than the product name suggests
// (postgresql-* also holds postgresql-client-*, docker-* holds any docker-flavoured helper):
// a package that matches is refused as a whole, which is the safe direction.
var denyGlobs = []string{
	"linux-image-*", "linux-headers-*", "linux-modules-*", "linux-modules-extra-*", "linux-kbuild-*", "linux-image-amd64", "linux-image-arm64",
	"proxmox-kernel-*", "pve-kernel-*",
	"docker", "docker-*", "docker-ce*", "docker.io", "containerd", "containerd.io", "runc",
	"k3s", "k3s-*", "rke2-*", "kubelet", "kubeadm", "kubectl", "kubernetes-*",
	"mongodb-*", "mongodb-org*", "mongo-tools", "percona-server-mongodb*",
	"postgresql", "postgresql-*", "mysql-server*", "mysql-community-server*", "mariadb-server*", "redis-server", "valkey-server",
}

// kernelGlobs are the denied globs that mean "a kernel" (the preview reports
// kernel_in_transaction separately).
var kernelGlobs = []string{
	"linux-image-*", "linux-headers-*", "linux-modules-*", "linux-modules-extra-*", "linux-kbuild-*", "linux-image-amd64", "linux-image-arm64",
	"proxmox-kernel-*", "pve-kernel-*",
}

// DenyGlobs returns a copy of the hard deny list (tests, documentation).
func DenyGlobs() []string { return append([]string(nil), denyGlobs...) }

// Excluded reports whether name is excluded and by which glob. extra is the signed
// `exclude` list; it is consulted after the hard list and can only add exclusions.
func Excluded(name string, extra []string) (glob string, hit bool) {
	for _, g := range denyGlobs {
		if ok, _ := path.Match(g, name); ok {
			return g, true
		}
	}
	for _, g := range extra {
		if ok, _ := path.Match(g, name); ok {
			return g, true
		}
	}
	return "", false
}

// IsKernelPackage reports whether name is a kernel package (image, headers, modules).
func IsKernelPackage(name string) bool {
	for _, g := range kernelGlobs {
		if ok, _ := path.Match(g, name); ok {
			return true
		}
	}
	return false
}
