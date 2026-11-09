package ws

import "golang.org/x/sys/unix"

func unixFlock(fd int) error { return unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) }
