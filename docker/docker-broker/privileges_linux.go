package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// The ars0n account in the image.
const (
	brokerUID = 1000
	brokerGID = 1000
)

// dropPrivileges gives up root for good. The group that may use the Docker socket has a different id
// on every host, so the container starts as root, joins the group it finds on the socket, and goes on
// as the ars0n user. A container that was not started as root is left as it is.
func dropPrivileges(socket string) error {
	if os.Getuid() != 0 {
		return nil
	}
	groups := []int{}
	if info, err := os.Stat(socket); err == nil {
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			groups = append(groups, int(st.Gid))
		}
	}
	// The user goes last: without root, the groups can no longer be changed.
	if err := syscall.Setgroups(groups); err != nil {
		return fmt.Errorf("setgroups: %w", err)
	}
	if err := syscall.Setgid(brokerGID); err != nil {
		return fmt.Errorf("setgid: %w", err)
	}
	if err := syscall.Setuid(brokerUID); err != nil {
		return fmt.Errorf("setuid: %w", err)
	}
	if os.Getuid() != brokerUID || os.Geteuid() != brokerUID || syscall.Setuid(0) == nil {
		return errors.New("the process can still become root")
	}
	return nil
}
