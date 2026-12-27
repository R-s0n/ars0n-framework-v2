//go:build !linux

package main

// The broker only runs in a Linux container. This lets the tests build on Windows and macOS.
func dropPrivileges(string) error { return nil }
