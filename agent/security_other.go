//go:build !windows

package main

func restrictPathAccess(string, bool) error { return nil }
