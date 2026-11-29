//go:build !windows

package main

import "context"

type nativeCollectorSource struct{}

func (nativeCollectorSource) bounds(context.Context, string) (eventLogBounds, error) {
	return eventLogBounds{}, errCollectorMissing
}

func (nativeCollectorSource) page(context.Context, string, string, int) (string, error) {
	return "", errCollectorMissing
}
