//go:build !windows

package main

import (
	"context"
	"errors"
)

func readSecurityEventLogBounds(context.Context) (eventLogBounds, error) {
	return eventLogBounds{}, errors.New("Security Event Log collection is supported only on Windows")
}

func readSecurityEventPage(context.Context, uint64, int) ([]SecurityEvent, error) {
	return nil, errors.New("Security Event Log collection is supported only on Windows")
}
