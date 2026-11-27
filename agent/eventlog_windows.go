//go:build windows

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
)

const (
	maxEventQueryOutput = 32 << 20
	maxEventErrorOutput = 64 << 10
)

var errEventQueryOutputLimit = errors.New("Windows Event Log command output exceeded its limit")

type limitedCommandBuffer struct {
	bytes.Buffer
	limit    int
	exceeded bool
}

func (b *limitedCommandBuffer) Write(data []byte) (int, error) {
	remaining := b.limit - b.Len()
	if remaining <= 0 {
		b.exceeded = true
		return 0, errEventQueryOutputLimit
	}
	if len(data) > remaining {
		b.exceeded = true
		written, _ := b.Buffer.Write(data[:remaining])
		return written, errEventQueryOutputLimit
	}
	return b.Buffer.Write(data)
}

func readSecurityEventLogBounds(ctx context.Context) (eventLogBounds, error) {
	output, err := runWevtutil(ctx, maxEventErrorOutput, "gli", securityEventChannel)
	if err != nil {
		return eventLogBounds{}, fmt.Errorf("read Security log metadata: %w", err)
	}
	bounds, err := parseEventLogBounds(string(output))
	if err != nil {
		return eventLogBounds{}, fmt.Errorf("parse Security log metadata: %w", err)
	}
	return bounds, nil
}

func readSecurityEventPage(
	ctx context.Context,
	afterRecordID uint64,
	limit int,
) ([]SecurityEvent, error) {
	if limit <= 0 || limit > eventPageSize {
		return nil, fmt.Errorf("invalid Security event page limit %d", limit)
	}
	query := buildSecurityEventQuery(afterRecordID)
	output, err := runWevtutil(
		ctx,
		maxEventQueryOutput,
		"qe",
		securityEventChannel,
		"/q:"+query,
		fmt.Sprintf("/c:%d", limit),
		"/rd:false",
		"/f:xml",
		"/e:Events",
	)
	if err != nil {
		return nil, fmt.Errorf("query Security event page: %w", err)
	}
	events, err := parseWindowsEventXML(string(output))
	if err != nil {
		return nil, fmt.Errorf("parse Security event page: %w", err)
	}
	if len(events) > limit {
		return nil, fmt.Errorf("Security event query returned %d records, limit was %d", len(events), limit)
	}
	for index := range events {
		if events[index].Channel == "" {
			events[index].Channel = securityEventChannel
		}
		if events[index].Channel != securityEventChannel {
			return nil, fmt.Errorf("Security event query returned an unexpected channel")
		}
	}
	return events, nil
}

func runWevtutil(ctx context.Context, stdoutLimit int, args ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, "wevtutil", args...)
	stdout := &limitedCommandBuffer{limit: stdoutLimit}
	stderr := &limitedCommandBuffer{limit: maxEventErrorOutput}
	command.Stdout = stdout
	command.Stderr = stderr
	if err := command.Run(); err != nil {
		if stdout.exceeded || stderr.exceeded {
			return nil, errEventQueryOutputLimit
		}
		return nil, fmt.Errorf("wevtutil %s failed: %w", args[0], err)
	}
	if stdout.exceeded || stderr.exceeded {
		return nil, errEventQueryOutputLimit
	}
	return stdout.Bytes(), nil
}
