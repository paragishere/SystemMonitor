package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type SecrustEvent struct {
	EventUID   string         `json:"event_uid"`
	EventID    int            `json:"event_id"`
	EventType  string         `json:"event_type"`
	Severity   string         `json:"severity"`
	RiskScore  int            `json:"risk_score"`
	OccurredAt string         `json:"occurred_at"`
	SourceIP   string         `json:"source_ip,omitempty"`
	Account    string         `json:"account,omitempty"`
	Details    map[string]any `json:"details,omitempty"`
}

type SecrustEventBatch struct {
	Events []SecrustEvent `json:"events"`
}

type SecrustClient struct {
	config AgentConfig
	http   *http.Client
}

type responseStatusError struct {
	statusCode int
}

func (e responseStatusError) Error() string {
	return fmt.Sprintf("Secrust returned HTTP %d", e.statusCode)
}

func NewSecrustClient(cfg AgentConfig) (*SecrustClient, error) {
	if cfg.ServerURL == "" {
		return nil, errors.New("Secrust server URL is missing")
	}
	if cfg.AgentKey == "" || cfg.HostID == "" {
		return nil, errors.New("Secrust agent credentials are incomplete")
	}
	parsedURL, err := url.ParseRequestURI(strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/"))
	if err != nil || parsedURL.Host == "" ||
		(parsedURL.Scheme != "http" && parsedURL.Scheme != "https") ||
		parsedURL.User != nil || parsedURL.RawQuery != "" || parsedURL.Fragment != "" {
		return nil, errors.New("Secrust server URL is invalid")
	}
	if parsedURL.Scheme == "http" {
		host := parsedURL.Hostname()
		ip := net.ParseIP(host)
		if !strings.EqualFold(host, "localhost") && (ip == nil || !ip.IsLoopback()) {
			return nil, errors.New("HTTP is allowed only for localhost; use HTTPS for remote servers")
		}
	}

	return &SecrustClient{
		config: AgentConfig{ServerURL: strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/"), AgentKey: cfg.AgentKey, HostID: cfg.HostID, Collectors: cfg.Collectors, USBInventory: cfg.USBInventory},
		http: &http.Client{
			Timeout: 15 * time.Second,
			// The X-Agent-Key header is a bearer credential. Do not forward it
			// to an untrusted redirect target.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (c *SecrustClient) postJSON(
	ctx context.Context,
	path string,
	payload any,
) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode request: %w", err)
	}

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		c.config.ServerURL+path,
		bytes.NewReader(body),
	)
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Key", c.config.AgentKey)

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("Secrust request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return responseStatusError{statusCode: resp.StatusCode}
	}

	return nil
}

func retryWithBackoff(ctx context.Context, action func(context.Context) error) error {
	const maxAttempts = 4

	for attempt := 0; attempt < maxAttempts; attempt++ {
		err := action(ctx)
		if err == nil || !isRetryableRequestError(err) || attempt == maxAttempts-1 {
			return err
		}

		base := time.Second << attempt
		jitter := time.Duration(rand.Int63n(int64(base)))
		delay := base/2 + jitter
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return nil
}

func isRetryableRequestError(err error) bool {
	if err == nil {
		return false
	}
	var statusErr responseStatusError
	if errors.As(err, &statusErr) {
		return statusErr.statusCode == http.StatusRequestTimeout ||
			statusErr.statusCode == http.StatusTooManyRequests ||
			statusErr.statusCode >= http.StatusInternalServerError
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var networkErr net.Error
	return errors.As(err, &networkErr)
}

func (c *SecrustClient) SendHeartbeat(ctx context.Context) error {
	payload := map[string]any{}
	if c.config.Collectors != nil {
		payload["health"] = c.collectorHealth()
	}
	return c.postJSON(ctx, "/api/endpoint/heartbeat", payload)
}

func (c *SecrustClient) SendEvents(
	ctx context.Context,
	events []SecrustEvent,
) error {
	if len(events) == 0 {
		return nil
	}
	if len(events) > 100 {
		return errors.New("event batch exceeds the 100-event API limit")
	}

	return c.postJSON(
		ctx,
		"/api/endpoint/events",
		SecrustEventBatch{Events: events},
	)
}

func ToSecrustEvent(event SecurityEvent) (SecrustEvent, error) {
	occurredAt, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(event.Timestamp))
	if err != nil {
		return SecrustEvent{}, fmt.Errorf("invalid event timestamp for event %d", event.EventID)
	}

	sourceIP := strings.TrimSpace(event.SourceIP)
	if sourceIP == "-" {
		sourceIP = ""
	}
	if sourceIP != "" && net.ParseIP(sourceIP) == nil {
		sourceIP = ""
	}

	details := map[string]any{
		"computer":   event.Computer,
		"logon_type": event.LogonType,
		"process":    event.ProcessName,
	}
	if event.RecordID != "" {
		details["record_id"] = event.RecordID
	}

	// Stable fingerprint prevents repeated collection of the same event
	// from creating a new event UID on every upload.
	fingerprint := fmt.Sprintf(
		"%s|%s|%d|%s|%s|%s|%s|%s",
		event.Computer,
		event.RecordID,
		event.EventID,
		occurredAt.UTC().Format(time.RFC3339Nano),
		event.AccountName,
		event.ProcessName,
		sourceIP,
		event.LogonType,
	)
	sum := sha256.Sum256([]byte(fingerprint))

	severity := strings.ToLower(strings.TrimSpace(event.Severity))
	switch severity {
	case "info", "low", "medium", "high", "critical":
	default:
		return SecrustEvent{}, fmt.Errorf("unsupported severity for event %d", event.EventID)
	}

	return SecrustEvent{
		EventUID:   hex.EncodeToString(sum[:]),
		EventID:    event.EventID,
		EventType:  event.EventType,
		Severity:   severity,
		RiskScore:  event.RiskScore,
		OccurredAt: occurredAt.UTC().Format(time.RFC3339Nano),
		SourceIP:   sourceIP,
		Account:    event.AccountName,
		Details:    details,
	}, nil
}
