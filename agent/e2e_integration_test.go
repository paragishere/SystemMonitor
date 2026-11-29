//go:build e2e

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	e2eAdminEmail    = "phase-b-integration@example.invalid"
	e2eAdminPassword = "synthetic-phase-b-password"
)

func TestSecrustBackendAgentE2E(t *testing.T) {
	tempDir := t.TempDir()
	backendDir := findBackendModuleDir(t)
	databasePath := filepath.Join(tempDir, "disposable-secrust.db")
	port := reserveLoopbackPort(t)
	baseURL := "http://127.0.0.1:" + port
	environment := e2eEnvironment(map[string]string{
		"PORT":                          port,
		"DATABASE_PATH":                 databasePath,
		"ENVIRONMENT":                   "test",
		"SESSION_SECRET":                "disposable-integration-session-secret",
		"DETECTION_INTERVAL":            "1h",
		"DETECTION_WINDOW":              "5m",
		"DETECTION_MIN_ERRORS":          "10",
		"DETECTION_MIN_AUTH_FAILURES":   "10",
		"DETECTION_MIN_NOT_FOUND":       "10",
		"DETECTION_MIN_REQUESTS_PER_IP": "100",
		"DETECTION_SUPPRESS_FOR":        "30m",
		"SMTP_HOST":                     "",
		"SMTP_PORT":                     "587",
		"SMTP_USERNAME":                 "",
		"SMTP_PASSWORD":                 "",
		"SMTP_FROM":                     "",
		"APP_BASE_URL":                  baseURL,
	})

	serverBinary := filepath.Join(tempDir, "secrust-test-server.exe")
	build := exec.Command("go", "build", "-o", serverBinary, "./cmd/server")
	build.Dir = backendDir
	build.Env = environment
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build disposable Secrust server: %v (%s)", err, strings.TrimSpace(string(output)))
	}

	serverCmd := exec.Command(serverBinary)
	serverCmd.Dir = backendDir
	serverCmd.Env = environment
	serverCmd.Stdout = io.Discard
	serverCmd.Stderr = io.Discard
	if err := serverCmd.Start(); err != nil {
		t.Fatalf("start disposable Secrust server: %v", err)
	}
	serverDone := make(chan struct{})
	serverState := &disposableServer{cmd: serverCmd, done: serverDone}
	go func() {
		serverState.waitErr = serverCmd.Wait()
		close(serverDone)
	}()
	t.Cleanup(serverState.stop)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create disposable browser cookie jar: %v", err)
	}
	webClient := &http.Client{
		Jar:     jar,
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	waitForDisposableServer(t, webClient, baseURL, serverState)

	for _, path := range []string{
		"/login",
		"/setup",
		"/invitations/accept?token=synthetic-route-token",
	} {
		status, _ := e2eRequest(t, webClient, http.MethodGet, baseURL+path, nil, "")
		if status != http.StatusOK {
			t.Fatalf("public HTML route %s returned HTTP %d", path, status)
		}
	}
	for _, path := range []string{"/", "/dashboard", "/organization", "/users", "/endpoints", "/events", "/alerts", "/logs", "/settings"} {
		status, _ := e2eRequest(t, webClient, http.MethodGet, baseURL+path, nil, "")
		if status != http.StatusSeeOther {
			t.Fatalf("unauthenticated page route %s returned HTTP %d", path, status)
		}
	}
	for _, asset := range []string{
		"/static/css/dashboard.css",
		"/static/css/app.css",
		"/static/js/dashboard.js",
		"/static/js/overview.js",
		"/static/js/app.js",
		"/static/js/events.js",
		"/static/js/alerts.js",
		"/static/js/logs.js",
		"/static/js/settings.js",
		"/static/css/organization.css",
		"/static/js/organization.js",
	} {
		status, body := e2eRequest(t, webClient, http.MethodGet, baseURL+asset, nil, "")
		if status != http.StatusOK || len(body) == 0 {
			t.Fatalf("static asset %s returned HTTP %d", asset, status)
		}
	}

	// Create a synthetic organization and administrator through the same setup
	// and login routes used by the dashboard.
	status, _ := e2eRequest(t, webClient, http.MethodGet, baseURL+"/setup", nil, "")
	if status != http.StatusOK {
		t.Fatalf("disposable setup page returned HTTP %d", status)
	}
	setupToken := e2eCSRFCookie(t, jar, baseURL)
	setupValues := url.Values{
		"csrf_token":        {setupToken},
		"organization_name": {"Phase B Disposable Org"},
		"admin_name":        {"Phase B Integration Admin"},
		"email":             {e2eAdminEmail},
		"password":          {e2eAdminPassword},
	}
	status, _ = e2eRequest(
		t,
		webClient,
		http.MethodPost,
		baseURL+"/setup",
		strings.NewReader(setupValues.Encode()),
		"application/x-www-form-urlencoded",
	)
	if status != http.StatusCreated {
		t.Fatalf("disposable initial setup returned HTTP %d", status)
	}

	status, _ = e2eRequest(t, webClient, http.MethodGet, baseURL+"/login", nil, "")
	if status != http.StatusOK {
		t.Fatalf("disposable login page returned HTTP %d", status)
	}
	loginToken := e2eCSRFCookie(t, jar, baseURL)
	loginValues := url.Values{
		"csrf_token": {loginToken},
		"email":      {e2eAdminEmail},
		"password":   {e2eAdminPassword},
	}
	status, _ = e2eRequest(
		t,
		webClient,
		http.MethodPost,
		baseURL+"/login",
		strings.NewReader(loginValues.Encode()),
		"application/x-www-form-urlencoded",
	)
	if status != http.StatusSeeOther || e2eCookie(jar, baseURL, "secrust_session") == "" {
		t.Fatalf("synthetic administrator login did not create a session (HTTP %d)", status)
	}
	status, _ = e2eRequest(t, webClient, http.MethodGet, baseURL+"/dashboard", nil, "")
	if status != http.StatusOK {
		t.Fatalf("authenticated dashboard returned HTTP %d", status)
	}
	for _, path := range []string{"/", "/users"} {
		status, _ := e2eRequest(t, webClient, http.MethodGet, baseURL+path, nil, "")
		if status != http.StatusSeeOther {
			t.Fatalf("authenticated page alias %s returned HTTP %d", path, status)
		}
	}
	for _, path := range []string{"/dashboard", "/organization", "/endpoints", "/events", "/alerts", "/logs", "/settings"} {
		status, _ := e2eRequest(t, webClient, http.MethodGet, baseURL+path, nil, "")
		if status != http.StatusOK {
			t.Fatalf("authenticated page %s returned HTTP %d", path, status)
		}
	}
	for _, path := range []string{
		"/api/organization/members",
		"/api/organization/invitations",
		"/api/websites",
		"/api/alerts",
		"/api/logs",
		"/api/events",
	} {
		status, _ := e2eRequest(t, webClient, http.MethodGet, baseURL+path, nil, "")
		if status != http.StatusOK {
			t.Fatalf("authenticated API route %s returned HTTP %d", path, status)
		}
	}
	status, body := e2eRequest(
		t,
		webClient,
		http.MethodGet,
		baseURL+"/api/alerts/missing-synthetic-alert",
		nil,
		"",
	)
	if status != http.StatusNotFound ||
		!strings.Contains(string(body), "alert not found") {
		t.Fatalf("alert detail API returned HTTP %d with unexpected body", status)
	}

	// Register through the session-authenticated dashboard API and persist the
	// one-time key only in a temporary agent config file.
	csrfToken := e2eCSRFCookie(t, jar, baseURL)
	status, body = e2ePostJSON(t, webClient, baseURL+"/api/endpoints", csrfToken, map[string]any{
		"hostname":      "phase-b-synthetic-agent",
		"os_type":       "windows",
		"agent_version": AgentVersion,
	})
	if status != http.StatusCreated {
		t.Fatalf("endpoint registration returned HTTP %d: %s", status, string(body))
	}
	var registration struct {
		Host struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"host"`
		AgentKey string `json:"agent_key"`
	}
	if err := json.Unmarshal(body, &registration); err != nil {
		t.Fatalf("decode endpoint registration response: %v", err)
	}
	if registration.Host.ID == "" || registration.Host.Status != "active" || registration.AgentKey == "" {
		t.Fatal("endpoint registration did not return an active host and one-time key")
	}

	configPath := filepath.Join(tempDir, "disposable-agent-config.json")
	writeDisposableAgentConfig(t, configPath, AgentConfig{
		ServerURL:                baseURL,
		HostID:                   registration.Host.ID,
		AgentKey:                 registration.AgentKey,
		HeartbeatIntervalSeconds: 60,
	})
	agentConfig, err := loadAgentConfig(configPath)
	if err != nil {
		t.Fatalf("load disposable agent config: %v", err)
	}

	// Run the agent heartbeat loop against the real local server. The transport
	// returns one synthetic 503 before forwarding the retry to Secrust.
	heartbeatClient, err := NewSecrustClient(agentConfig)
	if err != nil {
		t.Fatalf("create agent client: %v", err)
	}
	heartbeatAttempts := failFirstRequestThenDelegate(heartbeatClient)
	heartbeatCtx, cancelHeartbeat := context.WithCancel(context.Background())
	heartbeatDone := make(chan struct{})
	go func() {
		runHeartbeatLoop(heartbeatCtx, heartbeatClient, time.Hour)
		close(heartbeatDone)
	}()
	t.Cleanup(func() {
		cancelHeartbeat()
		<-heartbeatDone
	})
	heartbeatHost := waitForDashboardHeartbeat(t, webClient, baseURL, registration.Host.ID)
	if heartbeatAttempts.Load() < 2 {
		t.Fatal("agent heartbeat did not retry after a transient response")
	}
	cancelHeartbeat()
	<-heartbeatDone
	if _, err := time.Parse(time.RFC3339Nano, heartbeatHost.LastHeartbeat); err != nil {
		t.Fatalf("dashboard API returned an invalid persisted heartbeat: %v", err)
	}

	// An invalid member must reject the whole batch: the first valid-looking
	// event and the batch heartbeat both remain unapplied.
	heartbeatBeforeInvalidBatch := heartbeatHost.LastHeartbeat
	syntheticEvent := syntheticWindowsEvent(t)
	validWireEvent, err := ToSecrustEvent(syntheticEvent)
	if err != nil {
		t.Fatalf("map synthetic Windows event: %v", err)
	}
	validWireEvent.EventUID = "valid-before-invalid-event"
	invalidWireEvent := validWireEvent
	invalidWireEvent.EventUID = "invalid-severity-event"
	invalidWireEvent.Severity = "emergency"

	client, err := NewSecrustClient(agentConfig)
	if err != nil {
		t.Fatalf("create agent event client: %v", err)
	}
	requestCtx, cancelRequest := context.WithTimeout(context.Background(), 5*time.Second)
	statusErr := client.SendEvents(requestCtx, []SecrustEvent{validWireEvent, invalidWireEvent})
	cancelRequest()
	var rejectedBatch responseStatusError
	if !errors.As(statusErr, &rejectedBatch) || rejectedBatch.statusCode != http.StatusBadRequest {
		t.Fatalf("backend did not reject invalid event batch with HTTP 400")
	}
	if events := fetchDashboardEvents(t, webClient, baseURL, registration.Host.ID, ""); events.Total != 0 {
		t.Fatalf("invalid event batch partially persisted %d event(s)", events.Total)
	}
	if got := fetchDashboardHosts(t, webClient, baseURL)[0].LastHeartbeat; got != heartbeatBeforeInvalidBatch {
		t.Fatal("invalid event batch updated the endpoint heartbeat")
	}

	// Parse a safe synthetic Event XML record, retry one synthetic 503, then
	// verify that the accepted event and checkpoint are visible/persisted.
	originalDataDirectory := DataDirectory
	DataDirectory = filepath.Join(tempDir, "disposable-agent-data")
	t.Cleanup(func() { DataDirectory = originalDataDirectory })
	if err := saveJSON("agent_state.json", AgentState{
		AgentID:            registration.Host.ID,
		LastEventTimestamp: "2026-11-23T10:00:00Z",
	}); err != nil {
		t.Fatalf("initialize disposable agent checkpoint: %v", err)
	}
	retryClient, err := NewSecrustClient(agentConfig)
	if err != nil {
		t.Fatalf("create retrying agent client: %v", err)
	}
	eventAttempts := failFirstRequestThenDelegate(retryClient)
	if err := uploadEventsAndCheckpoint(context.Background(), retryClient, []SecurityEvent{syntheticEvent}); err != nil {
		t.Fatalf("upload synthetic event through Secrust: %v", err)
	}
	if eventAttempts.Load() != 2 {
		t.Fatalf("expected one failed attempt and one successful retry, got %d attempts", eventAttempts.Load())
	}
	expectedCheckpoint := parseEventTime(syntheticEvent.Timestamp).UTC().Format(time.RFC3339Nano)
	checkpoint := readDisposableCheckpoint(t)
	if checkpoint != expectedCheckpoint {
		t.Fatalf("checkpoint did not advance after successful upload: got %q", checkpoint)
	}
	eventResponse := fetchDashboardEvents(t, webClient, baseURL, registration.Host.ID, "phase-b-user")
	if eventResponse.Total != 1 || len(eventResponse.Events) != 1 {
		t.Fatalf("dashboard event API returned %d matching event(s), expected one", eventResponse.Total)
	}
	if eventResponse.Events[0].EventID != 4625 || eventResponse.Events[0].Account != "phase-b-user" {
		t.Fatal("dashboard event API did not return the uploaded synthetic event")
	}
	if recordID, ok := eventResponse.Events[0].Details["record_id"].(string); !ok || recordID != "9001" {
		t.Fatal("dashboard event API did not preserve the Windows EventRecordID")
	}
	replayedEvent, err := ToSecrustEvent(syntheticEvent)
	if err != nil {
		t.Fatalf("map replayed synthetic event: %v", err)
	}
	if err := retryClient.SendEvents(context.Background(), []SecrustEvent{replayedEvent}); err != nil {
		t.Fatalf("replay event after transient delivery: %v", err)
	}
	if replayed := fetchDashboardEvents(t, webClient, baseURL, registration.Host.ID, "phase-b-user"); replayed.Total != 1 {
		t.Fatalf("idempotent event replay created %d records, expected one", replayed.Total)
	}

	// Backfill 1,000 events in bounded pages. The duplicate timestamps ensure
	// that only the channel-scoped record cursor can safely resume this stream.
	backlog := make([]SecurityEvent, 1000)
	for index := range backlog {
		backlog[index] = syntheticEvent
		backlog[index].RecordID = strconv.FormatUint(uint64(10000+index), 10)
		backlog[index].Timestamp = "2026-11-23T10:16:00Z"
	}
	readBacklogPage := func(_ context.Context, after uint64, limit int) ([]SecurityEvent, error) {
		page := make([]SecurityEvent, 0, limit)
		for _, event := range backlog {
			recordID, parseErr := strconv.ParseUint(event.RecordID, 10, 64)
			if parseErr != nil {
				return nil, parseErr
			}
			if recordID > after {
				page = append(page, event)
				if len(page) == limit {
					break
				}
			}
		}
		return page, nil
	}
	backlogPages := 0
	processBacklogPage := func(pageCtx context.Context, page []SecurityEvent) error {
		backlogPages++
		return uploadEventsAndCheckpoint(pageCtx, retryClient, page)
	}
	if err := drainEventPages(context.Background(), 9001, readBacklogPage, processBacklogPage); err != nil {
		t.Fatalf("upload 1,000-event backlog: %v", err)
	}
	if backlogPages != 10 {
		t.Fatalf("backlog used %d uploads, expected ten bounded pages", backlogPages)
	}
	stateAfterBacklog := readDisposableAgentState(t)
	if stateAfterBacklog.LastEventRecordID != 10999 || stateAfterBacklog.LastEventChannel != securityEventChannel {
		t.Fatalf("backlog checkpoint mismatch: channel=%q record=%d", stateAfterBacklog.LastEventChannel, stateAfterBacklog.LastEventRecordID)
	}
	expectedCheckpoint = stateAfterBacklog.LastEventTimestamp
	if events := fetchDashboardEvents(t, webClient, baseURL, registration.Host.ID, "phase-b-user"); events.Total != 1001 {
		t.Fatalf("backend persisted %d events after the 1,000-event backlog, want 1001", events.Total)
	}
	// Simulate a crash after server acceptance but before local checkpoint
	// persistence: replaying the 1,000 records must remain idempotent.
	if err := drainEventPages(context.Background(), 9001, readBacklogPage, processBacklogPage); err != nil {
		t.Fatalf("replay 1,000-event backlog: %v", err)
	}
	if events := fetchDashboardEvents(t, webClient, baseURL, registration.Host.ID, "phase-b-user"); events.Total != 1001 {
		t.Fatalf("duplicate backlog replay created %d records, want 1001 total", events.Total)
	}

	// A rejected credential is not retried, and a failed upload cannot advance
	// the local timestamp checkpoint.
	badConfig := agentConfig
	badConfig.AgentKey = agentConfig.AgentKey + "-invalid"
	badClient, err := NewSecrustClient(badConfig)
	if err != nil {
		t.Fatalf("create invalid-credential test client: %v", err)
	}
	if err := badClient.SendHeartbeat(context.Background()); !isHTTPStatus(err, http.StatusUnauthorized) {
		t.Fatal("backend did not reject an invalid agent credential with HTTP 401")
	}
	laterEvent := syntheticEvent
	laterEvent.RecordID = "9002"
	laterEvent.Timestamp = "2026-11-23T10:16:30Z"
	if err := uploadEventsAndCheckpoint(context.Background(), badClient, []SecurityEvent{laterEvent}); !isHTTPStatus(err, http.StatusUnauthorized) {
		t.Fatal("failed event upload with an invalid credential did not return HTTP 401")
	}
	checkpointAfterRejectedUpload := readDisposableAgentState(t)
	if checkpointAfterRejectedUpload.LastEventTimestamp != expectedCheckpoint ||
		checkpointAfterRejectedUpload.LastEventChannel != securityEventChannel ||
		checkpointAfterRejectedUpload.LastEventRecordID != 10999 {
		t.Fatalf("checkpoint advanced after failed upload: timestamp=%q channel=%q record=%d",
			checkpointAfterRejectedUpload.LastEventTimestamp,
			checkpointAfterRejectedUpload.LastEventChannel,
			checkpointAfterRejectedUpload.LastEventRecordID,
		)
	}

	// The same authenticated API accepts V2 evidence from two independent
	// collectors and exposes the latest authenticated health to the dashboard.
	v2Config := agentConfig
	v2Config.Collectors = map[string]CollectorConfig{
		"Security": {EventIDs: []int{4688}}, "System": {EventIDs: []int{7045}},
	}
	v2Client, err := NewSecrustClient(v2Config)
	if err != nil {
		t.Fatal(err)
	}
	collectorState, err := loadCollectorState()
	if err != nil || collectorState["Security"].RecordID != 10999 {
		t.Fatal("legacy cursor did not seed V2")
	}
	source := fixtureCollectors{oldest: 11000, newest: 11000, stamp: "2026-11-23T10:18:00Z"}
	if err := runCollectors(context.Background(), source, v2Config, collectorState, saveCollectorState, v2Client.SendEvents, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := v2Client.SendHeartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	status, body = e2eRequest(t, webClient, http.MethodGet, baseURL+"/api/endpoints", nil, "")
	if status != http.StatusOK || !strings.Contains(string(body), `"collector_health"`) ||
		!strings.Contains(string(body), `"operational"`) {
		t.Fatal("authenticated dashboard health is missing")
	}
	status, body = e2eRequest(t, webClient, http.MethodGet, baseURL+"/api/events?category=process&event_id=4688", nil, "")
	if status != http.StatusOK || !strings.Contains(string(body), `"event_type":"process_created"`) ||
		strings.Contains(string(body), `"event_type":"service_installed"`) {
		t.Fatal("structured category filter failed")
	}

	// Rotate the credential through the authenticated dashboard API. The old
	// client must fail while a client loaded from the replaced temp config works.
	csrfToken = e2eCSRFCookie(t, jar, baseURL)
	rotationPath := baseURL + "/api/endpoints/" + url.PathEscape(registration.Host.ID) + "/rotate-key"
	status, body = e2ePostJSON(t, webClient, rotationPath, csrfToken, map[string]any{})
	if status != http.StatusOK {
		t.Fatalf("credential rotation returned HTTP %d: %s", status, string(body))
	}
	var rotation struct {
		AgentKey string `json:"agent_key"`
	}
	if err := json.Unmarshal(body, &rotation); err != nil || rotation.AgentKey == "" || rotation.AgentKey == agentConfig.AgentKey {
		t.Fatal("credential rotation did not return a distinct one-time key")
	}
	if err := client.SendHeartbeat(context.Background()); !isHTTPStatus(err, http.StatusUnauthorized) {
		t.Fatal("backend accepted the pre-rotation agent credential")
	}
	agentConfig.AgentKey = rotation.AgentKey
	writeDisposableAgentConfig(t, configPath, agentConfig)
	rotatedConfig, err := loadAgentConfig(configPath)
	if err != nil {
		t.Fatalf("load rotated disposable agent config: %v", err)
	}
	rotatedClient, err := NewSecrustClient(rotatedConfig)
	if err != nil {
		t.Fatalf("create rotated agent client: %v", err)
	}
	if err := rotatedClient.SendHeartbeat(context.Background()); err != nil {
		t.Fatalf("backend rejected the rotated agent credential: %v", err)
	}

	if _, err := os.Stat(databasePath); err != nil {
		t.Fatalf("disposable SQLite database was not created: %v", err)
	}
}

type disposableServer struct {
	cmd     *exec.Cmd
	done    <-chan struct{}
	waitErr error
}

func (s *disposableServer) stop() {
	select {
	case <-s.done:
		return
	default:
	}
	if s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
	}
	select {
	case <-s.done:
	case <-time.After(5 * time.Second):
	}
}

func findBackendModuleDir(t *testing.T) string {
	t.Helper()
	_, testFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve e2e test source path")
	}
	backendDir := filepath.Clean(filepath.Join(filepath.Dir(testFile), "..", "..", "secrust-rebuild", "secrust-rebuild"))
	if _, err := os.Stat(filepath.Join(backendDir, "go.mod")); err != nil {
		t.Fatalf("find sibling Secrust backend module: %v", err)
	}
	return backendDir
}

func reserveLoopbackPort(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve disposable loopback port: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatalf("release disposable loopback port: %v", err)
	}
	return strconv.Itoa(port)
}

func e2eEnvironment(overrides map[string]string) []string {
	keys := make(map[string]struct{}, len(overrides))
	for key := range overrides {
		keys[key] = struct{}{}
	}
	environment := make([]string, 0, len(os.Environ())+len(overrides))
	for _, item := range os.Environ() {
		key, _, _ := strings.Cut(item, "=")
		if _, replaced := keys[key]; !replaced {
			environment = append(environment, item)
		}
	}
	for key, value := range overrides {
		environment = append(environment, key+"="+value)
	}
	return environment
}

func waitForDisposableServer(
	t *testing.T,
	client *http.Client,
	baseURL string,
	server *disposableServer,
) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-server.done:
			t.Fatalf("disposable server exited before health check: %v", server.waitErr)
		default:
		}
		resp, err := client.Get(baseURL + "/health")
		if err == nil {
			body, readErr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if readErr == nil && resp.StatusCode == http.StatusOK {
				return
			}
			if resp.StatusCode != http.StatusServiceUnavailable {
				t.Fatalf("disposable server health check returned HTTP %d: %s", resp.StatusCode, string(body))
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("disposable Secrust server did not become healthy within 30 seconds")
}

func e2eRequest(
	t *testing.T,
	client *http.Client,
	method string,
	target string,
	body io.Reader,
	contentType string,
) (int, []byte) {
	t.Helper()
	request, err := http.NewRequest(method, target, body)
	if err != nil {
		t.Fatalf("create disposable integration request: %v", err)
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("send disposable integration request: %v", err)
	}
	defer response.Body.Close()
	responseBody, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read disposable integration response: %v", err)
	}
	return response.StatusCode, responseBody
}

func e2ePostJSON(
	t *testing.T,
	client *http.Client,
	target string,
	csrfToken string,
	payload any,
) (int, []byte) {
	t.Helper()
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("encode disposable dashboard request: %v", err)
	}
	request, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(encoded))
	if err != nil {
		t.Fatalf("create disposable dashboard request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", csrfToken)
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("send disposable dashboard request: %v", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read disposable dashboard response: %v", err)
	}
	return response.StatusCode, body
}

func e2eCSRFCookie(t *testing.T, jar http.CookieJar, baseURL string) string {
	t.Helper()
	return e2eCookie(jar, baseURL, "secrust_csrf")
}

func e2eCookie(jar http.CookieJar, baseURL, name string) string {
	parsed, _ := url.Parse(baseURL)
	for _, cookie := range jar.Cookies(parsed) {
		if cookie.Name == name {
			return cookie.Value
		}
	}
	return ""
}

type e2eHost struct {
	ID            string `json:"id"`
	Status        string `json:"status"`
	LastHeartbeat string `json:"last_heartbeat"`
}

func fetchDashboardHosts(t *testing.T, client *http.Client, baseURL string) []e2eHost {
	t.Helper()
	status, body := e2eRequest(t, client, http.MethodGet, baseURL+"/api/endpoints", nil, "")
	if status != http.StatusOK {
		t.Fatalf("dashboard endpoint API returned HTTP %d", status)
	}
	var result struct {
		Hosts []e2eHost `json:"hosts"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("decode dashboard endpoint API response: %v", err)
	}
	return result.Hosts
}

func waitForDashboardHeartbeat(
	t *testing.T,
	client *http.Client,
	baseURL string,
	hostID string,
) e2eHost {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for _, host := range fetchDashboardHosts(t, client, baseURL) {
			if host.ID == hostID && host.LastHeartbeat != "" {
				if host.Status != "active" {
					t.Fatalf("dashboard API returned endpoint status %q, expected active", host.Status)
				}
				return host
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("dashboard API did not expose the agent heartbeat")
	return e2eHost{}
}

type e2eEndpointEvent struct {
	EventUID string         `json:"event_uid"`
	EventID  int            `json:"event_id"`
	Severity string         `json:"severity"`
	Account  string         `json:"account"`
	Details  map[string]any `json:"details"`
}

type e2eEventsResponse struct {
	Events []e2eEndpointEvent `json:"events"`
	Total  int                `json:"total"`
}

func fetchDashboardEvents(
	t *testing.T,
	client *http.Client,
	baseURL string,
	hostID string,
	search string,
) e2eEventsResponse {
	t.Helper()
	target := baseURL + "/api/endpoints/" + url.PathEscape(hostID) + "/events"
	query := url.Values{}
	if search != "" {
		query.Set("search", search)
	}
	if encoded := query.Encode(); encoded != "" {
		target += "?" + encoded
	}
	status, body := e2eRequest(t, client, http.MethodGet, target, nil, "")
	if status != http.StatusOK {
		t.Fatalf("dashboard endpoint event API returned HTTP %d", status)
	}
	var result e2eEventsResponse
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("decode dashboard endpoint event API response: %v", err)
	}
	return result
}

func writeDisposableAgentConfig(t *testing.T, path string, config AgentConfig) {
	t.Helper()
	encoded, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		t.Fatalf("encode disposable agent config: %v", err)
	}
	if err := os.WriteFile(path, encoded, 0600); err != nil {
		t.Fatalf("write disposable agent config: %v", err)
	}
}

func syntheticWindowsEvent(t *testing.T) SecurityEvent {
	t.Helper()
	const xmlRecord = `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4625</EventID><Channel>Security</Channel><TimeCreated SystemTime="2026-11-23T10:15:30.1234567Z"/><EventRecordID>9001</EventRecordID><Computer>phase-b-synthetic-host</Computer></System><EventData><Data Name="SubjectUserName">SYSTEM</Data><Data Name="TargetUserName">phase-b-user</Data><Data Name="LogonType">3</Data><Data Name="ProcessName">C:\Windows\System32\svchost.exe</Data><Data Name="IpAddress">192.0.2.55</Data></EventData></Event>`
	events := parseEvents(xmlRecord)
	if len(events) != 1 {
		t.Fatalf("synthetic Windows Event XML parsed %d records, expected one", len(events))
	}
	enrichEvents(events)
	return events[0]
}

type e2eRoundTripper func(*http.Request) (*http.Response, error)

func (roundTrip e2eRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTrip(request)
}

func failFirstRequestThenDelegate(client *SecrustClient) *atomic.Int32 {
	transport := client.http.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	attempts := &atomic.Int32{}
	client.http.Transport = e2eRoundTripper(func(request *http.Request) (*http.Response, error) {
		if attempts.Add(1) == 1 {
			return &http.Response{
				StatusCode: http.StatusServiceUnavailable,
				Status:     "503 Service Unavailable",
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("synthetic transient failure")),
				Request:    request,
			}, nil
		}
		return transport.RoundTrip(request)
	})
	return attempts
}

func readDisposableCheckpoint(t *testing.T) string {
	t.Helper()
	return readDisposableAgentState(t).LastEventTimestamp
}

func readDisposableAgentState(t *testing.T) AgentState {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(DataDirectory, "agent_state.json"))
	if err != nil {
		t.Fatalf("read disposable agent checkpoint: %v", err)
	}
	var state AgentState
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatalf("decode disposable agent checkpoint: %v", err)
	}
	return state
}

func isHTTPStatus(err error, status int) bool {
	var statusErr responseStatusError
	return errors.As(err, &statusErr) && statusErr.statusCode == status
}
