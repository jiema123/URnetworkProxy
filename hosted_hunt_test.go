package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func buildHostedHuntTestMux(s *Server) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/login", s.handleLoginPost)
	mux.HandleFunc("/api/hosted/status", s.authWrap(s.handleHostedStatus))
	mux.HandleFunc("/api/hosted/locations", s.authWrap(s.handleHostedLocations))
	mux.HandleFunc("/api/hosted/providers", s.authWrap(s.handleHostedProviders))
	mux.HandleFunc("/api/hosted/create", s.authWrap(s.handleHostedCreate))
	mux.HandleFunc("/api/hosted/remove", s.authWrap(s.handleHostedRemove))
	mux.HandleFunc("/api/hosted/test", s.authWrap(s.handleHostedTest))
	mux.HandleFunc("/api/hosted/reputation", s.authWrap(s.handleHostedReputation))
	mux.HandleFunc("/api/hosted/keep", s.authWrap(s.handleHostedKeep))
	mux.HandleFunc("/sub/hosted/", s.handleHostedSub)
	mux.HandleFunc("/sub/", s.handleSub)
	mux.HandleFunc("/api/hosted/clash.yaml", s.authWrap(s.handleHostedClash))
	mux.HandleFunc("/api/hosted/shadowrocket", s.authWrap(s.handleHostedShadowrocket))
	mux.HandleFunc("/api/hosted/qr", s.authWrap(s.handleHostedQR))
	mux.HandleFunc("/api/hosted/push-shadowrocket", s.authWrap(s.handleHostedPushShadowrocket))
	mux.HandleFunc("/api/hosted/push-clash", s.authWrap(s.handleHostedPushClash))
	mux.HandleFunc("/api/hosted/push-flclash", s.authWrap(s.handleHostedPushFlClash))
	mux.HandleFunc("/api/hosted/hunt", s.authWrap(s.handleHostedHunt))
	mux.HandleFunc("/api/hosted/hunt/start", s.authWrap(s.handleHostedHuntStart))
	mux.HandleFunc("/api/hosted/hunt/stop", s.authWrap(s.handleHostedHuntStop))
	mux.HandleFunc("/", s.authWrap(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(page))
	}))
	return mux
}

type mockHostedEnv struct {
	mu              sync.Mutex
	providersQueue  []string
	excludeHistory  [][]string
	remoteByToken   map[string][]hostedRemoteProxy
	removedClients  []string
	createdClients  []string
	clientSeq       int
	clientToProv    map[string]string
	checkCountByCli map[string]int
	provBehavior    map[string]func(clientID string, checkSeq int) (ip, cc string, httpsCode int, dlBytes int)
	apiSrv          *httptest.Server
	exitSrv         *httptest.Server
}

func newMockHostedEnv(t *testing.T, s *Server) *mockHostedEnv {
	t.Helper()
	m := &mockHostedEnv{
		remoteByToken:   map[string][]hostedRemoteProxy{},
		clientToProv:    map[string]string{},
		checkCountByCli: map[string]int{},
		provBehavior:    map[string]func(string, int) (string, string, int, int){},
	}

	m.exitSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cli := r.Header.Get("X-Mock-Client")
		m.mu.Lock()
		provID := m.clientToProv[cli]
		fn := m.provBehavior[provID]
		seq := m.checkCountByCli[cli]
		if r.URL.Path == "/my-ip-info" {
			seq++
			m.checkCountByCli[cli] = seq
		}
		m.mu.Unlock()

		ip, cc, code, dlBytes := "198.51.100.1", "US", 200, 1024
		if fn != nil {
			ip, cc, code, dlBytes = fn(cli, seq)
		}

		switch r.URL.Path {
		case "/my-ip-info":
			if ip == "ERR" {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"info":{"ip":%q,"location":{"city":"Los Angeles","country":{"code":%q,"name":"United States"}},"asn":{"number":7922,"organization":"Comcast Cable"}}}`, ip, cc)
		case "/page":
			w.WriteHeader(code)
			_, _ = w.Write([]byte("ok"))
		case "/download":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("a"), dlBytes))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))

	m.apiSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/network/provider-locations":
			_, _ = w.Write([]byte(`{"locations":[{"location_id":"loc-us","location_type":"country","name":"United States","country":"United States","country_code":"US","provider_count":42}]}`))
		case "/network/find-providers2":
			var req struct {
				Exclude []string `json:"exclude_client_ids"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			m.mu.Lock()
			exCopy := append([]string(nil), req.Exclude...)
			m.excludeHistory = append(m.excludeHistory, exCopy)
			exSet := map[string]bool{}
			for _, id := range req.Exclude {
				exSet[id] = true
			}
			var chosen string
			for _, pid := range m.providersQueue {
				if !exSet[pid] {
					chosen = pid
					break
				}
			}
			m.mu.Unlock()
			if chosen == "" {
				_, _ = w.Write([]byte(`{"providers":[]}`))
				return
			}
			_, _ = fmt.Fprintf(w, `{"providers":[{"client_id":%q,"tier":1,"location":{"country":"United States","country_code":"US","city":"Los Angeles"}}]}`, chosen)
		case "/network/proxies":
			m.mu.Lock()
			list := append([]hostedRemoteProxy(nil), m.remoteByToken[tok]...)
			m.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"clients": list})
		case "/network/auth-client":
			var req struct {
				ProxyConfig struct {
					Init struct {
						Loc struct {
							Connect struct {
								ClientID string `json:"client_id"`
							} `json:"connect_location_id"`
						} `json:"location"`
					} `json:"initial_device_state"`
				} `json:"proxy_config"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			provID := req.ProxyConfig.Init.Loc.Connect.ClientID
			m.mu.Lock()
			m.clientSeq++
			cliID := fmt.Sprintf("cli-%d", m.clientSeq)
			pxID := fmt.Sprintf("px-%d", m.clientSeq)
			httpsURL := fmt.Sprintf("https://%s:secret@127.0.0.1:8443", cliID)
			var rp hostedRemoteProxy
			rp.ClientID = cliID
			rp.ProxyClient.ProxyID = pxID
			rp.ProxyClient.HTTPSURL = httpsURL
			m.remoteByToken[tok] = append(m.remoteByToken[tok], rp)
			m.clientToProv[cliID] = provID
			m.createdClients = append(m.createdClients, cliID)
			m.mu.Unlock()
			_, _ = fmt.Fprintf(w, `{"client_id":%q,"proxy_config_result":{"proxy_id":%q,"https_proxy_url":%q}}`, cliID, pxID, httpsURL)
		case "/network/remove-client":
			var req struct {
				ClientID string `json:"client_id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			m.mu.Lock()
			m.removedClients = append(m.removedClients, req.ClientID)
			cur := m.remoteByToken[tok]
			next := make([]hostedRemoteProxy, 0, len(cur))
			for _, item := range cur {
				if item.ClientID != req.ClientID {
					next = append(next, item)
				}
			}
			m.remoteByToken[tok] = next
			m.mu.Unlock()
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))

	t.Setenv("URNET_API_URL", m.apiSrv.URL)
	s.hostedMyIPInfoURL = m.exitSrv.URL + "/my-ip-info"
	s.hostedHTTPSCheckURL = m.exitSrv.URL + "/page"
	s.hostedDownloadURL = m.exitSrv.URL + "/download"
	s.hostedCheckPause = -1
	s.hostedDelayedMinAge = 35 * time.Millisecond
	s.hostedRateLimitWindow = 150 * time.Millisecond
	s.hostedTestHTTPClientFn = func(proxyURL *url.URL) *http.Client {
		clientName := ""
		if proxyURL != nil && proxyURL.User != nil {
			clientName = proxyURL.User.Username()
		}
		base := http.DefaultTransport
		return &http.Client{
			Timeout: 5 * time.Second,
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				cloned := req.Clone(req.Context())
				cloned.Header.Set("X-Mock-Client", clientName)
				return base.RoundTrip(cloned)
			}),
		}
	}

	t.Cleanup(func() {
		s.stopHostedHunt()
		m.apiSrv.Close()
		m.exitSrv.Close()
	})
	return m
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func waitHuntStatus(t *testing.T, s *Server, wantStatus string, timeout time.Duration) hostedHuntSnapshot {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		snap := s.hostedHuntSnapshot()
		if snap.Status == wantStatus {
			return snap
		}
		time.Sleep(15 * time.Millisecond)
	}
	snap := s.hostedHuntSnapshot()
	t.Fatalf("timed out waiting for hunt status %q; got status=%q phase=%q err=%q msg=%q rejections=%+v", wantStatus, snap.Status, snap.Phase, snap.LastError, snap.Message, snap.Rejections)
	return snap
}

func TestHostedHuntAutoRejectAndExclude(t *testing.T) {
	_, s := setupTestEnv(t)
	jwt := makeTestJWT("net-1", "Net1", "u1", "", 20*24*time.Hour)
	if _, err := s.addOrUpdateAccount("token", jwt, "", "", "Main", 1, true, false, true); err != nil {
		t.Fatal(err)
	}
	mock := newMockHostedEnv(t, s)
	mock.providersQueue = []string{"prov-bad-cc", "prov-bad-dl", "prov-slow-lat", "prov-good"}
	mock.provBehavior["prov-bad-cc"] = func(string, int) (string, string, int, int) {
		return "203.0.113.10", "CA", 200, 1024
	}
	mock.provBehavior["prov-bad-dl"] = func(string, int) (string, string, int, int) {
		return "203.0.113.11", "US", 200, 128 // < minDownloadBytes 512
	}
	mock.provBehavior["prov-slow-lat"] = func(string, int) (string, string, int, int) {
		time.Sleep(220 * time.Millisecond)
		return "203.0.113.13", "US", 200, 1024
	}
	mock.provBehavior["prov-good"] = func(string, int) (string, string, int, int) {
		return "203.0.113.12", "US", 200, 1024
	}

	_, code, err := s.startHostedHunt(hostedHuntStartReq{
		Country:          "US",
		MaxLatencyMs:     250,
		MinDownloadBytes: 512,
		MaxCandidates:    10,
	})
	if err != nil || code != 200 {
		t.Fatalf("startHostedHunt failed: code=%d err=%v", code, err)
	}

	snap := waitHuntStatus(t, s, huntStatusAwaitingReview, 10*time.Second)
	if snap.TriedCount != 4 || snap.RejectedCount != 3 {
		t.Fatalf("expected tried=4 rejected=3, got %+v", snap)
	}
	if snap.Candidate == nil || snap.Candidate.ProviderID != "prov-good" || snap.Candidate.IP != "203.0.113.12" || snap.Candidate.Kept {
		t.Fatalf("unexpected awaiting_review candidate: %+v", snap.Candidate)
	}

	mock.mu.Lock()
	removed := append([]string(nil), mock.removedClients...)
	exHist := append([][]string(nil), mock.excludeHistory...)
	remoteLeft := len(mock.remoteByToken[jwt])
	mock.mu.Unlock()

	if len(removed) != 3 || removed[0] != "cli-1" || removed[1] != "cli-2" || removed[2] != "cli-3" {
		t.Fatalf("expected auto remove-client for cli-1, cli-2, cli-3, got %v", removed)
	}
	if remoteLeft != 1 {
		t.Fatalf("expected only cli-4 remaining remotely, got %d", remoteLeft)
	}
	if len(exHist) < 4 {
		t.Fatalf("expected >=4 find-providers2 calls, got %d", len(exHist))
	}
	lastEx := strings.Join(exHist[len(exHist)-1], ",")
	if !strings.Contains(lastEx, "prov-bad-cc") || !strings.Contains(lastEx, "prov-bad-dl") || !strings.Contains(lastEx, "prov-slow-lat") {
		t.Fatalf("expected exclude_client_ids to accumulate rejected providers, got %v", exHist[len(exHist)-1])
	}
}

func TestHostedHuntRateLimitWaitAndMultiAccountIdleProtection(t *testing.T) {
	// Part 1: Single-account 5/min local rate limit triggers rate_limited_wait without holding locks, then succeeds.
	t.Run("rate_limit_wait", func(t *testing.T) {
		_, s := setupTestEnv(t)
		jwt := makeTestJWT("net-rl", "RLNet", "u1", "", 20*24*time.Hour)
		sum, err := s.addOrUpdateAccount("token", jwt, "", "", "RLAcct", 1, true, false, true)
		if err != nil {
			t.Fatal(err)
		}
		mock := newMockHostedEnv(t, s)
		s.hostedRateLimitWindow = 300 * time.Millisecond
		mock.providersQueue = []string{"prov-after-rl"}
		mock.provBehavior["prov-after-rl"] = func(string, int) (string, string, int, int) {
			return "198.51.100.77", "US", 200, 1024
		}

		now := time.Now().UTC()
		if err := updateConf(func(c *savedConf) error {
			setHostedAccountState(c, sum.ID, hostedAccountState{
				CreateTimes: []time.Time{now, now, now, now, now},
			})
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		_, code, err := s.startHostedHunt(hostedHuntStartReq{Country: "US", MinDownloadBytes: 512})
		if err != nil || code != 200 {
			t.Fatalf("start failed: %d %v", code, err)
		}

		sawWait := false
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			snap := s.hostedHuntSnapshot()
			if snap.Status == huntStatusRunning && snap.Phase == huntPhaseRateLimitedWait {
				sawWait = true
				if snap.WaitUntil == nil {
					t.Fatalf("expected waitUntil during rate_limited_wait")
				}
				// Verify hostedStatus (uses hostedMu/confMu) does not deadlock during wait.
				if _, stErr := s.hostedStatus(); stErr != nil {
					t.Fatalf("hostedStatus blocked or failed during rate_limited_wait: %v", stErr)
				}
				break
			}
			if snap.Status == huntStatusAwaitingReview {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !sawWait {
			t.Fatalf("expected to observe rate_limited_wait phase")
		}
		snap := waitHuntStatus(t, s, huntStatusAwaitingReview, 10*time.Second)
		if snap.Candidate == nil || snap.Candidate.IP != "198.51.100.77" {
			t.Fatalf("unexpected candidate after rate limit wait: %+v", snap.Candidate)
		}
	})

	// Part 2: Multi-account skips active account with existing proxy, disabled account, and rate-limited account;
	// hunts on idle account without switching global SOCKS5 active account; allows keep on that account.
	t.Run("multi_account_idle_and_keep", func(t *testing.T) {
		_, s := setupTestEnv(t)
		jwtActive := makeTestJWT("net-act", "ActiveNet", "u1", "", 20*24*time.Hour)
		jwtDisabled := makeTestJWT("net-dis", "DisNet", "u2", "", 20*24*time.Hour)
		jwtRL := makeTestJWT("net-rl2", "RL2Net", "u3", "", 20*24*time.Hour)
		jwtIdle := makeTestJWT("net-idle", "IdleNet", "u4", "", 20*24*time.Hour)

		aAct, err := s.addOrUpdateAccount("token", jwtActive, "", "", "ActiveAcct", 1, true, false, true)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.addOrUpdateAccount("token", jwtDisabled, "", "", "DisabledAcct", 1, false, false, false); err != nil {
			t.Fatal(err)
		}
		aRL, err := s.addOrUpdateAccount("token", jwtRL, "", "", "RateLimitedAcct", 2, true, false, false)
		if err != nil {
			t.Fatal(err)
		}
		aIdle, err := s.addOrUpdateAccount("token", jwtIdle, "", "", "IdleAcct", 3, true, false, false)
		if err != nil {
			t.Fatal(err)
		}

		mock := newMockHostedEnv(t, s)
		s.hostedRateLimitWindow = 5 * time.Second
		var existingRemote hostedRemoteProxy
		existingRemote.ClientID = "existing-protected-99"
		existingRemote.ProxyClient.ProxyID = "px-existing"
		existingRemote.ProxyClient.HTTPSURL = "https://keep:me@127.0.0.1:8443"
		mock.remoteByToken[jwtActive] = []hostedRemoteProxy{existingRemote}
		mock.providersQueue = []string{"prov-idle-win"}
		mock.provBehavior["prov-idle-win"] = func(string, int) (string, string, int, int) {
			return "198.51.100.88", "US", 200, 1024
		}

		now := time.Now().UTC()
		if err := updateConf(func(c *savedConf) error {
			setHostedAccountState(c, aRL.ID, hostedAccountState{
				CreateTimes: []time.Time{now, now, now, now, now},
			})
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		_, code, err := s.startHostedHunt(hostedHuntStartReq{
			Country:          "US",
			MultiAccount:     true,
			MinDownloadBytes: 512,
		})
		if err != nil || code != 200 {
			t.Fatalf("multi-account start failed: %d %v", code, err)
		}

		snap := waitHuntStatus(t, s, huntStatusAwaitingReview, 10*time.Second)
		if snap.Candidate == nil || snap.Candidate.AccountID != aIdle.ID || snap.Candidate.AccountAlias != "IdleAcct" {
			t.Fatalf("expected candidate on IdleAcct (%s), got %+v", aIdle.ID, snap.Candidate)
		}
		if cur := s.currentActiveAccountID(); cur != aAct.ID {
			t.Fatalf("global SOCKS5 active account MUST NOT change during multi-account hunt: want %s got %s", aAct.ID, cur)
		}

		mock.mu.Lock()
		remList := append([]string(nil), mock.removedClients...)
		activeRem := len(mock.remoteByToken[jwtActive])
		disabledRem := len(mock.remoteByToken[jwtDisabled])
		mock.mu.Unlock()

		for _, id := range remList {
			if id == "existing-protected-99" {
				t.Fatalf("existing remote proxy on active account must NEVER be deleted")
			}
		}
		if activeRem != 1 || disabledRem != 0 {
			t.Fatalf("unexpected remote proxy counts active=%d disabled=%d", activeRem, disabledRem)
		}

		// Record manual Ping0/Scamalytics and keep for IdleAcct without switching global active account.
		p0, sh, sc := 5, 2, 0
		if err := s.recordHostedReputationForAccount(aIdle.ID, &p0, &sh, &sc, "residential", true, false, false, false, false, false); err != nil {
			t.Fatalf("recordHostedReputationForAccount failed: %v", err)
		}
		keptID, keepCode, keepErr := s.keepHostedProxyForAccount(aIdle.ID)
		if keepErr != nil || keepCode != 200 || keptID != aIdle.ID {
			t.Fatalf("keepHostedProxyForAccount failed: id=%s code=%d err=%v", keptID, keepCode, keepErr)
		}
		s.syncHuntAfterProxyChange(keptID, true, false)
		snap2 := s.hostedHuntSnapshot()
		if snap2.Candidate == nil || !snap2.Candidate.Kept {
			t.Fatalf("expected candidate.Kept == true after keep, got %+v", snap2.Candidate)
		}
	})

	// Part 3: Single-account mode with existing remote proxy fails safely without deleting it.
	t.Run("single_account_existing_proxy_protected", func(t *testing.T) {
		_, s := setupTestEnv(t)
		jwt := makeTestJWT("net-prot", "ProtNet", "u1", "", 20*24*time.Hour)
		if _, err := s.addOrUpdateAccount("token", jwt, "", "", "ProtAcct", 1, true, false, true); err != nil {
			t.Fatal(err)
		}
		mock := newMockHostedEnv(t, s)
		var existing hostedRemoteProxy
		existing.ClientID = "protected-remote-1"
		existing.ProxyClient.ProxyID = "px-prot"
		existing.ProxyClient.HTTPSURL = "https://u:p@127.0.0.1:8443"
		mock.remoteByToken[jwt] = []hostedRemoteProxy{existing}

		_, code, err := s.startHostedHunt(hostedHuntStartReq{Country: "US", MultiAccount: false})
		if err != nil || code != 200 {
			t.Fatalf("start failed: %d %v", code, err)
		}
		snap := waitHuntStatus(t, s, huntStatusFailed, 3*time.Second)
		if !strings.Contains(snap.LastError, "保护现有线路") {
			t.Fatalf("expected protection error, got %q", snap.LastError)
		}
		mock.mu.Lock()
		remCount := len(mock.removedClients)
		left := len(mock.remoteByToken[jwt])
		mock.mu.Unlock()
		if remCount != 0 || left != 1 {
			t.Fatalf("existing proxy must not be removed: remCount=%d left=%d", remCount, left)
		}
	})
}

func TestHostedHuntDelayedFailureAndNoAutoKeep(t *testing.T) {
	_, s := setupTestEnv(t)
	jwt := makeTestJWT("net-del", "DelNet", "u1", "", 20*24*time.Hour)
	if _, err := s.addOrUpdateAccount("token", jwt, "", "", "Main", 1, true, false, true); err != nil {
		t.Fatal(err)
	}
	mock := newMockHostedEnv(t, s)
	mock.providersQueue = []string{"prov-delayed-drift", "prov-stable"}
	mock.provBehavior["prov-delayed-drift"] = func(_ string, checkSeq int) (string, string, int, int) {
		if checkSeq <= 3 {
			return "203.0.113.50", "US", 200, 1024
		}
		// IP changes on delayed re-test!
		return "203.0.113.99", "US", 200, 1024
	}
	mock.provBehavior["prov-stable"] = func(string, int) (string, string, int, int) {
		return "203.0.113.60", "US", 200, 1024
	}

	_, code, err := s.startHostedHunt(hostedHuntStartReq{Country: "US", MinDownloadBytes: 512})
	if err != nil || code != 200 {
		t.Fatalf("start failed: %d %v", code, err)
	}

	snap := waitHuntStatus(t, s, huntStatusAwaitingReview, 10*time.Second)
	if snap.TriedCount != 2 || snap.RejectedCount != 1 {
		t.Fatalf("expected tried=2 rejected=1, got %+v", snap)
	}
	if len(snap.Rejections) != 1 || snap.Rejections[0].Phase != "delayed" {
		t.Fatalf("expected delayed phase rejection, got %+v", snap.Rejections)
	}
	if snap.Candidate == nil || snap.Candidate.IP != "203.0.113.60" || snap.Candidate.PassedChecks != 6 {
		t.Fatalf("unexpected stable candidate: %+v", snap.Candidate)
	}
	// Must NEVER auto-keep!
	if snap.Candidate.Kept {
		t.Fatalf("Auto Hunt must NEVER auto-keep candidate before manual Ping0/Scamalytics review")
	}
	if st := getHostedAccountState(loadConf(), snap.Candidate.AccountID); st.Proxy.Kept {
		t.Fatalf("persisted proxy must not be marked Kept automatically")
	}
	// Verify keep is blocked until reputation is entered.
	if _, keepCode, keepErr := s.keepHostedProxyForAccount(snap.Candidate.AccountID); keepErr == nil || keepCode != 409 {
		t.Fatalf("expected keep without manual scores to fail 409, got code=%d err=%v", keepCode, keepErr)
	}
}

func TestHostedHuntStopCleansIncompleteProxy(t *testing.T) {
	_, s := setupTestEnv(t)
	jwt := makeTestJWT("net-stop", "StopNet", "u1", "", 20*24*time.Hour)
	sum, err := s.addOrUpdateAccount("token", jwt, "", "", "Main", 1, true, false, true)
	if err != nil {
		t.Fatal(err)
	}
	mock := newMockHostedEnv(t, s)
	s.hostedDelayedMinAge = 10 * time.Second // Hold in waiting_delayed so we can stop deterministically
	mock.providersQueue = []string{"prov-hold"}
	mock.provBehavior["prov-hold"] = func(string, int) (string, string, int, int) {
		return "203.0.113.70", "US", 200, 1024
	}

	_, code, err := s.startHostedHunt(hostedHuntStartReq{Country: "US", MinDownloadBytes: 512})
	if err != nil || code != 200 {
		t.Fatalf("start failed: %d %v", code, err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		snap := s.hostedHuntSnapshot()
		if snap.Status == huntStatusRunning && snap.Phase == huntPhaseWaitingDelayed {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if snap := s.hostedHuntSnapshot(); snap.Phase != huntPhaseWaitingDelayed {
		t.Fatalf("expected waiting_delayed before stop, got status=%s phase=%s", snap.Status, snap.Phase)
	}

	stopped := s.stopHostedHunt()
	if stopped.Status != huntStatusStopped {
		t.Fatalf("expected stopped status, got %s (err=%s)", stopped.Status, stopped.LastError)
	}
	mock.mu.Lock()
	removed := append([]string(nil), mock.removedClients...)
	remLeft := len(mock.remoteByToken[jwt])
	mock.mu.Unlock()

	if len(removed) != 1 || removed[0] != "cli-1" || remLeft != 0 {
		t.Fatalf("expected stop to remove incomplete cli-1 remotely, removed=%v left=%d", removed, remLeft)
	}
	if st := getHostedAccountState(loadConf(), sum.ID); st.Proxy.ClientID != "" {
		t.Fatalf("expected local proxy state cleared after stop, got %+v", st.Proxy)
	}
}

func TestHostedHuntAPIRoutesAndWebUI(t *testing.T) {
	_, s := setupTestEnv(t)
	if err := setPassword("panel-pass-hunt"); err != nil {
		t.Fatal(err)
	}
	jwt := makeTestJWT("net-api", "APINet", "u1", "", 20*24*time.Hour)
	a1, err := s.addOrUpdateAccount("token", jwt, "", "", "APIUser", 1, true, false, true)
	if err != nil {
		t.Fatal(err)
	}
	mock := newMockHostedEnv(t, s)
	s.hostedDelayedMinAge = 5 * time.Second
	mock.providersQueue = []string{"prov-api"}
	mock.provBehavior["prov-api"] = func(string, int) (string, string, int, int) {
		return "203.0.113.80", "US", 200, 1024
	}

	srv := httptest.NewServer(buildHostedHuntTestMux(s))
	defer srv.Close()

	// 1. Unauthenticated access must fail with 401.
	unauth, err := http.Get(srv.URL + "/api/hosted/hunt")
	if err != nil {
		t.Fatal(err)
	}
	unauth.Body.Close()
	if unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated /api/hosted/hunt, got %d", unauth.StatusCode)
	}

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	loginResp, err := client.Post(srv.URL+"/api/login", "application/json", bytes.NewBufferString(`{"password":"panel-pass-hunt"}`))
	if err != nil {
		t.Fatal(err)
	}
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: %d", loginResp.StatusCode)
	}

	// 2. HTML/JS contract check.
	htmlResp, err := client.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	htmlBytes, _ := io.ReadAll(htmlResp.Body)
	htmlResp.Body.Close()
	html := string(htmlBytes)
	for _, needle := range []string{
		`id="view-hosted"`, `id="hunt-country"`, `id="hunt-max-cand"`, `id="hunt-max-lat"`,
		`id="hunt-multi"`, `id="hunt-start"`, `id="hunt-stop"`, `id="hunt-review-box"`,
		`id="hunt-rejections"`, `id="hosted-cand-acct"`, `id="hosted-cand-error"`,
		`/api/hosted/hunt`, `/api/hosted/hunt/start`, `/api/hosted/hunt/stop`,
	} {
		if !strings.Contains(html, needle) {
			t.Fatalf("console HTML missing %q", needle)
		}
	}

	// 3. Invalid country -> 400.
	badResp, err := client.Post(srv.URL+"/api/hosted/hunt/start", "application/json", bytes.NewBufferString(`{"country":"USA"}`))
	if err != nil {
		t.Fatal(err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid country, got %d", badResp.StatusCode)
	}

	// 4. Start hunt -> 200; duplicate start while running -> 409.
	startResp, err := client.Post(srv.URL+"/api/hosted/hunt/start", "application/json", bytes.NewBufferString(`{"country":"US","minDownloadBytes":512,"maxCandidates":5}`))
	if err != nil {
		t.Fatal(err)
	}
	startResp.Body.Close()
	if startResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on start, got %d", startResp.StatusCode)
	}

	dupResp, err := client.Post(srv.URL+"/api/hosted/hunt/start", "application/json", bytes.NewBufferString(`{"country":"US"}`))
	if err != nil {
		t.Fatal(err)
	}
	dupResp.Body.Close()
	if dupResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate start while running, got %d", dupResp.StatusCode)
	}

	// Wait until waiting_delayed so candidate proxy exists, then check GET /api/hosted/hunt sanitization.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if s.hostedHuntSnapshot().Phase == huntPhaseWaitingDelayed {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	getResp, err := client.Get(srv.URL + "/api/hosted/hunt")
	if err != nil {
		t.Fatal(err)
	}
	rawGet, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/hosted/hunt failed: %d", getResp.StatusCode)
	}
	bodyStr := string(rawGet)
	if strings.Contains(bodyStr, jwt) || strings.Contains(bodyStr, "httpsProxyUrl") || strings.Contains(bodyStr, "secret@") {
		t.Fatalf("GET /api/hosted/hunt leaked sensitive credentials: %s", bodyStr)
	}

	// 5. Stop via HTTP API cleans up temporary proxy.
	stopResp, err := client.Post(srv.URL+"/api/hosted/hunt/stop", "application/json", bytes.NewBufferString(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	stopBytes, _ := io.ReadAll(stopResp.Body)
	stopResp.Body.Close()
	if stopResp.StatusCode != http.StatusOK || !strings.Contains(string(stopBytes), `"stopped"`) {
		t.Fatalf("unexpected stop response %d: %s", stopResp.StatusCode, string(stopBytes))
	}

	// 6. Test awaiting_review preserved across stop + keep via HTTP API with accountId.
	s.hostedDelayedMinAge = 30 * time.Millisecond
	startResp2, err := client.Post(srv.URL+"/api/hosted/hunt/start", "application/json", bytes.NewBufferString(`{"country":"US","minDownloadBytes":512,"maxCandidates":5}`))
	if err != nil {
		t.Fatal(err)
	}
	startResp2.Body.Close()
	snap := waitHuntStatus(t, s, huntStatusAwaitingReview, 10*time.Second)

	// Calling stop in awaiting_review must preserve the candidate!
	stopResp2, err := client.Post(srv.URL+"/api/hosted/hunt/stop", "application/json", bytes.NewBufferString(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	stopResp2.Body.Close()
	if cur := s.hostedHuntSnapshot(); cur.Status != huntStatusAwaitingReview || cur.Candidate == nil {
		t.Fatalf("stop after awaiting_review must preserve candidate, got %+v", cur)
	}

	// Reputation + keep with explicit accountId succeeds via HTTP API.
	repPayload := fmt.Sprintf(`{"accountId":%q,"ping0":3,"shared":1,"scamalytics":0,"flags":"residential","residential":true}`, a1.ID)
	repResp, err := client.Post(srv.URL+"/api/hosted/reputation", "application/json", bytes.NewBufferString(repPayload))
	if err != nil {
		t.Fatal(err)
	}
	repResp.Body.Close()
	if repResp.StatusCode != http.StatusOK {
		t.Fatalf("reputation POST failed: %d", repResp.StatusCode)
	}

	keepPayload := fmt.Sprintf(`{"accountId":%q}`, snap.Candidate.AccountID)
	keepResp, err := client.Post(srv.URL+"/api/hosted/keep", "application/json", bytes.NewBufferString(keepPayload))
	if err != nil {
		t.Fatal(err)
	}
	keepResp.Body.Close()
	if keepResp.StatusCode != http.StatusOK {
		t.Fatalf("keep POST failed: %d", keepResp.StatusCode)
	}
	if got := s.hostedHuntSnapshot(); got.Status == huntStatusAwaitingReview || got.Candidate == nil || !got.Candidate.Kept {
		t.Fatalf("kept Hunt candidate must leave awaiting_review and remain marked kept, got %+v", got)
	}
}

func TestHostedReputationDefaultFlagsAndForceKeep(t *testing.T) {
	_, s := setupTestEnv(t)
	if err := setPassword("panel-pass-force-keep"); err != nil {
		t.Fatal(err)
	}
	jwt := makeTestJWT("net-fk", "FKNet", "u1", "", 20*24*time.Hour)
	acct, err := s.addOrUpdateAccount("token", jwt, "", "", "FKUser", 1, true, false, true)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	makeChecks := func(ip, cc string) []hostedCheck {
		out := make([]hostedCheck, 6)
		for i := range out {
			out[i] = hostedCheck{
				At:            now.Add(time.Duration(i) * time.Second),
				IP:            ip,
				CountryCode:   cc,
				HTTPSStatus:   200,
				DownloadBytes: 1024,
			}
		}
		return out
	}

	// 1. recordHostedReputationForAccount auto-fills ScamFlags from checkboxes when flags is empty.
	if err := updateConf(func(c *savedConf) error {
		setHostedAccountState(c, acct.ID, hostedAccountState{
			Proxy: hostedProxyState{
				Owned:            true,
				ClientID:         "cli-fk-1",
				ProxyID:          "px-fk-1",
				ProviderID:       "prov-fk-1",
				Country:          "GB",
				HTTPSURL:         "https://user1:pass1@203.0.113.20:8443",
				MinDownloadBytes: 512,
				Checks:           makeChecks("198.51.100.20", "GB"),
			},
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if err := s.recordHostedReputationForAccount(acct.ID, nil, nil, nil, "  ", true, false, false, false, false, false); err != nil {
		t.Fatalf("recordHostedReputationForAccount failed: %v", err)
	}
	if got := getHostedAccountState(loadConf(), acct.ID).Proxy.ScamFlags; got != "residential" {
		t.Fatalf("expected auto-populated ScamFlags=%q, got %q", "residential", got)
	}

	// Verify keepHostedProxyForAccount also auto-populates ScamFlags if config had empty ScamFlags with ScamResidential=true.
	p0, sh, sc := 4, 1, 2
	if err := updateConf(func(c *savedConf) error {
		st := getHostedAccountState(*c, acct.ID)
		st.Proxy.Ping0Score = &p0
		st.Proxy.Ping0Shared = &sh
		st.Proxy.ScamScore = &sc
		st.Proxy.ScamFlags = ""
		st.Proxy.ScamResidential = true
		setHostedAccountState(c, acct.ID, st)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, code, kErr := s.keepHostedProxyForAccount(acct.ID); kErr != nil || code != 200 {
		t.Fatalf("expected keepHostedProxyForAccount to pass when ScamResidential=true auto-fills ScamFlags, got code=%d err=%v", code, kErr)
	}
	if got := getHostedAccountState(loadConf(), acct.ID).Proxy.ScamFlags; got != "residential" {
		t.Fatalf("expected persisted ScamFlags=%q after keep, got %q", "residential", got)
	}

	// Reset Kept and clear scores to test HTTP /api/hosted/keep with force=false vs force=true.
	if err := updateConf(func(c *savedConf) error {
		st := getHostedAccountState(*c, acct.ID)
		st.Proxy.Kept = false
		st.Proxy.Ping0Score = nil
		st.Proxy.Ping0Shared = nil
		st.Proxy.ScamScore = nil
		st.Proxy.ScamFlags = ""
		st.Proxy.ScamResidential = true
		setHostedAccountState(c, acct.ID, st)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(buildHostedHuntTestMux(s))
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	loginResp, err := client.Post(srv.URL+"/api/login", "application/json", bytes.NewBufferString(`{"password":"panel-pass-force-keep"}`))
	if err != nil {
		t.Fatal(err)
	}
	loginResp.Body.Close()

	// 2. force=false without scores -> 409.
	respFalse, err := client.Post(srv.URL+"/api/hosted/keep", "application/json", bytes.NewBufferString(fmt.Sprintf(`{"accountId":%q,"force":false}`, acct.ID)))
	if err != nil {
		t.Fatal(err)
	}
	respFalse.Body.Close()
	if respFalse.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 for force=false without scores, got %d", respFalse.StatusCode)
	}

	// Before keep, export/QR/push endpoints must reject with 409.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/hosted/qr?accountId=" + url.QueryEscape(acct.ID)},
		{http.MethodPost, "/api/hosted/push-shadowrocket?accountId=" + url.QueryEscape(acct.ID)},
		{http.MethodPost, "/api/hosted/push-clash?accountId=" + url.QueryEscape(acct.ID)},
		{http.MethodPost, "/api/hosted/push-flclash?accountId=" + url.QueryEscape(acct.ID)},
		{http.MethodGet, "/sub/hosted/" + subToken() + ".yaml?accountId=" + url.QueryEscape(acct.ID)},
	} {
		var resp *http.Response
		var rErr error
		if tc.method == http.MethodPost {
			resp, rErr = client.Post(srv.URL+tc.path, "application/json", bytes.NewBufferString("{}"))
		} else {
			resp, rErr = client.Get(srv.URL + tc.path)
		}
		if rErr != nil {
			t.Fatal(rErr)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusConflict {
			t.Fatalf("expected 409 before keep for %s %s, got %d", tc.method, tc.path, resp.StatusCode)
		}
	}

	// 3. force=true with 6 passing checks -> 200, Kept=true, and exports succeed.
	respTrue, err := client.Post(srv.URL+"/api/hosted/keep", "application/json", bytes.NewBufferString(fmt.Sprintf(`{"accountId":%q,"force":true}`, acct.ID)))
	if err != nil {
		t.Fatal(err)
	}
	respTrue.Body.Close()
	if respTrue.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for force=true with 6 passing checks, got %d", respTrue.StatusCode)
	}
	keptState := getHostedAccountState(loadConf(), acct.ID)
	if !keptState.Proxy.Kept {
		t.Fatalf("expected Kept=true after force=true keep")
	}

	wantName, wantSRURI, wantDeepLink, err := hostedShadowrocketURIs(keptState.Proxy)
	if err != nil {
		t.Fatalf("hostedShadowrocketURIs failed: %v", err)
	}

	srResp, err := client.Get(srv.URL + "/api/hosted/shadowrocket?accountId=" + url.QueryEscape(acct.ID))
	if err != nil {
		t.Fatal(err)
	}
	srRaw, _ := io.ReadAll(srResp.Body)
	srResp.Body.Close()
	if srResp.StatusCode != http.StatusOK || !strings.Contains(string(srRaw), "https://user1:pass1@203.0.113.20:8443") {
		t.Fatalf("expected shadowrocket export 200 with URL, got %d %s", srResp.StatusCode, string(srRaw))
	}
	var srPayload map[string]string
	if err := json.Unmarshal(srRaw, &srPayload); err != nil {
		t.Fatalf("invalid shadowrocket json: %v", err)
	}
	if srPayload["uri"] != wantSRURI || srPayload["deepLink"] != wantDeepLink || srPayload["name"] != wantName || srPayload["manual"] == "" {
		t.Fatalf("unexpected shadowrocket payload: %+v", srPayload)
	}

	// QR endpoint returns 560px PNG in memory without touching qrCache.
	_ = os.Remove(qrCache)
	qrResp, err := client.Get(srv.URL + "/api/hosted/qr?accountId=" + url.QueryEscape(acct.ID))
	if err != nil {
		t.Fatal(err)
	}
	qrBytes, _ := io.ReadAll(qrResp.Body)
	qrResp.Body.Close()
	if qrResp.StatusCode != http.StatusOK || qrResp.Header.Get("Content-Type") != "image/png" || qrResp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected qr response: status=%d ct=%q cc=%q", qrResp.StatusCode, qrResp.Header.Get("Content-Type"), qrResp.Header.Get("Cache-Control"))
	}
	if len(qrBytes) < 8 || string(qrBytes[:8]) != "\x89PNG\r\n\x1a\n" {
		t.Fatalf("expected valid PNG header from /api/hosted/qr")
	}
	if _, statErr := os.Stat(qrCache); !os.IsNotExist(statErr) {
		t.Fatalf("expected /api/hosted/qr not to touch qrCache %s", qrCache)
	}

	// Push Shadowrocket: 501 when unsupported, 200 + openURLFn when supported.
	origOpen := openURLFn
	origSupport := supportsAppImportFn
	t.Cleanup(func() {
		openURLFn = origOpen
		supportsAppImportFn = origSupport
	})

	supportsAppImportFn = func() bool { return false }
	pushSR501, err := client.Post(srv.URL+"/api/hosted/push-shadowrocket?accountId="+url.QueryEscape(acct.ID), "application/json", bytes.NewBufferString("{}"))
	if err != nil {
		t.Fatal(err)
	}
	pushSR501Raw, _ := io.ReadAll(pushSR501.Body)
	pushSR501.Body.Close()
	if pushSR501.StatusCode != http.StatusNotImplemented || !strings.Contains(string(pushSR501Raw), wantDeepLink) {
		t.Fatalf("expected 501 with uri/deepLink, got %d %s", pushSR501.StatusCode, string(pushSR501Raw))
	}

	var opened []string
	supportsAppImportFn = func() bool { return true }
	openURLFn = func(u string) error {
		opened = append(opened, u)
		return nil
	}
	pushSR200, err := client.Post(srv.URL+"/api/hosted/push-shadowrocket?accountId="+url.QueryEscape(acct.ID), "application/json", bytes.NewBufferString("{}"))
	if err != nil {
		t.Fatal(err)
	}
	pushSR200Raw, _ := io.ReadAll(pushSR200.Body)
	pushSR200.Body.Close()
	if pushSR200.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for push-shadowrocket, got %d %s", pushSR200.StatusCode, string(pushSR200Raw))
	}
	if len(opened) != 1 || opened[0] != wantDeepLink {
		t.Fatalf("expected openURLFn(%q), got %v", wantDeepLink, opened)
	}

	clashResp, err := client.Get(srv.URL + "/api/hosted/clash.yaml?client=clash&accountId=" + url.QueryEscape(acct.ID))
	if err != nil {
		t.Fatal(err)
	}
	clashRaw, _ := io.ReadAll(clashResp.Body)
	clashResp.Body.Close()
	if clashResp.StatusCode != http.StatusOK || !strings.Contains(string(clashRaw), "203.0.113.20") || !strings.Contains(string(clashRaw), "mixed-port: 7897") || !strings.Contains(string(clashRaw), "rule-providers:") {
		t.Fatalf("expected full mihomo clash.yaml export 200, got %d %s", clashResp.StatusCode, string(clashRaw))
	}

	// 4. force=true STILL returns 409 if checks are incomplete (<6) or any check failed.
	if err := updateConf(func(c *savedConf) error {
		st := getHostedAccountState(*c, acct.ID)
		st.Proxy.Kept = false
		st.Proxy.Checks = st.Proxy.Checks[:3]
		setHostedAccountState(c, acct.ID, st)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	respIncomplete, err := client.Post(srv.URL+"/api/hosted/keep", "application/json", bytes.NewBufferString(fmt.Sprintf(`{"accountId":%q,"force":true}`, acct.ID)))
	if err != nil {
		t.Fatal(err)
	}
	respIncomplete.Body.Close()
	if respIncomplete.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 for force=true with only 3 checks, got %d", respIncomplete.StatusCode)
	}

	badChecks := makeChecks("198.51.100.20", "GB")
	badChecks[4].DownloadBytes = 100 // below MinDownloadBytes 512
	if err := updateConf(func(c *savedConf) error {
		st := getHostedAccountState(*c, acct.ID)
		st.Proxy.Kept = false
		st.Proxy.Checks = badChecks
		setHostedAccountState(c, acct.ID, st)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	respBadCheck, err := client.Post(srv.URL+"/api/hosted/keep", "application/json", bytes.NewBufferString(fmt.Sprintf(`{"accountId":%q,"force":true}`, acct.ID)))
	if err != nil {
		t.Fatal(err)
	}
	respBadCheck.Body.Close()
	if respBadCheck.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 for force=true when a check failed download threshold, got %d", respBadCheck.StatusCode)
	}
}

func TestHostedHuntDelayedWaitBuffer(t *testing.T) {
	_, s := setupTestEnv(t)
	jwt := makeTestJWT("net-buf", "BufNet", "u1", "", 20*24*time.Hour)
	acct, err := s.addOrUpdateAccount("token", jwt, "", "", "BufMain", 1, true, false, true)
	if err != nil {
		t.Fatal(err)
	}
	mock := newMockHostedEnv(t, s)
	s.hostedDelayedMinAge = 50 * time.Millisecond
	mock.providersQueue = []string{"prov-buf"}
	mock.provBehavior["prov-buf"] = func(string, int) (string, string, int, int) {
		return "203.0.113.90", "US", 200, 1024
	}

	_, code, err := s.startHostedHunt(hostedHuntStartReq{Country: "US", MinDownloadBytes: 512})
	if err != nil || code != 200 {
		t.Fatalf("start failed: %d %v", code, err)
	}

	var sawBufferedWait bool
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		snap := s.hostedHuntSnapshot()
		if snap.Status == huntStatusRunning && snap.Phase == huntPhaseWaitingDelayed && snap.NextCheckAt != nil {
			st := getHostedAccountState(loadConf(), acct.ID)
			if len(st.Proxy.Checks) == 3 {
				lastAt := st.Proxy.Checks[2].At
				diff := snap.NextCheckAt.Sub(lastAt)
				if diff < 2*time.Second+s.hostedDelayedMinAge-10*time.Millisecond {
					t.Fatalf("expected NextCheckAt to include 2s buffer beyond interval (%v), got diff=%v", s.hostedDelayedMinAge, diff)
				}
				sawBufferedWait = true
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !sawBufferedWait {
		t.Fatalf("did not observe waiting_delayed with NextCheckAt")
	}

	snap := waitHuntStatus(t, s, huntStatusAwaitingReview, 5*time.Second)
	if snap.RejectedCount != 0 || snap.Candidate == nil || snap.Candidate.PassedChecks != 6 {
		t.Fatalf("expected candidate to pass delayed test without premature wakeup rejection, got %+v", snap)
	}
}

func TestHostedShadowrocketURIs(t *testing.T) {
	p := hostedProxyState{
		ClientID:   "cli-sr-1",
		ProviderID: "prov-sr-1",
		Country:    "United States",
		HTTPSURL:   "https://alice:s3cr3t@198.51.100.7:8443",
	}
	name, srURI, deepLink, err := hostedShadowrocketURIs(p)
	if err != nil {
		t.Fatalf("hostedShadowrocketURIs failed: %v", err)
	}
	wantName := "URnetwork-United States-" + hostedProxyDigest(p)
	if name != wantName {
		t.Fatalf("name=%q, want %q", name, wantName)
	}
	wantEncoded := base64.URLEncoding.EncodeToString([]byte("alice:s3cr3t@198.51.100.7:8443"))
	wantRemarks := strings.ReplaceAll(url.QueryEscape(wantName), "+", "%20")
	wantSR := "https://" + wantEncoded + "?remarks=" + wantRemarks
	if srURI != wantSR {
		t.Fatalf("srURI=%q, want %q", srURI, wantSR)
	}
	if strings.Contains(srURI, "+") {
		t.Fatalf("remarks should use %%20 instead of +: %q", srURI)
	}
	if deepLink != "shadowrocket://add/"+wantSR {
		t.Fatalf("deepLink=%q, want %q", deepLink, "shadowrocket://add/"+wantSR)
	}

	// No credentials + IPv6
	pNoAuth := hostedProxyState{
		ClientID:   "cli-sr-2",
		ProviderID: "prov-sr-2",
		Country:    "DE",
		HTTPSURL:   "https://[2001:db8::9]:443",
	}
	_, srNoAuth, _, err := hostedShadowrocketURIs(pNoAuth)
	if err != nil {
		t.Fatalf("hostedShadowrocketURIs ipv6 failed: %v", err)
	}
	wantNoAuthEnc := base64.URLEncoding.EncodeToString([]byte("[2001:db8::9]:443"))
	if !strings.HasPrefix(srNoAuth, "https://"+wantNoAuthEnc+"?remarks=") {
		t.Fatalf("unexpected ipv6 no-auth uri: %q", srNoAuth)
	}

	// Invalid scheme
	if _, _, _, err := hostedShadowrocketURIs(hostedProxyState{HTTPSURL: "http://1.2.3.4:8080"}); err == nil {
		t.Fatalf("expected error for http:// URL")
	}
}

func TestHostedMultiAccountExportsFollowActiveAccount(t *testing.T) {
	_, s := setupTestEnv(t)
	if err := setPassword("hosted-multi-account"); err != nil {
		t.Fatal(err)
	}
	jwtA := makeTestJWT("hosted-a", "Hosted A", "ua", "", 20*24*time.Hour)
	jwtB := makeTestJWT("hosted-b", "Hosted B", "ub", "", 20*24*time.Hour)
	a, err := s.addOrUpdateAccount("token", jwtA, "", "", "Alpha", 1, true, false, true)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.addOrUpdateAccount("token", jwtB, "", "", "Beta", 2, true, false, false)
	if err != nil {
		t.Fatal(err)
	}
	setProxy := func(id, client, proxy, https string) {
		t.Helper()
		if err := updateConf(func(c *savedConf) error {
			st := hostedAccountState{Proxy: hostedProxyState{Owned: true, Kept: true, ClientID: client, ProxyID: proxy, ProviderID: "provider-" + client, Country: "US", HTTPSURL: https}}
			setHostedAccountState(c, id, st)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	setProxy(a.ID, "client-A", "proxy-A", "https://a.example:443")
	setProxy(b.ID, "client-B", "proxy-B", "https://b.example:443")
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/network/proxies" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		client, proxy := "client-A", "proxy-A"
		if tok == jwtB {
			client, proxy = "client-B", "proxy-B"
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"clients":[{"client_id":%q,"proxy_client":{"proxy_id":%q}}]}`, client, proxy)
	}))
	defer api.Close()
	t.Setenv("URNET_API_URL", api.URL)
	for _, tc := range []struct{ id, alias, client, proxy, https string }{{a.ID, "Alpha", "client-A", "proxy-A", "https://a.example:443"}, {b.ID, "Beta", "client-B", "proxy-B", "https://b.example:443"}, {a.ID, "Alpha", "client-A", "proxy-A", "https://a.example:443"}} {
		switchReq := httptest.NewRequest(http.MethodPost, "/api/accounts/switch", strings.NewReader(fmt.Sprintf(`{"target":%q}`, tc.id)))
		switchRec := httptest.NewRecorder()
		s.handleAccountSwitch(switchRec, switchReq)
		if switchRec.Code != http.StatusOK {
			t.Fatalf("account switch to %s failed: %d %s", tc.id, switchRec.Code, switchRec.Body.String())
		}
		status, err := s.hostedStatus()
		if err != nil {
			t.Fatal(err)
		}
		managed := status["managed"].(hostedProxyState)
		if status["accountId"] != tc.id || status["accountAlias"] != tc.alias || managed.ClientID != tc.client || managed.HTTPSURL != tc.https {
			t.Fatalf("status mismatch for %s: %#v", tc.id, status)
		}
		sr := httptest.NewRecorder()
		s.handleHostedShadowrocket(sr, httptest.NewRequest(http.MethodGet, "/api/hosted/shadowrocket", nil))
		var srBody map[string]any
		if err := json.Unmarshal(sr.Body.Bytes(), &srBody); err != nil {
			t.Fatal(err)
		}
		if sr.Code != 200 || srBody["accountId"] != tc.id || srBody["accountAlias"] != tc.alias || srBody["httpsProxyUrl"] != tc.https {
			t.Fatalf("shadowrocket mismatch for %s: %d %#v", tc.id, sr.Code, srBody)
		}
		cl := httptest.NewRecorder()
		s.handleHostedClash(cl, httptest.NewRequest(http.MethodGet, "/api/hosted/clash.yaml", nil))
		u, _ := url.Parse(tc.https)
		if cl.Code != 200 || !strings.Contains(cl.Body.String(), `server: "`+u.Hostname()+`"`) {
			t.Fatalf("clash mismatch for %s: %d %s", tc.id, cl.Code, cl.Body.String())
		}
		qr := httptest.NewRecorder()
		s.handleHostedQR(qr, httptest.NewRequest(http.MethodGet, "/api/hosted/qr", nil))
		if qr.Code != 200 || !strings.HasPrefix(qr.Body.String(), "\x89PNG\r\n\x1a\n") {
			t.Fatalf("QR missing for %s: %d", tc.id, qr.Code)
		}
		if managed.ProxyID != tc.proxy {
			t.Fatalf("proxy id mismatch: %#v", managed)
		}
	}
}

func TestHostedStatusRemoteFailureAndMissingKeepLocalRecord(t *testing.T) {
	_, s := setupTestEnv(t)
	jwt := makeTestJWT("hosted-remote", "Remote", "u", "", 20*24*time.Hour)
	acct, err := s.addOrUpdateAccount("token", jwt, "", "", "Remote", 1, true, false, true)
	if err != nil {
		t.Fatal(err)
	}
	local := hostedProxyState{Owned: true, Kept: true, ClientID: "local-client", ProxyID: "local-proxy", HTTPSURL: "https://local.example:443"}
	if err := updateConf(func(c *savedConf) error {
		st := hostedAccountState{Proxy: local}
		setHostedAccountState(c, acct.ID, st)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	mode := "error"
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/network/proxies" {
			w.WriteHeader(404)
			return
		}
		if mode == "error" {
			w.WriteHeader(503)
			_, _ = w.Write([]byte(`{"error":{"message":"remote unavailable"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"clients":[{"client_id":"other-client"}]}`))
	}))
	defer api.Close()
	t.Setenv("URNET_API_URL", api.URL)
	status, err := s.hostedStatusForAccount(acct.ID)
	if err != nil {
		t.Fatal(err)
	}
	if status["remoteError"] == nil || status["managed"].(hostedProxyState).ClientID != "local-client" {
		t.Fatalf("remote failure discarded local state: %#v", status)
	}
	mode = "missing"
	status, err = s.hostedStatusForAccount(acct.ID)
	if err != nil {
		t.Fatal(err)
	}
	if status["remoteMissing"] != true || status["managed"].(hostedProxyState).ClientID != "local-client" {
		t.Fatalf("remote missing discarded local state: %#v", status)
	}
}

func TestHostedHuntAwaitingReviewDoesNotOverrideActiveAccount(t *testing.T) {
	_, s := setupTestEnv(t)
	a, err := s.addOrUpdateAccount("token", makeTestJWT("hunt-a", "Hunt A", "ua", "", 20*24*time.Hour), "", "", "Alpha", 1, true, false, true)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.addOrUpdateAccount("token", makeTestJWT("hunt-b", "Hunt B", "ub", "", 20*24*time.Hour), "", "", "Beta", 2, true, false, false)
	if err != nil {
		t.Fatal(err)
	}
	local := hostedProxyState{Owned: true, Kept: true, ClientID: "kept-B", ProxyID: "proxy-B", ProviderID: "prov-B", Country: "US", HTTPSURL: "https://kept-b.example:443"}
	if err := updateConf(func(c *savedConf) error {
		st := hostedAccountState{Proxy: local}
		setHostedAccountState(c, b.ID, st)
		c.ActiveAccountID = b.ID
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s.huntMu.Lock()
	s.hunt = &hostedHuntRunner{status: huntStatusAwaitingReview, candidate: &hostedHuntCandidate{AccountID: a.ID, AccountAlias: "Alpha", ClientID: "candidate-A", ProxyID: "proxy-A", ProviderID: "prov-A"}}
	s.huntMu.Unlock()
	status, err := s.hostedStatus()
	if err != nil {
		t.Fatal(err)
	}
	if status["accountId"] != b.ID || status["managed"].(hostedProxyState).ClientID != "kept-B" {
		t.Fatalf("active account status was hijacked by Hunt candidate: %#v", status)
	}
	sr := httptest.NewRecorder()
	s.handleHostedShadowrocket(sr, httptest.NewRequest(http.MethodGet, "/api/hosted/shadowrocket", nil))
	var payload map[string]any
	if err := json.Unmarshal(sr.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if sr.Code != 200 || payload["accountId"] != b.ID || payload["httpsProxyUrl"] != "https://kept-b.example:443" {
		t.Fatalf("Shadowrocket export was hijacked: %d %#v", sr.Code, payload)
	}
	cl := httptest.NewRecorder()
	s.handleHostedClash(cl, httptest.NewRequest(http.MethodGet, "/api/hosted/clash.yaml", nil))
	if cl.Code != 200 || !strings.Contains(cl.Body.String(), `server: "kept-b.example"`) || strings.Contains(cl.Body.String(), "candidate-A") {
		t.Fatalf("Clash export was hijacked: %d", cl.Code)
	}
}
