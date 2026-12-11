package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func buildFamilyTestMux(s *Server) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/login", s.handleLoginPost)
	mux.HandleFunc("/api/accounts", s.authWrap(s.handleAccounts))
	mux.HandleFunc("/api/accounts/switch", s.authWrap(s.handleAccountSwitch))
	mux.HandleFunc("/api/hosted/status", s.authWrap(s.handleHostedStatus))
	mux.HandleFunc("/api/hosted/remote", s.authWrap(s.handleHostedRemote))
	mux.HandleFunc("/api/hosted/locations", s.authWrap(s.handleHostedLocations))
	mux.HandleFunc("/api/hosted/providers", s.authWrap(s.handleHostedProviders))
	mux.HandleFunc("/api/hosted/create", s.authWrap(s.handleHostedCreate))
	mux.HandleFunc("/api/hosted/remove", s.authWrap(s.handleHostedRemove))
	mux.HandleFunc("/api/hosted/test", s.authWrap(s.handleHostedTest))
	mux.HandleFunc("/api/hosted/reputation", s.authWrap(s.handleHostedReputation))
	mux.HandleFunc("/api/hosted/keep", s.authWrap(s.handleHostedKeep))
	mux.HandleFunc("/api/hosted/clash.yaml", s.authWrap(s.handleHostedClash))
	mux.HandleFunc("/api/hosted/shadowrocket", s.authWrap(s.handleHostedShadowrocket))
	mux.HandleFunc("/api/hosted/qr", s.authWrap(s.handleHostedQR))
	mux.HandleFunc("/api/hosted/push-shadowrocket", s.authWrap(s.handleHostedPushShadowrocket))
	mux.HandleFunc("/api/hosted/push-clash", s.authWrap(s.handleHostedPushClash))
	mux.HandleFunc("/api/hosted/push-flclash", s.authWrap(s.handleHostedPushFlClash))
	mux.HandleFunc("/sub/hosted/", s.handleHostedSub)
	mux.HandleFunc("/api/hosted/family", s.authWrap(s.handleHostedFamily))
	mux.HandleFunc("/api/hosted/family/export", s.authWrap(s.handleHostedFamilyExport))
	mux.HandleFunc("/api/hosted/family/import", s.authWrap(s.handleHostedFamilyImport))
	mux.HandleFunc("/", s.authWrap(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(page))
	}))
	return mux
}

func TestHostedProvidersMinSpeedFilterAndExclude(t *testing.T) {
	_, s := setupTestEnv(t)
	if err := setPassword("pass-speed"); err != nil {
		t.Fatal(err)
	}
	jwt := makeTestJWT("net-sp", "SpeedNet", "u-sp", "", 20*24*time.Hour)
	acct, err := s.addOrUpdateAccount("token", jwt, "", "", "SpeedUser", 1, true, false, true)
	if err != nil {
		t.Fatal(err)
	}

	type rawProv struct {
		ClientID     string
		Estimated    int64
		HasEstimated bool
	}
	all := []rawProv{
		{ClientID: "prov-fast-1", Estimated: 2500 * 1024, HasEstimated: true},
		{ClientID: "prov-slow-1", Estimated: 952 * 1024, HasEstimated: true},
		{ClientID: "prov-eq-1000", Estimated: 1000 * 1024, HasEstimated: true},
		{ClientID: "prov-unmeasured", Estimated: 0, HasEstimated: false},
		{ClientID: "prov-fast-2", Estimated: 1500 * 1024, HasEstimated: true},
	}

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/network/provider-locations":
			_, _ = w.Write([]byte(`{"locations":[{"location_id":"loc-de","location_type":"country","name":"Germany","country":"Germany","country_code":"DE","provider_count":50}]}`))
		case "/network/find-providers2":
			var req struct {
				Exclude []string `json:"exclude_client_ids"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			ex := map[string]bool{}
			for _, id := range req.Exclude {
				ex[id] = true
			}
			var resp []map[string]any
			for _, p := range all {
				if ex[p.ClientID] {
					continue
				}
				resp = append(resp, map[string]any{
					"client_id":                      p.ClientID,
					"tier":                           2,
					"estimated_bytes_per_second":     p.Estimated,
					"has_estimated_bytes_per_second": p.HasEstimated,
					"location":                       map[string]any{"country": "Germany", "country_code": "DE", "city": "Berlin"},
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"providers": resp})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer api.Close()
	t.Setenv("URNET_API_URL", api.URL)

	srv := httptest.NewServer(buildFamilyTestMux(s))
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	respLogin, err := client.Post(srv.URL+"/api/login", "application/json", bytes.NewBufferString(`{"password":"pass-speed"}`))
	if err != nil {
		t.Fatal(err)
	}
	respLogin.Body.Close()

	// 1. Invalid minSpeedKbps -> 400
	badResp, err := client.Get(srv.URL + "/api/hosted/providers?country=DE&minSpeedKbps=-5")
	if err != nil {
		t.Fatal(err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative minSpeedKbps, got %d", badResp.StatusCode)
	}

	// 2. minSpeedKbps=0 -> returns all 5 in quality order
	r0, err := client.Get(srv.URL + "/api/hosted/providers?country=DE&minSpeedKbps=0&accountId=" + url.QueryEscape(acct.ID))
	if err != nil {
		t.Fatal(err)
	}
	var body0 struct {
		Providers          []hostedProvider `json:"providers"`
		RawCount           int              `json:"rawCount"`
		FilteredCount      int              `json:"filteredCount"`
		InspectedClientIDs []string         `json:"inspectedClientIds"`
	}
	if err := json.NewDecoder(r0.Body).Decode(&body0); err != nil {
		t.Fatal(err)
	}
	r0.Body.Close()
	if r0.StatusCode != 200 || body0.RawCount != 5 || body0.FilteredCount != 5 || len(body0.Providers) != 5 {
		t.Fatalf("unexpected minSpeed=0 result: %+v", body0)
	}

	// 3. minSpeedKbps=1000 -> strictly > 1000 KiB/s (excludes 952, exact 1000, and unmeasured)
	r1, err := client.Get(srv.URL + "/api/hosted/providers?country=DE&minSpeedKbps=1000")
	if err != nil {
		t.Fatal(err)
	}
	var body1 struct {
		Providers          []hostedProvider `json:"providers"`
		RawCount           int              `json:"rawCount"`
		FilteredCount      int              `json:"filteredCount"`
		InspectedClientIDs []string         `json:"inspectedClientIds"`
	}
	if err := json.NewDecoder(r1.Body).Decode(&body1); err != nil {
		t.Fatal(err)
	}
	r1.Body.Close()
	if r1.StatusCode != 200 || body1.RawCount != 5 || body1.FilteredCount != 2 || len(body1.Providers) != 2 {
		t.Fatalf("unexpected minSpeed=1000 result: %+v", body1)
	}
	if body1.Providers[0].ClientID != "prov-fast-1" || body1.Providers[1].ClientID != "prov-fast-2" {
		t.Fatalf("quality ordering not preserved: %+v", body1.Providers)
	}
	if len(body1.InspectedClientIDs) != 5 {
		t.Fatalf("expected 5 inspectedClientIds for exclude chaining, got %v", body1.InspectedClientIDs)
	}

	// 4. Excluding inspectedClientIds leaves 0 remaining
	r2, err := client.Get(srv.URL + "/api/hosted/providers?country=DE&minSpeedKbps=1000&exclude=" + url.QueryEscape(strings.Join(body1.InspectedClientIDs, ",")))
	if err != nil {
		t.Fatal(err)
	}
	var body2 struct {
		Providers []hostedProvider `json:"providers"`
		RawCount  int              `json:"rawCount"`
	}
	_ = json.NewDecoder(r2.Body).Decode(&body2)
	r2.Body.Close()
	if r2.StatusCode != 200 || body2.RawCount != 0 || len(body2.Providers) != 0 {
		t.Fatalf("expected empty batch when all inspected excluded, got %+v", body2)
	}
}

func TestCrossAccountHostedOpsAndAccountSummary(t *testing.T) {
	_, s := setupTestEnv(t)
	if err := setPassword("pass-cross"); err != nil {
		t.Fatal(err)
	}
	jwtA := makeTestJWT("net-ca", "NetCA", "u1", "", 20*24*time.Hour)
	jwtB := makeTestJWT("net-cb", "NetCB", "u2", "", 20*24*time.Hour)
	a, err := s.addOrUpdateAccount("token", jwtA, "", "", "Alpha", 1, true, false, true)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.addOrUpdateAccount("token", jwtB, "", "", "Beta", 2, true, false, false)
	if err != nil {
		t.Fatal(err)
	}

	// Active account A has its own kept proxy
	const secretA = "https://uA:pA@198.51.100.10:7143"
	if err := updateConf(func(c *savedConf) error {
		setHostedAccountState(c, a.ID, hostedAccountState{
			Proxy: hostedProxyState{
				Owned:      true,
				Kept:       true,
				ProviderID: "prov-A",
				ProxyID:    "px-A",
				ClientID:   "cli-A",
				Country:    "US",
				HTTPSURL:   secretA,
			},
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	mock := newMockHostedEnv(t, s)
	s.hostedDelayedMinAge = -1 // allow immediate delayed test
	mock.providersQueue = []string{"prov-B"}
	mock.provBehavior["prov-B"] = func(string, int) (string, string, int, int) {
		return "203.0.113.55", "JP", 200, 1024
	}

	srv := httptest.NewServer(buildFamilyTestMux(s))
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	respLogin, err := client.Post(srv.URL+"/api/login", "application/json", bytes.NewBufferString(`{"password":"pass-cross"}`))
	if err != nil {
		t.Fatal(err)
	}
	respLogin.Body.Close()

	// Create hosted proxy on non-active account B
	createResp, err := client.Post(srv.URL+"/api/hosted/create", "application/json", bytes.NewBufferString(fmt.Sprintf(`{"accountId":%q,"providerId":"prov-B","country":"JP"}`, b.ID)))
	if err != nil {
		t.Fatal(err)
	}
	createRaw, _ := io.ReadAll(createResp.Body)
	createResp.Body.Close()
	if createResp.StatusCode != 200 {
		t.Fatalf("cross-account create failed: %d %s", createResp.StatusCode, string(createRaw))
	}

	// Verify active account did NOT change
	if cur := loadConf().ActiveAccountID; cur != a.ID {
		t.Fatalf("active account mutated by cross-account create: got %s want %s", cur, a.ID)
	}

	// Set MinDownloadBytes=512 on B so mock 1024 download passes
	if err := updateConf(func(c *savedConf) error {
		st := getHostedAccountState(*c, b.ID)
		st.Proxy.MinDownloadBytes = 512
		setHostedAccountState(c, b.ID, st)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Initial + delayed test on B via HTTP
	for _, phase := range []string{"initial", "delayed"} {
		tr, err := client.Post(srv.URL+"/api/hosted/test", "application/json", bytes.NewBufferString(fmt.Sprintf(`{"accountId":%q,"phase":%q}`, b.ID, phase)))
		if err != nil {
			t.Fatal(err)
		}
		tb, _ := io.ReadAll(tr.Body)
		tr.Body.Close()
		if tr.StatusCode != 200 {
			t.Fatalf("cross-account test %s failed: %d %s", phase, tr.StatusCode, string(tb))
		}
	}

	// Save reputation + keep on B via HTTP
	repResp, err := client.Post(srv.URL+"/api/hosted/reputation", "application/json", bytes.NewBufferString(fmt.Sprintf(`{"accountId":%q,"ping0":2,"shared":1,"scamalytics":0,"flags":"residential","residential":true}`, b.ID)))
	if err != nil {
		t.Fatal(err)
	}
	repResp.Body.Close()
	if repResp.StatusCode != 200 {
		t.Fatalf("reputation failed: %d", repResp.StatusCode)
	}
	keepResp, err := client.Post(srv.URL+"/api/hosted/keep", "application/json", bytes.NewBufferString(fmt.Sprintf(`{"accountId":%q}`, b.ID)))
	if err != nil {
		t.Fatal(err)
	}
	keepResp.Body.Close()
	if keepResp.StatusCode != 200 {
		t.Fatalf("keep failed: %d", keepResp.StatusCode)
	}

	// Verify GET /api/accounts includes redacted Hosted summary for both A and B, without leaking secrets
	acctResp, err := client.Get(srv.URL + "/api/accounts")
	if err != nil {
		t.Fatal(err)
	}
	acctBytes, _ := io.ReadAll(acctResp.Body)
	acctResp.Body.Close()
	acctStr := string(acctBytes)
	if strings.Contains(acctStr, secretA) || strings.Contains(acctStr, "httpsProxyUrl") || strings.Contains(acctStr, jwtA) || strings.Contains(acctStr, jwtB) {
		t.Fatalf("GET /api/accounts leaked secret: %s", acctStr)
	}
	var acctPayload struct {
		ActiveAccountID string           `json:"activeAccountId"`
		Accounts        []AccountSummary `json:"accounts"`
	}
	if err := json.Unmarshal(acctBytes, &acctPayload); err != nil {
		t.Fatal(err)
	}
	if acctPayload.ActiveAccountID != a.ID {
		t.Fatalf("activeAccountId changed unexpectedly: %s", acctPayload.ActiveAccountID)
	}
	var sawB bool
	for _, item := range acctPayload.Accounts {
		if item.ID == b.ID {
			sawB = true
			if item.Hosted == nil || !item.Hosted.HasProxy || !item.Hosted.Kept || item.Hosted.Country != "JP" || item.Hosted.ExitIP != "203.0.113.55" || item.Hosted.PassedChecks != 6 {
				t.Fatalf("unexpected account B hosted summary: %+v", item.Hosted)
			}
		}
	}
	if !sawB {
		t.Fatalf("missing account B in /api/accounts")
	}

	// Verify GET /api/hosted/family returns both without raw credentials
	famResp, err := client.Get(srv.URL + "/api/hosted/family")
	if err != nil {
		t.Fatal(err)
	}
	famBytes, _ := io.ReadAll(famResp.Body)
	famResp.Body.Close()
	if strings.Contains(string(famBytes), secretA) || strings.Contains(string(famBytes), "httpsProxyUrl") {
		t.Fatalf("GET /api/hosted/family leaked secret URL: %s", string(famBytes))
	}
	var famPayload struct {
		Total     int                `json:"total"`
		KeptCount int                `json:"keptCount"`
		Items     []hostedFamilyItem `json:"items"`
	}
	if err := json.Unmarshal(famBytes, &famPayload); err != nil {
		t.Fatal(err)
	}
	if famPayload.Total != 2 || famPayload.KeptCount != 2 {
		t.Fatalf("unexpected family summary: %+v", famPayload)
	}

	// Export Clash for B while A remains active
	clB, err := client.Get(srv.URL + "/api/hosted/clash.yaml?client=clash&accountId=" + url.QueryEscape(b.ID))
	if err != nil {
		t.Fatal(err)
	}
	clBytes, _ := io.ReadAll(clB.Body)
	clB.Body.Close()
	if clB.StatusCode != 200 || !strings.Contains(string(clBytes), "JP") || strings.Contains(string(clBytes), "198.51.100.10") {
		t.Fatalf("clash export for B contaminated or failed: %d", clB.StatusCode)
	}
}

func TestHostedFamilyExportImportMergeAndMultiProxy(t *testing.T) {
	dir, s := setupTestEnv(t)
	confPath := filepath.Join(dir, "urnetd.json")
	if err := setPassword("pass-imp"); err != nil {
		t.Fatal(err)
	}
	jwtA := makeTestJWT("net-imp-a", "ImpNetA", "ua", "", 20*24*time.Hour)
	a, err := s.addOrUpdateAccount("token", jwtA, "", "", "ImpAlpha", 1, true, false, true)
	if err != nil {
		t.Fatal(err)
	}

	p0, sh0, sc0 := 5, 2, 3
	if err := updateConf(func(c *savedConf) error {
		setHostedAccountState(c, a.ID, hostedAccountState{
			Proxy: hostedProxyState{
				Owned:           true,
				Kept:            false,
				ProviderID:      "prov-1",
				ProxyID:         "px-1",
				ClientID:        "cli-1",
				Country:         "US",
				HTTPSURL:        "https://u1:secretpass1@198.51.100.1:7143",
				Ping0Score:      &p0,
				Ping0Shared:     &sh0,
				ScamScore:       &sc0,
				ScamResidential: true,
			},
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(buildFamilyTestMux(s))
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	lr, err := client.Post(srv.URL+"/api/login", "application/json", bytes.NewBufferString(`{"password":"pass-imp"}`))
	if err != nil {
		t.Fatal(err)
	}
	lr.Body.Close()

	// 1. Export JSON
	expResp, err := client.Get(srv.URL + "/api/hosted/family/export")
	if err != nil {
		t.Fatal(err)
	}
	expBytes, _ := io.ReadAll(expResp.Body)
	expResp.Body.Close()
	if expResp.StatusCode != 200 {
		t.Fatalf("export failed: %d", expResp.StatusCode)
	}
	var exported hostedFamilyExportPayload
	if err := json.Unmarshal(expBytes, &exported); err != nil {
		t.Fatalf("invalid export json: %v", err)
	}
	if exported.Format != hostedFamilyExportFormat || exported.Version != 1 || len(exported.Records) != 1 || exported.Records[0].Proxy.HTTPSURL == "" {
		t.Fatalf("unexpected export payload: %+v", exported)
	}

	// 2. Import validation errors must NOT echo secret credentials
	badPayload := `{
	  "format":"urnetd-hosted-family",
	  "version":1,
	  "records":[{"accountId":"` + a.ID + `","proxy":{"clientId":"cli-bad","country":"USA","httpsProxyUrl":"http://secretuser:supersecretpw@1.2.3.4:8080"}}]
	}`
	badResp, err := client.Post(srv.URL+"/api/hosted/family/import", "application/json", strings.NewReader(badPayload))
	if err != nil {
		t.Fatal(err)
	}
	badRaw, _ := io.ReadAll(badResp.Body)
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid country/url, got %d", badResp.StatusCode)
	}
	if strings.Contains(string(badRaw), "supersecretpw") || strings.Contains(string(badRaw), "secretuser") {
		t.Fatalf("import error leaked credentials: %s", string(badRaw))
	}

	badURLPayload := `{
	  "format":"urnetd-hosted-family",
	  "version":1,
	  "records":[{"accountId":"` + a.ID + `","proxy":{"clientId":"cli-bad","country":"US","httpsProxyUrl":"http://secretuser:supersecretpw@1.2.3.4:8080"}}]
	}`
	badURLResp, err := client.Post(srv.URL+"/api/hosted/family/import", "application/json", strings.NewReader(badURLPayload))
	if err != nil {
		t.Fatal(err)
	}
	badURLRaw, _ := io.ReadAll(badURLResp.Body)
	badURLResp.Body.Close()
	if badURLResp.StatusCode != http.StatusBadRequest || strings.Contains(string(badURLRaw), "supersecretpw") {
		t.Fatalf("expected 400 without credential echo, got %d %s", badURLResp.StatusCode, string(badURLRaw))
	}

	// 3. Import merge: updates cli-1 (marks kept=true via networkId match), adds cli-2 to same account (multi-record), and adds cli-unlinked for archived account
	pNew := 1
	impJSON := fmt.Sprintf(`{
	  "format":"urnetd-hosted-family",
	  "version":1,
	  "mode":"merge",
	  "records":[
	    {
	      "networkId":"net-imp-a",
	      "proxy":{
	        "owned":true,
	        "kept":true,
	        "providerId":"prov-1",
	        "proxyId":"px-1",
	        "clientId":"cli-1",
	        "country":"US",
	        "httpsProxyUrl":"https://u1:secretpass1@198.51.100.1:7143",
	        "ping0Score":%d,
	        "scamResidential":true
	      }
	    },
	    {
	      "accountId":%q,
	      "proxy":{
	        "owned":false,
	        "kept":true,
	        "providerId":"prov-2",
	        "proxyId":"px-2",
	        "clientId":"cli-2",
	        "country":"GB",
	        "httpsProxyUrl":"https://u2:secretpass2@203.0.113.2:8443"
	      }
	    },
	    {
	      "accountId":"archived-acct",
	      "accountAlias":"Archived",
	      "proxy":{
	        "owned":false,
	        "kept":true,
	        "providerId":"prov-3",
	        "proxyId":"px-3",
	        "clientId":"cli-3",
	        "country":"SG",
	        "httpsProxyUrl":"https://u3:secretpass3@203.0.113.3:8443"
	      }
	    }
	  ]
	}`, pNew, a.ID)

	impResp, err := client.Post(srv.URL+"/api/hosted/family/import", "application/json", strings.NewReader(impJSON))
	if err != nil {
		t.Fatal(err)
	}
	var impOut map[string]any
	_ = json.NewDecoder(impResp.Body).Decode(&impOut)
	impResp.Body.Close()
	if impResp.StatusCode != 200 || impOut["added"] != float64(2) || impOut["updated"] != float64(1) {
		t.Fatalf("unexpected import result: %d %+v", impResp.StatusCode, impOut)
	}

	// 3b. skip_existing mode leaves existing cli-1 untouched
	skipPayload := fmt.Sprintf(`{
	  "format":"urnetd-hosted-family",
	  "version":1,
	  "mode":"skip_existing",
	  "records":[{"accountId":%q,"proxy":{"owned":true,"kept":true,"providerId":"prov-1","proxyId":"px-1","clientId":"cli-1","country":"US","httpsProxyUrl":"https://u1:secretpass1@198.51.100.1:7143","ping0Score":9}}]
	}`, a.ID)
	skipResp, err := client.Post(srv.URL+"/api/hosted/family/import", "application/json", strings.NewReader(skipPayload))
	if err != nil {
		t.Fatal(err)
	}
	var skipOut map[string]any
	_ = json.NewDecoder(skipResp.Body).Decode(&skipOut)
	skipResp.Body.Close()
	if skipResp.StatusCode != 200 || skipOut["skipped"] != float64(1) {
		t.Fatalf("expected skip_existing skipped=1, got %d %+v", skipResp.StatusCode, skipOut)
	}
	if cur := getHostedAccountState(loadConf(), a.ID).Proxy.Ping0Score; cur == nil || *cur != 1 {
		t.Fatalf("skip_existing modified existing Ping0Score: %v", cur)
	}

	// Verify config file permission remains 0600
	info, err := os.Stat(confPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 on %s, got %v", filepath.Base(confPath), info.Mode().Perm())
	}

	// Verify cli-1 preserved Ping0Shared=2 from existing record while updating Kept=true & Ping0Score=1
	stA := getHostedAccountState(loadConf(), a.ID)
	if !stA.Proxy.Kept || stA.Proxy.Ping0Score == nil || *stA.Proxy.Ping0Score != 1 || stA.Proxy.Ping0Shared == nil || *stA.Proxy.Ping0Shared != 2 {
		t.Fatalf("merge lost existing or failed to update: %+v", stA.Proxy)
	}
	if len(stA.Proxies) != 1 || stA.Proxies[0].ClientID != "cli-2" {
		t.Fatalf("expected cli-2 in Proxies slice, got %+v", stA.Proxies)
	}

	// Re-importing identical payload is idempotent (skipped=3)
	impDupResp, err := client.Post(srv.URL+"/api/hosted/family/import", "application/json", strings.NewReader(impJSON))
	if err != nil {
		t.Fatal(err)
	}
	var impDupOut map[string]any
	_ = json.NewDecoder(impDupResp.Body).Decode(&impDupOut)
	impDupResp.Body.Close()
	if impDupResp.StatusCode != 200 || impDupOut["skipped"] != float64(3) || impDupOut["added"] != float64(0) || impDupOut["updated"] != float64(0) {
		t.Fatalf("expected idempotent re-import skipped=3, got %+v", impDupOut)
	}

	// Verify multi-record targeting via ?accountId=...&clientId=cli-2 for Clash & Shadowrocket
	cl2, err := client.Get(srv.URL + "/api/hosted/clash.yaml?client=clash&accountId=" + url.QueryEscape(a.ID) + "&clientId=cli-2")
	if err != nil {
		t.Fatal(err)
	}
	cl2Bytes, _ := io.ReadAll(cl2.Body)
	cl2.Body.Close()
	if cl2.StatusCode != 200 || !strings.Contains(string(cl2Bytes), "203.0.113.2") || strings.Contains(string(cl2Bytes), "198.51.100.1") {
		t.Fatalf("expected cli-2 server 203.0.113.2, got %d %s", cl2.StatusCode, string(cl2Bytes))
	}

	// Verify local-only removal of archived-acct cli-3 works, while unkept owned test proxy cannot use localOnly=true
	rem3, err := client.Post(srv.URL+"/api/hosted/remove", "application/json", strings.NewReader(`{"accountId":"archived-acct","clientId":"cli-3","localOnly":true}`))
	if err != nil {
		t.Fatal(err)
	}
	rem3.Body.Close()
	if rem3.StatusCode != 200 {
		t.Fatalf("expected localOnly remove for imported archived record to succeed, got %d", rem3.StatusCode)
	}

	// Verify Web UI page contains all new feature hooks
	pageResp, err := client.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	pageBytes, _ := io.ReadAll(pageResp.Body)
	pageResp.Body.Close()
	pageStr := string(pageBytes)
	for _, needle := range []string{
		`id="hosted-min-speed"`,
		`id="hosted-acct-sel"`,
		`id="hosted-remove-local"`,
		`id="hosted-existing-box"`,
		`data-view="family"`,
		`id="view-family"`,
		`id="family-export"`,
		`id="family-import-submit"`,
		`id="family-scan-remote"`,
		`id="family-reveal-email"`,
		`id="acct-reveal-email"`,
		`id="family-list"`,
		`/api/hosted/family`,
		`/api/hosted/remote`,
		`/api/hosted/family/export`,
		`/api/hosted/family/import`,
	} {
		if !strings.Contains(pageStr, needle) {
			t.Fatalf("UI page missing %q", needle)
		}
	}
}

func TestHostedDelayedIntervalThreeMinutes(t *testing.T) {
	_, s := setupTestEnv(t)
	if got := s.hostedDelayedInterval(); got != 3*time.Minute {
		t.Fatalf("expected default hostedDelayedInterval 3m, got %v", got)
	}

	jwt := makeTestJWT("net-3m", "ThreeMinNet", "u3m", "", 20*24*time.Hour)
	acct, err := s.addOrUpdateAccount("token", jwt, "", "", "ThreeMinUser", 1, true, false, true)
	if err != nil {
		t.Fatal(err)
	}

	mock := newMockHostedEnv(t, s)
	s.hostedDelayedMinAge = 0 // ensure default 3m interval is exercised
	mock.provBehavior["prov-3m"] = func(string, int) (string, string, int, int) {
		return "203.0.113.77", "US", 200, 1024
	}
	mock.clientToProv["cli-3m"] = "prov-3m"

	seedChecks := func(age time.Duration) {
		t.Helper()
		at := time.Now().UTC().Add(-age)
		if err := updateConf(func(c *savedConf) error {
			setHostedAccountState(c, acct.ID, hostedAccountState{
				Proxy: hostedProxyState{
					Owned:            true,
					ProviderID:       "prov-3m",
					ProxyID:          "px-3m",
					ClientID:         "cli-3m",
					Country:          "US",
					HTTPSURL:         "https://u:p@127.0.0.1:8443",
					MinDownloadBytes: 512,
					Checks: []hostedCheck{
						{At: at.Add(-2 * time.Second), IP: "203.0.113.77", CountryCode: "US", HTTPSStatus: 200, DownloadBytes: 1024},
						{At: at.Add(-1 * time.Second), IP: "203.0.113.77", CountryCode: "US", HTTPSStatus: 200, DownloadBytes: 1024},
						{At: at, IP: "203.0.113.77", CountryCode: "US", HTTPSStatus: 200, DownloadBytes: 1024},
					},
				},
			})
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Keep before 6 checks -> 409 mentioning 3 分钟
	seedChecks(2*time.Minute + 50*time.Second)
	if _, code, keepErr := s.keepHostedProxyForAccountClientWithForce(acct.ID, "cli-3m", false); code != 409 || keepErr == nil || !strings.Contains(keepErr.Error(), "3 分钟") {
		t.Fatalf("expected 409 mentioning 3 分钟, got code=%d err=%v", code, keepErr)
	}

	// 2. Delayed test at 2m50s -> blocked (< 3m)
	if _, err := s.testHostedProxyForAccountClient(context.Background(), acct.ID, "cli-3m", "delayed", 512); err == nil || !strings.Contains(err.Error(), "3 分钟") {
		t.Fatalf("expected delayed test before 3m to fail with 3 分钟 message, got %v", err)
	}

	// 3. Delayed test at 3m05s -> succeeds
	seedChecks(3*time.Minute + 5*time.Second)
	checks, err := s.testHostedProxyForAccountClient(context.Background(), acct.ID, "cli-3m", "delayed", 512)
	if err != nil || len(checks) != 3 {
		t.Fatalf("expected delayed test after 3m to succeed with 3 checks, got len=%d err=%v", len(checks), err)
	}

	// 4. UI strings reflect 3 分钟
	for _, needle := range []string{"等待 3 分钟复测 3 次", "间隔复测需在初测至少 3 分钟后", "等待 3 分钟复测"} {
		if !strings.Contains(page, needle) {
			t.Fatalf("page missing updated 3-minute copy %q", needle)
		}
	}
}

func TestForceRemoveKeptAndRemoteOnlyAnd401Proxies(t *testing.T) {
	_, s := setupTestEnv(t)
	if err := setPassword("pass-force-rm"); err != nil {
		t.Fatal(err)
	}
	jwtA := makeTestJWT("net-fa", "mrfang66", "user-fa", "", 20*24*time.Hour)
	a, err := s.addOrUpdateAccount("token", jwtA, "mrfang66@gmail.com", "", "mrfang66", 1, true, false, true)
	if err != nil {
		t.Fatal(err)
	}
	jwtB := makeTestJWT("net-fb", "muse002", "user-fb", "", 20*24*time.Hour)
	b, err := s.addOrUpdateAccount("token", jwtB, "muse002@justnow.uk", "", "muse002", 2, true, false, false)
	if err != nil {
		t.Fatal(err)
	}

	if err := updateConf(func(c *savedConf) error {
		setHostedAccountState(c, a.ID, hostedAccountState{
			Proxy: hostedProxyState{
				Owned:      true,
				Kept:       true,
				ProviderID: "prov-kept",
				ProxyID:    "px-kept",
				ClientID:   "cli-kept",
				Country:    "US",
				HTTPSURL:   "https://u:p@198.51.100.88:7143",
			},
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var proxiesMode string // "", "401"
	var removeMode string  // "", "401", "not_exist"
	remoteClients := map[string][]hostedRemoteProxy{
		jwtA: {{ClientID: "cli-kept", Description: "kept node"}},
		jwtB: {{ClientID: "cli-remote-only", Description: "orphan node"}},
	}
	remoteClients[jwtA][0].ProxyClient.ProxyID = "px-kept"
	remoteClients[jwtB][0].ProxyClient.ProxyID = "px-remote-only"
	var removedIDs []string

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		switch r.URL.Path {
		case "/network/proxies":
			if proxiesMode == "401" {
				http.Error(w, "Not authorized.", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"clients": remoteClients[tok]})
		case "/network/remove-client":
			var req struct {
				ClientID string `json:"client_id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if removeMode == "401" {
				http.Error(w, "Not authorized.", http.StatusUnauthorized)
				return
			}
			if removeMode == "not_exist" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"error":{"message":"Client does not exist."}}`))
				return
			}
			removedIDs = append(removedIDs, req.ClientID)
			cur := remoteClients[tok]
			next := cur[:0]
			for _, it := range cur {
				if it.ClientID != req.ClientID {
					next = append(next, it)
				}
			}
			remoteClients[tok] = next
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer api.Close()
	t.Setenv("URNET_API_URL", api.URL)

	srv := httptest.NewServer(buildFamilyTestMux(s))
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	lr, err := client.Post(srv.URL+"/api/login", "application/json", strings.NewReader(`{"password":"pass-force-rm"}`))
	if err != nil {
		t.Fatal(err)
	}
	lr.Body.Close()

	// 1. /api/hosted/family 默认脱敏、?reveal=1 返回 userAuthFull 与 userId
	famMasked, err := client.Get(srv.URL + "/api/hosted/family")
	if err != nil {
		t.Fatal(err)
	}
	famMaskedRaw, _ := io.ReadAll(famMasked.Body)
	famMasked.Body.Close()
	if strings.Contains(string(famMaskedRaw), "mrfang66@gmail.com") || !strings.Contains(string(famMaskedRaw), "mr***@gmail.com") {
		t.Fatalf("family default should mask email, got %s", string(famMaskedRaw))
	}
	famRev, err := client.Get(srv.URL + "/api/hosted/family?reveal=1")
	if err != nil {
		t.Fatal(err)
	}
	famRevRaw, _ := io.ReadAll(famRev.Body)
	famRev.Body.Close()
	if !strings.Contains(string(famRevRaw), `"userAuthFull":"mrfang66@gmail.com"`) || !strings.Contains(string(famRevRaw), `"userId":"user-fa"`) {
		t.Fatalf("family ?reveal=1 missing userAuthFull or userId: %s", string(famRevRaw))
	}

	// 2. /api/hosted/remote?reveal=1 扫出仅远端存在的 cli-remote-only
	scanResp, err := client.Get(srv.URL + "/api/hosted/remote?reveal=1")
	if err != nil {
		t.Fatal(err)
	}
	scanRaw, _ := io.ReadAll(scanResp.Body)
	scanResp.Body.Close()
	if scanResp.StatusCode != 200 || !strings.Contains(string(scanRaw), `"clientId":"cli-remote-only"`) || !strings.Contains(string(scanRaw), `"inLocal":false`) {
		t.Fatalf("unexpected /api/hosted/remote response: %d %s", scanResp.StatusCode, string(scanRaw))
	}

	// 3. 未传 forceRemote 时删除 kept 代理保持向后兼容拦截 (409)
	noForceResp, err := client.Post(srv.URL+"/api/hosted/remove", "application/json", strings.NewReader(fmt.Sprintf(`{"accountId":%q,"clientId":"cli-kept"}`, a.ID)))
	if err != nil {
		t.Fatal(err)
	}
	noForceResp.Body.Close()
	if noForceResp.StatusCode != 409 {
		t.Fatalf("expected 409 without forceRemote on kept proxy, got %d", noForceResp.StatusCode)
	}

	// 4. 仅远端存在的 existing 代理可通过 forceRemote=true 直接从面板释放
	rmRemoteResp, err := client.Post(srv.URL+"/api/hosted/remove", "application/json", strings.NewReader(fmt.Sprintf(`{"accountId":%q,"clientId":"cli-remote-only","forceRemote":true}`, b.ID)))
	if err != nil {
		t.Fatal(err)
	}
	rmRemoteRaw, _ := io.ReadAll(rmRemoteResp.Body)
	rmRemoteResp.Body.Close()
	if rmRemoteResp.StatusCode != 200 {
		t.Fatalf("expected forceRemote remove of remote-only existing proxy to succeed, got %d %s", rmRemoteResp.StatusCode, string(rmRemoteRaw))
	}
	if len(remoteClients[jwtB]) != 0 {
		t.Fatalf("expected cli-remote-only removed remotely, left=%+v", remoteClients[jwtB])
	}

	// 5. 当 /network/proxies 返回 401 Not authorized. 时：
	// 5a) 若 /network/remove-client 也返回 401，应透传清晰 401 错误且不误删本地记录
	proxiesMode = "401"
	removeMode = "401"
	rm401Resp, err := client.Post(srv.URL+"/api/hosted/remove", "application/json", strings.NewReader(fmt.Sprintf(`{"accountId":%q,"clientId":"cli-kept","forceRemote":true}`, a.ID)))
	if err != nil {
		t.Fatal(err)
	}
	rm401Raw, _ := io.ReadAll(rm401Resp.Body)
	rm401Resp.Body.Close()
	if rm401Resp.StatusCode != 409 || !strings.Contains(string(rm401Raw), "401") || !strings.Contains(string(rm401Raw), "Not authorized.") {
		t.Fatalf("expected clear 401 Not authorized error, got %d %s", rm401Resp.StatusCode, string(rm401Raw))
	}
	if len(allHostedProxies(getHostedAccountState(loadConf(), a.ID))) != 1 {
		t.Fatalf("local kept record must be preserved when remote remove-client fails with 401")
	}

	// 5b) 若 /network/proxies 仍返回 401，但 /network/remove-client 返回 Client does not exist.，应清理本地记录并成功
	removeMode = "not_exist"
	rmGoneResp, err := client.Post(srv.URL+"/api/hosted/remove", "application/json", strings.NewReader(fmt.Sprintf(`{"accountId":%q,"clientId":"cli-kept","forceRemote":true}`, a.ID)))
	if err != nil {
		t.Fatal(err)
	}
	rmGoneRaw, _ := io.ReadAll(rmGoneResp.Body)
	rmGoneResp.Body.Close()
	if rmGoneResp.StatusCode != 200 {
		t.Fatalf("expected 200 when remove-client reports Client does not exist, got %d %s", rmGoneResp.StatusCode, string(rmGoneRaw))
	}
	if len(allHostedProxies(getHostedAccountState(loadConf(), a.ID))) != 0 {
		t.Fatalf("expected local kept record cleared when remote client does not exist")
	}

	// 5c) 若 /network/proxies 仍返回 401，但 /network/remove-client 正常成功（200），也不被 401 阻断
	if err := updateConf(func(c *savedConf) error {
		setHostedAccountState(c, a.ID, hostedAccountState{
			Proxy: hostedProxyState{Owned: true, Kept: true, ProviderID: "p2", ClientID: "cli-kept-2", Country: "US", HTTPSURL: "https://u:p@198.51.100.89:7143"},
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	removeMode = ""
	rmPassResp, err := client.Post(srv.URL+"/api/hosted/remove", "application/json", strings.NewReader(fmt.Sprintf(`{"accountId":%q,"clientId":"cli-kept-2","forceRemote":true}`, a.ID)))
	if err != nil {
		t.Fatal(err)
	}
	rmPassRaw, _ := io.ReadAll(rmPassResp.Body)
	rmPassResp.Body.Close()
	if rmPassResp.StatusCode != 200 || len(allHostedProxies(getHostedAccountState(loadConf(), a.ID))) != 0 {
		t.Fatalf("expected 200 and local cleanup when remove-client succeeds despite /network/proxies 401, got %d %s", rmPassResp.StatusCode, string(rmPassRaw))
	}
	if len(removedIDs) < 2 || removedIDs[len(removedIDs)-1] != "cli-kept-2" {
		t.Fatalf("expected /network/remove-client called for cli-kept-2, got %v", removedIDs)
	}
}
