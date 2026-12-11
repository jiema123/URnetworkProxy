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
	mux.HandleFunc("/sub/hosted/family/", s.handleHostedFamilySub)
	mux.HandleFunc("/sub/hosted/", s.handleHostedSub)
	mux.HandleFunc("/api/hosted/family", s.authWrap(s.handleHostedFamily))
	mux.HandleFunc("/api/hosted/family/export", s.authWrap(s.handleHostedFamilyExport))
	mux.HandleFunc("/api/hosted/family/import", s.authWrap(s.handleHostedFamilyImport))
	mux.HandleFunc("/api/hosted/family/clash.yaml", s.authWrap(s.handleHostedFamilyClash))
	mux.HandleFunc("/api/hosted/family/push-clash", s.authWrap(s.handleHostedFamilyPushClash))
	mux.HandleFunc("/api/hosted/family/push-flclash", s.authWrap(s.handleHostedFamilyPushFlClash))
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
		`/api/hosted/family/clash.yaml`,
		`/api/hosted/family/push-clash`,
		`/api/hosted/family/push-flclash`,
		`id="family-clash-bar"`,
		`id="family-clash-dl"`,
		`id="family-flclash-dl"`,
		`id="family-push-clash"`,
		`id="family-push-flclash"`,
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

func TestHostedFamilyClashSummaryAndPush(t *testing.T) {
	_, s := setupTestEnv(t)
	if err := setPassword("pass-fam-clash"); err != nil {
		t.Fatal(err)
	}
	jwtA := makeTestJWT("net-fc-a", "FamilyNetA", "ufc-a", "", 20*24*time.Hour)
	jwtB := makeTestJWT("net-fc-b", "FamilyNetB", "ufc-b", "", 20*24*time.Hour)
	a, err := s.addOrUpdateAccount("token", jwtA, "", "", "Alpha", 1, true, false, true)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.addOrUpdateAccount("token", jwtB, "", "", "Beta", 2, true, false, false)
	if err != nil {
		t.Fatal(err)
	}

	origOpen := openURLFn
	origSupport := supportsAppImportFn
	t.Cleanup(func() {
		openURLFn = origOpen
		supportsAppImportFn = origSupport
	})
	var opened []string
	openURLFn = func(u string) error {
		opened = append(opened, u)
		return nil
	}
	supportsAppImportFn = func() bool { return true }

	srv := httptest.NewServer(buildFamilyTestMux(s))
	defer srv.Close()

	// 1. Unauthenticated /api/hosted/family/* -> 401; bad /sub/hosted/family token -> 403
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/hosted/family/clash.yaml"},
		{http.MethodPost, "/api/hosted/family/push-clash"},
		{http.MethodPost, "/api/hosted/family/push-flclash"},
	} {
		var resp *http.Response
		if tc.method == http.MethodPost {
			resp, err = http.Post(srv.URL+tc.path, "application/json", strings.NewReader("{}"))
		} else {
			resp, err = http.Get(srv.URL + tc.path)
		}
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 for unauthenticated %s %s, got %d", tc.method, tc.path, resp.StatusCode)
		}
	}
	badSub, err := http.Get(srv.URL + "/sub/hosted/family/bad-token.yaml?client=clash")
	if err != nil {
		t.Fatal(err)
	}
	badSub.Body.Close()
	if badSub.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for invalid /sub/hosted/family token, got %d", badSub.StatusCode)
	}

	// Authenticate
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	lr, err := client.Post(srv.URL+"/api/login", "application/json", strings.NewReader(`{"password":"pass-fam-clash"}`))
	if err != nil {
		t.Fatal(err)
	}
	lr.Body.Close()

	// 2. Only unkept record present -> default kept export returns 409 (no empty proxy-groups)
	if err := updateConf(func(c *savedConf) error {
		setHostedAccountState(c, a.ID, hostedAccountState{
			Proxy: hostedProxyState{
				Owned:      true,
				Kept:       false,
				ProviderID: "prov-unkept",
				ClientID:   "cli-unkept-1",
				Country:    "US",
				HTTPSURL:   "https://u_unkept:pw_unkept@198.51.100.99:7143",
				Checks:     []hostedCheck{{IP: "198.51.100.99", CountryCode: "US", City: "Austin", HTTPSStatus: 200, DownloadBytes: 1 << 20}},
			},
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	tok := subToken()
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/hosted/family/clash.yaml?client=clash"},
		{http.MethodGet, "/sub/hosted/family/" + tok + ".yaml?client=flclash"},
		{http.MethodPost, "/api/hosted/family/push-clash"},
		{http.MethodPost, "/api/hosted/family/push-flclash"},
	} {
		var r *http.Response
		if tc.method == http.MethodPost {
			r, err = client.Post(srv.URL+tc.path, "application/json", strings.NewReader("{}"))
		} else {
			r, err = client.Get(srv.URL + tc.path)
		}
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if r.StatusCode != http.StatusConflict {
			t.Fatalf("expected 409 when no kept records on %s, got %d: %s", tc.path, r.StatusCode, string(raw))
		}
	}

	// Invalid scope -> 400
	badScopeResp, err := client.Get(srv.URL + "/api/hosted/family/clash.yaml?scope=invalid")
	if err != nil {
		t.Fatal(err)
	}
	badScopeResp.Body.Close()
	if badScopeResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid scope, got %d", badScopeResp.StatusCode)
	}

	// 3. Seed multi-account, multi-proxy, same-country/IP collision, plus an invalid-URL kept record
	if err := updateConf(func(c *savedConf) error {
		setHostedAccountState(c, a.ID, hostedAccountState{
			Proxy: hostedProxyState{
				Owned:      true,
				Kept:       true,
				ProviderID: "prov-a1",
				ClientID:   "01a24f4f-1d88-7cfd-b3ac-2b0760c588bf",
				Country:    "GB",
				HTTPSURL:   "https://user_gb1:pass_gb1@203.0.113.10:7143?sni=edge.example.com",
				Checks:     []hostedCheck{{IP: "198.51.100.10", CountryCode: "GB", City: "London", HTTPSStatus: 200, DownloadBytes: 1 << 20}},
			},
			Proxies: []hostedProxyState{
				{
					Owned:      false,
					Kept:       false,
					ProviderID: "prov-a2",
					ClientID:   "cli-pending-2",
					Country:    "JP",
					HTTPSURL:   "https://user_jp_pend:pass_jp_pend@203.0.113.11:7143",
					Checks:     []hostedCheck{{IP: "198.51.100.11", CountryCode: "JP", City: "Tokyo", HTTPSStatus: 200, DownloadBytes: 1 << 20}},
				},
				{
					Owned:      false,
					Kept:       true,
					ProviderID: "prov-broken",
					ClientID:   "cli-broken",
					Country:    "DE",
					HTTPSURL:   "http://secret_broken_user:secret_broken_pw@203.0.113.99:8080",
				},
				{
					Owned:      false,
					Kept:       true,
					ProviderID: "prov-a3",
					ClientID:   "01a24f4f-1d88-7cfd-b3ac-2b0761c588bf", // same alias, country, city, IP, and last 6 chars as prov-a1 -> tests collision fallback
					Country:    "GB",
					HTTPSURL:   "https://user_gb3:pass_gb3@203.0.113.13:7143",
					Checks:     []hostedCheck{{IP: "198.51.100.10", CountryCode: "GB", City: "London", HTTPSStatus: 200, DownloadBytes: 1 << 20}},
				},
			},
		})
		setHostedAccountState(c, b.ID, hostedAccountState{
			Proxy: hostedProxyState{
				Owned:      true,
				Kept:       true,
				ProviderID: "prov-b1",
				ClientID:   "01a254ca-027d-a2f3-01ad-b74ebfc588bf",
				Country:    "GB",
				HTTPSURL:   "https://user_gb2:pass_gb2@203.0.113.12:7161",
				Checks:     []hostedCheck{{IP: "198.51.100.10", CountryCode: "GB", City: "London", HTTPSStatus: 200, DownloadBytes: 1 << 20}},
			},
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Verify both Clash Verge & FlClash downloads
	for _, tc := range []struct {
		endpoint   string
		wantHeader string
	}{
		{"/api/hosted/family/clash.yaml?client=clash", "# Client: Clash Verge Rev"},
		{"/api/hosted/family/clash.yaml?client=flclash", "# Client: FlClash"},
		{"/sub/hosted/family/" + tok + ".yaml?client=clash", "# Client: Clash Verge Rev"},
		{"/sub/hosted/family/" + tok + ".yaml?client=flclash", "# Client: FlClash"},
	} {
		var resp *http.Response
		if strings.HasPrefix(tc.endpoint, "/api/") {
			resp, err = client.Get(srv.URL + tc.endpoint)
		} else {
			resp, err = http.Get(srv.URL + tc.endpoint)
		}
		if err != nil {
			t.Fatal(err)
		}
		bodyBytes, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s expected 200, got %d: %s", tc.endpoint, resp.StatusCode, string(bodyBytes))
		}
		if ct := resp.Header.Get("Content-Type"); ct != "text/yaml; charset=utf-8" {
			t.Fatalf("%s unexpected Content-Type: %q", tc.endpoint, ct)
		}
		if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, `filename="URnetwork-family.yaml"`) {
			t.Fatalf("%s unexpected Content-Disposition: %q", tc.endpoint, cd)
		}
		body := string(bodyBytes)
		if !strings.HasPrefix(body, tc.wantHeader+"\n") {
			t.Fatalf("%s missing header %q", tc.endpoint, tc.wantHeader)
		}
		for _, want := range []string{
			"mixed-port: 7897",
			"server: \"203.0.113.10\"",
			"username: \"user_gb1\"",
			"password: \"pass_gb1\"",
			"sni: \"edge.example.com\"",
			"server: \"203.0.113.12\"",
			"username: \"user_gb2\"",
			"password: \"pass_gb2\"",
			"- name: Proxy",
			"- name: \"自动测速\"",
			"type: url-test",
			"- name: \"故障转移\"",
			"type: fallback",
			"rule-providers:\n  apple-news:",
			"- MATCH,DIRECT",
		} {
			if !strings.Contains(body, want) {
				t.Fatalf("%s missing expected YAML snippet %q", tc.endpoint, want)
			}
		}
		// Unkept JP proxy and invalid http:// proxy must NOT be included
		if strings.Contains(body, "203.0.113.11") || strings.Contains(body, "secret_broken_pw") {
			t.Fatalf("%s included unkept or invalid proxy", tc.endpoint)
		}
		// Verify proxy names are unique (3 GB nodes: a1, a3 colliding on Alpha+London+IP+c588bf, and b1 on Beta)
		var proxyNames []string
		seenNames := map[string]bool{}
		for _, line := range strings.Split(body, "\n") {
			if strings.HasPrefix(line, "  - name: ") && strings.Contains(line, "GB") {
				n := strings.TrimPrefix(line, "  - name: ")
				if seenNames[n] {
					t.Fatalf("%s duplicate proxy name %q", tc.endpoint, n)
				}
				seenNames[n] = true
				proxyNames = append(proxyNames, n)
			}
		}
		if len(proxyNames) != 3 {
			t.Fatalf("%s expected 3 distinct GB proxy names, got %v", tc.endpoint, proxyNames)
		}
	}

	// 4. scope=all includes unkept valid proxy; q=Tokyo filters to it
	allResp, err := client.Get(srv.URL + "/api/hosted/family/clash.yaml?client=clash&scope=all&q=Tokyo")
	if err != nil {
		t.Fatal(err)
	}
	allBytes, _ := io.ReadAll(allResp.Body)
	allResp.Body.Close()
	if allResp.StatusCode != http.StatusOK || !strings.Contains(string(allBytes), "203.0.113.11") || strings.Contains(string(allBytes), "203.0.113.10") {
		t.Fatalf("scope=all&q=Tokyo filter mismatch: %d", allResp.StatusCode)
	}
	if cd := allResp.Header.Get("Content-Disposition"); !strings.Contains(cd, `filename="URnetwork-family-all.yaml"`) {
		t.Fatalf("unexpected filename for scope=all: %q", cd)
	}

	// 5. includeLocal=1 appends local SOCKS5 node into proxies & Proxy group only
	localResp, err := client.Get(srv.URL + "/api/hosted/family/clash.yaml?client=clash&includeLocal=1&host=10.0.0.9")
	if err != nil {
		t.Fatal(err)
	}
	localBytes, _ := io.ReadAll(localResp.Body)
	localResp.Body.Close()
	if localResp.StatusCode != http.StatusOK || !strings.Contains(string(localBytes), "type: socks5\n    server: \"10.0.0.9\"") {
		t.Fatalf("expected local socks5 node when includeLocal=1: %d", localResp.StatusCode)
	}

	// 6. Push Clash & FlClash (501 when unsupported, 200 + working subUrl when supported)
	supportsAppImportFn = func() bool { return false }
	rec501, err := client.Post(srv.URL+"/api/hosted/family/push-clash", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	rec501.Body.Close()
	if rec501.StatusCode != http.StatusNotImplemented {
		t.Fatalf("expected 501 when supportsAppImport=false, got %d", rec501.StatusCode)
	}

	supportsAppImportFn = func() bool { return true }
	for _, tc := range []struct {
		ep         string
		wantScheme string
		wantClient string
		wantHeader string
	}{
		{"/api/hosted/family/push-clash", "clash", "clash", "# Client: Clash Verge Rev"},
		{"/api/hosted/family/push-flclash", "flclash", "flclash", "# Client: FlClash"},
	} {
		opened = nil
		pResp, err := client.Post(srv.URL+tc.ep, "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		var payload map[string]any
		if err := json.NewDecoder(pResp.Body).Decode(&payload); err != nil {
			pResp.Body.Close()
			t.Fatal(err)
		}
		pResp.Body.Close()
		if pResp.StatusCode != http.StatusOK || payload["ok"] != true {
			t.Fatalf("%s failed: %d %+v", tc.ep, pResp.StatusCode, payload)
		}
		subStr, _ := payload["subUrl"].(string)
		subU, err := url.Parse(subStr)
		if err != nil {
			t.Fatalf("invalid subUrl %q: %v", subStr, err)
		}
		if !strings.HasPrefix(subU.Path, "/sub/hosted/family/") || subU.Query().Get("client") != tc.wantClient {
			t.Fatalf("unexpected subUrl %q", subStr)
		}
		linkStr, _ := payload["link"].(string)
		if !strings.HasPrefix(linkStr, tc.wantScheme+"://install-config?") || len(opened) != 1 || opened[0] != linkStr {
			t.Fatalf("unexpected deep link %q / opened %v", linkStr, opened)
		}

		// Fetch without auth cookie (simulating Clash Verge / FlClash client)
		subFetch, err := http.Get(srv.URL + subU.RequestURI())
		if err != nil {
			t.Fatal(err)
		}
		subBody, _ := io.ReadAll(subFetch.Body)
		subFetch.Body.Close()
		if subFetch.StatusCode != http.StatusOK || !strings.HasPrefix(string(subBody), tc.wantHeader+"\n") || !strings.Contains(string(subBody), "203.0.113.10") || !strings.Contains(string(subBody), "203.0.113.12") {
			t.Fatalf("subUrl fetch failed for %s: %d", tc.ep, subFetch.StatusCode)
		}
	}

	// Verify server logs never contain plaintext proxy passwords
	for _, line := range s.logs.Tail(200) {
		for _, secret := range []string{"pass_gb1", "pass_gb2", "pass_jp_pend", "secret_broken_pw"} {
			if strings.Contains(line, secret) {
				t.Fatalf("server logs leaked proxy secret %q: %s", secret, line)
			}
		}
	}
}
