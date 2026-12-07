package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestMihomoRulesLoadAndDecompress(t *testing.T) {
	rules, err := loadMihomoRules()
	if err != nil {
		t.Fatalf("loadMihomoRules failed: %v", err)
	}
	if !strings.HasPrefix(rules, "rule-providers:\n  apple-news:\n") {
		t.Fatalf("unexpected rules prefix: %q", rules[:min(len(rules), 120)])
	}
	if !strings.HasSuffix(strings.TrimSpace(rules), "- MATCH,DIRECT") {
		t.Fatalf("expected rules to end with - MATCH,DIRECT")
	}
	rules2, err := loadMihomoRules()
	if err != nil || rules2 != rules {
		t.Fatalf("cached loadMihomoRules mismatch: err=%v len1=%d len2=%d", err, len(rules), len(rules2))
	}
	if _, err := decompressMihomoRules([]byte("not-gzip")); err == nil {
		t.Fatalf("expected error on invalid gzip input")
	}
}

func TestPushClashAndFlClashSubURLClient(t *testing.T) {
	_, s := setupTestEnv(t)
	s.mu.Lock()
	s.country = "Japan"
	s.mu.Unlock()

	origOpen := openURLFn
	t.Cleanup(func() { openURLFn = origOpen })

	var opened []string
	openURLFn = func(u string) error {
		opened = append(opened, u)
		return nil
	}

	cases := []struct {
		name       string
		handler    func(http.ResponseWriter, *http.Request)
		path       string
		wantScheme string
		wantClient string
	}{
		{
			name:       "clash-verge",
			handler:    s.handlePushClash,
			path:       "/api/push-clash?host=192.168.1.10",
			wantScheme: "clash",
			wantClient: "clash",
		},
		{
			name:       "flclash",
			handler:    s.handlePushFlClash,
			path:       "/api/push-flclash?host=192.168.1.10",
			wantScheme: "flclash",
			wantClient: "flclash",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opened = nil
			req := httptest.NewRequest(http.MethodPost, tc.path, nil)
			rec := httptest.NewRecorder()
			tc.handler(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
			}
			var payload map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
				t.Fatalf("invalid json: %v", err)
			}
			if ok, _ := payload["ok"].(bool); !ok {
				t.Fatalf("expected ok=true, got %v", payload)
			}
			subURLStr, _ := payload["subUrl"].(string)
			u, err := url.Parse(subURLStr)
			if err != nil {
				t.Fatalf("invalid subUrl %q: %v", subURLStr, err)
			}
			if got := u.Query().Get("client"); got != tc.wantClient {
				t.Fatalf("subUrl %q client=%q, want %q", subURLStr, got, tc.wantClient)
			}
			if got := u.Query().Get("host"); got != "192.168.1.10" {
				t.Fatalf("subUrl %q host=%q, want 192.168.1.10", subURLStr, got)
			}
			linkStr, _ := payload["link"].(string)
			if !strings.HasPrefix(linkStr, tc.wantScheme+"://install-config?") {
				t.Fatalf("unexpected deep link: %q", linkStr)
			}
			if len(opened) != 1 || opened[0] != linkStr {
				t.Fatalf("expected openURL called with %q, got %v", linkStr, opened)
			}
		})
	}
}

func TestHandleSubMihomoTemplates(t *testing.T) {
	_, s := setupTestEnv(t)
	s.mu.Lock()
	s.country = "Singapore"
	s.mu.Unlock()

	mux := http.NewServeMux()
	mux.HandleFunc("/sub/", s.handleSub)

	// 无效 token 应返回 403
	badReq := httptest.NewRequest(http.MethodGet, "/sub/invalid-token.yaml?client=clash", nil)
	badRec := httptest.NewRecorder()
	mux.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for bad token, got %d", badRec.Code)
	}

	tok := subToken()
	cases := []struct {
		query      string
		wantHeader string
	}{
		{
			query:      "host=10.0.0.8&client=clash",
			wantHeader: "# Client: Clash Verge Rev",
		},
		{
			query:      "host=10.0.0.8&client=flclash",
			wantHeader: "# Client: FlClash",
		},
		{
			query:      "host=10.0.0.8",
			wantHeader: "# Client: Mihomo (Clash Verge Rev / FlClash)",
		},
	}

	wantPortLine := "    port: " + strconv.Itoa(proxyPort)
	wantUserLine := "    username: " + yamlQuote(socksUser)
	wantPassLine := "    password: " + yamlQuote(socksPassword())

	for _, tc := range cases {
		t.Run(tc.query, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/sub/"+tok+".yaml?"+tc.query, nil)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
			}
			body := rec.Body.String()

			if !strings.HasPrefix(body, tc.wantHeader+"\n") {
				t.Fatalf("expected header %q, got %q", tc.wantHeader, strings.SplitN(body, "\n", 2)[0])
			}
			if strings.Contains(body, "REPLACE-WITH-YOUR-MIHOMO-NODES-SUBSCRIPTION") {
				t.Fatalf("placeholder proxy-providers URL must not be present")
			}

			requiredSnippets := []string{
				"# 由 urnetd 生成 — 本地 SOCKS5 节点 + Shadowrocket 黑名单与去广告规则适配",
				"mixed-port: 7897",
				"allow-lan: false",
				"mode: rule",
				"log-level: info",
				"ipv6: false",
				"unified-delay: true",
				"profile:\n  store-selected: true",
				"dns:\n  enable: true\n  ipv6: false\n  enhanced-mode: fake-ip\n  respect-rules: true",
				"default-nameserver:\n    - 223.5.5.5\n    - 119.29.29.29",
				"nameserver:\n    - https://dns.alidns.com/dns-query\n    - https://doh.pub/dns-query",
				"proxy-server-nameserver:\n    - 223.5.5.5\n    - 119.29.29.29",
				"proxies:\n  - name: \"URnetwork-Singapore\"\n    type: socks5\n    server: \"10.0.0.8\"\n" + wantPortLine + "\n" + wantUserLine + "\n" + wantPassLine + "\n    udp: true",
				"proxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - \"URnetwork-Singapore\"\n      - DIRECT\n      - REJECT",
				"rule-providers:\n  apple-news:",
				"  - DOMAIN-SUFFIX,telegram.org,Proxy",
				",REJECT\n",
				"  - RULE-SET,apple-news,Proxy",
			}
			for _, snippet := range requiredSnippets {
				if !strings.Contains(body, snippet) {
					t.Fatalf("subscription missing expected block/line: %q", snippet)
				}
			}
			if !strings.HasSuffix(strings.TrimSpace(body), "- MATCH,DIRECT") {
				t.Fatalf("expected subscription to end with - MATCH,DIRECT")
			}
		})
	}
}

func TestPageClashRulesHint(t *testing.T) {
	if !strings.Contains(page, "内置 Shadowrocket 黑名单分流与去广告规则") {
		t.Fatalf("console page missing updated Clash Verge / FlClash rules hint")
	}
}

func TestHostedProxyYAMLAndMihomoTemplates(t *testing.T) {
	_, s := setupTestEnv(t)

	// Verify hostedProxyYAML credential, IPv6, and invalid scheme handling.
	_, entryFull, err := hostedProxyYAML(hostedProxyState{
		ClientID: "c1", ProviderID: "p1", Country: "GB",
		HTTPSURL: "https://user1:pass1@203.0.113.20:8443",
	})
	if err != nil {
		t.Fatalf("hostedProxyYAML full failed: %v", err)
	}
	for _, want := range []string{
		`type: http`,
		`server: "203.0.113.20"`,
		`port: 8443`,
		`username: "user1"`,
		`password: "pass1"`,
		`tls: true`,
	} {
		if !strings.Contains(entryFull, want) {
			t.Fatalf("entryFull missing %q:\n%s", want, entryFull)
		}
	}

	_, entryUserOnly, err := hostedProxyYAML(hostedProxyState{
		ClientID: "c2", ProviderID: "p2", Country: "US",
		HTTPSURL: "https://onlyuser@203.0.113.21:8443",
	})
	if err != nil {
		t.Fatalf("hostedProxyYAML user-only failed: %v", err)
	}
	if !strings.Contains(entryUserOnly, `username: "onlyuser"`) || strings.Contains(entryUserOnly, "password:") {
		t.Fatalf("unexpected user-only yaml:\n%s", entryUserOnly)
	}

	_, entryNoAuth, err := hostedProxyYAML(hostedProxyState{
		ClientID: "c3", ProviderID: "p3", Country: "JP",
		HTTPSURL: "https://[2001:db8::1]:443",
	})
	if err != nil {
		t.Fatalf("hostedProxyYAML ipv6 no-auth failed: %v", err)
	}
	if !strings.Contains(entryNoAuth, `server: "2001:db8::1"`) || strings.Contains(entryNoAuth, "username:") || strings.Contains(entryNoAuth, "password:") {
		t.Fatalf("unexpected ipv6 no-auth yaml:\n%s", entryNoAuth)
	}

	if _, _, err := hostedProxyYAML(hostedProxyState{HTTPSURL: "http://203.0.113.20:8443"}); err == nil {
		t.Fatalf("expected error for non-https hosted URL")
	}

	// Verify fallback MATCH,Proxy when mihomoRulesFn fails.
	origRulesFn := mihomoRulesFn
	mihomoRulesFn = func() (string, error) { return "", errors.New("rules unavailable") }
	fallbackCfg, err := s.hostedClashYAML(hostedProxyState{
		ClientID: "c1", ProviderID: "p1", Country: "GB", Kept: true,
		HTTPSURL: "https://user1:pass1@203.0.113.20:8443",
	}, "clash")
	mihomoRulesFn = origRulesFn
	if err != nil {
		t.Fatalf("hostedClashYAML fallback failed: %v", err)
	}
	if !strings.HasSuffix(strings.TrimSpace(fallbackCfg), "rules:\n  - MATCH,Proxy") {
		t.Fatalf("expected fallback rules:\n  - MATCH,Proxy, got tail %q", fallbackCfg[max(0, len(fallbackCfg)-60):])
	}

	acctID := "acct-sub-hosted"
	proxy := hostedProxyState{
		Owned:      true,
		ClientID:   "cli-sub-1",
		ProxyID:    "px-sub-1",
		ProviderID: "prov-sub-1",
		Country:    "GB",
		HTTPSURL:   "https://user1:pass1@203.0.113.20:8443",
		Kept:       false,
	}
	if err := updateConf(func(c *savedConf) error {
		setHostedAccountState(c, acctID, hostedAccountState{Proxy: proxy})
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/sub/hosted/", s.handleHostedSub)
	mux.HandleFunc("/sub/", s.handleSub)
	mux.HandleFunc("/api/hosted/clash.yaml", s.handleHostedClash)

	// Invalid token -> 403
	badRec := httptest.NewRecorder()
	mux.ServeHTTP(badRec, httptest.NewRequest(http.MethodGet, "/sub/hosted/invalid-token.yaml?client=clash", nil))
	if badRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for bad hosted sub token, got %d", badRec.Code)
	}

	// Unkept proxy -> 409 on both /sub/hosted and /api/hosted/clash.yaml
	tok := subToken()
	for _, path := range []string{
		"/sub/hosted/" + tok + ".yaml?accountId=" + acctID + "&client=clash",
		"/api/hosted/clash.yaml?accountId=" + acctID + "&client=clash",
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusConflict {
			t.Fatalf("expected 409 for unkept proxy on %s, got %d: %s", path, rec.Code, rec.Body.String())
		}
	}

	// Mark kept and verify all client headers and base config / rules.
	proxy.Kept = true
	if err := updateConf(func(c *savedConf) error {
		setHostedAccountState(c, acctID, hostedAccountState{Proxy: proxy})
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	nodeName := hostedNodeName(proxy)
	cases := []struct {
		endpoint   string
		wantHeader string
	}{
		{"/api/hosted/clash.yaml?accountId=" + acctID + "&client=clash", "# Client: Clash Verge Rev"},
		{"/api/hosted/clash.yaml?accountId=" + acctID + "&client=flclash", "# Client: FlClash"},
		{"/api/hosted/clash.yaml?accountId=" + acctID, "# Client: Mihomo (Clash Verge Rev / FlClash)"},
		{"/sub/hosted/" + tok + ".yaml?accountId=" + acctID + "&client=clash", "# Client: Clash Verge Rev"},
		{"/sub/hosted/" + tok + ".yaml?accountId=" + acctID + "&client=flclash", "# Client: FlClash"},
		{"/sub/hosted/" + tok + ".yaml?accountId=" + acctID, "# Client: Mihomo (Clash Verge Rev / FlClash)"},
	}

	for _, tc := range cases {
		t.Run(tc.endpoint, func(t *testing.T) {
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.endpoint, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
			}
			if ct := rec.Header().Get("Content-Type"); ct != "text/yaml; charset=utf-8" {
				t.Fatalf("unexpected Content-Type: %q", ct)
			}
			if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
				t.Fatalf("unexpected Cache-Control: %q", cc)
			}
			if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, `filename="URnetwork-hosted-GB.yaml"`) {
				t.Fatalf("unexpected Content-Disposition: %q", cd)
			}
			body := rec.Body.String()
			if !strings.HasPrefix(body, tc.wantHeader+"\n") {
				t.Fatalf("expected header %q, got %q", tc.wantHeader, strings.SplitN(body, "\n", 2)[0])
			}
			requiredSnippets := []string{
				"mixed-port: 7897",
				"allow-lan: false",
				"mode: rule",
				"log-level: info",
				"ipv6: false",
				"unified-delay: true",
				"profile:\n  store-selected: true",
				"dns:\n  enable: true\n  ipv6: false\n  enhanced-mode: fake-ip\n  respect-rules: true",
				"default-nameserver:\n    - 223.5.5.5\n    - 119.29.29.29",
				"nameserver:\n    - https://dns.alidns.com/dns-query\n    - https://doh.pub/dns-query",
				"proxy-server-nameserver:\n    - 223.5.5.5\n    - 119.29.29.29",
				"proxies:\n  - name: " + yamlQuote(nodeName) + "\n    type: http\n    server: \"203.0.113.20\"\n    port: 8443\n    username: \"user1\"\n    password: \"pass1\"\n    tls: true",
				"proxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - " + yamlQuote(nodeName) + "\n      - DIRECT\n      - REJECT",
				"rule-providers:\n  apple-news:",
				"  - DOMAIN-SUFFIX,telegram.org,Proxy",
				",REJECT\n",
			}
			for _, snip := range requiredSnippets {
				if !strings.Contains(body, snip) {
					t.Fatalf("hosted mihomo config missing %q", snip)
				}
			}
			if !strings.HasSuffix(strings.TrimSpace(body), "- MATCH,DIRECT") {
				t.Fatalf("expected hosted mihomo config to end with - MATCH,DIRECT")
			}
		})
	}
}

func TestHostedPushClashAndFlClash(t *testing.T) {
	_, s := setupTestEnv(t)
	acctID := "acct-hpush"
	proxy := hostedProxyState{
		Owned:      true,
		ClientID:   "cli-hp-1",
		ProxyID:    "px-hp-1",
		ProviderID: "prov-hp-1",
		Country:    "JP",
		HTTPSURL:   "https://u1:p1@198.51.100.44:8443",
		Kept:       false,
	}
	if err := updateConf(func(c *savedConf) error {
		setHostedAccountState(c, acctID, hostedAccountState{Proxy: proxy})
		return nil
	}); err != nil {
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

	mux := http.NewServeMux()
	mux.HandleFunc("/sub/hosted/", s.handleHostedSub)
	mux.HandleFunc("/sub/", s.handleSub)
	mux.HandleFunc("/api/hosted/push-clash", s.handleHostedPushClash)
	mux.HandleFunc("/api/hosted/push-flclash", s.handleHostedPushFlClash)

	// Unkept -> 409
	for _, ep := range []string{"/api/hosted/push-clash", "/api/hosted/push-flclash"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, ep+"?accountId="+acctID, nil))
		if rec.Code != http.StatusConflict {
			t.Fatalf("expected 409 for unkept %s, got %d", ep, rec.Code)
		}
	}

	// Mark kept
	proxy.Kept = true
	if err := updateConf(func(c *savedConf) error {
		setHostedAccountState(c, acctID, hostedAccountState{Proxy: proxy})
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Unsupported OS -> 501
	supportsAppImportFn = func() bool { return false }
	rec501 := httptest.NewRecorder()
	mux.ServeHTTP(rec501, httptest.NewRequest(http.MethodPost, "/api/hosted/push-clash?accountId="+acctID, nil))
	if rec501.Code != http.StatusNotImplemented {
		t.Fatalf("expected 501 when supportsAppImport=false, got %d: %s", rec501.Code, rec501.Body.String())
	}

	// Supported OS -> 200 and generated subUrl serves matching Mihomo YAML
	supportsAppImportFn = func() bool { return true }
	nodeName := hostedNodeName(proxy)
	for _, tc := range []struct {
		ep         string
		wantScheme string
		wantClient string
		wantHeader string
	}{
		{"/api/hosted/push-clash?accountId=" + acctID, "clash", "clash", "# Client: Clash Verge Rev"},
		{"/api/hosted/push-flclash?accountId=" + acctID, "flclash", "flclash", "# Client: FlClash"},
	} {
		opened = nil
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, tc.ep, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for %s, got %d: %s", tc.ep, rec.Code, rec.Body.String())
		}
		var payload map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatalf("invalid json: %v", err)
		}
		if ok, _ := payload["ok"].(bool); !ok {
			t.Fatalf("expected ok=true, got %v", payload)
		}
		subURLStr, _ := payload["subUrl"].(string)
		u, err := url.Parse(subURLStr)
		if err != nil {
			t.Fatalf("invalid subUrl %q: %v", subURLStr, err)
		}
		if !strings.HasPrefix(u.Path, "/sub/hosted/") || !strings.HasSuffix(u.Path, ".yaml") {
			t.Fatalf("unexpected hosted sub path %q", u.Path)
		}
		if got := u.Query().Get("client"); got != tc.wantClient {
			t.Fatalf("subUrl client=%q, want %q", got, tc.wantClient)
		}
		if got := u.Query().Get("accountId"); got != acctID {
			t.Fatalf("subUrl accountId=%q, want %q", got, acctID)
		}
		linkStr, _ := payload["link"].(string)
		wantPrefix := tc.wantScheme + "://install-config?url=" + url.QueryEscape(subURLStr) + "&name=" + url.QueryEscape(nodeName)
		if linkStr != wantPrefix {
			t.Fatalf("link=%q, want %q", linkStr, wantPrefix)
		}
		if len(opened) != 1 || opened[0] != linkStr {
			t.Fatalf("expected openURLFn called with %q, got %v", linkStr, opened)
		}

		subRec := httptest.NewRecorder()
		mux.ServeHTTP(subRec, httptest.NewRequest(http.MethodGet, u.RequestURI(), nil))
		if subRec.Code != http.StatusOK {
			t.Fatalf("fetching pushed hosted subUrl %s failed: %d %s", u.RequestURI(), subRec.Code, subRec.Body.String())
		}
		if !strings.HasPrefix(subRec.Body.String(), tc.wantHeader+"\n") || !strings.Contains(subRec.Body.String(), yamlQuote(nodeName)) {
			t.Fatalf("fetched hosted subUrl missing expected header or nodeName")
		}
	}
}
