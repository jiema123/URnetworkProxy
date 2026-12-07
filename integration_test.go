package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

func buildTestMux(s *Server) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			s.handleLoginPost(w, r)
			return
		}
		s.handleLoginPage(w, r)
	})
	mux.HandleFunc("/api/login", s.handleLoginPost)
	mux.HandleFunc("/api/state", s.authWrap(s.handleState))
	mux.HandleFunc("/api/regions", s.authWrap(s.handleRegions))
	mux.HandleFunc("/api/token", s.authWrap(s.handleToken))
	mux.HandleFunc("/api/accounts", s.authWrap(s.handleAccounts))
	mux.HandleFunc("/api/accounts/switch", s.authWrap(s.handleAccountSwitch))
	mux.HandleFunc("/api/accounts/check", s.authWrap(s.handleAccountCheck))
	mux.HandleFunc("/api/accounts/policy", s.authWrap(s.handleAccountPolicy))
	mux.HandleFunc("/sub/hosted/", s.handleHostedSub)
	mux.HandleFunc("/sub/", s.handleSub)
	mux.HandleFunc("/api/accounts/", s.authWrap(s.handleAccountItem))
	mux.HandleFunc("/api/hosted/status", s.authWrap(s.handleHostedStatus))
	mux.HandleFunc("/api/hosted/keep", s.authWrap(s.handleHostedKeep))
	mux.HandleFunc("/api/hosted/clash.yaml", s.authWrap(s.handleHostedClash))
	mux.HandleFunc("/api/hosted/shadowrocket", s.authWrap(s.handleHostedShadowrocket))
	mux.HandleFunc("/api/hosted/qr", s.authWrap(s.handleHostedQR))
	mux.HandleFunc("/api/hosted/push-shadowrocket", s.authWrap(s.handleHostedPushShadowrocket))
	mux.HandleFunc("/api/hosted/push-clash", s.authWrap(s.handleHostedPushClash))
	mux.HandleFunc("/api/hosted/push-flclash", s.authWrap(s.handleHostedPushFlClash))
	mux.HandleFunc("/", s.authWrap(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(page))
	}))
	return mux
}

func writeRecordingSocksProxy(t *testing.T, dir, logFile, failSubstring string) string {
	t.Helper()
	script := filepath.Join(dir, "rec_socksproxy.sh")
	body := fmt.Sprintf(`#!/bin/sh
AUTH=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--auth-state" ]; then
    AUTH="$2"
    shift 2
  else
    shift
  fi
done
echo "$AUTH" >> %q
if [ -n %q ] && printf "%%s" "$AUTH" | grep -q %q; then
  echo "401 unauthorized invalid jwt"
  exit 1
fi
echo "socks5 server is listening"
trap 'exit 0' TERM INT
while true; do
  sleep 1
done
`, logFile, failSubstring, failSubstring)
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return script
}

func TestE2EMultiAccountSwitchUIAndAutoSwitch(t *testing.T) {
	dir, s := setupTestEnv(t)
	if err := setPassword("panel-pass-123"); err != nil {
		t.Fatal(err)
	}

	spawnLog := filepath.Join(dir, "socksproxy_spawns.log")
	binPath = writeRecordingSocksProxy(t, dir, spawnLog, "net-fail")

	jwtA := makeTestJWT("net-alpha", "AlphaNet", "ua", "", 20*24*time.Hour)
	jwtB := makeTestJWT("net-beta", "BetaNet", "ub", "", 20*24*time.Hour)
	jwtC := makeTestJWT("net-fail", "FailNet", "uc", "", 20*24*time.Hour)

	var mu sync.Mutex
	seenTokens := []string{}
	regionsByToken := map[string]string{
		jwtA: `{"locations":[{"location_type":"country","name":"Japan","provider_count":10}]}`,
		jwtB: `{"locations":[{"location_type":"country","name":"Singapore","provider_count":20}]}`,
	}
	failTokenA := false

	mockAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/code-login":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"by_jwt":"` + jwtB + `"}`))
		case "/auth/login-with-password":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"network":{"by_jwt":"` + jwtC + `","name":"FailNet"}}`))
		case "/network/provider-locations":
			tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			mu.Lock()
			seenTokens = append(seenTokens, tok)
			fA := failTokenA
			mu.Unlock()
			if tok == jwtA && fA {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":{"message":"invalid jwt"}}`))
				return
			}
			if body, ok := regionsByToken[tok]; ok {
				_, _ = w.Write([]byte(body))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"invalid jwt"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockAPI.Close()
	t.Setenv("URNET_API_URL", mockAPI.URL)

	panelSrv := httptest.NewServer(buildTestMux(s))
	defer panelSrv.Close()

	// 未登录访问 /api/accounts 应返回 401
	unauthResp, err := http.Get(panelSrv.URL + "/api/accounts")
	if err != nil {
		t.Fatal(err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /api/accounts, got %d", unauthResp.StatusCode)
	}

	// 登录获取真实 HMAC session cookie
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	loginResp, err := client.Post(panelSrv.URL+"/api/login", "application/json", bytes.NewBufferString(`{"password":"panel-pass-123"}`))
	if err != nil {
		t.Fatal(err)
	}
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("panel login failed: %d", loginResp.StatusCode)
	}

	// 1. 验证 GET / 带 cookie 返回 200 且包含账号管理视图与前后端契约关键 DOM/API
	htmlResp, err := client.Get(panelSrv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	htmlBytes, _ := io.ReadAll(htmlResp.Body)
	htmlResp.Body.Close()
	if htmlResp.StatusCode != http.StatusOK {
		t.Fatalf("GET / failed: %d", htmlResp.StatusCode)
	}
	htmlStr := string(htmlBytes)
	for _, needle := range []string{`id="view-accounts"`, `id="top-acct-sel"`, `id="acct-list"`, `id="pol-save"`, `id="hosted-acct"`, `/api/accounts/switch`, `/api/accounts/policy`, `/api/accounts/check`} {
		if !strings.Contains(htmlStr, needle) {
			t.Fatalf("rendered console page missing %q", needle)
		}
	}

	// 2. 通过 HTTP API 添加 3 个账号（token / auth_code / password）
	postJSON := func(path, payload string) (int, map[string]any) {
		resp, err := client.Post(panelSrv.URL+path, "application/json", bytes.NewBufferString(payload))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		var out map[string]any
		_ = json.Unmarshal(b, &out)
		return resp.StatusCode, out
	}

	code1, _ := postJSON("/api/accounts", fmt.Sprintf(`{"mode":"token","token":%q,"alias":"Alpha","priority":1,"activate":true}`, jwtA))
	code2, _ := postJSON("/api/accounts", `{"mode":"auth_code","code":"one-time-code","alias":"Beta","priority":2}`)
	code3, _ := postJSON("/api/accounts", `{"mode":"password","userAuth":"c@example.com","password":"pwC","alias":"GammaFail","priority":3,"remember":true}`)
	if code1 != 200 || code2 != 200 || code3 != 200 {
		t.Fatalf("unexpected account creation status codes: %d %d %d", code1, code2, code3)
	}

	// 验证独立 auth_state 文件权限 0600 与目录权限 0700
	if stDir, err := os.Stat(accountsDir()); err != nil || stDir.Mode().Perm() != 0o700 {
		t.Fatalf("expected accountsDir mode 0700, got %v err=%v", stDir.Mode(), err)
	}
	confNow := loadConf()
	if len(confNow.Accounts) != 3 {
		t.Fatalf("expected 3 accounts, got %d", len(confNow.Accounts))
	}
	for _, a := range confNow.Accounts {
		st, err := os.Stat(a.AuthStatePath)
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 on %s, got %v err=%v", a.AuthStatePath, st.Mode(), err)
		}
	}

	// 启动代理（账号 Alpha）
	s.opMu.Lock()
	if err := s.startLocked("Japan"); err != nil {
		s.opMu.Unlock()
		t.Fatalf("initial startLocked failed: %v", err)
	}
	s.opMu.Unlock()

	// 3. 手动切换至 BetaNet：检查假 socksproxy 收到 net-beta.auth_state 且地区缓存刷新到 BetaNet 地区列表
	swCode, _ := postJSON("/api/accounts/switch", `{"target":"Beta"}`)
	if swCode != 200 {
		t.Fatalf("manual switch to Beta failed: %d", swCode)
	}
	deadline := time.Now().Add(3 * time.Second)
	var spawnText string
	for time.Now().Before(deadline) {
		b, _ := os.ReadFile(spawnLog)
		spawnText = string(b)
		if strings.Contains(spawnText, "net-beta.auth_state") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.Contains(spawnText, "net-alpha.auth_state") || !strings.Contains(spawnText, "net-beta.auth_state") {
		t.Fatalf("expected both alpha and beta auth_state spawns, log:\n%s", spawnText)
	}
	regResp, err := client.Get(panelSrv.URL + "/api/regions")
	if err != nil {
		t.Fatal(err)
	}
	regBytes, _ := io.ReadAll(regResp.Body)
	regResp.Body.Close()
	if !strings.Contains(string(regBytes), "Singapore") {
		t.Fatalf("expected refreshed Beta regions (Singapore), got %s", string(regBytes))
	}

	// 手动切换到必然启动失败的 GammaFail：应报错并自动回滚到 BetaNet
	swFailCode, _ := postJSON("/api/accounts/switch", `{"target":"GammaFail"}`)
	if swFailCode != http.StatusConflict {
		t.Fatalf("expected 409 on failed switch to GammaFail, got %d", swFailCode)
	}
	if cur := s.currentActiveAccountID(); cur != "net-beta" {
		t.Fatalf("expected rollback to net-beta, got %s", cur)
	}

	// 4. 自动切换端到端：切回 Alpha 后，Mock API 返回 401 -> 自动切换至 Beta（GammaFail 启动失败或禁用时）
	// 先禁用 GammaFail 以便测试稳定验证 Alpha -> Beta 与防抖/断网/熔断
	reqDis, _ := http.NewRequest(http.MethodPatch, panelSrv.URL+"/api/accounts/net-fail", bytes.NewBufferString(`{"enabled":false}`))
	reqDis.Header.Set("Content-Type", "application/json")
	respDis, err := client.Do(reqDis)
	if err != nil {
		t.Fatal(err)
	}
	respDis.Body.Close()

	if swBack, _ := postJSON("/api/accounts/switch", `{"target":"Alpha"}`); swBack != 200 {
		t.Fatalf("switch back to Alpha failed: %d", swBack)
	}
	mu.Lock()
	failTokenA = true
	mu.Unlock()

	// loadRegions 命中 401 -> 触发自动切换至 Beta
	regFailResp, err := client.Get(panelSrv.URL + "/api/regions?refresh=1")
	if err != nil {
		t.Fatal(err)
	}
	regFailResp.Body.Close()
	deadline2 := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline2) {
		if s.currentActiveAccountID() == "net-beta" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if cur := s.currentActiveAccountID(); cur != "net-beta" {
		t.Fatalf("expected auto-switch from Alpha 401 to net-beta, got %s", cur)
	}

	// 60s 防抖期间再触发一次应保持 net-beta
	if switched := s.maybeAutoSwitch("net-beta", "debounce_check", errKindRateLimited); switched {
		t.Fatalf("expected 60s debounce to block immediate auto-switch")
	}

	// 本地断网（关闭 mockAPI 使 directAPIPingFn 返回 connection refused / EOF）不误切号
	mockAPI.Close()
	s.mu.Lock()
	s.lastAutoSwitchAt = time.Now().Add(-2 * time.Minute)
	s.mu.Unlock()
	s.handleProbeThreshold("net-beta", 3)
	if cur := s.currentActiveAccountID(); cur != "net-beta" {
		t.Fatalf("local outage must not trigger auto-switch, got %s", cur)
	}

	// 绕过本地断网探测，触发全池耗尽熔断
	directAPIPingFn = func() error { return nil }
	s.maybeAutoSwitch("net-beta", "final_exhaustion", errKindBanned)
	s.mu.Lock()
	finalRunning := s.running
	finalErr := s.lastErr
	s.mu.Unlock()
	if finalRunning || !strings.Contains(finalErr, "熔断") {
		t.Fatalf("expected circuit breaker stop on pool exhaustion, running=%v err=%q", finalRunning, finalErr)
	}
}

func stripJSStringLiterals(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	isIdent := func(c byte) bool {
		return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '$'
	}
	var quote byte
	inRegex := false
	inRegexClass := false
	escaped := false
	var prevNonSpace byte
	var prevWord strings.Builder
	for i := 0; i < len(src); i++ {
		ch := src[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == quote {
				quote = 0
				prevNonSpace = '"'
				b.WriteByte(' ')
			}
			continue
		}
		if inRegex {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '[' {
				inRegexClass = true
				continue
			}
			if ch == ']' && inRegexClass {
				inRegexClass = false
				continue
			}
			if ch == '/' && !inRegexClass {
				inRegex = false
				prevNonSpace = '/'
				b.WriteByte(' ')
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			prevWord.Reset()
			b.WriteByte(' ')
			continue
		}
		if ch == '/' {
			word := prevWord.String()
			if prevNonSpace == 0 || strings.ContainsRune("(,=:[!&|?{};\n+-*~%^<>", rune(prevNonSpace)) ||
				word == "return" || word == "throw" || word == "typeof" || word == "case" {
				inRegex = true
				inRegexClass = false
				prevWord.Reset()
				b.WriteByte(' ')
				continue
			}
		}
		if isIdent(ch) {
			prevWord.WriteByte(ch)
		} else if ch != ' ' && ch != '\t' && ch != '\r' {
			prevWord.Reset()
		}
		if ch != ' ' && ch != '\t' && ch != '\r' {
			prevNonSpace = ch
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func TestPageInlineScriptContracts(t *testing.T) {
	startTag := "<script>"
	endTag := "</script>"
	sIdx := strings.Index(page, startTag)
	if sIdx < 0 {
		t.Fatal("page missing <script> tag")
	}
	rest := page[sIdx+len(startTag):]
	eIdx := strings.Index(rest, endTag)
	if eIdx < 0 {
		t.Fatal("page missing </script> tag")
	}
	script := rest[:eIdx]

	declRe := regexp.MustCompile(`(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(`)
	declared := map[string]bool{}
	for _, m := range declRe.FindAllStringSubmatch(script, -1) {
		declared[m[1]] = true
	}

	for _, fn := range []string{"get", "req", "post", "postWithStatus"} {
		if !declared[fn] {
			t.Fatalf("inline script missing required helper declaration %q", fn)
		}
	}
	if !strings.Contains(script, `function post(u,b){return req('POST',u,b||{})}`) {
		t.Fatalf("inline script post(u,b) helper does not match expected JSON POST wrapper")
	}

	// 验证所有非内置的裸函数调用在脚本内都有对应函数声明，防止遗漏或误删前端辅助函数
	builtins := map[string]bool{
		"if": true, "for": true, "while": true, "switch": true, "catch": true,
		"function": true, "return": true, "typeof": true, "new": true, "throw": true,
		"fetch": true, "confirm": true, "prompt": true, "encodeURIComponent": true,
		"parseInt": true, "Number": true, "String": true, "Error": true,
		"Date": true, "Math": true, "JSON": true, "Promise": true,
		"setTimeout": true, "setInterval": true, "getComputedStyle": true,
	}
	isIdent := func(c byte) bool {
		return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '$'
	}

	cleaned := stripJSStringLiterals(script)
	callRe := regexp.MustCompile(`([A-Za-z_$][A-Za-z0-9_$]*)\s*\(`)
	var missing []string
	seenMissing := map[string]bool{}
	for _, loc := range callRe.FindAllStringSubmatchIndex(cleaned, -1) {
		start, end := loc[2], loc[3]
		if start > 0 && (cleaned[start-1] == '.' || isIdent(cleaned[start-1])) {
			continue
		}
		name := cleaned[start:end]
		if builtins[name] || declared[name] || seenMissing[name] {
			continue
		}
		seenMissing[name] = true
		missing = append(missing, name)
	}
	if len(missing) > 0 {
		t.Fatalf("inline script calls undeclared functions: %v", missing)
	}

	for _, id := range []string{
		"hosted-push-sr",
		"hosted-push-clash",
		"hosted-push-flclash",
		"hosted-clash",
		"hosted-flclash",
		"hosted-qr-box",
		"hosted-qr",
		"hosted-sr-uri",
		"hosted-copy-sr",
	} {
		if !strings.Contains(page, id) {
			t.Fatalf("console page missing hosted export element id %q", id)
		}
	}
}

func TestE2EHostedExportAuthAndSubFlow(t *testing.T) {
	_, s := setupTestEnv(t)
	if err := setPassword("panel-pass-hosted-e2e"); err != nil {
		t.Fatal(err)
	}
	jwt := makeTestJWT("net-he2e", "HostedE2ENet", "u1", "", 20*24*time.Hour)
	acct, err := s.addOrUpdateAccount("token", jwt, "", "", "MainHosted", 1, true, false, true)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	checks := make([]hostedCheck, 6)
	for i := range checks {
		checks[i] = hostedCheck{
			At:            now.Add(time.Duration(i) * time.Second),
			IP:            "203.0.113.55",
			CountryCode:   "SG",
			HTTPSStatus:   200,
			DownloadBytes: 1024,
		}
	}
	proxy := hostedProxyState{
		Owned:            true,
		ClientID:         "cli-e2e-1",
		ProxyID:          "px-e2e-1",
		ProviderID:       "prov-e2e-1",
		Country:          "SG",
		HTTPSURL:         "https://userE2E:passE2E@198.51.100.88:8443",
		MinDownloadBytes: 512,
		Checks:           checks,
		Kept:             false,
	}
	if err := updateConf(func(c *savedConf) error {
		setHostedAccountState(c, acct.ID, hostedAccountState{Proxy: proxy})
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

	panelSrv := httptest.NewServer(buildTestMux(s))
	defer panelSrv.Close()

	// Unauthenticated /api/hosted/* endpoints must return 401; bad /sub/hosted/ token must return 403.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/hosted/clash.yaml"},
		{http.MethodGet, "/api/hosted/shadowrocket"},
		{http.MethodGet, "/api/hosted/qr"},
		{http.MethodPost, "/api/hosted/push-shadowrocket"},
		{http.MethodPost, "/api/hosted/push-clash"},
		{http.MethodPost, "/api/hosted/push-flclash"},
	} {
		var resp *http.Response
		if tc.method == http.MethodPost {
			resp, err = http.Post(panelSrv.URL+tc.path, "application/json", bytes.NewBufferString("{}"))
		} else {
			resp, err = http.Get(panelSrv.URL + tc.path)
		}
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 for unauthenticated %s %s, got %d", tc.method, tc.path, resp.StatusCode)
		}
	}
	badSubResp, err := http.Get(panelSrv.URL + "/sub/hosted/wrong-token.yaml?client=clash")
	if err != nil {
		t.Fatal(err)
	}
	badSubResp.Body.Close()
	if badSubResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for bad /sub/hosted token, got %d", badSubResp.StatusCode)
	}

	// Authenticate panel session.
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	loginResp, err := client.Post(panelSrv.URL+"/api/login", "application/json", bytes.NewBufferString(`{"password":"panel-pass-hosted-e2e"}`))
	if err != nil {
		t.Fatal(err)
	}
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: %d", loginResp.StatusCode)
	}

	// Unkept proxy -> 409 across all hosted export endpoints.
	for _, ep := range []string{"/api/hosted/clash.yaml", "/api/hosted/shadowrocket", "/api/hosted/qr"} {
		r, err := client.Get(panelSrv.URL + ep)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusConflict {
			t.Fatalf("expected 409 before keep for %s, got %d", ep, r.StatusCode)
		}
	}

	// Force keep, then exercise all export, QR, push, and unauthenticated token subscription flows.
	keepResp, err := client.Post(panelSrv.URL+"/api/hosted/keep", "application/json", bytes.NewBufferString(fmt.Sprintf(`{"accountId":%q,"force":true}`, acct.ID)))
	if err != nil {
		t.Fatal(err)
	}
	keepResp.Body.Close()
	if keepResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on force keep, got %d", keepResp.StatusCode)
	}

	// 1. /api/hosted/qr
	qrResp, err := client.Get(panelSrv.URL + "/api/hosted/qr?accountId=" + url.QueryEscape(acct.ID))
	if err != nil {
		t.Fatal(err)
	}
	qrRaw, _ := io.ReadAll(qrResp.Body)
	qrResp.Body.Close()
	if qrResp.StatusCode != http.StatusOK || qrResp.Header.Get("Content-Type") != "image/png" || len(qrRaw) < 8 || string(qrRaw[:8]) != "\x89PNG\r\n\x1a\n" {
		t.Fatalf("unexpected /api/hosted/qr response: status=%d ct=%q len=%d", qrResp.StatusCode, qrResp.Header.Get("Content-Type"), len(qrRaw))
	}

	// 2. /api/hosted/push-shadowrocket
	srPushResp, err := client.Post(panelSrv.URL+"/api/hosted/push-shadowrocket?accountId="+url.QueryEscape(acct.ID), "application/json", bytes.NewBufferString("{}"))
	if err != nil {
		t.Fatal(err)
	}
	var srPushPayload map[string]any
	if err := json.NewDecoder(srPushResp.Body).Decode(&srPushPayload); err != nil {
		srPushResp.Body.Close()
		t.Fatal(err)
	}
	srPushResp.Body.Close()
	if srPushResp.StatusCode != http.StatusOK || srPushPayload["ok"] != true {
		t.Fatalf("unexpected push-shadowrocket response: %d %+v", srPushResp.StatusCode, srPushPayload)
	}

	// 3. /api/hosted/push-clash & /api/hosted/push-flclash + unauthenticated token sub fetch
	for _, tc := range []struct {
		ep         string
		wantHeader string
	}{
		{"/api/hosted/push-clash?accountId=" + url.QueryEscape(acct.ID), "# Client: Clash Verge Rev"},
		{"/api/hosted/push-flclash?accountId=" + url.QueryEscape(acct.ID), "# Client: FlClash"},
	} {
		opened = nil
		pResp, err := client.Post(panelSrv.URL+tc.ep, "application/json", bytes.NewBufferString("{}"))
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
			t.Fatalf("expected 200 ok for %s, got %d %+v", tc.ep, pResp.StatusCode, payload)
		}
		if len(opened) != 1 || opened[0] != payload["link"] {
			t.Fatalf("expected openURL called with %v, got %v", payload["link"], opened)
		}
		subU, err := url.Parse(payload["subUrl"].(string))
		if err != nil {
			t.Fatal(err)
		}
		// Fetch WITHOUT cookie jar (simulating Clash Verge / FlClash client pulling subscription)
		subResp, err := http.Get(panelSrv.URL + subU.RequestURI())
		if err != nil {
			t.Fatal(err)
		}
		subBody, _ := io.ReadAll(subResp.Body)
		subResp.Body.Close()
		if subResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on token sub fetch, got %d: %s", subResp.StatusCode, string(subBody))
		}
		bodyStr := string(subBody)
		if !strings.HasPrefix(bodyStr, tc.wantHeader+"\n") || !strings.Contains(bodyStr, `server: "198.51.100.88"`) || !strings.Contains(bodyStr, `username: "userE2E"`) || !strings.Contains(bodyStr, `password: "passE2E"`) || !strings.HasSuffix(strings.TrimSpace(bodyStr), "- MATCH,DIRECT") {
			t.Fatalf("unexpected sub YAML content for %s", tc.ep)
		}
	}
}
