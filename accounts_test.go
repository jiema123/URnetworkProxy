package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func makeTestJWT(networkID, networkName, userID, clientID string, expOffset time.Duration) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	now := time.Now().UTC()
	payloadObj := map[string]any{
		"exp":          now.Add(expOffset).Unix(),
		"iat":          now.Unix(),
		"network_id":   networkID,
		"network_name": networkName,
		"user_id":      userID,
		"client_id":    clientID,
	}
	pb, _ := json.Marshal(payloadObj)
	pld := base64.RawURLEncoding.EncodeToString(pb)
	return hdr + "." + pld + ".sig"
}

func freeTestPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func setupTestEnv(t *testing.T) (dir string, s *Server) {
	t.Helper()
	dir = t.TempDir()
	origConf := confFile
	origAuth := authState
	origBroken := authStateBroken
	origBin := binPath
	origPort := proxyPort
	origAuthCodeFn := authCodeLoginFn
	origPassFn := passwordLoginFn
	origRefreshFn := refreshJwtFn
	origPingFn := directAPIPingFn
	origLiveFn := verifyAccountLiveFn
	origUserEmailFn := fetchNetworkUserEmailFn
	origProbeEndpoints := probeExitEndpoints
	origProbeTransportFn := probeExitTransportFn

	confFile = filepath.Join(dir, "urnetd.json")
	authState = filepath.Join(dir, "auth_state")
	authStateBroken = ""
	binPath = filepath.Join(dir, "missing-socksproxy")
	proxyPort = freeTestPort(t)
	t.Setenv("URNET_SOCKS_PASS", "test-socks-pass")
	t.Setenv("URNET_API_URL", "http://127.0.0.1:1")

	s = NewServer()
	s.probeExitFn = func() (ipInfo, int64, error) {
		return ipInfo{IP: "1.2.3.4", City: "Tokyo", Country: "JP"}, 12, nil
	}

	t.Cleanup(func() {
		s.opMu.Lock()
		s.stopLocked()
		s.opMu.Unlock()
		s.probeWg.Wait()
		confFile = origConf
		authState = origAuth
		authStateBroken = origBroken
		binPath = origBin
		proxyPort = origPort
		authCodeLoginFn = origAuthCodeFn
		passwordLoginFn = origPassFn
		refreshJwtFn = origRefreshFn
		directAPIPingFn = origPingFn
		verifyAccountLiveFn = origLiveFn
		fetchNetworkUserEmailFn = origUserEmailFn
		probeExitEndpoints = origProbeEndpoints
		probeExitTransportFn = origProbeTransportFn
	})
	return dir, s
}

func writeFakeSocksProxy(t *testing.T, dir string, failContains string) string {
	t.Helper()
	script := filepath.Join(dir, "fake_socksproxy.sh")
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
if [ -n %q ] && printf "%%s" "$AUTH" | grep -q %q; then
  echo "401 unauthorized invalid jwt"
  exit 1
fi
echo "socks5 server is listening"
trap 'exit 0' TERM INT
while true; do
  sleep 1
done
`, failContains, failContains)
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return script
}

func TestMigrationAndPasswordEncryption(t *testing.T) {
	dir, s := setupTestEnv(t)
	jwt := makeTestJWT("net-1", "AlphaNet", "user-1", "", 20*24*time.Hour)
	legacyAuth := map[string]any{
		"by_jwt":        jwt,
		"by_client_jwt": jwt,
		"version":       7,
		"generation":    9,
		"instance_id":   "inst-abc",
	}
	b, _ := json.Marshal(legacyAuth)
	if err := os.WriteFile(authState, b, 0o600); err != nil {
		t.Fatal(err)
	}
	legacyConf := savedConf{
		Country:           "Japan",
		UserAuth:          "alice@example.com",
		Password:          "s3cr3t-pass",
		HostedProxy:       hostedProxyState{Owned: true, ClientID: "hc-1", ProviderID: "hp-1", Country: "US", HTTPSURL: "https://u:p@1.2.3.4:443"},
		HostedCreateTimes: []time.Time{time.Now().UTC()},
	}
	if err := saveConf(legacyConf); err != nil {
		t.Fatal(err)
	}

	if err := ensureAccountsMigrated(); err != nil {
		t.Fatalf("migration failed: %v", err)
	}

	c := loadConf()
	if len(c.Accounts) != 1 {
		t.Fatalf("expected 1 migrated account, got %d", len(c.Accounts))
	}
	acct := c.Accounts[0]
	if c.ActiveAccountID != acct.ID || acct.Alias != "AlphaNet" || acct.NetworkID != "net-1" {
		t.Fatalf("unexpected migrated account: %+v active=%s", acct, c.ActiveAccountID)
	}
	if c.UserAuth != "" || c.Password != "" {
		t.Fatalf("legacy plaintext cred fields should be cleared after migration")
	}
	if c.HostedProxy.ClientID != "" || len(c.HostedCreateTimes) != 0 {
		t.Fatalf("legacy hosted fields should be cleared after migration")
	}
	st := getHostedAccountState(c, acct.ID)
	if st.Proxy.ClientID != "hc-1" || len(st.CreateTimes) != 1 {
		t.Fatalf("legacy hosted state not migrated to account: %+v", st)
	}
	// 无面板密码时，密码保持明文兼容并可通过 decryptAccountPassword 读取
	plain, err := decryptAccountPassword(acct.Password, c)
	if err != nil || plain != "s3cr3t-pass" {
		t.Fatalf("decrypt without panel password failed: plain=%q err=%v", plain, err)
	}
	// 验证 .auth_state 保留了 instance_id 等原有字段且权限为 0600
	migratedBytes, err := os.ReadFile(acct.AuthStatePath)
	if err != nil || !strings.Contains(string(migratedBytes), `"instance_id":"inst-abc"`) {
		t.Fatalf("auth_state fields lost during migration: %s err=%v", string(migratedBytes), err)
	}
	if info, err := os.Stat(acct.AuthStatePath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("unexpected auth_state mode: %v err=%v", info.Mode(), err)
	}

	// 设置面板密码后，账号备用密码应自动静态加密，改密码后应自动重加密且仍可解密
	if err := setPassword("panel-pw-1"); err != nil {
		t.Fatalf("setPassword 1 failed: %v", err)
	}
	c1 := loadConf()
	if !strings.HasPrefix(c1.Accounts[0].Password, encPassPrefix) {
		t.Fatalf("expected encrypted password after setPassword, got %q", c1.Accounts[0].Password)
	}
	if dec1, err := decryptAccountPassword(c1.Accounts[0].Password, c1); err != nil || dec1 != "s3cr3t-pass" {
		t.Fatalf("decrypt after setPassword 1 failed: %q err=%v", dec1, err)
	}

	if err := setPassword("panel-pw-2"); err != nil {
		t.Fatalf("setPassword 2 failed: %v", err)
	}
	c2 := loadConf()
	if dec2, err := decryptAccountPassword(c2.Accounts[0].Password, c2); err != nil || dec2 != "s3cr3t-pass" {
		t.Fatalf("decrypt after password rotation failed: %q err=%v", dec2, err)
	}
	_ = s
	_ = dir
}

func TestConcurrentConfigAccess(t *testing.T) {
	setupTestEnv(t)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				_ = updateConf(func(c *savedConf) error {
					c.PublicHost = fmt.Sprintf("10.0.%d.%d", idx, j)
					return nil
				})
				_ = loadConf()
			}
		}(i)
	}
	wg.Wait()
	c := loadConf()
	if !strings.HasPrefix(c.PublicHost, "10.0.") {
		t.Fatalf("unexpected PublicHost after concurrent writes: %q", c.PublicHost)
	}
}

func TestErrorClassifierAndLoadRegions(t *testing.T) {
	setupTestEnv(t)
	if k := classifyHTTPAPIError(401, "invalid jwt", false, false).Kind; k != errKindAuthInvalid {
		t.Fatalf("401 should classify as AuthInvalid, got %q", k)
	}
	if k := classifyHTTPAPIError(429, "too many requests", false, false).Kind; k != errKindRateLimited {
		t.Fatalf("429 should classify as RateLimited, got %q", k)
	}
	if k := classifyHTTPAPIError(400, "", true, false).Kind; k != errKindRateLimited {
		t.Fatalf("client_limit_exceeded should classify as RateLimited, got %q", k)
	}
	if k := classifyHTTPAPIError(403, "account suspended", false, false).Kind; k != errKindBanned {
		t.Fatalf("suspended should classify as Banned, got %q", k)
	}
	if k := classifyHTTPAPIError(403, "pro required", false, true).Kind; k != "" {
		t.Fatalf("upgrade_required should not mark account banned/auth invalid, got %q", k)
	}
	if k := classifyNetworkError(io.EOF).Kind; k != errKindTransientNetwork {
		t.Fatalf("EOF should classify as TransientNetwork, got %q", k)
	}
	if k := classifyProxyLogs("get locations failed err=EOF"); k != errKindTransientNetwork {
		t.Fatalf("proxy EOF log should classify as TransientNetwork, got %q", k)
	}

	// 验证 loadRegions 走 apiBaseURL() 并检查 HTTP 状态码
	_, s := setupTestEnv(t)
	jwt := makeTestJWT("net-r", "RegNet", "u-r", "", 10*24*time.Hour)
	if _, err := s.addOrUpdateAccount("token", jwt, "", "", "reg", 1, true, false, true); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/network/provider-locations" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"invalid jwt"}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	t.Setenv("URNET_API_URL", srv.URL)

	_, err := s.loadRegions(true)
	if err == nil || classifyError(err) != errKindAuthInvalid {
		t.Fatalf("expected AuthInvalid from loadRegions 401, got err=%v kind=%q", err, classifyError(err))
	}
}

func TestPoolRenewalAndHostedIsolation(t *testing.T) {
	_, s := setupTestEnv(t)
	jwtA := makeTestJWT("net-a", "AccA", "u-a", "", 2*24*time.Hour) // 快过期 <= 5 天
	jwtB := makeTestJWT("net-b", "AccB", "u-b", "", 25*24*time.Hour)
	jwtC := makeTestJWT("net-c", "AccC", "u-c", "", 1*24*time.Hour) // disabled

	sumA, err := s.addOrUpdateAccount("token", jwtA, "", "", "AccA", 1, true, false, true)
	if err != nil {
		t.Fatal(err)
	}
	sumB, err := s.addOrUpdateAccount("token", jwtB, "", "", "AccB", 2, true, false, false)
	if err != nil {
		t.Fatal(err)
	}
	sumC, err := s.addOrUpdateAccount("token", jwtC, "", "", "AccC", 3, false, false, false)
	if err != nil {
		t.Fatal(err)
	}

	// 验证 hosted.go 隔离：A 保存 hosted 代理，切到 B 后读取不到 A 的代理
	if err := updateConf(func(c *savedConf) error {
		setHostedAccountState(c, sumA.ID, hostedAccountState{
			Proxy:       hostedProxyState{Owned: true, ClientID: "client-A", ProviderID: "prov-A", Country: "US", HTTPSURL: "https://a:b@1.1.1.1:443"},
			CreateTimes: []time.Time{time.Now().UTC()},
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/network/proxies":
			_, _ = w.Write([]byte(`{"clients":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	t.Setenv("URNET_API_URL", srv.URL)

	if _, err := s.SwitchAccount(sumB.ID, "test"); err != nil {
		t.Fatal(err)
	}
	stB, err := s.hostedStatus()
	if err != nil {
		t.Fatal(err)
	}
	managedB := stB["managed"].(hostedProxyState)
	if managedB.ClientID != "" {
		t.Fatalf("account B should not see account A's hosted proxy, got %+v", managedB)
	}
	if _, err := s.SwitchAccount(sumA.ID, "test_back"); err != nil {
		t.Fatal(err)
	}
	stA, err := s.hostedStatus()
	if err != nil {
		t.Fatal(err)
	}
	if stA["managed"].(hostedProxyState).ClientID != "client-A" {
		t.Fatalf("account A should retain its own hosted proxy")
	}

	// 测试 hosted 限流不触发全局切号
	if err := updateConf(func(c *savedConf) error {
		st := getHostedAccountState(*c, sumA.ID)
		now := time.Now().UTC()
		st.CreateTimes = []time.Time{now, now, now, now, now}
		setHostedAccountState(c, sumA.ID, st)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.createHostedProxy("prov-X", "US"); err == nil {
		t.Fatalf("expected hosted local rate limit error")
	}
	if cur := s.currentActiveAccountID(); cur != sumA.ID {
		t.Fatalf("hosted rate limit must not trigger global account switch: active=%s", cur)
	}

	// 测试后台全池巡检续期：仅续期 enabled 且 <=5 天的账号 A，不动 disabled 账号 C
	renewedNewA := makeTestJWT("net-a", "AccA", "u-a", "", 30*24*time.Hour)
	refreshCalls := map[string]int{}
	refreshJwtFn = func(tok string, info *jwtInfo) (string, error) {
		refreshCalls[info.NetworkID]++
		if info.NetworkID == "net-a" {
			return renewedNewA, nil
		}
		return "", errors.New("unexpected refresh")
	}
	s.renewAccountPool()
	if refreshCalls["net-a"] != 1 || refreshCalls["net-b"] != 0 || refreshCalls["net-c"] != 0 {
		t.Fatalf("unexpected refresh calls: %+v", refreshCalls)
	}
	cAfter := loadConf()
	idxA := findAccountIndex(cAfter.Accounts, sumA.ID)
	tokAfter, _ := readByJwt(cAfter.Accounts[idxA].AuthStatePath)
	if infoAfter, _ := decodeJwt(tokAfter); infoAfter.DaysLeft < 25 {
		t.Fatalf("expected AccA to be renewed to ~30 days, got %d", infoAfter.DaysLeft)
	}
	_ = sumC
}

func TestManualSwitchRollbackAndEpoch(t *testing.T) {
	dir, s := setupTestEnv(t)
	binPath = writeFakeSocksProxy(t, dir, "net-b")

	jwtA := makeTestJWT("net-a", "AccA", "u-a", "", 20*24*time.Hour)
	jwtB := makeTestJWT("net-b", "AccB", "u-b", "", 20*24*time.Hour) // auth_state 路径含 net-b，触发假脚本失败

	sumA, err := s.addOrUpdateAccount("token", jwtA, "", "", "AccA", 1, true, false, true)
	if err != nil {
		t.Fatal(err)
	}
	sumB, err := s.addOrUpdateAccount("token", jwtB, "", "", "AccB", 2, true, false, false)
	if err != nil {
		t.Fatal(err)
	}

	s.opMu.Lock()
	if err := s.startLocked("Japan"); err != nil {
		s.opMu.Unlock()
		t.Fatalf("startLocked A failed: %v", err)
	}
	s.opMu.Unlock()

	epochBefore := s.switchEpoch
	// 切换到会启动失败的账号 B，应自动回滚到账号 A 且代理继续运行
	if _, err := s.SwitchAccount(sumB.ID, "manual_test"); err == nil {
		t.Fatalf("expected SwitchAccount to B to fail")
	}
	if cur := s.currentActiveAccountID(); cur != sumA.ID {
		t.Fatalf("expected rollback to %s, got %s", sumA.ID, cur)
	}
	s.mu.Lock()
	running := s.running
	epochAfter := s.switchEpoch
	s.mu.Unlock()
	if !running {
		t.Fatalf("expected rolled-back account A proxy to be running")
	}
	if epochAfter <= epochBefore {
		t.Fatalf("expected switchEpoch to advance on switch/rollback: before=%d after=%d", epochBefore, epochAfter)
	}

	// 验证旧 epoch 的退出回调在切号后被忽略，不会破坏新账号状态
	s.handleProxyExit(nil, epochBefore, sumA.ID, "Japan")
	s.mu.Lock()
	stillRunning := s.running
	crashes := s.crashes
	s.mu.Unlock()
	if !stillRunning || crashes != 0 {
		t.Fatalf("stale epoch exit handler must be ignored: running=%v crashes=%d", stillRunning, crashes)
	}
}

func TestCLITokenAccountResolution(t *testing.T) {
	_, _ = setupTestEnv(t)
	s := NewServer()
	jwtA := makeTestJWT("net-cli-a", "CliA", "ua", "", 15*24*time.Hour)
	jwtB := makeTestJWT("net-cli-b", "CliB", "ub", "", 15*24*time.Hour)
	sumA, err := s.addOrUpdateAccount("token", jwtA, "", "", "CliA", 1, true, false, true)
	if err != nil {
		t.Fatal(err)
	}
	sumB, err := s.addOrUpdateAccount("token", jwtB, "", "", "CliB", 2, true, false, false)
	if err != nil {
		t.Fatal(err)
	}

	sel, rest := parseTokenAccountFlag([]string{"--account", "CliB", "status"})
	if sel != "CliB" || len(rest) != 1 || rest[0] != "status" {
		t.Fatalf("unexpected parseTokenAccountFlag: sel=%q rest=%v", sel, rest)
	}
	idB, pathB, err := resolveTokenTarget(sel)
	if err != nil || idB != sumB.ID || !strings.HasSuffix(pathB, sumB.ID+".auth_state") {
		t.Fatalf("resolveTokenTarget CliB failed: id=%s path=%s err=%v", idB, pathB, err)
	}
	idDef, pathDef, err := resolveTokenTarget("")
	if err != nil || idDef != sumA.ID || !strings.HasSuffix(pathDef, sumA.ID+".auth_state") {
		t.Fatalf("resolveTokenTarget default failed: id=%s path=%s err=%v", idDef, pathDef, err)
	}
}

func TestAutoSwitchPriorityRoundRobinDebounceCooldownOutageAndBreaker(t *testing.T) {
	dir, s := setupTestEnv(t)
	binPath = writeFakeSocksProxy(t, dir, "never-match")
	directAPIPingFn = func() error { return nil }

	jwt1 := makeTestJWT("net-1", "One", "u1", "", 20*24*time.Hour)
	jwt2 := makeTestJWT("net-2", "Two", "u2", "", 20*24*time.Hour)
	jwt3 := makeTestJWT("net-3", "Three", "u3", "", 20*24*time.Hour)

	a1, _ := s.addOrUpdateAccount("token", jwt1, "", "", "One", 1, true, false, true)
	a2, _ := s.addOrUpdateAccount("token", jwt2, "", "", "Two", 2, true, false, false)
	a3, _ := s.addOrUpdateAccount("token", jwt3, "", "", "Three", 3, true, false, false)

	// 1. 指数退避验证：5m -> 15m -> 60m
	p := defaultAutoSwitchPolicy()
	if d := cooldownDuration(1, p); d != 5*time.Minute {
		t.Fatalf("failures=1 want 5m, got %v", d)
	}
	if d := cooldownDuration(2, p); d != 15*time.Minute {
		t.Fatalf("failures=2 want 15m, got %v", d)
	}
	if d := cooldownDuration(3, p); d != 45*time.Minute {
		t.Fatalf("failures=3 want 45m, got %v", d)
	}
	if d := cooldownDuration(4, p); d != 60*time.Minute {
		t.Fatalf("failures=4 want 60m cap, got %v", d)
	}

	// 2. Priority 模式切换：One 触发 RateLimited -> 应选优先级最高的 Two
	if switched := s.maybeAutoSwitch(a1.ID, "rate_limit", errKindRateLimited); !switched {
		t.Fatalf("expected auto switch from One to Two")
	}
	if cur := s.currentActiveAccountID(); cur != a2.ID {
		t.Fatalf("expected Two (%s), got %s", a2.ID, cur)
	}
	c := loadConf()
	idx1 := findAccountIndex(c.Accounts, a1.ID)
	if c.Accounts[idx1].Status != acctStatusRateLimited || c.Accounts[idx1].CooldownUntil.IsZero() {
		t.Fatalf("expected One in rate_limited cooldown, got %+v", c.Accounts[idx1])
	}

	// 3. 60s 防抖：紧接着再触发一次应被防抖跳过
	if switched := s.maybeAutoSwitch(a2.ID, "second_trigger", errKindRateLimited); switched {
		t.Fatalf("expected debounce to block immediate second auto switch")
	}

	// 4. Round-robin 模式与本地断网防雪崩
	if _, err := s.updateAutoSwitchPolicy(AutoSwitchPolicy{
		Enabled:             true,
		Strategy:            "round_robin",
		DebounceSec:         1,
		ProbeFailThreshold:  3,
		CooldownBaseSec:     300,
		CooldownMaxSec:      3600,
		MaxSwitchesPer10Min: 5,
	}); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.lastAutoSwitchAt = time.Now().Add(-10 * time.Second)
	s.mu.Unlock()

	// 本地断网：directAPIPingFn 返回 EOF 时，handleProbeThreshold 绝不触发切号
	directAPIPingFn = func() error { return classifyNetworkError(io.EOF) }
	s.handleProbeThreshold(a2.ID, 3)
	if cur := s.currentActiveAccountID(); cur != a2.ID {
		t.Fatalf("local outage must not trigger auto switch, active=%s", cur)
	}

	// 网络恢复后触发：round_robin 从 Two 应切到 Three
	directAPIPingFn = func() error { return nil }
	verifyAccountLiveFn = func(tok string) error { return classifyHTTPAPIError(401, "invalid jwt", false, false) }
	s.handleProbeThreshold(a2.ID, 3)
	if cur := s.currentActiveAccountID(); cur != a3.ID {
		t.Fatalf("expected round_robin to switch from Two to Three (%s), got %s", a3.ID, cur)
	}

	// 5. 全池耗尽熔断：此时 One 在冷却中，Two 已 expired，Three 再失效则全池耗尽，应停止代理并设 lastErr
	s.mu.Lock()
	s.lastAutoSwitchAt = time.Now().Add(-10 * time.Second)
	s.mu.Unlock()
	if switched := s.maybeAutoSwitch(a3.ID, "banned_now", errKindBanned); switched {
		t.Fatalf("expected no eligible accounts left")
	}
	s.mu.Lock()
	lastErr := s.lastErr
	running := s.running
	s.mu.Unlock()
	if running || !strings.Contains(lastErr, "熔断") {
		t.Fatalf("expected circuit breaker stop with clear lastErr, running=%v lastErr=%q", running, lastErr)
	}
}

func TestHTTPAPIsSanitizationAndStateVersion(t *testing.T) {
	_, s := setupTestEnv(t)
	if err := setPassword("admin123456"); err != nil {
		t.Fatal(err)
	}
	rawJWT := makeTestJWT("net-sec", "SecNet", "user-sec", "", 15*24*time.Hour)
	passwordLoginFn = func(ua, pw string) (string, string, error) {
		return rawJWT, "SecNet", nil
	}

	// 添加账号（含密码 + JWT + hosted httpsProxyUrl），验证任何账号/状态 API 都不泄漏敏感原文
	sum, err := s.addOrUpdateAccount("password", "", "secret-user@example.com", "super-secret-password", "sec-alias", 1, true, true, true)
	if err != nil {
		t.Fatal(err)
	}
	const secretHostedURL = "https://hosted-user:hosted-pass@9.9.9.9:8443"
	if err := updateConf(func(c *savedConf) error {
		setHostedAccountState(c, sum.ID, hostedAccountState{
			Proxy: hostedProxyState{Owned: true, ClientID: "hc-sec", ProviderID: "hp-sec", Country: "US", HTTPSURL: secretHostedURL},
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/state", s.handleState)
	mux.HandleFunc("/api/token", s.handleToken)
	mux.HandleFunc("/api/accounts", s.handleAccounts)
	mux.HandleFunc("/api/accounts/switch", s.handleAccountSwitch)
	mux.HandleFunc("/api/accounts/policy", s.handleAccountPolicy)
	mux.HandleFunc("/api/accounts/", s.handleAccountItem)

	checkNoSecrets := func(name string, body []byte) {
		t.Helper()
		sBody := string(body)
		for _, forbidden := range []string{rawJWT, "super-secret-password", secretHostedURL} {
			if strings.Contains(sBody, forbidden) {
				t.Fatalf("%s leaked sensitive secret %q in response: %s", name, forbidden, sBody)
			}
		}
	}

	// GET /api/state 包含 version
	req := httptest.NewRequest(http.MethodGet, "/api/state", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("/api/state status=%d", rec.Code)
	}
	checkNoSecrets("/api/state", rec.Body.Bytes())
	var stMap map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &stMap)
	if stMap["version"] != appVersion {
		t.Fatalf("expected version=%s in /api/state, got %v", appVersion, stMap["version"])
	}

	// GET /api/accounts & GET /api/token
	for _, ep := range []string{"/api/accounts", "/api/token"} {
		r := httptest.NewRequest(http.MethodGet, ep, nil)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("%s status=%d", ep, w.Code)
		}
		checkNoSecrets(ep, w.Body.Bytes())
	}

	// PATCH /api/accounts/{id}
	patchBody := bytes.NewBufferString(`{"alias":"renamed-sec","priority":2,"enabled":false}`)
	rPatch := httptest.NewRequest(http.MethodPatch, "/api/accounts/"+sum.ID, patchBody)
	wPatch := httptest.NewRecorder()
	mux.ServeHTTP(wPatch, rPatch)
	if wPatch.Code != 200 {
		t.Fatalf("PATCH status=%d body=%s", wPatch.Code, wPatch.Body.String())
	}
	checkNoSecrets("PATCH /api/accounts", wPatch.Body.Bytes())

	// PUT /api/accounts/policy
	putBody := bytes.NewBufferString(`{"enabled":true,"strategy":"round_robin","debounceSec":45,"probeFailThreshold":4,"cooldownBaseSec":300,"cooldownMaxSec":3600,"maxSwitchesPer10Min":4}`)
	rPut := httptest.NewRequest(http.MethodPut, "/api/accounts/policy", putBody)
	wPut := httptest.NewRecorder()
	mux.ServeHTTP(wPut, rPut)
	if wPut.Code != 200 {
		t.Fatalf("PUT policy status=%d body=%s", wPut.Code, wPut.Body.String())
	}

	// POST /api/accounts/switch (用重命名后的别名)
	swBody := bytes.NewBufferString(`{"target":"renamed-sec"}`)
	rSw := httptest.NewRequest(http.MethodPost, "/api/accounts/switch", swBody)
	wSw := httptest.NewRecorder()
	mux.ServeHTTP(wSw, rSw)
	if wSw.Code != 200 {
		t.Fatalf("POST switch status=%d body=%s", wSw.Code, wSw.Body.String())
	}
	checkNoSecrets("POST /api/accounts/switch", wSw.Body.Bytes())

	// DELETE /api/accounts/{id}
	rDel := httptest.NewRequest(http.MethodDelete, "/api/accounts/"+sum.ID, nil)
	wDel := httptest.NewRecorder()
	mux.ServeHTTP(wDel, rDel)
	if wDel.Code != 200 {
		t.Fatalf("DELETE status=%d body=%s", wDel.Code, wDel.Body.String())
	}
	_, _, rem := s.listAccountSummaries()
	if len(rem) != 0 {
		t.Fatalf("expected 0 accounts after delete, got %d", len(rem))
	}
	_ = io.Discard
}

func TestClassifyNoFalsePositiveAndStartupTimeoutNotRateLimited(t *testing.T) {
	falseRateLimitSamples := []string{
		"I1207 16:02:23.429235   52079 transfer.go:10656] contract wait",
		"I1207 16:02:23.401235   40123 egress_dial.go:306] port=4290 pid=401",
		"启动超时，socksproxy 在 25 秒内没有报告监听状态。\n[socksproxy] I1207 16:02:23.429235   52079 transfer.go:10] wait",
		"启动超时：socksproxy 已读到凭据，但启动阶段请求 URnetwork API 失败（日志含 EOF）\nI1207 16:02:23.429235 52079 get locations failed err=EOF",
		"socksproxy 在启动完成前退出（exit status 1）\nI1207 16:02:23.429235 40199 api attempts exhausted dial tcp 1.2.3.4:443: i/o timeout",
	}
	for _, sample := range falseRateLimitSamples {
		if k := classifyProxyLogs(sample); k == errKindRateLimited || k == errKindAuthInvalid {
			t.Fatalf("classifyProxyLogs false positive on %q -> %q", sample, k)
		}
		if k := classifyError(errors.New(sample)); k == errKindRateLimited || k == errKindAuthInvalid {
			t.Fatalf("classifyError false positive on %q -> %q", sample, k)
		}
	}

	// 启动超时与退出超时应归类为瞬态网络，绝不标记 RateLimited
	if k := classifyError(errors.New("启动超时：I1207 16:02:23.429235 get locations failed err=EOF")); k != errKindTransientNetwork {
		t.Fatalf("expected TransientNetwork for startup timeout EOF, got %q", k)
	}
	if k := classifyError(errors.New("启动超时，socksproxy 在 25 秒内没有报告监听状态\nI1207 16:02:23.429235")); k != errKindTransientNetwork {
		t.Fatalf("expected TransientNetwork for 25s startup timeout, got %q", k)
	}

	// 真实 HTTP 429 / 401 状态码与语义短语仍能正确分类
	trueRateLimit := []string{
		"URnetwork API HTTP 429",
		"status=429 Too Many Requests",
		"code 429 rate limit exceeded",
		"HTTP/1.1 429",
		"client quota exceeded",
	}
	for _, sample := range trueRateLimit {
		if k := classifyError(errors.New(sample)); k != errKindRateLimited {
			t.Fatalf("classifyError missed RateLimited on %q -> %q", sample, k)
		}
		if k := classifyProxyLogs(sample); k != errKindRateLimited {
			t.Fatalf("classifyProxyLogs missed RateLimited on %q -> %q", sample, k)
		}
	}
	trueAuthInvalid := []string{
		"URnetwork API HTTP 401",
		"status=401 Unauthorized",
		"HTTP/2 401",
		"401 Unauthorized",
		"invalid jwt",
	}
	for _, sample := range trueAuthInvalid {
		if k := classifyError(errors.New(sample)); k != errKindAuthInvalid {
			t.Fatalf("classifyError missed AuthInvalid on %q -> %q", sample, k)
		}
		if k := classifyProxyLogs(sample); k != errKindAuthInvalid {
			t.Fatalf("classifyProxyLogs missed AuthInvalid on %q -> %q", sample, k)
		}
	}

	// 验证 maybeAutoSwitch 目标账号启动超时（含 .429235 时间戳）时，绝不把目标账号标记为 RateLimited 或写入冷却
	dir, s := setupTestEnv(t)
	timeoutScript := filepath.Join(dir, "timeout_socksproxy.sh")
	scriptBody := `#!/bin/sh
AUTH=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--auth-state" ]; then
    AUTH="$2"
    shift 2
  else
    shift
  fi
done
if printf "%s" "$AUTH" | grep -q "net-b"; then
  echo "I1207 16:02:23.429235   52079 api.go:1] get locations failed err=EOF"
  exit 1
fi
echo "socks5 server is listening"
trap 'exit 0' TERM INT
while true; do
  sleep 1
done
`
	if err := os.WriteFile(timeoutScript, []byte(scriptBody), 0o755); err != nil {
		t.Fatal(err)
	}
	binPath = timeoutScript

	a1, _ := s.addOrUpdateAccount("token", makeTestJWT("net-a", "AccA", "ua", "", 20*24*time.Hour), "", "", "AccA", 1, true, false, true)
	a2, _ := s.addOrUpdateAccount("token", makeTestJWT("net-b", "AccB", "ub", "", 20*24*time.Hour), "", "", "AccB", 2, true, false, false)

	s.opMu.Lock()
	if err := s.startLocked("Japan"); err != nil {
		s.opMu.Unlock()
		t.Fatalf("startLocked A failed: %v", err)
	}
	s.opMu.Unlock()

	if switched := s.maybeAutoSwitch(a1.ID, "rate_limit", errKindRateLimited); switched {
		t.Fatalf("expected switch to B to fail on startup EOF")
	}
	c := loadConf()
	idxB := findAccountIndex(c.Accounts, a2.ID)
	if c.Accounts[idxB].Status == acctStatusRateLimited || !c.Accounts[idxB].CooldownUntil.IsZero() {
		t.Fatalf("target account B must NOT be marked RateLimited/cooled on startup transient EOF/429-timestamp, got %+v", c.Accounts[idxB])
	}
}

func TestProbeExitFallbackAndHTTPStatusValidation(t *testing.T) {
	setupTestEnv(t)

	// 1. 第一源返回 HTTP 429（ipinfo.io 常见限流），第二源返回 200 bringyour 格式 -> 成功回退，不触发 probe_failed
	srv1 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":"rate limit"}`))
	}))
	defer srv1.Close()

	srv2 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"info":{"ip":"203.0.113.88","location":{"city":"Tokyo","country":{"code":"JP","name":"Japan"}}}}`))
	}))
	defer srv2.Close()

	// 第三源仅做兜底（若前两源都失败则命中 ipify 格式）
	srv3 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ip":"198.51.100.77"}`))
	}))
	defer srv3.Close()

	probeExitTransportFn = func() http.RoundTripper {
		// 使用 srv2 的 TLS 客户端验证：若代码仍硬编码 ServerName="ipinfo.io" 会在不同 TLS 服务端 SNI 校验失败
		return srv2.Client().Transport
	}
	// 同一个 test CA 证书池由每个 httptest.NewTLSServer 各自生成，使用带 InsecureSkipVerify 的克隆传输来测多主机回退与 SNI
	baseTr := srv2.Client().Transport.(*http.Transport).Clone()
	baseTr.TLSClientConfig.InsecureSkipVerify = true
	probeExitTransportFn = func() http.RoundTripper { return baseTr }

	probeExitEndpoints = []probeEndpoint{
		{URL: srv1.URL, Format: "ipinfo"},
		{URL: srv2.URL, Format: "bringyour"},
		{URL: srv3.URL, Format: "ipify"},
	}

	info, _, err := probeExit()
	if err != nil {
		t.Fatalf("expected probeExit fallback to succeed, got err=%v", err)
	}
	if info.IP != "203.0.113.88" || info.City != "Tokyo" || info.Country != "Japan" {
		t.Fatalf("unexpected bringyour probe result: %+v", info)
	}

	// 2. 前两源均失败（429 + 空 IP 200），第三源 ipify 返回 200 -> 成功回退
	srvEmpty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"info":{"ip":""}}`))
	}))
	defer srvEmpty.Close()

	probeExitEndpoints = []probeEndpoint{
		{URL: srv1.URL, Format: "ipinfo"},
		{URL: srvEmpty.URL, Format: "bringyour"},
		{URL: srv3.URL, Format: "ipify"},
	}
	info2, _, err := probeExit()
	if err != nil {
		t.Fatalf("expected fallback to ipify to succeed, got err=%v", err)
	}
	if info2.IP != "198.51.100.77" {
		t.Fatalf("expected ipify IP 198.51.100.77, got %+v", info2)
	}
}

func TestHandleProbeThresholdHealthyJWTReconnectsWithoutCooldown(t *testing.T) {
	dir, s := setupTestEnv(t)
	binPath = writeFakeSocksProxy(t, dir, "never-match")
	directAPIPingFn = func() error { return nil }
	verifyAccountLiveFn = func(tok string) error { return nil } // 凭据完全健康

	a1, _ := s.addOrUpdateAccount("token", makeTestJWT("net-1", "One", "u1", "", 20*24*time.Hour), "", "", "One", 1, true, false, true)
	a2, _ := s.addOrUpdateAccount("token", makeTestJWT("net-2", "Two", "u2", "", 20*24*time.Hour), "", "", "Two", 2, true, false, false)

	s.opMu.Lock()
	if err := s.startLocked("Japan"); err != nil {
		s.opMu.Unlock()
		t.Fatalf("startLocked failed: %v", err)
	}
	s.opMu.Unlock()

	s.mu.Lock()
	pidBefore := s.pid
	s.consecutiveProbeFails = 3
	s.mu.Unlock()

	s.handleProbeThreshold(a1.ID, 3)

	if cur := s.currentActiveAccountID(); cur != a1.ID {
		t.Fatalf("healthy JWT must NOT switch away from %s, got %s (other=%s)", a1.ID, cur, a2.ID)
	}
	c := loadConf()
	idx1 := findAccountIndex(c.Accounts, a1.ID)
	if c.Accounts[idx1].Status == acctStatusRateLimited || !c.Accounts[idx1].CooldownUntil.IsZero() {
		t.Fatalf("healthy JWT must NOT be marked RateLimited or put in cooldown: %+v", c.Accounts[idx1])
	}
	s.mu.Lock()
	pidAfter := s.pid
	running := s.running
	failsAfter := s.consecutiveProbeFails
	s.mu.Unlock()
	if !running || pidAfter == 0 || pidAfter == pidBefore {
		t.Fatalf("expected same-account socksproxy restart with new pid: running=%v before=%d after=%d", running, pidBefore, pidAfter)
	}
	if failsAfter != 0 {
		t.Fatalf("expected consecutiveProbeFails reset to 0 after reconnect, got %d", failsAfter)
	}
	if !strings.Contains(s.tailLog(20), "同账号重连以切换新出口") {
		t.Fatalf("expected reconnect log note, got:\n%s", s.tailLog(20))
	}

	// 60 秒防抖内再次触发不应重启进程
	s.handleProbeThreshold(a1.ID, 3)
	s.mu.Lock()
	pidDebounce := s.pid
	s.mu.Unlock()
	if pidDebounce != pidAfter {
		t.Fatalf("expected 60s reconnect cooldown to skip immediate second restart: before=%d after=%d", pidAfter, pidDebounce)
	}
}

func TestCooldownAutoHealInSummaryProbeAndCheck(t *testing.T) {
	_, s := setupTestEnv(t)
	a1, _ := s.addOrUpdateAccount("token", makeTestJWT("net-1", "One", "u1", "", 20*24*time.Hour), "", "", "One", 1, true, false, true)

	// 1. CooldownUntil 已过期时，buildAccountSummary 立即展示 healthy 且 CooldownUntil=nil
	expiredAcct := Account{
		ID:            a1.ID,
		Alias:         a1.Alias,
		Enabled:       true,
		AuthStatePath: filepath.Join(filepath.Dir(confFile), "accounts", a1.ID+".auth_state"),
		Status:        acctStatusRateLimited,
		CooldownUntil: time.Now().UTC().Add(-1 * time.Minute),
	}
	sumExpired := buildAccountSummary(expiredAcct, a1.ID)
	if sumExpired.Status != acctStatusHealthy || sumExpired.CooldownUntil != nil {
		t.Fatalf("expected expired cooldown summary to auto-heal to healthy, got status=%s cooldown=%v", sumExpired.Status, sumExpired.CooldownUntil)
	}

	// 2. 活跃账号处于未过期 rate_limited 状态时，refreshExit() 探测成功应立即自愈落盘为 healthy
	if err := updateConf(func(c *savedConf) error {
		idx := findAccountIndex(c.Accounts, a1.ID)
		c.Accounts[idx].Status = acctStatusRateLimited
		c.Accounts[idx].CooldownUntil = time.Now().UTC().Add(15 * time.Minute)
		c.Accounts[idx].ConsecutiveFailures = 2
		c.Accounts[idx].LastErrorCode = errKindRateLimited
		c.Accounts[idx].LastError = "probe_failed_3"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.activeAccountID = a1.ID
	s.mu.Unlock()
	s.probeExitFn = func() (ipInfo, int64, error) {
		return ipInfo{IP: "203.0.113.9", City: "Osaka", Country: "Japan"}, 18, nil
	}
	s.refreshExit()

	cAfterProbe := loadConf()
	healed := cAfterProbe.Accounts[findAccountIndex(cAfterProbe.Accounts, a1.ID)]
	if healed.Status != acctStatusHealthy || !healed.CooldownUntil.IsZero() || healed.ConsecutiveFailures != 0 || healed.LastErrorCode != "" || healed.LastError != "" {
		t.Fatalf("expected refreshExit() success to self-heal active account, got %+v", healed)
	}

	// 3. checkOneAccount 成功时应清除 CooldownUntil
	if err := updateConf(func(c *savedConf) error {
		idx := findAccountIndex(c.Accounts, a1.ID)
		c.Accounts[idx].Status = acctStatusRateLimited
		c.Accounts[idx].CooldownUntil = time.Now().UTC().Add(10 * time.Minute)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	verifyAccountLiveFn = func(tok string) error { return nil }
	sumChecked, err := s.checkOneAccount(a1.ID)
	if err != nil {
		t.Fatalf("checkOneAccount failed: %v", err)
	}
	if sumChecked.Status != acctStatusHealthy || sumChecked.CooldownUntil != nil {
		t.Fatalf("expected checkOneAccount to clear CooldownUntil and heal status, got %+v", sumChecked)
	}
}

func TestMaybeAutoSwitchKeepsRunningOnCooldownExhaustion(t *testing.T) {
	dir, s := setupTestEnv(t)
	binPath = writeFakeSocksProxy(t, dir, "never-match")

	a1, _ := s.addOrUpdateAccount("token", makeTestJWT("net-1", "One", "u1", "", 20*24*time.Hour), "", "", "One", 1, true, false, true)
	a2, _ := s.addOrUpdateAccount("token", makeTestJWT("net-2", "Two", "u2", "", 20*24*time.Hour), "", "", "Two", 2, true, false, false)

	// 让 a2 处于冷却期，只剩运行中的 a1
	if err := updateConf(func(c *savedConf) error {
		idx2 := findAccountIndex(c.Accounts, a2.ID)
		c.Accounts[idx2].Status = acctStatusRateLimited
		c.Accounts[idx2].CooldownUntil = time.Now().UTC().Add(10 * time.Minute)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	s.opMu.Lock()
	if err := s.startLocked("Japan"); err != nil {
		s.opMu.Unlock()
		t.Fatalf("startLocked failed: %v", err)
	}
	s.opMu.Unlock()

	// 当 RateLimited 触发且全池均在冷却时，若当前代理仍在运行且 JWT 有效，应保底继续运行而非 stopLocked
	if switched := s.maybeAutoSwitch(a1.ID, "rate_limit_exhausted", errKindRateLimited); switched {
		t.Fatalf("expected no switch when all backups cooling")
	}
	s.mu.Lock()
	runningAfterRateLimit := s.running
	s.mu.Unlock()
	if !runningAfterRateLimit {
		t.Fatalf("expected proxy to keep running in fallback mode on RateLimited pool exhaustion")
	}
	if !strings.Contains(s.tailLog(20), "保留当前连接继续保底运行") {
		t.Fatalf("expected fallback keepalive log, got:\n%s", s.tailLog(20))
	}

	// 而致命 Banned / AuthInvalid 在全池耗尽时仍必须触发熔断停止
	s.mu.Lock()
	s.lastAutoSwitchAt = time.Now().Add(-2 * time.Minute)
	s.mu.Unlock()
	if switched := s.maybeAutoSwitch(a1.ID, "banned_exhausted", errKindBanned); switched {
		t.Fatalf("expected no switch on banned exhaustion")
	}
	s.mu.Lock()
	runningAfterBan := s.running
	lastErr := s.lastErr
	s.mu.Unlock()
	if runningAfterBan || !strings.Contains(lastErr, "熔断") {
		t.Fatalf("expected circuit-breaker stop on Banned exhaustion, running=%v lastErr=%q", runningAfterBan, lastErr)
	}
}

func TestAccountEmailSyncEditAndHasCredSafety(t *testing.T) {
	_, s := setupTestEnv(t)
	if err := setPassword("panel-pw-email"); err != nil {
		t.Fatal(err)
	}

	jwtAuthCode := makeTestJWT("net-mrfang", "mrfang66", "user-mrfang", "", 20*24*time.Hour)
	jwtPass := makeTestJWT("net-muse3", "muse003jie", "user-muse3", "", 20*24*time.Hour)

	authCodeLoginFn = func(code string) (string, error) {
		return jwtAuthCode, nil
	}
	passwordLoginFn = func(ua, pw string) (string, string, error) {
		return jwtPass, "muse003jie", nil
	}

	userEndpoint401 := false
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		switch r.URL.Path {
		case "/network/provider-locations":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"locations":[]}`))
		case "/network/user":
			if userEndpoint401 && tok == jwtAuthCode {
				http.Error(w, "Not authorized.", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if tok == jwtAuthCode {
				_, _ = w.Write([]byte(`{"network_user":{"user_id":"user-mrfang","auth_type":"google","user_auth":"mrfang@gmail.com","sso_auths":[{"auth_type":"google","user_auth":"mrfang@gmail.com"}]}}`))
				return
			}
			_, _ = w.Write([]byte(`{"network_user":{"user_id":"user-muse3","auth_type":"password","user_auth":"muse-003@justnow.uk"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer api.Close()
	t.Setenv("URNET_API_URL", api.URL)

	// 1. auth_code 账号自动从 /network/user 同步邮箱，且不误置 HasCred=true
	sumCode, err := s.addOrUpdateAccount("auth_code", "one-time", "", "", "mrfang66", 1, true, false, true)
	if err != nil {
		t.Fatal(err)
	}
	if sumCode.HasCred {
		t.Fatalf("auth_code account must have HasCred=false")
	}
	if sumCode.UserAuth != "mr***@gmail.com" {
		t.Fatalf("expected masked userAuth mr***@gmail.com, got %q", sumCode.UserAuth)
	}

	// 2. GET /api/accounts 默认脱敏、?reveal=1 返回 userAuthFull
	mux := http.NewServeMux()
	mux.HandleFunc("/api/accounts", s.handleAccounts)
	mux.HandleFunc("/api/accounts/", s.handleAccountItem)

	recMasked := httptest.NewRecorder()
	mux.ServeHTTP(recMasked, httptest.NewRequest(http.MethodGet, "/api/accounts", nil))
	if recMasked.Code != 200 || strings.Contains(recMasked.Body.String(), "mrfang@gmail.com") {
		t.Fatalf("GET /api/accounts should mask email by default, got %d %s", recMasked.Code, recMasked.Body.String())
	}

	recReveal := httptest.NewRecorder()
	mux.ServeHTTP(recReveal, httptest.NewRequest(http.MethodGet, "/api/accounts?reveal=1", nil))
	if recReveal.Code != 200 || !strings.Contains(recReveal.Body.String(), `"userAuthFull":"mrfang@gmail.com"`) {
		t.Fatalf("GET /api/accounts?reveal=1 missing full email: %d %s", recReveal.Code, recReveal.Body.String())
	}

	// 3. PATCH /api/accounts/{id} 编辑与清空邮箱备注不破坏 HasCred=false
	patchEmail := httptest.NewRequest(http.MethodPatch, "/api/accounts/"+sumCode.ID+"?reveal=1", strings.NewReader(`{"userAuth":"remark@example.com"}`))
	recPatch := httptest.NewRecorder()
	mux.ServeHTTP(recPatch, patchEmail)
	if recPatch.Code != 200 || !strings.Contains(recPatch.Body.String(), `"userAuthFull":"remark@example.com"`) || !strings.Contains(recPatch.Body.String(), `"hasCred":false`) {
		t.Fatalf("PATCH userAuth failed: %d %s", recPatch.Code, recPatch.Body.String())
	}

	patchClear := httptest.NewRequest(http.MethodPatch, "/api/accounts/"+sumCode.ID+"?reveal=1", strings.NewReader(`{"userAuth":""}`))
	recClear := httptest.NewRecorder()
	mux.ServeHTTP(recClear, patchClear)
	if recClear.Code != 200 || strings.Contains(recClear.Body.String(), "remark@example.com") {
		t.Fatalf("PATCH clear userAuth failed: %d %s", recClear.Code, recClear.Body.String())
	}

	// 4. password 账号编辑 alias / userAuth 不覆盖或破坏加密 Password 与 HasCred
	sumPass, err := s.addOrUpdateAccount("password", "", "muse-003@justnow.uk", "pw-muse-123", "muse003jie", 2, true, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if !sumPass.HasCred {
		t.Fatalf("expected HasCred=true for password account")
	}
	recPassAlias := httptest.NewRecorder()
	mux.ServeHTTP(recPassAlias, httptest.NewRequest(http.MethodPatch, "/api/accounts/"+sumPass.ID, strings.NewReader(`{"alias":"muse003-renamed"}`)))
	if recPassAlias.Code != 200 {
		t.Fatalf("PATCH alias failed: %d", recPassAlias.Code)
	}
	recPassEmail := httptest.NewRecorder()
	mux.ServeHTTP(recPassEmail, httptest.NewRequest(http.MethodPatch, "/api/accounts/"+sumPass.ID+"?reveal=1", strings.NewReader(`{"userAuth":"muse-003-alt@justnow.uk"}`)))
	if recPassEmail.Code != 200 || !strings.Contains(recPassEmail.Body.String(), `"hasCred":true`) {
		t.Fatalf("PATCH password account userAuth broke HasCred: %d %s", recPassEmail.Code, recPassEmail.Body.String())
	}
	confNow := loadConf()
	pAcct := confNow.Accounts[findAccountIndex(confNow.Accounts, sumPass.ID)]
	plain, decErr := decryptAccountPassword(pAcct.Password, confNow)
	if decErr != nil || plain != "pw-muse-123" || pAcct.UserAuth != "muse-003-alt@justnow.uk" {
		t.Fatalf("password credential corrupted after PATCH: plain=%q err=%v ua=%q", plain, decErr, pAcct.UserAuth)
	}

	// 5. /network/provider-locations 200 但 /network/user 返回纯文本 401 Not authorized. 时应判为 AuthInvalid
	userEndpoint401 = true
	checked, err := s.checkOneAccount(sumCode.ID)
	if err != nil {
		t.Fatal(err)
	}
	if checked.Status != acctStatusExpired || checked.LastErrorCode != errKindAuthInvalid || !strings.Contains(checked.LastError, "Not authorized.") {
		t.Fatalf("expected AuthInvalid/expired from /network/user 401, got %+v", checked)
	}
}
