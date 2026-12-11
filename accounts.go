package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---------- 错误分类 ----------

const (
	errKindAuthInvalid      = "AuthInvalid"
	errKindRateLimited      = "RateLimited"
	errKindBanned           = "Banned"
	errKindTransientNetwork = "TransientNetwork"
)

// apiError 表示带结构化分类的 URnetwork 接口错误，用于驱动健康状态与自动切换边界。
type apiError struct {
	Kind                string
	StatusCode          int
	Message             string
	ClientLimitExceeded bool
	UpgradeRequired     bool
	Err                 error
}

func (e *apiError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	if e.StatusCode > 0 {
		return fmt.Sprintf("URnetwork API HTTP %d", e.StatusCode)
	}
	return "URnetwork API 错误"
}

func (e *apiError) Unwrap() error { return e.Err }

func containsAnyFold(s string, patterns ...string) bool {
	lower := strings.ToLower(s)
	for _, p := range patterns {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

func classifyHTTPAPIError(statusCode int, msg string, clientLimit, upgradeReq bool) *apiError {
	ae := &apiError{
		StatusCode:          statusCode,
		Message:             strings.TrimSpace(msg),
		ClientLimitExceeded: clientLimit,
		UpgradeRequired:     upgradeReq,
	}
	if ae.Message == "" && statusCode > 0 {
		ae.Message = fmt.Sprintf("URnetwork API HTTP %d", statusCode)
	}

	switch {
	case containsAnyFold(ae.Message, "banned", "suspended", "disabled", "account locked", "terminated", "blocked"):
		ae.Kind = errKindBanned
	case clientLimit || statusCode == http.StatusTooManyRequests ||
		containsAnyFold(ae.Message, "rate limit", "too many requests", "limit exceeded", "quota exceeded"):
		ae.Kind = errKindRateLimited
	case statusCode == http.StatusUnauthorized ||
		(statusCode == http.StatusForbidden && !upgradeReq) ||
		containsAnyFold(ae.Message, "unauthorized", "invalid jwt", "token expired", "jwt expired", "invalid token", "authentication failed", "not authenticated"):
		ae.Kind = errKindAuthInvalid
	case statusCode >= 500:
		ae.Kind = errKindTransientNetwork
	}
	return ae
}

func classifyNetworkError(err error) *apiError {
	if err == nil {
		return nil
	}
	var existing *apiError
	if errors.As(err, &existing) {
		return existing
	}
	kind := ""
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		kind = errKindTransientNetwork
	} else {
		var ne net.Error
		if errors.As(err, &ne) {
			kind = errKindTransientNetwork
		} else if containsAnyFold(err.Error(), "eof", "timeout", "connection refused", "connection reset", "no such host", "network is unreachable", "tls") {
			kind = errKindTransientNetwork
		}
	}
	return &apiError{Kind: kind, Message: err.Error(), Err: err}
}

var (
	reHTTPStatus429 = regexp.MustCompile(`(?i)(?:^|[^0-9a-z_])(?:http(?:/[0-9.]+)?\s+|(?:http_)?status(?:_?code)?["']?\s*[=:\s]\s*["']?|code["']?\s*[=:\s]\s*["']?)429(?:[^0-9]|$)|(?:^|[^0-9.])429\s+too\s+many\s+requests`)
	reHTTPStatus401 = regexp.MustCompile(`(?i)(?:^|[^0-9a-z_])(?:http(?:/[0-9.]+)?\s+|(?:http_)?status(?:_?code)?["']?\s*[=:\s]\s*["']?|code["']?\s*[=:\s]\s*["']?)401(?:[^0-9]|$)|(?:^|[^0-9.])401\s+unauthorized`)
)

func matchesRateLimitText(msg string) bool {
	return reHTTPStatus429.MatchString(msg) ||
		containsAnyFold(msg, "rate limit", "too many requests", "limit exceeded", "quota exceeded")
}

func matchesAuthInvalidText(msg string) bool {
	return reHTTPStatus401.MatchString(msg) ||
		containsAnyFold(msg, "unauthorized", "invalid jwt", "token expired", "jwt expired", "invalid token", "invalid auth", "缺少可续期的 jwt")
}

func classifyError(err error) string {
	if err == nil {
		return ""
	}
	var ae *apiError
	if errors.As(err, &ae) && ae.Kind != "" {
		return ae.Kind
	}
	msg := err.Error()
	switch {
	case containsAnyFold(msg, "banned", "suspended", "disabled", "account locked", "terminated", "blocked"):
		return errKindBanned
	case matchesRateLimitText(msg):
		return errKindRateLimited
	case matchesAuthInvalidText(msg):
		return errKindAuthInvalid
	}
	if ne := classifyNetworkError(err); ne != nil && ne.Kind != "" {
		return ne.Kind
	}
	if containsAnyFold(msg, "启动超时") ||
		(strings.Contains(msg, "socksproxy 在启动完成前退出") &&
			containsAnyFold(msg, "eof", "timeout", "timed out", "get locations failed", "attempt", "context canceled", "deadline exceeded", "connection", "dial")) {
		return errKindTransientNetwork
	}
	return ""
}

func classifyProxyLogs(logs string) string {
	if strings.TrimSpace(logs) == "" {
		return ""
	}
	switch {
	case containsAnyFold(logs, "banned", "suspended", "account disabled", "account locked"):
		return errKindBanned
	case matchesRateLimitText(logs):
		return errKindRateLimited
	case matchesAuthInvalidText(logs):
		return errKindAuthInvalid
	case containsAnyFold(logs, "get locations failed", "err=eof", "eof", "timeout", "timed out", "connection refused", "no such host", "dial tcp"):
		return errKindTransientNetwork
	}
	return ""
}

// ---------- 账号池数据模型 ----------

const (
	acctStatusHealthy     = "healthy"
	acctStatusExpiring    = "expiring"
	acctStatusExpired     = "expired"
	acctStatusRateLimited = "rate_limited"
	acctStatusBanned      = "banned"
	acctStatusError       = "error"
	acctStatusUnknown     = "unknown"
)

type Account struct {
	ID                  string    `json:"id"`
	Alias               string    `json:"alias"`
	NetworkID           string    `json:"networkId,omitempty"`
	NetworkName         string    `json:"networkName,omitempty"`
	UserID              string    `json:"userId,omitempty"`
	ClientID            string    `json:"clientId,omitempty"`
	Source              string    `json:"source,omitempty"` // auth_code | password | import | app_container
	AuthStatePath       string    `json:"authStatePath"`
	UserAuth            string    `json:"userAuth,omitempty"`
	Password            string    `json:"password,omitempty"` // 设面板密码时以 enc:v1: 静态加密，否则 0600 存储
	Enabled             bool      `json:"enabled"`
	Priority            int       `json:"priority"`
	Status              string    `json:"status,omitempty"`
	CooldownUntil       time.Time `json:"cooldownUntil,omitempty"`
	ConsecutiveFailures int       `json:"consecutiveFailures,omitempty"`
	LastErrorCode       string    `json:"lastErrorCode,omitempty"`
	LastError           string    `json:"lastError,omitempty"`
	LastCheckedAt       time.Time `json:"lastCheckedAt,omitempty"`
	LastUsedAt          time.Time `json:"lastUsedAt,omitempty"`
	CreatedAt           time.Time `json:"createdAt,omitempty"`
	UpdatedAt           time.Time `json:"updatedAt,omitempty"`
}

type AutoSwitchPolicy struct {
	Enabled             bool   `json:"enabled"`
	Strategy            string `json:"strategy,omitempty"` // priority | round_robin
	DebounceSec         int    `json:"debounceSec,omitempty"`
	ProbeFailThreshold  int    `json:"probeFailThreshold,omitempty"`
	CooldownBaseSec     int    `json:"cooldownBaseSec,omitempty"`
	CooldownMaxSec      int    `json:"cooldownMaxSec,omitempty"`
	MaxSwitchesPer10Min int    `json:"maxSwitchesPer10Min,omitempty"`
}

// AccountStore 为对外暴露与测试使用的账号池快照结构。
type AccountStore struct {
	ActiveAccountID string           `json:"activeAccountId"`
	Policy          AutoSwitchPolicy `json:"policy"`
	Accounts        []Account        `json:"accounts"`
}

// AccountHostedSummary 为账号列表附带的住宅 IP 脱敏摘要：绝不包含 httpsProxyUrl 原文。
type AccountHostedSummary struct {
	HasProxy        bool       `json:"hasProxy"`
	ProxyCount      int        `json:"proxyCount,omitempty"`
	Owned           bool       `json:"owned"`
	Kept            bool       `json:"kept"`
	ClientID        string     `json:"clientId,omitempty"`
	ProxyID         string     `json:"proxyId,omitempty"`
	ProviderID      string     `json:"providerId,omitempty"`
	Country         string     `json:"country,omitempty"`
	ExitIP          string     `json:"exitIp,omitempty"`
	ExitCountryCode string     `json:"exitCountryCode,omitempty"`
	City            string     `json:"city,omitempty"`
	ISP             string     `json:"isp,omitempty"`
	ChecksCount     int        `json:"checksCount"`
	PassedChecks    int        `json:"passedChecks"`
	AvgLatencyMS    int64      `json:"avgLatencyMs,omitempty"`
	Ping0Score      *int       `json:"ping0Score,omitempty"`
	Ping0Shared     *int       `json:"ping0Shared,omitempty"`
	ScamScore       *int       `json:"scamScore,omitempty"`
	ScamFlags       string     `json:"scamFlags,omitempty"`
	CreatedAt       *time.Time `json:"createdAt,omitempty"`
}

// AccountSummary 为 HTTP API 返回的严格脱敏 DTO：绝不包含完整 JWT、明文密码或 httpsProxyUrl。
type AccountSummary struct {
	ID                  string                `json:"id"`
	Alias               string                `json:"alias"`
	Active              bool                  `json:"active"`
	Enabled             bool                  `json:"enabled"`
	Priority            int                   `json:"priority"`
	NetworkID           string                `json:"networkId,omitempty"`
	NetworkName         string                `json:"networkName,omitempty"`
	UserID              string                `json:"userId,omitempty"`
	Source              string                `json:"source,omitempty"`
	Status              string                `json:"status"`
	CooldownUntil       *time.Time            `json:"cooldownUntil,omitempty"`
	ConsecutiveFailures int                   `json:"consecutiveFailures"`
	LastErrorCode       string                `json:"lastErrorCode,omitempty"`
	LastError           string                `json:"lastError,omitempty"`
	LastCheckedAt       *time.Time            `json:"lastCheckedAt,omitempty"`
	LastUsedAt          *time.Time            `json:"lastUsedAt,omitempty"`
	ExpiresAt           string                `json:"expiresAt,omitempty"`
	DaysLeft            int                   `json:"daysLeft"`
	Expired             bool                  `json:"expired"`
	Finger              string                `json:"finger,omitempty"`
	HasCred             bool                  `json:"hasCred"`
	UserAuth            string                `json:"userAuth,omitempty"`
	UserAuthFull        string                `json:"userAuthFull,omitempty"`
	Hosted              *AccountHostedSummary `json:"hosted,omitempty"`
}

func defaultAutoSwitchPolicy() AutoSwitchPolicy {
	return AutoSwitchPolicy{
		Enabled:             true,
		Strategy:            "priority",
		DebounceSec:         60,
		ProbeFailThreshold:  3,
		CooldownBaseSec:     300,
		CooldownMaxSec:      3600,
		MaxSwitchesPer10Min: 5,
	}
}

func normalizePolicy(p AutoSwitchPolicy, explicitlyConfigured bool) AutoSwitchPolicy {
	def := defaultAutoSwitchPolicy()
	if !explicitlyConfigured && p.Strategy == "" && p.DebounceSec == 0 && p.ProbeFailThreshold == 0 && p.CooldownBaseSec == 0 && p.CooldownMaxSec == 0 && p.MaxSwitchesPer10Min == 0 {
		return def
	}
	if p.Strategy != "priority" && p.Strategy != "round_robin" {
		p.Strategy = def.Strategy
	}
	if p.DebounceSec <= 0 {
		p.DebounceSec = def.DebounceSec
	}
	if p.ProbeFailThreshold <= 0 {
		p.ProbeFailThreshold = def.ProbeFailThreshold
	}
	if p.CooldownBaseSec <= 0 {
		p.CooldownBaseSec = def.CooldownBaseSec
	}
	if p.CooldownMaxSec < p.CooldownBaseSec {
		p.CooldownMaxSec = max(p.CooldownBaseSec, def.CooldownMaxSec)
	}
	if p.MaxSwitchesPer10Min <= 0 {
		p.MaxSwitchesPer10Min = def.MaxSwitchesPer10Min
	}
	return p
}

func accountsDir() string {
	return filepath.Join(filepath.Dir(confFile), "accounts")
}

func sanitizeAccountID(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if r == '.' || r == '@' {
			b.WriteRune('_')
		}
	}
	s := strings.Trim(b.String(), "_-")
	if len(s) > 40 {
		s = s[:40]
	}
	return s
}

func deriveAccountID(info *jwtInfo, seed string, existing []Account) string {
	base := ""
	if info != nil && info.NetworkID != "" {
		base = sanitizeAccountID(info.NetworkID)
	}
	if base == "" && info != nil && info.UserID != "" {
		base = sanitizeAccountID(info.UserID)
	}
	if base == "" && seed != "" {
		sum := sha256.Sum256([]byte(seed))
		base = "acc_" + hex.EncodeToString(sum[:6])
	}
	if base == "" {
		base = "default"
	}
	taken := map[string]bool{}
	for _, a := range existing {
		taken[a.ID] = true
	}
	if !taken[base] {
		return base
	}
	for i := 2; i < 10000; i++ {
		cand := fmt.Sprintf("%s_%d", base, i)
		if !taken[cand] {
			return cand
		}
	}
	return fmt.Sprintf("%s_%d", base, time.Now().UnixNano())
}

func uniqueAlias(existing []Account, preferred, excludeID string) string {
	base := strings.TrimSpace(preferred)
	if base == "" {
		base = "default"
	}
	taken := map[string]bool{}
	for _, a := range existing {
		if a.ID != excludeID && a.Alias != "" {
			taken[strings.ToLower(a.Alias)] = true
		}
	}
	if !taken[strings.ToLower(base)] {
		return base
	}
	for i := 2; i < 10000; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if !taken[strings.ToLower(cand)] {
			return cand
		}
	}
	return base + "-" + strconv.FormatInt(time.Now().Unix()%10000, 10)
}

func accountAuthPath(id string) string {
	return filepath.Join(accountsDir(), sanitizeAccountID(id)+".auth_state")
}

func findAccountIndex(accounts []Account, target string) int {
	target = strings.TrimSpace(target)
	if target == "" {
		return -1
	}
	for i, a := range accounts {
		if a.ID == target {
			return i
		}
	}
	for i, a := range accounts {
		if strings.EqualFold(a.Alias, target) {
			return i
		}
	}
	return -1
}

func maskUserAuth(u string) string {
	u = strings.TrimSpace(u)
	if u == "" {
		return ""
	}
	if at := strings.Index(u, "@"); at > 1 {
		prefix := u[:1]
		if at > 2 {
			prefix = u[:2]
		}
		return prefix + "***" + u[at:]
	}
	if len(u) <= 4 {
		return u[:1] + "***"
	}
	return u[:2] + "***" + u[len(u)-2:]
}

func tokenHealthStatus(info *jwtInfo, curStatus string) string {
	if curStatus == acctStatusBanned || curStatus == acctStatusRateLimited {
		return curStatus
	}
	if info == nil {
		return acctStatusUnknown
	}
	if info.Expired {
		return acctStatusExpired
	}
	if info.DaysLeft <= 5 {
		return acctStatusExpiring
	}
	return acctStatusHealthy
}

func buildAccountSummary(a Account, activeID string) AccountSummary {
	return buildAccountSummaryWithReveal(a, activeID, false)
}

func buildAccountSummaryWithReveal(a Account, activeID string, reveal bool) AccountSummary {
	sum := AccountSummary{
		ID:                  a.ID,
		Alias:               a.Alias,
		Active:              a.ID != "" && a.ID == activeID,
		Enabled:             a.Enabled,
		Priority:            a.Priority,
		NetworkID:           a.NetworkID,
		NetworkName:         a.NetworkName,
		UserID:              a.UserID,
		Source:              a.Source,
		Status:              a.Status,
		ConsecutiveFailures: a.ConsecutiveFailures,
		LastErrorCode:       a.LastErrorCode,
		LastError:           a.LastError,
		DaysLeft:            -1,
		HasCred:             a.UserAuth != "" && a.Password != "",
		UserAuth:            maskUserAuth(a.UserAuth),
	}
	if reveal && strings.TrimSpace(a.UserAuth) != "" {
		sum.UserAuthFull = strings.TrimSpace(a.UserAuth)
	}
	cooldownExpired := !a.CooldownUntil.IsZero() && !time.Now().Before(a.CooldownUntil)
	if !a.CooldownUntil.IsZero() && !cooldownExpired {
		t := a.CooldownUntil
		sum.CooldownUntil = &t
	}
	if !a.LastCheckedAt.IsZero() {
		t := a.LastCheckedAt
		sum.LastCheckedAt = &t
	}
	if !a.LastUsedAt.IsZero() {
		t := a.LastUsedAt
		sum.LastUsedAt = &t
	}
	jwtReadable := false
	if a.AuthStatePath != "" {
		if tok, err := readByJwt(a.AuthStatePath); err == nil {
			sum.Finger = fingerprint(tok)
			if info, err := decodeJwt(tok); err == nil {
				jwtReadable = true
				sum.ExpiresAt = info.ExpiresAt.Format("2006-01-02 15:04")
				sum.DaysLeft = info.DaysLeft
				sum.Expired = info.Expired
				if sum.Status == "" || sum.Status == acctStatusUnknown ||
					((sum.Status == acctStatusRateLimited || sum.Status == acctStatusError) && cooldownExpired) {
					sum.Status = tokenHealthStatus(info, "")
				}
			}
		}
	}
	if !jwtReadable && (sum.Status == acctStatusRateLimited || sum.Status == acctStatusError) && cooldownExpired {
		sum.Status = acctStatusUnknown
	}
	if sum.Status == "" {
		sum.Status = acctStatusUnknown
	}
	return sum
}

// copyAuthStateFile 将已有 .auth_state 原样复制到目标账号文件（保留 version/generation/instance_id）。
func copyAuthStateFile(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if len(b) == 0 {
		return errors.New("源凭据文件为空")
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0o600)
	return os.Rename(tmp, dst)
}

// migrateAccountsLocked 在持有 confMu 时执行：
// 1. 若尚无多账号配置，从现有 authState 与 savedConf.UserAuth/Password 无损迁移；
// 2. 将旧版全局 HostedProxy/HostedCreateTimes 迁入当前活跃账号的 HostedByAccount；
// 3. 补全默认策略与 ActiveAccountID。
func migrateAccountsLocked(c *savedConf) bool {
	changed := false
	norm := normalizePolicy(c.AutoSwitch, c.AutoSwitchConfigured)
	if c.AutoSwitch != norm {
		c.AutoSwitch = norm
		changed = true
	}

	if len(c.Accounts) == 0 {
		var tok string
		var info *jwtInfo
		hasAuth := false
		if authState != "" {
			if t, err := readByJwt(authState); err == nil {
				if di, derr := decodeJwt(t); derr == nil {
					tok, info = t, di
					hasAuth = true
				}
			}
		}
		if hasAuth || c.UserAuth != "" {
			now := time.Now().UTC()
			seed := tok
			if seed == "" {
				seed = c.UserAuth
			}
			id := deriveAccountID(info, seed, nil)
			aliasSeed := c.UserAuth
			if info != nil && info.NetworkName != "" {
				aliasSeed = info.NetworkName
			}
			alias := uniqueAlias(nil, aliasSeed, "")
			dst := accountAuthPath(id)
			if hasAuth {
				if err := copyAuthStateFile(authState, dst); err != nil {
					_ = writeByJwt(dst, tok)
				}
			}
			srcKind := "import"
			if c.UserAuth != "" {
				srcKind = "password"
			}
			encPw := c.Password
			if encPw != "" {
				if enc, err := encryptAccountPassword(encPw, *c); err == nil {
					encPw = enc
				}
			}
			acct := Account{
				ID:            id,
				Alias:         alias,
				Source:        srcKind,
				AuthStatePath: dst,
				UserAuth:      c.UserAuth,
				Password:      encPw,
				Enabled:       true,
				Priority:      1,
				Status:        tokenHealthStatus(info, ""),
				CreatedAt:     now,
				UpdatedAt:     now,
			}
			if info != nil {
				acct.NetworkID = info.NetworkID
				acct.NetworkName = info.NetworkName
				acct.UserID = info.UserID
				acct.ClientID = info.ClientID
			}
			c.Accounts = []Account{acct}
			c.ActiveAccountID = id
			c.UserAuth = ""
			c.Password = ""
			changed = true
		}
	}

	if len(c.Accounts) > 0 && findAccountIndex(c.Accounts, c.ActiveAccountID) < 0 {
		c.ActiveAccountID = c.Accounts[0].ID
		changed = true
	}

	// 补齐缺失的 AuthStatePath（容错）
	for i := range c.Accounts {
		if c.Accounts[i].AuthStatePath == "" && c.Accounts[i].ID != "" {
			c.Accounts[i].AuthStatePath = accountAuthPath(c.Accounts[i].ID)
			changed = true
		}
	}

	// 迁移旧版全局 HostedProxy / HostedCreateTimes 到当前活跃账号
	if c.HostedProxy.ClientID != "" || len(c.HostedCreateTimes) > 0 {
		targetID := c.ActiveAccountID
		if targetID == "" {
			targetID = "default"
		}
		if c.HostedByAccount == nil {
			c.HostedByAccount = map[string]hostedAccountState{}
		}
		st := c.HostedByAccount[targetID]
		if st.Proxy.ClientID == "" && c.HostedProxy.ClientID != "" {
			st.Proxy = c.HostedProxy
		}
		if len(st.CreateTimes) == 0 && len(c.HostedCreateTimes) > 0 {
			st.CreateTimes = c.HostedCreateTimes
		}
		c.HostedByAccount[targetID] = st
		c.HostedProxy = hostedProxyState{}
		c.HostedCreateTimes = nil
		changed = true
	}

	return changed
}

func ensureAccountsMigrated() error {
	return updateConf(func(c *savedConf) error {
		migrateAccountsLocked(c)
		return nil
	})
}

func (s *Server) currentActiveAccountID() string {
	s.mu.Lock()
	id := s.activeAccountID
	s.mu.Unlock()
	if id != "" {
		return id
	}
	c := loadConf()
	return c.ActiveAccountID
}

func (s *Server) activeAccountAuthPath() string {
	c := loadConf()
	if idx := findAccountIndex(c.Accounts, c.ActiveAccountID); idx >= 0 {
		if p := c.Accounts[idx].AuthStatePath; p != "" {
			return p
		}
	}
	if len(c.Accounts) > 0 && c.Accounts[0].AuthStatePath != "" {
		return c.Accounts[0].AuthStatePath
	}
	return authState
}

func resolveAccountFromConf(c savedConf, targetAcctID string) (acctID, alias, path string) {
	path = authState
	target := strings.TrimSpace(targetAcctID)
	if target != "" {
		if idx := findAccountIndex(c.Accounts, target); idx >= 0 {
			acct := c.Accounts[idx]
			alias = acct.Alias
			if alias == "" {
				alias = acct.ID
			}
			if acct.AuthStatePath != "" {
				path = acct.AuthStatePath
			}
			return acct.ID, alias, path
		}
		if target == "default" {
			return "default", "默认账号", path
		}
		return target, target, path
	}
	if idx := findAccountIndex(c.Accounts, c.ActiveAccountID); idx >= 0 {
		acct := c.Accounts[idx]
		alias = acct.Alias
		if alias == "" {
			alias = acct.ID
		}
		if acct.AuthStatePath != "" {
			path = acct.AuthStatePath
		}
		return acct.ID, alias, path
	}
	if len(c.Accounts) > 0 {
		acct := c.Accounts[0]
		alias = acct.Alias
		if alias == "" {
			alias = acct.ID
		}
		if acct.AuthStatePath != "" {
			path = acct.AuthStatePath
		}
		return acct.ID, alias, path
	}
	if c.ActiveAccountID != "" {
		return c.ActiveAccountID, c.ActiveAccountID, path
	}
	return "default", "默认账号", path
}

func (s *Server) activeAccountAndToken() (string, string, *jwtInfo, error) {
	c := loadConf()
	acctID, _, path := resolveAccountFromConf(c, "")
	tok, err := readByJwt(path)
	if err != nil {
		return acctID, "", nil, fmt.Errorf("读取 URnetwork 凭据失败：%w", err)
	}
	info, err := decodeJwt(tok)
	if err != nil {
		return acctID, "", nil, fmt.Errorf("URnetwork 凭据无效：%w", err)
	}
	return acctID, tok, info, nil
}

func (s *Server) markAuthWrite() {
	s.mu.Lock()
	s.ignoreAuthWatchUntil = time.Now().Add(45 * time.Second)
	s.mu.Unlock()
}

func (s *Server) shouldIgnoreAuthWatch() bool {
	s.mu.Lock()
	ignore := time.Now().Before(s.ignoreAuthWatchUntil)
	s.mu.Unlock()
	return ignore
}

// ---------- 可注入钩子（便于测试，不触网） ----------

var (
	authCodeLoginFn        = loginWithAuthCode
	passwordLoginFn        = loginWithPassword
	refreshJwtFn           = refreshJwt
	directAPIPingFn        = probeDirectURNetAPI
	fetchNetworkUserEmailFn = fetchNetworkUserEmail
)

func probeDirectURNetAPI() error {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	// 仅探测 URnetwork API 主机连通性（不走代理），用于区分“本地断网”与“单账号异常”
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiBaseURL()+"/network/provider-locations", nil)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Timeout: 6 * time.Second}).Do(req)
	if err != nil {
		return classifyNetworkError(err)
	}
	resp.Body.Close()
	if resp.StatusCode >= 500 {
		return classifyHTTPAPIError(resp.StatusCode, "", false, false)
	}
	return nil
}

// ---------- 账号 CRUD 与校验 ----------

func buildAccountHostedSummary(st hostedAccountState) *AccountHostedSummary {
	all := allHostedProxies(st)
	if len(all) == 0 {
		return nil
	}
	p := all[0]
	passed, exitIP, _, exitCC, city, _, isp, avgLat := summarizeHostedProxyChecks(p)
	out := &AccountHostedSummary{
		HasProxy:        true,
		ProxyCount:      len(all),
		Owned:           p.Owned,
		Kept:            p.Kept,
		ClientID:        p.ClientID,
		ProxyID:         p.ProxyID,
		ProviderID:      p.ProviderID,
		Country:         p.Country,
		ExitIP:          exitIP,
		ExitCountryCode: exitCC,
		City:            city,
		ISP:             isp,
		ChecksCount:     len(p.Checks),
		PassedChecks:    passed,
		AvgLatencyMS:    avgLat,
		Ping0Score:      cloneIntPtr(p.Ping0Score),
		Ping0Shared:     cloneIntPtr(p.Ping0Shared),
		ScamScore:       cloneIntPtr(p.ScamScore),
		ScamFlags:       p.ScamFlags,
	}
	if !p.CreatedAt.IsZero() {
		t := p.CreatedAt
		out.CreatedAt = &t
	}
	return out
}

func (s *Server) listAccountSummaries() (string, AutoSwitchPolicy, []AccountSummary) {
	return s.listAccountSummariesWithReveal(false)
}

func (s *Server) listAccountSummariesWithReveal(reveal bool) (string, AutoSwitchPolicy, []AccountSummary) {
	c := loadConf()
	if migrateAccountsLocked(&c) {
		_ = saveConf(c)
	}
	out := make([]AccountSummary, 0, len(c.Accounts))
	for _, a := range c.Accounts {
		sum := buildAccountSummaryWithReveal(a, c.ActiveAccountID, reveal)
		sum.Hosted = buildAccountHostedSummary(getHostedAccountState(c, a.ID))
		out = append(out, sum)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority < out[j].Priority
		}
		return out[i].ID < out[j].ID
	})
	return c.ActiveAccountID, normalizePolicy(c.AutoSwitch, c.AutoSwitchConfigured), out
}

func resolveCredentialForAdd(mode, tokenOrCode, userAuth, password string) (jwt string, info *jwtInfo, source string, err error) {
	switch mode {
	case "token", "import":
		tok, ok := extractJwt(tokenOrCode)
		if !ok {
			return "", nil, "", errors.New("没有识别到 JWT，请粘贴完整 token 或 .auth_state 内容")
		}
		di, derr := decodeJwt(tok)
		if derr != nil {
			return "", nil, "", derr
		}
		return tok, di, "import", nil
	case "auth_code", "code":
		tok, lerr := authCodeLoginFn(tokenOrCode)
		if lerr != nil {
			return "", nil, "", lerr
		}
		di, derr := decodeJwt(tok)
		if derr != nil {
			return "", nil, "", derr
		}
		return tok, di, "auth_code", nil
	case "password", "login":
		ua := strings.TrimSpace(userAuth)
		if ua == "" || password == "" {
			return "", nil, "", errors.New("账号和密码都要填")
		}
		tok, _, lerr := passwordLoginFn(ua, password)
		if lerr != nil {
			return "", nil, "", lerr
		}
		di, derr := decodeJwt(tok)
		if derr != nil {
			return "", nil, "", derr
		}
		return tok, di, "password", nil
	default:
		return "", nil, "", fmt.Errorf("不支持的账号导入模式: %s", mode)
	}
}

func (s *Server) addOrUpdateAccount(mode, tokenOrCode, userAuth, password, alias string, priority int, enabled, remember, activate bool) (AccountSummary, error) {
	jwt, info, srcKind, err := resolveCredentialForAdd(mode, tokenOrCode, userAuth, password)
	if err != nil {
		return AccountSummary{}, err
	}
	resolvedUA := strings.TrimSpace(userAuth)
	if srcKind != "password" && resolvedUA == "" {
		if email, _ := fetchNetworkUserEmailFn(jwt); email != "" {
			resolvedUA = email
		}
	}

	now := time.Now().UTC()
	var savedAcct Account
	var activeID string

	err = updateConf(func(c *savedConf) error {
		migrateAccountsLocked(c)

		// 若同一 NetworkID 已存在，则原地刷新凭据；若别名冲突则报错
		idx := -1
		if info != nil && info.NetworkID != "" {
			for i, a := range c.Accounts {
				if a.NetworkID != "" && a.NetworkID == info.NetworkID {
					idx = i
					break
				}
			}
		}
		if idx < 0 && strings.TrimSpace(alias) != "" {
			if byAlias := findAccountIndex(c.Accounts, alias); byAlias >= 0 {
				return fmt.Errorf("别名 %q 已存在", strings.TrimSpace(alias))
			}
		}

		if idx >= 0 {
			acct := c.Accounts[idx]
			if acct.AuthStatePath == "" {
				acct.AuthStatePath = accountAuthPath(acct.ID)
			}
			if err := writeByJwt(acct.AuthStatePath, jwt); err != nil {
				return err
			}
			acct.NetworkID = info.NetworkID
			acct.NetworkName = info.NetworkName
			acct.UserID = info.UserID
			acct.ClientID = info.ClientID
			acct.Source = srcKind
			if strings.TrimSpace(alias) != "" {
				acct.Alias = uniqueAlias(c.Accounts, alias, acct.ID)
			}
			if priority > 0 {
				acct.Priority = priority
			}
			acct.Enabled = enabled
			acct.Status = tokenHealthStatus(info, "")
			acct.CooldownUntil = time.Time{}
			acct.ConsecutiveFailures = 0
			acct.LastErrorCode = ""
			acct.LastError = ""
			acct.UpdatedAt = now
			if srcKind == "password" && remember {
				encPw, encErr := encryptAccountPassword(password, *c)
				if encErr != nil {
					return encErr
				}
				acct.UserAuth = strings.TrimSpace(userAuth)
				acct.Password = encPw
			} else if srcKind != "password" && resolvedUA != "" && strings.TrimSpace(acct.UserAuth) == "" {
				acct.UserAuth = resolvedUA
			}
			c.Accounts[idx] = acct
			savedAcct = acct
		} else {
			id := deriveAccountID(info, jwt, c.Accounts)
			aliasSeed := strings.TrimSpace(alias)
			if aliasSeed == "" {
				if info != nil && info.NetworkName != "" {
					aliasSeed = info.NetworkName
				} else if strings.TrimSpace(userAuth) != "" {
					aliasSeed = strings.TrimSpace(userAuth)
				} else {
					aliasSeed = id
				}
			}
			finalAlias := uniqueAlias(c.Accounts, aliasSeed, "")
			authPath := accountAuthPath(id)
			if err := writeByJwt(authPath, jwt); err != nil {
				return err
			}
			if priority <= 0 {
				priority = len(c.Accounts) + 1
			}
			acct := Account{
				ID:            id,
				Alias:         finalAlias,
				NetworkID:     info.NetworkID,
				NetworkName:   info.NetworkName,
				UserID:        info.UserID,
				ClientID:      info.ClientID,
				Source:        srcKind,
				AuthStatePath: authPath,
				Enabled:       enabled,
				Priority:      priority,
				Status:        tokenHealthStatus(info, ""),
				CreatedAt:     now,
				UpdatedAt:     now,
			}
			if srcKind == "password" && remember {
				encPw, encErr := encryptAccountPassword(password, *c)
				if encErr != nil {
					return encErr
				}
				acct.UserAuth = strings.TrimSpace(userAuth)
				acct.Password = encPw
			} else if srcKind != "password" && resolvedUA != "" {
				acct.UserAuth = resolvedUA
			}
			c.Accounts = append(c.Accounts, acct)
			savedAcct = acct
			if c.ActiveAccountID == "" {
				c.ActiveAccountID = acct.ID
			}
		}

		if activate {
			c.ActiveAccountID = savedAcct.ID
		}
		activeID = c.ActiveAccountID
		return nil
	})
	if err != nil {
		return AccountSummary{}, err
	}

	s.markAuthWrite()
	if activate {
		s.mu.Lock()
		s.activeAccountID = savedAcct.ID
		s.mu.Unlock()
		return s.SwitchAccount(savedAcct.ID, "add_activate")
	}
	return buildAccountSummary(savedAcct, activeID), nil
}

// syncActiveCredentialFromAPI 兼容旧版 /api/token、/api/auth-code、/api/login-cred：
// 将新凭据写入当前活跃账号（无账号时自动建默认账号）并重加密/同步状态。
func (s *Server) syncActiveCredentialFromAPI(mode, jwt, userAuth, password string, remember, updateCred bool) (*jwtInfo, error) {
	info, err := decodeJwt(jwt)
	if err != nil {
		return nil, err
	}
	var targetID string
	now := time.Now().UTC()
	err = updateConf(func(c *savedConf) error {
		migrateAccountsLocked(c)
		idx := findAccountIndex(c.Accounts, c.ActiveAccountID)
		// 若新凭据明确属于池内另一个已知 network_id，直接切到该账号，避免混淆两账号凭据
		if info.NetworkID != "" {
			for i, a := range c.Accounts {
				if a.NetworkID != "" && a.NetworkID == info.NetworkID {
					idx = i
					break
				}
			}
		}
		if idx < 0 {
			id := deriveAccountID(info, jwt, c.Accounts)
			aliasSeed := info.NetworkName
			if aliasSeed == "" {
				aliasSeed = userAuth
			}
			authPath := accountAuthPath(id)
			if err := writeByJwt(authPath, jwt); err != nil {
				return err
			}
			acct := Account{
				ID:            id,
				Alias:         uniqueAlias(c.Accounts, aliasSeed, ""),
				NetworkID:     info.NetworkID,
				NetworkName:   info.NetworkName,
				UserID:        info.UserID,
				ClientID:      info.ClientID,
				Source:        mode,
				AuthStatePath: authPath,
				Enabled:       true,
				Priority:      len(c.Accounts) + 1,
				Status:        tokenHealthStatus(info, ""),
				CreatedAt:     now,
				UpdatedAt:     now,
			}
			if updateCred && remember {
				encPw, encErr := encryptAccountPassword(password, *c)
				if encErr != nil {
					return encErr
				}
				acct.UserAuth = userAuth
				acct.Password = encPw
			}
			c.Accounts = append(c.Accounts, acct)
			c.ActiveAccountID = acct.ID
			targetID = acct.ID
			return nil
		}

		acct := c.Accounts[idx]
		if acct.AuthStatePath == "" {
			acct.AuthStatePath = accountAuthPath(acct.ID)
		}
		if err := writeByJwt(acct.AuthStatePath, jwt); err != nil {
			return err
		}
		acct.NetworkID = info.NetworkID
		acct.NetworkName = info.NetworkName
		acct.UserID = info.UserID
		acct.ClientID = info.ClientID
		if mode != "" {
			acct.Source = mode
		}
		acct.Status = tokenHealthStatus(info, "")
		acct.CooldownUntil = time.Time{}
		acct.ConsecutiveFailures = 0
		acct.LastErrorCode = ""
		acct.LastError = ""
		acct.UpdatedAt = now
		if updateCred {
			if remember {
				encPw, encErr := encryptAccountPassword(password, *c)
				if encErr != nil {
					return encErr
				}
				acct.UserAuth = userAuth
				acct.Password = encPw
			} else {
				acct.UserAuth = ""
				acct.Password = ""
			}
		}
		c.Accounts[idx] = acct
		c.ActiveAccountID = acct.ID
		targetID = acct.ID
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.markAuthWrite()
	s.mu.Lock()
	s.activeAccountID = targetID
	s.switchEpoch++
	s.crashes = 0
	s.consecutiveProbeFails = 0
	s.mu.Unlock()
	return info, nil
}

func (s *Server) updateAccount(id string, alias *string, enabled *bool, priority *int, userAuth *string, resetHealth bool) (AccountSummary, error) {
	return s.updateAccountWithReveal(id, alias, enabled, priority, userAuth, resetHealth, false)
}

func (s *Server) updateAccountWithReveal(id string, alias *string, enabled *bool, priority *int, userAuth *string, resetHealth, reveal bool) (AccountSummary, error) {
	var updated Account
	var activeID string
	err := updateConf(func(c *savedConf) error {
		migrateAccountsLocked(c)
		idx := findAccountIndex(c.Accounts, id)
		if idx < 0 {
			return fmt.Errorf("找不到账号: %s", id)
		}
		acct := c.Accounts[idx]
		if alias != nil {
			a := strings.TrimSpace(*alias)
			if a == "" {
				return errors.New("别名不能为空")
			}
			for i, other := range c.Accounts {
				if i != idx && strings.EqualFold(other.Alias, a) {
					return fmt.Errorf("别名 %q 已被其他账号占用", a)
				}
			}
			acct.Alias = a
		}
		if enabled != nil {
			acct.Enabled = *enabled
		}
		if priority != nil && *priority > 0 {
			acct.Priority = *priority
		}
		if userAuth != nil {
			// 仅更新账号/邮箱备注字段，绝不覆盖或篡改 Password 加密凭据
			acct.UserAuth = strings.TrimSpace(*userAuth)
		}
		if resetHealth {
			acct.CooldownUntil = time.Time{}
			acct.ConsecutiveFailures = 0
			acct.LastErrorCode = ""
			acct.LastError = ""
			acct.Status = acctStatusUnknown
			if tok, err := readByJwt(acct.AuthStatePath); err == nil {
				if info, err := decodeJwt(tok); err == nil {
					acct.Status = tokenHealthStatus(info, "")
				}
			}
		}
		acct.UpdatedAt = time.Now().UTC()
		c.Accounts[idx] = acct
		updated = acct
		activeID = c.ActiveAccountID
		return nil
	})
	if err != nil {
		return AccountSummary{}, err
	}
	return buildAccountSummaryWithReveal(updated, activeID, reveal), nil
}

func (s *Server) deleteAccount(target string) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()

	var removedID string
	var removedPath string
	var wasActive bool
	var nextActiveID string

	err := updateConf(func(c *savedConf) error {
		migrateAccountsLocked(c)
		idx := findAccountIndex(c.Accounts, target)
		if idx < 0 {
			return fmt.Errorf("找不到账号: %s", target)
		}
		acct := c.Accounts[idx]
		removedID = acct.ID
		wasActive = acct.ID == c.ActiveAccountID
		removedPath = acct.AuthStatePath

		c.Accounts = append(c.Accounts[:idx], c.Accounts[idx+1:]...)
		if c.HostedByAccount != nil {
			delete(c.HostedByAccount, acct.ID)
		}
		if wasActive {
			if len(c.Accounts) > 0 {
				nextActiveID = c.Accounts[0].ID
				c.ActiveAccountID = nextActiveID
			} else {
				c.ActiveAccountID = ""
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if removedID != "" {
		s.syncHuntAfterProxyChange(removedID, false, true)
	}

	if removedPath != "" && strings.HasPrefix(filepath.Clean(removedPath), filepath.Clean(accountsDir())) {
		_ = os.Remove(removedPath)
		_ = os.Remove(removedPath + ".bak")
		_ = os.Remove(removedPath + ".tmp")
	}

	if wasActive {
		s.mu.Lock()
		running := s.running
		country := s.country
		s.activeAccountID = nextActiveID
		s.switchEpoch++
		s.crashes = 0
		s.consecutiveProbeFails = 0
		s.mu.Unlock()

		s.rMu.Lock()
		s.regions = nil
		s.regionsAt = time.Time{}
		s.rMu.Unlock()

		if running {
			s.stopLocked()
			if nextActiveID != "" {
				if country == "" {
					country = loadCountry()
				}
				if startErr := s.startLocked(country); startErr != nil {
					s.mu.Lock()
					s.lastErr = startErr.Error()
					s.mu.Unlock()
				}
			}
		}
	}
	return nil
}

func (s *Server) updateAutoSwitchPolicy(p AutoSwitchPolicy) (AutoSwitchPolicy, error) {
	if p.Strategy != "" && p.Strategy != "priority" && p.Strategy != "round_robin" {
		return AutoSwitchPolicy{}, errors.New("strategy 仅支持 priority 或 round_robin")
	}
	if p.DebounceSec < 0 || p.ProbeFailThreshold < 0 || p.CooldownBaseSec < 0 || p.CooldownMaxSec < 0 || p.MaxSwitchesPer10Min < 0 {
		return AutoSwitchPolicy{}, errors.New("策略数值不能为负数")
	}
	norm := normalizePolicy(p, true)
	if err := updateConf(func(c *savedConf) error {
		migrateAccountsLocked(c)
		c.AutoSwitch = norm
		c.AutoSwitchConfigured = true
		return nil
	}); err != nil {
		return AutoSwitchPolicy{}, err
	}
	return norm, nil
}

// ---------- 账号刷新与健康巡检（T2） ----------

func (s *Server) refreshAccountToken(acct *Account, conf savedConf, force bool) (changed bool, retErr error) {
	if acct == nil || acct.AuthStatePath == "" {
		return false, &apiError{Kind: errKindAuthInvalid, Message: "账号缺少 auth_state 路径"}
	}
	tok, err := readByJwt(acct.AuthStatePath)
	var info *jwtInfo
	if err == nil {
		info, err = decodeJwt(tok)
	}

	if err != nil {
		// 本地文件损坏或缺失时，如有备用账号密码则尝试重登恢复
		if acct.UserAuth != "" && acct.Password != "" {
			plain, decErr := decryptAccountPassword(acct.Password, conf)
			if decErr == nil && plain != "" {
				newJwt, _, lerr := passwordLoginFn(acct.UserAuth, plain)
				if lerr == nil {
					if werr := writeByJwt(acct.AuthStatePath, newJwt); werr != nil {
						return false, werr
					}
					s.markAuthWrite()
					if ni, nerr := decodeJwt(newJwt); nerr == nil {
						acct.NetworkID, acct.NetworkName, acct.UserID, acct.ClientID = ni.NetworkID, ni.NetworkName, ni.UserID, ni.ClientID
						acct.Status = tokenHealthStatus(ni, "")
					}
					acct.LastErrorCode, acct.LastError = "", ""
					acct.UpdatedAt = time.Now().UTC()
					return true, nil
				}
				return false, lerr
			}
		}
		return false, &apiError{Kind: errKindAuthInvalid, Message: err.Error(), Err: err}
	}

	if !force && !info.Expired && info.DaysLeft > 5 {
		acct.Status = tokenHealthStatus(info, acct.Status)
		return false, nil
	}

	newJwt, rerr := refreshJwtFn(tok, info)
	if rerr != nil {
		if acct.UserAuth != "" && acct.Password != "" {
			plain, decErr := decryptAccountPassword(acct.Password, conf)
			if decErr == nil && plain != "" {
				var lerr error
				newJwt, _, lerr = passwordLoginFn(acct.UserAuth, plain)
				if lerr == nil {
					rerr = nil
				} else {
					rerr = lerr
				}
			}
		}
	}
	if rerr != nil {
		return false, rerr
	}

	if werr := writeByJwt(acct.AuthStatePath, newJwt); werr != nil {
		return false, werr
	}
	s.markAuthWrite()
	if ni, nerr := decodeJwt(newJwt); nerr == nil {
		acct.NetworkID = ni.NetworkID
		acct.NetworkName = ni.NetworkName
		acct.UserID = ni.UserID
		acct.ClientID = ni.ClientID
		acct.Status = tokenHealthStatus(ni, "")
	}
	acct.LastErrorCode = ""
	acct.LastError = ""
	acct.ConsecutiveFailures = 0
	acct.UpdatedAt = time.Now().UTC()
	return true, nil
}

// fetchNetworkUserEmail 调用官方 GET /network/user 读取账号绑定的邮箱/UserAuth。
// 若接口返回 404（如旧 mock 测试服务）或无邮箱信息，返回空字符串且不报错；
// 若返回 401/403，返回带分类的 apiError 供调用方识别失效凭据。
func fetchNetworkUserEmail(tok string) (string, error) {
	if strings.TrimSpace(tok) == "" {
		return "", nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiBaseURL()+"/network/user", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return "", classifyNetworkError(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusNotFound {
		return "", nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := extractAPIErrorMessage(raw)
		return "", classifyHTTPAPIError(resp.StatusCode, msg, false, false)
	}
	var out struct {
		NetworkUser *struct {
			UserAuth  string `json:"user_auth"`
			UserAuths []struct {
				UserAuth string `json:"user_auth"`
			} `json:"user_auths"`
			SsoAuths []struct {
				UserAuth string `json:"user_auth"`
			} `json:"sso_auths"`
		} `json:"network_user"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.NetworkUser == nil {
		return "", nil
	}
	var cands []string
	cands = append(cands, out.NetworkUser.UserAuth)
	for _, u := range out.NetworkUser.UserAuths {
		cands = append(cands, u.UserAuth)
	}
	for _, s := range out.NetworkUser.SsoAuths {
		cands = append(cands, s.UserAuth)
	}
	for _, c := range cands {
		c = strings.TrimSpace(c)
		if strings.Contains(c, "@") {
			return c, nil
		}
	}
	for _, c := range cands {
		if c = strings.TrimSpace(c); c != "" {
			return c, nil
		}
	}
	return "", nil
}

func extractAPIErrorMessage(raw []byte) string {
	var errWrap struct {
		Message string `json:"message"`
		Error   *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &errWrap) == nil {
		if errWrap.Error != nil && strings.TrimSpace(errWrap.Error.Message) != "" {
			return strings.TrimSpace(errWrap.Error.Message)
		}
		if strings.TrimSpace(errWrap.Message) != "" {
			return strings.TrimSpace(errWrap.Message)
		}
	}
	plain := strings.TrimSpace(string(raw))
	if plain != "" && !strings.HasPrefix(plain, "<") {
		if len(plain) > 200 {
			plain = plain[:200]
		}
		return plain
	}
	return ""
}

// verifyAccountLive 调用轻量官方只读接口核验账号凭据在服务端是否仍有效。
func verifyAccountLive(tok string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiBaseURL()+"/network/provider-locations", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return classifyNetworkError(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var out struct {
			Error *struct {
				Message             string `json:"message"`
				ClientLimitExceeded bool   `json:"client_limit_exceeded"`
				UpgradeRequired     bool   `json:"upgrade_required"`
			} `json:"error"`
		}
		_ = json.Unmarshal(raw, &out)
		msg := extractAPIErrorMessage(raw)
		var cl, ur bool
		if out.Error != nil {
			cl = out.Error.ClientLimitExceeded
			ur = out.Error.UpgradeRequired
		}
		return classifyHTTPAPIError(resp.StatusCode, msg, cl, ur)
	}
	// /network/provider-locations 在 URnetwork 服务端允许匿名访问，进一步用需要鉴权的 /network/user 核验 JWT
	if _, uerr := fetchNetworkUserEmailFn(tok); uerr != nil {
		kind := classifyError(uerr)
		if kind == errKindAuthInvalid || kind == errKindBanned {
			return uerr
		}
	}
	return nil
}

var verifyAccountLiveFn = verifyAccountLive

func (s *Server) checkOneAccount(target string) (AccountSummary, error) {
	c := loadConf()
	idx := findAccountIndex(c.Accounts, target)
	if idx < 0 {
		return AccountSummary{}, fmt.Errorf("找不到账号: %s", target)
	}
	acct := c.Accounts[idx]

	_, rerr := s.refreshAccountToken(&acct, c, false)
	var liveTok string
	if rerr == nil {
		if tok, err := readByJwt(acct.AuthStatePath); err == nil {
			liveTok = tok
			rerr = verifyAccountLiveFn(tok)
		} else {
			rerr = &apiError{Kind: errKindAuthInvalid, Message: err.Error(), Err: err}
		}
	}
	if rerr == nil && liveTok != "" && strings.TrimSpace(acct.UserAuth) == "" {
		if email, _ := fetchNetworkUserEmailFn(liveTok); email != "" {
			acct.UserAuth = email
		}
	}

	now := time.Now().UTC()
	acct.LastCheckedAt = now
	acct.UpdatedAt = now
	if rerr != nil {
		kind := classifyError(rerr)
		acct.LastErrorCode = kind
		acct.LastError = rerr.Error()
		switch kind {
		case errKindAuthInvalid:
			acct.Status = acctStatusExpired
		case errKindBanned:
			acct.Status = acctStatusBanned
		case errKindRateLimited:
			acct.Status = acctStatusRateLimited
		case errKindTransientNetwork:
			// 瞬态网络问题不把账号判死
		default:
			acct.Status = acctStatusError
		}
	} else {
		acct.LastErrorCode = ""
		acct.LastError = ""
		acct.ConsecutiveFailures = 0
		acct.CooldownUntil = time.Time{}
		if tok, err := readByJwt(acct.AuthStatePath); err == nil {
			if info, err := decodeJwt(tok); err == nil {
				acct.Status = tokenHealthStatus(info, "")
			}
		}
	}

	if err := updateConf(func(conf *savedConf) error {
		i := findAccountIndex(conf.Accounts, acct.ID)
		if i < 0 {
			return fmt.Errorf("账号已被删除: %s", acct.ID)
		}
		if conf.Accounts[i].UserAuth != "" {
			acct.UserAuth = conf.Accounts[i].UserAuth
		}
		conf.Accounts[i] = acct
		return nil
	}); err != nil {
		return AccountSummary{}, err
	}
	return buildAccountSummary(acct, c.ActiveAccountID), nil
}

// syncMissingAccountEmails 在后台为缺少 UserAuth 的已有账号尝试从官方 /network/user 补全邮箱。
func (s *Server) syncMissingAccountEmails() {
	c := loadConf()
	type target struct {
		id   string
		path string
	}
	var targets []target
	for _, a := range c.Accounts {
		if strings.TrimSpace(a.UserAuth) == "" && a.AuthStatePath != "" {
			targets = append(targets, target{id: a.ID, path: a.AuthStatePath})
		}
	}
	if len(targets) == 0 {
		return
	}
	updates := map[string]string{}
	for _, t := range targets {
		tok, err := readByJwt(t.path)
		if err != nil {
			continue
		}
		info, derr := decodeJwt(tok)
		if derr != nil || info.Expired {
			continue
		}
		if email, _ := fetchNetworkUserEmailFn(tok); email != "" {
			updates[t.id] = email
		}
	}
	if len(updates) == 0 {
		return
	}
	_ = updateConf(func(conf *savedConf) error {
		for i := range conf.Accounts {
			if strings.TrimSpace(conf.Accounts[i].UserAuth) == "" {
				if email, ok := updates[conf.Accounts[i].ID]; ok {
					conf.Accounts[i].UserAuth = email
				}
			}
		}
		return nil
	})
}

func (s *Server) checkAllAccounts() ([]AccountSummary, error) {
	c := loadConf()
	ids := make([]string, 0, len(c.Accounts))
	for _, a := range c.Accounts {
		ids = append(ids, a.ID)
	}
	out := make([]AccountSummary, 0, len(ids))
	for _, id := range ids {
		sum, err := s.checkOneAccount(id)
		if err != nil {
			continue
		}
		out = append(out, sum)
	}
	return out, nil
}

// renewAccountPool 由后台 6 小时巡检定时调用：遍历全部启用账号，提前续期并更新健康状态。
func (s *Server) renewAccountPool() {
	c := loadConf()
	if migrateAccountsLocked(&c) {
		_ = saveConf(c)
	}
	if len(c.Accounts) == 0 {
		return
	}

	activeID := c.ActiveAccountID
	activeRenewed := false
	activeFatalKind := ""
	activeFatalMsg := ""

	for i := range c.Accounts {
		acct := c.Accounts[i]
		if !acct.Enabled {
			continue
		}
		changed, rerr := s.refreshAccountToken(&acct, c, false)
		now := time.Now().UTC()
		acct.LastCheckedAt = now
		if rerr != nil {
			kind := classifyError(rerr)
			acct.LastErrorCode = kind
			acct.LastError = rerr.Error()
			switch kind {
			case errKindAuthInvalid:
				acct.Status = acctStatusExpired
			case errKindBanned:
				acct.Status = acctStatusBanned
			case errKindRateLimited:
				acct.Status = acctStatusRateLimited
			}
			s.note(fmt.Sprintf("[urnetd] 账号 %s 续期失败（%s）: %s", acct.Alias, kind, rerr.Error()))
			if acct.ID == activeID && (kind == errKindAuthInvalid || kind == errKindBanned) {
				activeFatalKind = kind
				activeFatalMsg = rerr.Error()
			}
		} else if changed {
			acct.UpdatedAt = now
			s.note(fmt.Sprintf("[urnetd] 账号 %s 凭据已自动续期", acct.Alias))
			if acct.ID == activeID {
				activeRenewed = true
			}
		}
		c.Accounts[i] = acct
	}

	_ = updateConf(func(latest *savedConf) error {
		for _, refreshed := range c.Accounts {
			if idx := findAccountIndex(latest.Accounts, refreshed.ID); idx >= 0 {
				latest.Accounts[idx].NetworkID = refreshed.NetworkID
				latest.Accounts[idx].NetworkName = refreshed.NetworkName
				latest.Accounts[idx].UserID = refreshed.UserID
				latest.Accounts[idx].ClientID = refreshed.ClientID
				latest.Accounts[idx].Status = refreshed.Status
				latest.Accounts[idx].LastCheckedAt = refreshed.LastCheckedAt
				latest.Accounts[idx].LastErrorCode = refreshed.LastErrorCode
				latest.Accounts[idx].LastError = refreshed.LastError
				latest.Accounts[idx].ConsecutiveFailures = refreshed.ConsecutiveFailures
				latest.Accounts[idx].UpdatedAt = refreshed.UpdatedAt
			}
		}
		return nil
	})

	if activeRenewed {
		s.mu.Lock()
		running, country := s.running, s.country
		s.mu.Unlock()
		if running && country != "" {
			s.note("[urnetd] 活跃账号凭据已续期，重启代理以生效")
			go s.Switch(country)
		}
	}
	if activeFatalKind != "" {
		s.maybeAutoSwitch(activeID, "renew_failed:"+activeFatalMsg, activeFatalKind)
	}
}

// ---------- 手动切换与回滚（T4） ----------

func (s *Server) SwitchAccount(target, reason string) (AccountSummary, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	return s.switchAccountLocked(target, reason, false, false)
}

// switchAccountLocked 必须在持有 opMu 时调用（锁序：opMu -> confMu -> mu）。
func (s *Server) switchAccountLocked(target, reason string, isAuto, forceStart bool) (AccountSummary, error) {
	c := loadConf()
	if migrateAccountsLocked(&c) {
		_ = saveConf(c)
	}
	idx := findAccountIndex(c.Accounts, target)
	if idx < 0 {
		return AccountSummary{}, fmt.Errorf("找不到账号: %s", target)
	}
	targetAcct := c.Accounts[idx]

	// 切换前预检查/按需续期目标凭据，避免先停掉运行中的代理才发现新账号不可用
	if _, rerr := s.refreshAccountToken(&targetAcct, c, false); rerr != nil {
		if tok, err := readByJwt(targetAcct.AuthStatePath); err != nil {
			return AccountSummary{}, fmt.Errorf("目标账号 %s 凭据不可用: %w", targetAcct.Alias, rerr)
		} else if info, err := decodeJwt(tok); err != nil || info.Expired {
			return AccountSummary{}, fmt.Errorf("目标账号 %s 凭据已过期且续期失败: %w", targetAcct.Alias, rerr)
		}
	}

	s.mu.Lock()
	wasRunning := s.running
	prevID := s.activeAccountID
	country := s.country
	s.busy = true
	s.lastErr = ""
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.busy = false
		s.mu.Unlock()
	}()

	if prevID == "" {
		prevID = c.ActiveAccountID
	}
	if country == "" {
		country = loadCountry()
	}

	now := time.Now().UTC()
	targetAcct.LastUsedAt = now
	if !isAuto {
		// 手动显式切换清除该账号的冷却状态
		targetAcct.CooldownUntil = time.Time{}
		targetAcct.ConsecutiveFailures = 0
		targetAcct.LastErrorCode = ""
		targetAcct.LastError = ""
		if tok, err := readByJwt(targetAcct.AuthStatePath); err == nil {
			if info, err := decodeJwt(tok); err == nil {
				targetAcct.Status = tokenHealthStatus(info, "")
			}
		}
	}

	if err := updateConf(func(conf *savedConf) error {
		i := findAccountIndex(conf.Accounts, targetAcct.ID)
		if i < 0 {
			return fmt.Errorf("找不到账号: %s", targetAcct.ID)
		}
		conf.Accounts[i] = targetAcct
		conf.ActiveAccountID = targetAcct.ID
		return nil
	}); err != nil {
		return AccountSummary{}, err
	}

	s.mu.Lock()
	s.activeAccountID = targetAcct.ID
	s.switchEpoch++
	s.crashes = 0
	s.consecutiveProbeFails = 0
	s.lastProbeReconnectAt = time.Time{}
	s.mu.Unlock()

	// 清空旧账号地区缓存
	s.rMu.Lock()
	s.regions = nil
	s.regionsAt = time.Time{}
	s.rMu.Unlock()

	if wasRunning || forceStart {
		if wasRunning {
			s.stopLocked()
			time.Sleep(300 * time.Millisecond)
		}
		if err := s.startLocked(country); err != nil {
			s.note(fmt.Sprintf("[urnetd] 切换到账号 %s 启动失败: %v", targetAcct.Alias, err))
			// 尽量回滚回原活跃账号
			if prevID != "" && prevID != targetAcct.ID {
				_ = updateConf(func(conf *savedConf) error {
					if findAccountIndex(conf.Accounts, prevID) >= 0 {
						conf.ActiveAccountID = prevID
					}
					return nil
				})
				s.mu.Lock()
				s.activeAccountID = prevID
				s.switchEpoch++
				s.lastErr = fmt.Sprintf("切换账号 %s 失败（已回滚）: %v", targetAcct.Alias, err)
				s.mu.Unlock()
				if wasRunning {
					s.note("[urnetd] 回滚到原账号: " + prevID)
					if rbErr := s.startLocked(country); rbErr != nil {
						s.note("[urnetd] 原账号回滚启动也失败: " + rbErr.Error())
					}
				}
			} else {
				s.mu.Lock()
				s.lastErr = err.Error()
				s.mu.Unlock()
			}
			return AccountSummary{}, err
		}
		s.probeWg.Add(1)
		go func() {
			defer s.probeWg.Done()
			s.refreshExit()
		}()
	}

	if reason != "" {
		s.note(fmt.Sprintf("[urnetd] 活跃账号已切换为 %s (%s)", targetAcct.Alias, reason))
	} else {
		s.note(fmt.Sprintf("[urnetd] 活跃账号已切换为 %s", targetAcct.Alias))
	}
	s.probeWg.Add(1)
	go func() {
		defer s.probeWg.Done()
		s.loadRegions(true)
	}()
	return buildAccountSummary(targetAcct, targetAcct.ID), nil
}

// ---------- 保守自动切换引擎（T5） ----------

// cooldownDuration 实现指数退避冷却：5m -> 15m -> 60m（基于 baseSec/maxSec）。
func cooldownDuration(failures int, policy AutoSwitchPolicy) time.Duration {
	if failures <= 0 {
		failures = 1
	}
	base := policy.CooldownBaseSec
	if base <= 0 {
		base = 300
	}
	maxSec := policy.CooldownMaxSec
	if maxSec < base {
		maxSec = 3600
	}
	sec := base
	for i := 1; i < failures; i++ {
		if sec >= maxSec {
			sec = maxSec
			break
		}
		sec *= 3
	}
	if sec > maxSec {
		sec = maxSec
	}
	return time.Duration(sec) * time.Second
}

func accountEligibleForAuto(a Account, now time.Time, conf savedConf) bool {
	if !a.Enabled {
		return false
	}
	if a.Status == acctStatusBanned || a.Status == acctStatusExpired {
		return false
	}
	if !a.CooldownUntil.IsZero() && now.Before(a.CooldownUntil) {
		return false
	}
	if a.AuthStatePath == "" {
		return false
	}
	tok, err := readByJwt(a.AuthStatePath)
	if err != nil {
		return a.UserAuth != "" && a.Password != ""
	}
	info, err := decodeJwt(tok)
	if err != nil {
		return a.UserAuth != "" && a.Password != ""
	}
	if info.Expired {
		return a.UserAuth != "" && a.Password != ""
	}
	return true
}

func selectNextAccount(accounts []Account, currentID string, policy AutoSwitchPolicy, now time.Time, conf savedConf) *Account {
	if len(accounts) <= 1 {
		return nil
	}
	ordered := make([]Account, len(accounts))
	copy(ordered, accounts)
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].Priority != ordered[j].Priority {
			return ordered[i].Priority < ordered[j].Priority
		}
		return ordered[i].ID < ordered[j].ID
	})

	if policy.Strategy == "round_robin" {
		start := 0
		for i, a := range ordered {
			if a.ID == currentID {
				start = (i + 1) % len(ordered)
				break
			}
		}
		for off := 0; off < len(ordered); off++ {
			cand := ordered[(start+off)%len(ordered)]
			if cand.ID == currentID {
				continue
			}
			if accountEligibleForAuto(cand, now, conf) {
				cp := cand
				return &cp
			}
		}
		return nil
	}

	// 默认 priority 策略：优先级最高 -> 连续失败次数最少 -> 剩余有效期最长 -> 最久未使用
	var best *Account
	var bestDays int
	for _, a := range ordered {
		if a.ID == currentID || !accountEligibleForAuto(a, now, conf) {
			continue
		}
		days := 0
		if tok, err := readByJwt(a.AuthStatePath); err == nil {
			if info, err := decodeJwt(tok); err == nil {
				days = info.DaysLeft
			}
		}
		if best == nil {
			cp := a
			best = &cp
			bestDays = days
			continue
		}
		if a.Priority != best.Priority {
			if a.Priority < best.Priority {
				cp := a
				best = &cp
				bestDays = days
			}
			continue
		}
		if a.ConsecutiveFailures != best.ConsecutiveFailures {
			if a.ConsecutiveFailures < best.ConsecutiveFailures {
				cp := a
				best = &cp
				bestDays = days
			}
			continue
		}
		if days != bestDays {
			if days > bestDays {
				cp := a
				best = &cp
				bestDays = days
			}
			continue
		}
		if a.LastUsedAt.Before(best.LastUsedAt) {
			cp := a
			best = &cp
			bestDays = days
		}
	}
	return best
}

func (s *Server) clearAccountTransientHealth(acctID string) {
	if acctID == "" {
		return
	}
	c := loadConf()
	idx := findAccountIndex(c.Accounts, acctID)
	if idx < 0 {
		return
	}
	a := c.Accounts[idx]
	if a.Status == acctStatusBanned || a.Status == acctStatusExpired {
		return
	}
	if a.ConsecutiveFailures == 0 &&
		a.Status != acctStatusRateLimited &&
		a.Status != acctStatusError &&
		a.LastErrorCode == "" &&
		a.LastError == "" &&
		a.CooldownUntil.IsZero() {
		return
	}
	_ = updateConf(func(conf *savedConf) error {
		i := findAccountIndex(conf.Accounts, acctID)
		if i < 0 {
			return nil
		}
		acct := conf.Accounts[i]
		if acct.Status == acctStatusBanned || acct.Status == acctStatusExpired {
			return nil
		}
		if acct.ConsecutiveFailures == 0 &&
			acct.Status != acctStatusRateLimited &&
			acct.Status != acctStatusError &&
			acct.LastErrorCode == "" &&
			acct.LastError == "" &&
			acct.CooldownUntil.IsZero() {
			return nil
		}
		acct.ConsecutiveFailures = 0
		acct.CooldownUntil = time.Time{}
		acct.LastErrorCode = ""
		acct.LastError = ""
		acct.UpdatedAt = time.Now().UTC()
		if acct.Status == acctStatusRateLimited || acct.Status == acctStatusError || acct.Status == "" || acct.Status == acctStatusUnknown {
			newStatus := acctStatusUnknown
			if acct.AuthStatePath != "" {
				if tok, err := readByJwt(acct.AuthStatePath); err == nil {
					if info, err := decodeJwt(tok); err == nil {
						newStatus = tokenHealthStatus(info, "")
					}
				}
			}
			acct.Status = newStatus
		}
		conf.Accounts[i] = acct
		return nil
	})
}

func accountHasValidCredential(c savedConf, acctID string) bool {
	idx := findAccountIndex(c.Accounts, acctID)
	if idx < 0 {
		return false
	}
	a := c.Accounts[idx]
	if !a.Enabled || a.Status == acctStatusBanned || a.Status == acctStatusExpired || a.AuthStatePath == "" {
		return false
	}
	tok, err := readByJwt(a.AuthStatePath)
	if err != nil {
		return false
	}
	info, err := decodeJwt(tok)
	return err == nil && !info.Expired
}

func (s *Server) recordAccountFailureLocked(acctID, errKind, reason string, policy AutoSwitchPolicy) {
	if errKind == errKindTransientNetwork {
		return
	}
	now := time.Now().UTC()
	_ = updateConf(func(c *savedConf) error {
		idx := findAccountIndex(c.Accounts, acctID)
		if idx < 0 {
			return nil
		}
		acct := c.Accounts[idx]
		acct.ConsecutiveFailures++
		acct.LastErrorCode = errKind
		acct.LastError = reason
		acct.LastCheckedAt = now
		acct.UpdatedAt = now
		switch errKind {
		case errKindAuthInvalid:
			acct.Status = acctStatusExpired
			acct.CooldownUntil = time.Time{}
		case errKindBanned:
			acct.Status = acctStatusBanned
			acct.CooldownUntil = time.Time{}
		case errKindRateLimited:
			acct.Status = acctStatusRateLimited
			acct.CooldownUntil = now.Add(cooldownDuration(acct.ConsecutiveFailures, policy))
		default:
			acct.Status = acctStatusError
			acct.CooldownUntil = now.Add(cooldownDuration(acct.ConsecutiveFailures, policy))
		}
		c.Accounts[idx] = acct
		return nil
	})
}

// maybeAutoSwitch 按保守边界决定是否自动切换账号。返回是否实际执行了切换。
func (s *Server) maybeAutoSwitch(triggerAccountID, reason, errKind string) bool {
	s.opMu.Lock()
	defer s.opMu.Unlock()

	c := loadConf()
	if migrateAccountsLocked(&c) {
		_ = saveConf(c)
	}
	policy := normalizePolicy(c.AutoSwitch, c.AutoSwitchConfigured)
	if !policy.Enabled {
		return false
	}

	curID := s.currentActiveAccountID()
	if curID == "" {
		curID = c.ActiveAccountID
	}
	if triggerAccountID != "" && triggerAccountID != curID {
		// 来自已切走旧账号的滞后事件，直接忽略
		return false
	}

	if errKind == errKindTransientNetwork {
		// 纯网络瞬态波动绝不触发切号，避免本地断网雪崩打坏账号池
		return false
	}

	now := time.Now().UTC()
	s.mu.Lock()
	lastSw := s.lastAutoSwitchAt
	cutoff := now.Add(-10 * time.Minute)
	recent := make([]time.Time, 0, len(s.autoSwitchHistory))
	for _, ts := range s.autoSwitchHistory {
		if ts.After(cutoff) {
			recent = append(recent, ts)
		}
	}
	s.autoSwitchHistory = recent
	s.mu.Unlock()

	if !lastSw.IsZero() && now.Sub(lastSw) < time.Duration(policy.DebounceSec)*time.Second {
		s.note(fmt.Sprintf("[urnetd] 自动切换防抖中（距上次切换不足 %ds），跳过本次触发: %s", policy.DebounceSec, reason))
		return false
	}
	if len(recent) >= policy.MaxSwitchesPer10Min {
		s.stopLocked()
		s.mu.Lock()
		s.lastErr = "自动切换过于频繁，已触发熔断保护，请检查网络与账号状态"
		s.mu.Unlock()
		s.note("[urnetd] " + s.lastErr)
		return false
	}

	// 记录当前触发账号的失败状态与冷却期
	if curID != "" {
		s.recordAccountFailureLocked(curID, errKind, reason, policy)
		c = loadConf()
	}

	next := selectNextAccount(c.Accounts, curID, policy, now, c)
	if next == nil {
		s.mu.Lock()
		running := s.running
		s.mu.Unlock()
		if errKind != errKindAuthInvalid && errKind != errKindBanned && running && accountHasValidCredential(c, curID) {
			s.note("[urnetd] 账号池均处于冷却，保留当前连接继续保底运行")
			return false
		}
		s.stopLocked()
		s.mu.Lock()
		s.lastErr = "所有启用账号均失效或处于冷却期，已熔断停止，请检查或更新凭据"
		s.mu.Unlock()
		s.note("[urnetd] " + s.lastErr)
		return false
	}

	s.mu.Lock()
	s.lastAutoSwitchAt = now
	s.autoSwitchHistory = append(s.autoSwitchHistory, now)
	s.mu.Unlock()

	s.note(fmt.Sprintf("[urnetd] 触发自动切换账号（原因: %s/%s）→ %s", errKind, reason, next.Alias))
	forceStart := strings.HasPrefix(reason, "proxy_log_") || reason == "consecutive_proxy_crashes"
	if _, err := s.switchAccountLocked(next.ID, "auto:"+reason, true, forceStart); err != nil {
		if failKind := classifyError(err); failKind != errKindTransientNetwork {
			s.recordAccountFailureLocked(next.ID, failKind, err.Error(), policy)
		}
		return false
	}
	return true
}

// handleProxyExit 处理 socksproxy 子进程意外退出，受 switchEpoch 保护并识别本地断网 vs 账号失效。
func (s *Server) handleProxyExit(cmd *exec.Cmd, epoch uint64, acctID, country string) {
	s.mu.Lock()
	unexpected := s.cmd == cmd && s.switchEpoch == epoch
	if unexpected {
		s.running = false
		s.ready = false
		s.pid = 0
		s.crashes++
		s.lastErr = "代理进程意外退出"
	}
	crashes := s.crashes
	s.mu.Unlock()

	if !unexpected {
		return
	}

	logs := s.tailLog(15)
	logKind := classifyProxyLogs(logs)
	if logKind == errKindAuthInvalid || logKind == errKindBanned || logKind == errKindRateLimited {
		s.note(fmt.Sprintf("[urnetd] 代理退出日志命中账号异常信号（%s），准备评估切换账号", logKind))
		go s.maybeAutoSwitch(acctID, "proxy_log_"+logKind, logKind)
		return
	}

	if crashes <= 3 {
		s.note("[urnetd] 进程意外退出，8 秒后自动重启（第 " + strconv.Itoa(crashes) + " 次）")
		go func() {
			time.Sleep(8 * time.Second)
			s.mu.Lock()
			stillValid := !s.running && !s.busy && s.switchEpoch == epoch && s.activeAccountID == acctID
			s.mu.Unlock()
			if stillValid {
				s.switchTo(country)
			}
		}()
		return
	}

	s.note("[urnetd] 连续失败 3 次，停止同账号重试")
	// 超过 3 次崩溃：仅在确认本机直连 URnetwork API 正常时才考虑切号，防止本地断网耗尽账号池
	if pingErr := directAPIPingFn(); pingErr != nil {
		s.mu.Lock()
		s.lastErr = "连续启动失败且无法连接 URnetwork API，请优先排查本机网络/DNS/VPN"
		s.mu.Unlock()
		return
	}
	if !s.maybeAutoSwitch(acctID, "consecutive_proxy_crashes", errKindAuthInvalid) {
		s.mu.Lock()
		if s.lastErr == "" || s.lastErr == "代理进程意外退出" {
			s.lastErr = "连续启动失败，请检查凭据是否过期"
		}
		s.mu.Unlock()
	}
}

func (s *Server) reconnectForProbe(acctID string) {
	s.opMu.Lock()
	defer s.opMu.Unlock()

	now := time.Now()
	s.mu.Lock()
	if !s.running || s.busy || (s.activeAccountID != "" && s.activeAccountID != acctID) {
		s.mu.Unlock()
		return
	}
	if !s.lastProbeReconnectAt.IsZero() && now.Sub(s.lastProbeReconnectAt) < 60*time.Second {
		s.mu.Unlock()
		return
	}
	country := s.country
	if country == "" {
		country = loadCountry()
	}
	s.lastProbeReconnectAt = now
	s.consecutiveProbeFails = 0
	s.crashes = 0
	s.busy = true
	s.lastErr = ""
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.busy = false
		s.mu.Unlock()
	}()

	s.note("[urnetd] 出口探测连续失败但账号凭据正常，同账号重连以切换新出口")
	s.stopLocked()
	time.Sleep(400 * time.Millisecond)

	if err := s.startLocked(country); err != nil {
		s.mu.Lock()
		s.lastErr = err.Error()
		s.mu.Unlock()
		s.note("[urnetd] 同账号重连启动失败: " + err.Error())
		return
	}
	time.Sleep(700 * time.Millisecond)
	s.refreshExit()
}

// handleProbeThreshold 在连续探测失败达到阈值后确认非本机断网再决定是否自动切号。
func (s *Server) handleProbeThreshold(acctID string, fails int) {
	if pingErr := directAPIPingFn(); pingErr != nil {
		// 本机直接连 URnetwork API 也失败：不切号
		return
	}
	// 直连 API 正常，进一步检查当前活跃账号凭据在服务端是否仍有效
	c := loadConf()
	idx := findAccountIndex(c.Accounts, acctID)
	if idx < 0 {
		return
	}
	tok, err := readByJwt(c.Accounts[idx].AuthStatePath)
	if err != nil {
		s.maybeAutoSwitch(acctID, fmt.Sprintf("probe_failed_%d", fails), errKindAuthInvalid)
		return
	}
	if liveErr := verifyAccountLiveFn(tok); liveErr != nil {
		errKind := classifyError(liveErr)
		if errKind == errKindTransientNetwork {
			return
		}
		if errKind == "" {
			errKind = errKindAuthInvalid
		}
		s.maybeAutoSwitch(acctID, fmt.Sprintf("probe_failed_%d", fails), errKind)
		return
	}
	// API 凭据健康且未限流：不惩罚账号为 RateLimited，保守同账号重连切换新出口
	s.reconnectForProbe(acctID)
}

// ---------- HTTP API（T4） ----------

func writeAccountJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func parseBoolQuery(r *http.Request, key string) bool {
	if r == nil || r.URL == nil {
		return false
	}
	v := strings.TrimSpace(strings.ToLower(r.URL.Query().Get(key)))
	return v == "1" || v == "true" || v == "yes"
}

func (s *Server) handleAccounts(w http.ResponseWriter, r *http.Request) {
	reveal := parseBoolQuery(r, "reveal")
	switch r.Method {
	case http.MethodGet:
		activeID, policy, list := s.listAccountSummariesWithReveal(reveal)
		writeAccountJSON(w, http.StatusOK, map[string]any{
			"activeAccountId": activeID,
			"policy":          policy,
			"accounts":        list,
		})
	case http.MethodPost:
		var body struct {
			Mode     string `json:"mode"` // token | auth_code | password
			Token    string `json:"token"`
			Code     string `json:"code"`
			UserAuth string `json:"userAuth"`
			Password string `json:"password"`
			Alias    string `json:"alias"`
			Priority int    `json:"priority"`
			Enabled  *bool  `json:"enabled"`
			Remember *bool  `json:"remember"`
			Activate bool   `json:"activate"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeAccountJSON(w, http.StatusBadRequest, map[string]string{"error": "参数错误"})
			return
		}
		mode := strings.TrimSpace(body.Mode)
		val := body.Token
		if mode == "" {
			switch {
			case strings.TrimSpace(body.Code) != "":
				mode = "auth_code"
				val = body.Code
			case strings.TrimSpace(body.Token) != "":
				mode = "token"
				val = body.Token
			case strings.TrimSpace(body.UserAuth) != "":
				mode = "password"
			}
		} else if mode == "auth_code" || mode == "code" {
			if strings.TrimSpace(body.Code) != "" {
				val = body.Code
			}
		}
		enabled := true
		if body.Enabled != nil {
			enabled = *body.Enabled
		}
		remember := true
		if body.Remember != nil {
			remember = *body.Remember
		}
		sum, err := s.addOrUpdateAccount(mode, val, body.UserAuth, body.Password, body.Alias, body.Priority, enabled, remember, body.Activate)
		if err != nil {
			writeAccountJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeAccountJSON(w, http.StatusOK, map[string]any{"ok": true, "account": sum})
	default:
		writeAccountJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleAccountItem(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/accounts/")
	id = strings.TrimSpace(strings.Trim(id, "/"))
	if id == "" || strings.Contains(id, "/") {
		writeAccountJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	switch r.Method {
	case http.MethodPatch:
		var body struct {
			Alias       *string `json:"alias"`
			Enabled     *bool   `json:"enabled"`
			Priority    *int    `json:"priority"`
			UserAuth    *string `json:"userAuth"`
			ResetHealth bool    `json:"resetHealth"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeAccountJSON(w, http.StatusBadRequest, map[string]string{"error": "参数错误"})
			return
		}
		sum, err := s.updateAccountWithReveal(id, body.Alias, body.Enabled, body.Priority, body.UserAuth, body.ResetHealth, parseBoolQuery(r, "reveal"))
		if err != nil {
			writeAccountJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeAccountJSON(w, http.StatusOK, map[string]any{"ok": true, "account": sum})
	case http.MethodDelete:
		if err := s.deleteAccount(id); err != nil {
			writeAccountJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeAccountJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeAccountJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleAccountSwitch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAccountJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var body struct {
		ID     string `json:"id"`
		Target string `json:"target"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeAccountJSON(w, http.StatusBadRequest, map[string]string{"error": "参数错误"})
		return
	}
	target := strings.TrimSpace(body.Target)
	if target == "" {
		target = strings.TrimSpace(body.ID)
	}
	if target == "" {
		writeAccountJSON(w, http.StatusBadRequest, map[string]string{"error": "缺少账号 id 或别名"})
		return
	}
	sum, err := s.SwitchAccount(target, "manual_api")
	if err != nil {
		writeAccountJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	writeAccountJSON(w, http.StatusOK, map[string]any{"ok": true, "account": sum})
}

func (s *Server) handleAccountCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAccountJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var body struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	target := strings.TrimSpace(body.ID)
	if target == "" {
		list, err := s.checkAllAccounts()
		if err != nil {
			writeAccountJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeAccountJSON(w, http.StatusOK, map[string]any{"ok": true, "accounts": list})
		return
	}
	sum, err := s.checkOneAccount(target)
	if err != nil {
		writeAccountJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeAccountJSON(w, http.StatusOK, map[string]any{"ok": true, "account": sum})
}

func (s *Server) handleAccountPolicy(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		_, policy, _ := s.listAccountSummaries()
		writeAccountJSON(w, http.StatusOK, map[string]any{"policy": policy})
	case http.MethodPut:
		var body AutoSwitchPolicy
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeAccountJSON(w, http.StatusBadRequest, map[string]string{"error": "参数错误"})
			return
		}
		policy, err := s.updateAutoSwitchPolicy(body)
		if err != nil {
			writeAccountJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeAccountJSON(w, http.StatusOK, map[string]any{"ok": true, "policy": policy})
	default:
		writeAccountJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

// ---------- CLI: urnetd account (T4) ----------

func doAccount(args []string) {
	_ = ensureAccountsMigrated()
	s := NewServer()
	sub := "list"
	if len(args) > 0 {
		sub = args[0]
		args = args[1:]
	}

	switch sub {
	case "list", "ls":
		activeID, policy, list := s.listAccountSummaries()
		fmt.Printf("自动切换: %v (策略=%s, 防抖=%ds)\n", policy.Enabled, policy.Strategy, policy.DebounceSec)
		if len(list) == 0 {
			fmt.Println("暂无账号。可用 urnetd account add token/code/login 添加。")
			return
		}
		for _, a := range list {
			mark := " "
			if a.ID == activeID {
				mark = "*"
			}
			cd := ""
			if a.CooldownUntil != nil {
				cd = " 冷却至=" + a.CooldownUntil.Local().Format("15:04:05")
			}
			fmt.Printf("%s %-16s 别名=%-14s 状态=%-12s 剩余=%d天 优先级=%d 启用=%v%s\n",
				mark, a.ID, a.Alias, a.Status, a.DaysLeft, a.Priority, a.Enabled, cd)
		}

	case "add":
		if len(args) == 0 {
			fmt.Fprintln(os.Stderr, "用法:")
			fmt.Fprintln(os.Stderr, "  urnetd account add token <文件|-> [--alias 别名] [--priority 1] [--activate]")
			fmt.Fprintln(os.Stderr, "  urnetd account add code <授权码|-> [--alias 别名] [--priority 1] [--activate]")
			fmt.Fprintln(os.Stderr, "  urnetd account add login <账号> <密码|-> [--alias 别名] [--remember] [--activate]")
			os.Exit(1)
		}
		mode := args[0]
		rest, alias, priority, remember, activate := parseAccountAddFlags(args[1:])
		var tokOrCode, ua, pw string
		switch mode {
		case "token", "import":
			if len(rest) == 0 {
				fmt.Fprintln(os.Stderr, "缺少文件参数或 -")
				os.Exit(1)
			}
			var raw []byte
			var err error
			if rest[0] == "-" {
				raw, err = readAllStdin()
			} else {
				raw, err = os.ReadFile(rest[0])
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, "读取失败:", err)
				os.Exit(1)
			}
			tokOrCode = string(raw)
		case "code", "auth-code":
			if len(rest) > 0 && rest[0] == "-" {
				raw, _ := readAllStdin()
				tokOrCode = strings.TrimSpace(string(raw))
			} else if len(rest) > 0 {
				tokOrCode = rest[0]
			} else {
				fmt.Fprint(os.Stderr, "授权码: ")
				tokOrCode = readLine()
			}
		case "login", "password":
			if len(rest) > 0 && rest[0] != "-" {
				ua = rest[0]
			} else {
				fmt.Fprint(os.Stderr, "账号: ")
				ua = readLine()
			}
			if len(rest) > 1 {
				if rest[1] == "-" {
					raw, _ := readAllStdin()
					pw = strings.TrimSpace(string(raw))
				} else {
					pw = rest[1]
				}
			} else {
				fmt.Fprint(os.Stderr, "密码: ")
				pw = readLine()
			}
		default:
			fmt.Fprintln(os.Stderr, "未知添加模式:", mode)
			os.Exit(1)
		}
		sum, err := s.addOrUpdateAccount(mode, tokOrCode, ua, pw, alias, priority, true, remember, activate)
		if err != nil {
			fmt.Fprintln(os.Stderr, "添加账号失败:", err)
			os.Exit(1)
		}
		fmt.Printf("账号已保存: id=%s alias=%s network=%s 剩余=%d天 active=%v\n",
			sum.ID, sum.Alias, sum.NetworkName, sum.DaysLeft, sum.Active)

	case "use", "switch":
		if len(args) == 0 || strings.TrimSpace(args[0]) == "" {
			fmt.Fprintln(os.Stderr, "用法: urnetd account use <id|别名>")
			os.Exit(1)
		}
		target := strings.TrimSpace(args[0])
		var chosen Account
		err := updateConf(func(c *savedConf) error {
			migrateAccountsLocked(c)
			idx := findAccountIndex(c.Accounts, target)
			if idx < 0 {
				return fmt.Errorf("找不到账号: %s", target)
			}
			chosen = c.Accounts[idx]
			c.ActiveAccountID = chosen.ID
			return nil
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "切换失败:", err)
			os.Exit(1)
		}
		fmt.Printf("已将活跃账号切换为 %s (%s)\n", chosen.Alias, chosen.ID)
		if httpAlive() {
			fmt.Println("检测到后台 urnetd 正在运行，将在 30 秒内自动重启代理以生效。")
		}

	case "remove", "rm", "delete":
		if len(args) == 0 || strings.TrimSpace(args[0]) == "" {
			fmt.Fprintln(os.Stderr, "用法: urnetd account remove <id|别名>")
			os.Exit(1)
		}
		if err := s.deleteAccount(args[0]); err != nil {
			fmt.Fprintln(os.Stderr, "删除失败:", err)
			os.Exit(1)
		}
		fmt.Println("已删除账号:", args[0])

	case "check":
		if len(args) > 0 && strings.TrimSpace(args[0]) != "" {
			sum, err := s.checkOneAccount(args[0])
			if err != nil {
				fmt.Fprintln(os.Stderr, "检查失败:", err)
				os.Exit(1)
			}
			fmt.Printf("%s (%s): 状态=%s 剩余=%d天 错误=%s\n", sum.Alias, sum.ID, sum.Status, sum.DaysLeft, sum.LastError)
			return
		}
		list, err := s.checkAllAccounts()
		if err != nil {
			fmt.Fprintln(os.Stderr, "检查失败:", err)
			os.Exit(1)
		}
		for _, sum := range list {
			fmt.Printf("%s (%s): 状态=%s 剩余=%d天 错误=%s\n", sum.Alias, sum.ID, sum.Status, sum.DaysLeft, sum.LastError)
		}

	default:
		fmt.Fprintln(os.Stderr, "未知子命令:", sub)
		fmt.Fprintln(os.Stderr, "可用: urnetd account <list|add|use|remove|check>")
		os.Exit(1)
	}
}

func parseAccountAddFlags(args []string) (rest []string, alias string, priority int, remember, activate bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--alias" && i+1 < len(args):
			alias = args[i+1]
			i++
		case strings.HasPrefix(a, "--alias="):
			alias = strings.TrimPrefix(a, "--alias=")
		case a == "--priority" && i+1 < len(args):
			if n, err := strconv.Atoi(args[i+1]); err == nil {
				priority = n
			}
			i++
		case strings.HasPrefix(a, "--priority="):
			if n, err := strconv.Atoi(strings.TrimPrefix(a, "--priority=")); err == nil {
				priority = n
			}
		case a == "--remember":
			remember = true
		case a == "--activate":
			activate = true
		default:
			rest = append(rest, a)
		}
	}
	return rest, alias, priority, remember, activate
}
