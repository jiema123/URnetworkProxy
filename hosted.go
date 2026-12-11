package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/skip2/go-qrcode"
)

// Hosted proxy selection is deliberately separate from the local socksproxy
// process. The URL is a bearer credential and is stored only in urnetd.json,
// which saveConf writes with mode 0600.
type hostedLocation struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Country     string `json:"country"`
	CountryCode string `json:"countryCode"`
	Count       int    `json:"count"`
}

type hostedProvider struct {
	ClientID          string `json:"client_id"`
	Tier              int    `json:"tier"`
	EstimatedBytes    int64  `json:"estimated_bytes_per_second"`
	HasEstimatedBytes bool   `json:"has_estimated_bytes_per_second"`
	ReputationFailed  string `json:"reputation_failed_names"`
	Country           string `json:"country"`
	CountryCode       string `json:"country_code"`
	City              string `json:"city"`
	Region            string `json:"region"`
	Match             string `json:"match"`
}

type hostedCheck struct {
	At            time.Time `json:"at"`
	IP            string    `json:"ip,omitempty"`
	Country       string    `json:"country,omitempty"`
	CountryCode   string    `json:"countryCode,omitempty"`
	City          string    `json:"city,omitempty"`
	ASN           int64     `json:"asn,omitempty"`
	ISP           string    `json:"isp,omitempty"`
	LatencyMS     int64     `json:"latencyMs,omitempty"`
	HTTPSStatus   int       `json:"httpsStatus,omitempty"`
	DownloadBytes int64     `json:"downloadBytes,omitempty"`
	DownloadMS    int64     `json:"downloadMs,omitempty"`
	Error         string    `json:"error,omitempty"`
}

type hostedProxyState struct {
	Owned            bool          `json:"owned"`
	Kept             bool          `json:"kept,omitempty"`
	AccountAlias     string        `json:"accountAlias,omitempty"`
	NetworkName      string        `json:"networkName,omitempty"`
	ProviderID       string        `json:"providerId"`
	ProxyID          string        `json:"proxyId,omitempty"`
	ClientID         string        `json:"clientId"`
	Country          string        `json:"country"`
	HTTPSURL         string        `json:"httpsProxyUrl"`
	CreatedAt        time.Time     `json:"createdAt"`
	MinDownloadBytes int64         `json:"minDownloadBytes,omitempty"`
	Checks           []hostedCheck `json:"checks,omitempty"`
	DelayedAt        time.Time     `json:"delayedAt,omitempty"`
	Ping0Score       *int          `json:"ping0Score,omitempty"`
	Ping0Shared      *int          `json:"ping0Shared,omitempty"`
	ScamScore        *int          `json:"scamScore,omitempty"`
	ScamFlags        string        `json:"scamFlags,omitempty"`
	ScamResidential  bool          `json:"scamResidential,omitempty"`
	ScamProxy        bool          `json:"scamProxy,omitempty"`
	ScamVPN          bool          `json:"scamVpn,omitempty"`
	ScamTor          bool          `json:"scamTor,omitempty"`
	ScamHosting      bool          `json:"scamHosting,omitempty"`
	ScamBlacklist    bool          `json:"scamBlacklist,omitempty"`
}

type hostedAccountState struct {
	Proxy       hostedProxyState   `json:"proxy,omitempty"`
	Proxies     []hostedProxyState `json:"proxies,omitempty"`
	CreateTimes []time.Time        `json:"createTimes,omitempty"`
}

type hostedAPIError struct {
	Message             string `json:"message"`
	ClientLimitExceeded bool   `json:"client_limit_exceeded"`
	UpgradeRequired     bool   `json:"upgrade_required"`
}

func hostedProxyNonEmpty(p hostedProxyState) bool {
	return p.ClientID != "" || p.HTTPSURL != "" || p.ProxyID != ""
}

func hostedProxyMatchKey(p hostedProxyState) string {
	if p.ClientID != "" {
		return "c:" + p.ClientID
	}
	if p.ProxyID != "" {
		return "p:" + p.ProxyID
	}
	if p.HTTPSURL != "" {
		return "u:" + p.HTTPSURL
	}
	return ""
}

func allHostedProxies(st hostedAccountState) []hostedProxyState {
	out := make([]hostedProxyState, 0, 1+len(st.Proxies))
	seen := map[string]bool{}
	add := func(p hostedProxyState) {
		if !hostedProxyNonEmpty(p) {
			return
		}
		k := hostedProxyMatchKey(p)
		if k != "" {
			if seen[k] {
				return
			}
			seen[k] = true
		}
		out = append(out, p)
	}
	add(st.Proxy)
	for _, p := range st.Proxies {
		add(p)
	}
	return out
}

func normalizeHostedAccountState(st *hostedAccountState) {
	all := allHostedProxies(*st)
	if len(all) == 0 {
		st.Proxy = hostedProxyState{}
		st.Proxies = nil
		return
	}
	st.Proxy = all[0]
	if len(all) > 1 {
		st.Proxies = append([]hostedProxyState(nil), all[1:]...)
	} else {
		st.Proxies = nil
	}
}

func findHostedProxyInState(st hostedAccountState, clientID string) (hostedProxyState, bool) {
	clientID = strings.TrimSpace(clientID)
	all := allHostedProxies(st)
	if len(all) == 0 {
		return hostedProxyState{}, false
	}
	if clientID == "" {
		return all[0], true
	}
	for _, p := range all {
		if p.ClientID == clientID || (p.ProxyID != "" && p.ProxyID == clientID) {
			return p, true
		}
	}
	return hostedProxyState{}, false
}

func saveHostedProxyInState(st *hostedAccountState, updated hostedProxyState) {
	all := allHostedProxies(*st)
	replaced := false
	for i := range all {
		if (updated.ClientID != "" && all[i].ClientID == updated.ClientID) ||
			(updated.ClientID == "" && updated.ProxyID != "" && all[i].ProxyID == updated.ProxyID) {
			all[i] = updated
			replaced = true
			break
		}
	}
	if !replaced {
		all = append([]hostedProxyState{updated}, all...)
	}
	st.Proxy = all[0]
	if len(all) > 1 {
		st.Proxies = append([]hostedProxyState(nil), all[1:]...)
	} else {
		st.Proxies = nil
	}
}

func removeHostedProxyFromState(st *hostedAccountState, clientID string) (hostedProxyState, bool) {
	clientID = strings.TrimSpace(clientID)
	all := allHostedProxies(*st)
	if len(all) == 0 {
		return hostedProxyState{}, false
	}
	idx := -1
	if clientID == "" {
		idx = 0
	} else {
		for i, p := range all {
			if p.ClientID == clientID || (p.ProxyID != "" && p.ProxyID == clientID) {
				idx = i
				break
			}
		}
	}
	if idx < 0 {
		return hostedProxyState{}, false
	}
	removed := all[idx]
	all = append(all[:idx], all[idx+1:]...)
	if len(all) == 0 {
		st.Proxy = hostedProxyState{}
		st.Proxies = nil
	} else {
		st.Proxy = all[0]
		if len(all) > 1 {
			st.Proxies = append([]hostedProxyState(nil), all[1:]...)
		} else {
			st.Proxies = nil
		}
	}
	return removed, true
}

func getHostedAccountState(c savedConf, acctID string) hostedAccountState {
	if c.HostedByAccount != nil {
		if st, ok := c.HostedByAccount[acctID]; ok {
			normalizeHostedAccountState(&st)
			return st
		}
	}
	// 仅在尚未迁移到账号池时回退兼容旧字段
	if len(c.Accounts) == 0 && (c.HostedProxy.ClientID != "" || len(c.HostedCreateTimes) > 0) {
		st := hostedAccountState{Proxy: c.HostedProxy, CreateTimes: c.HostedCreateTimes}
		normalizeHostedAccountState(&st)
		return st
	}
	return hostedAccountState{}
}

func setHostedAccountState(c *savedConf, acctID string, st hostedAccountState) {
	if c.HostedByAccount == nil {
		c.HostedByAccount = map[string]hostedAccountState{}
	}
	normalizeHostedAccountState(&st)
	if !hostedProxyNonEmpty(st.Proxy) && len(st.Proxies) == 0 && len(st.CreateTimes) == 0 {
		delete(c.HostedByAccount, acctID)
	} else {
		c.HostedByAccount[acctID] = st
	}
	c.HostedProxy = hostedProxyState{}
	c.HostedCreateTimes = nil
}

type hostedRateLimitError struct {
	Message   string
	WaitUntil time.Time
}

func (e *hostedRateLimitError) Error() string {
	return e.Message
}

func (s *Server) hostedDelayedInterval() time.Duration {
	if s.hostedDelayedMinAge < 0 {
		return 0
	}
	if s.hostedDelayedMinAge > 0 {
		return s.hostedDelayedMinAge
	}
	return 3 * time.Minute
}

func (s *Server) hostedRateLimitWindowDuration() time.Duration {
	if s.hostedRateLimitWindow > 0 {
		return s.hostedRateLimitWindow
	}
	return time.Minute
}

func (s *Server) hostedCheckPauseDuration() time.Duration {
	if s.hostedCheckPause < 0 {
		return 0
	}
	if s.hostedCheckPause > 0 {
		return s.hostedCheckPause
	}
	return time.Second
}

func (s *Server) hostedTestClient(proxyURL *url.URL) *http.Client {
	if s.hostedTestHTTPClientFn != nil {
		return s.hostedTestHTTPClientFn(proxyURL)
	}
	return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}, Timeout: 20 * time.Second}
}

func (s *Server) hostedToken() (string, error) {
	_, tok, _, err := s.activeAccountAndToken()
	return tok, err
}

func (s *Server) hostedAccountToken() (string, string, error) {
	acctID, tok, _, err := s.activeAccountAndToken()
	return acctID, tok, err
}

func (s *Server) hostedAccountTokenByID(acctID string) (string, string, error) {
	acctID = strings.TrimSpace(acctID)
	if acctID == "" {
		return s.hostedAccountToken()
	}
	c := loadConf()
	if idx := findAccountIndex(c.Accounts, acctID); idx >= 0 {
		acct := c.Accounts[idx]
		path := acct.AuthStatePath
		if path == "" {
			path = authState
		}
		tok, err := readByJwt(path)
		if err != nil {
			return acct.ID, "", fmt.Errorf("读取账号 %s 凭据失败：%w", acct.Alias, err)
		}
		info, err := decodeJwt(tok)
		if err != nil {
			return acct.ID, "", fmt.Errorf("账号 %s 凭据无效：%w", acct.Alias, err)
		}
		if info.Expired {
			return acct.ID, "", fmt.Errorf("账号 %s 凭据已过期", acct.Alias)
		}
		return acct.ID, tok, nil
	}
	if acctID == "default" && len(c.Accounts) == 0 {
		tok, err := readByJwt(authState)
		if err != nil {
			return "default", "", fmt.Errorf("读取 URnetwork 凭据失败：%w", err)
		}
		if _, err := decodeJwt(tok); err != nil {
			return "default", "", fmt.Errorf("URnetwork 凭据无效：%w", err)
		}
		return "default", tok, nil
	}
	return acctID, "", fmt.Errorf("未找到账号 %s", acctID)
}

func hostedAPI(ctx context.Context, method, path, token string, input, output any) error {
	var body io.Reader
	if input != nil {
		b, err := json.Marshal(input)
		if err != nil {
			return err
		}
		body = strings.NewReader(string(b))
	}
	req, err := http.NewRequestWithContext(ctx, method, apiBaseURL()+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return classifyNetworkError(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return classifyNetworkError(err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errWrap struct {
			Message string         `json:"message"`
			Error   hostedAPIError `json:"error"`
		}
		_ = json.Unmarshal(raw, &errWrap)
		msg := strings.TrimSpace(errWrap.Error.Message)
		if msg == "" {
			msg = strings.TrimSpace(errWrap.Message)
		}
		if msg == "" {
			plain := strings.TrimSpace(string(raw))
			if plain != "" && !strings.HasPrefix(plain, "<") {
				if len(plain) > 200 {
					plain = plain[:200]
				}
				msg = plain
			}
		}
		if resp.StatusCode == http.StatusUnauthorized && msg != "" && !strings.Contains(msg, "401") {
			msg = fmt.Sprintf("HTTP 401 %s", msg)
		}
		return classifyHTTPAPIError(resp.StatusCode, msg, errWrap.Error.ClientLimitExceeded, errWrap.Error.UpgradeRequired)
	}
	if output == nil {
		return nil
	}
	if err := json.Unmarshal(raw, output); err != nil {
		return fmt.Errorf("解析 URnetwork 响应失败：%w", err)
	}
	return nil
}

func (s *Server) hostedLocations() ([]hostedLocation, error) {
	return s.hostedLocationsForAccount("")
}

func (s *Server) hostedLocationsForAccount(targetAcctID string) ([]hostedLocation, error) {
	_, tok, err := s.hostedAccountTokenByID(targetAcctID)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	return s.hostedLocationsCtx(ctx, tok)
}

func (s *Server) hostedLocationsCtx(ctx context.Context, tok string) ([]hostedLocation, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	var out struct {
		Locations []struct {
			ID      string `json:"location_id"`
			Type    string `json:"location_type"`
			Name    string `json:"name"`
			Country string `json:"country"`
			Code    string `json:"country_code"`
			Count   int    `json:"provider_count"`
		} `json:"locations"`
	}
	if err := hostedAPI(reqCtx, http.MethodGet, "/network/provider-locations", tok, nil, &out); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	items := make([]hostedLocation, 0)
	for _, l := range out.Locations {
		if l.Type != "country" || l.ID == "" || l.Code == "" || seen[strings.ToLower(l.Code)] {
			continue
		}
		seen[strings.ToLower(l.Code)] = true
		items = append(items, hostedLocation{ID: l.ID, Name: l.Name, Country: l.Country, CountryCode: l.Code, Count: l.Count})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
	return items, nil
}

func (s *Server) hostedProviders(countryCode string, count int, excluded []string) ([]hostedProvider, hostedLocation, error) {
	providers, location, _, _, err := s.hostedProvidersFilteredForAccount(context.Background(), "", countryCode, count, excluded, 0)
	return providers, location, err
}

func providerMatchesMinSpeed(p hostedProvider, minSpeedKbps float64) bool {
	if minSpeedKbps <= 0 {
		return true
	}
	if !p.HasEstimatedBytes {
		return false
	}
	return float64(p.EstimatedBytes) > minSpeedKbps*1024
}

func (s *Server) hostedProvidersFilteredForAccount(ctx context.Context, targetAcctID, countryCode string, count int, excluded []string, minSpeedKbps float64) (providers []hostedProvider, selected hostedLocation, rawCount int, inspectedIDs []string, err error) {
	_, tok, err := s.hostedAccountTokenByID(targetAcctID)
	if err != nil {
		return nil, hostedLocation{}, 0, nil, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	if minSpeedKbps <= 0 {
		list, loc, err := s.hostedProvidersCtx(reqCtx, tok, countryCode, count, excluded)
		if err != nil {
			return nil, loc, 0, nil, err
		}
		ids := make([]string, 0, len(list))
		for _, p := range list {
			if p.ClientID != "" {
				ids = append(ids, p.ClientID)
			}
		}
		return list, loc, len(list), ids, nil
	}

	seenExcluded := map[string]bool{}
	workingExcluded := make([]string, 0, len(excluded)+75)
	for _, id := range excluded {
		id = strings.TrimSpace(id)
		if id != "" && !seenExcluded[id] && len(workingExcluded) < 100 {
			seenExcluded[id] = true
			workingExcluded = append(workingExcluded, id)
		}
	}
	targetCount := count
	if targetCount < 1 {
		targetCount = 10
	}
	if targetCount > 25 {
		targetCount = 25
	}
	const batchSize = 25
	const maxRounds = 3
	matched := make([]hostedProvider, 0, targetCount)
	inspectedSeen := map[string]bool{}
	for round := 0; round < maxRounds; round++ {
		batch, loc, fetchErr := s.hostedProvidersCtx(reqCtx, tok, countryCode, batchSize, workingExcluded)
		if loc.ID != "" {
			selected = loc
		}
		if fetchErr != nil {
			if round > 0 && len(matched) > 0 {
				break
			}
			return nil, selected, rawCount, inspectedIDs, fetchErr
		}
		if len(batch) == 0 {
			break
		}
		newInBatch := 0
		for _, p := range batch {
			if p.ClientID == "" || inspectedSeen[p.ClientID] {
				continue
			}
			newInBatch++
			inspectedSeen[p.ClientID] = true
			inspectedIDs = append(inspectedIDs, p.ClientID)
			rawCount++
			if !seenExcluded[p.ClientID] && len(workingExcluded) < 100 {
				seenExcluded[p.ClientID] = true
				workingExcluded = append(workingExcluded, p.ClientID)
			}
			if providerMatchesMinSpeed(p, minSpeedKbps) {
				matched = append(matched, p)
			}
		}
		if len(matched) >= targetCount || len(batch) < batchSize || newInBatch == 0 || len(workingExcluded) >= 100 {
			break
		}
	}
	return matched, selected, rawCount, inspectedIDs, nil
}

func (s *Server) hostedProvidersCtx(ctx context.Context, tok, countryCode string, count int, excluded []string) ([]hostedProvider, hostedLocation, error) {
	countryCode = strings.ToLower(strings.TrimSpace(countryCode))
	if len(countryCode) != 2 {
		return nil, hostedLocation{}, errors.New("countryCode 必须是两位国家代码")
	}
	locations, err := s.hostedLocationsCtx(ctx, tok)
	if err != nil {
		return nil, hostedLocation{}, err
	}
	var selected hostedLocation
	for _, l := range locations {
		if strings.EqualFold(l.CountryCode, countryCode) {
			selected = l
			break
		}
	}
	if selected.ID == "" {
		return nil, selected, errors.New("该国家当前没有可用 provider location")
	}
	if count < 1 {
		count = 10
	}
	if count > 25 {
		count = 25
	}
	reqCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	var out struct {
		Providers []struct {
			ClientID     string `json:"client_id"`
			Tier         int    `json:"tier"`
			Estimated    int64  `json:"estimated_bytes_per_second"`
			HasEstimated bool   `json:"has_estimated_bytes_per_second"`
			Failed       string `json:"reputation_failed_names"`
			Match        string `json:"match"`
			Location     struct {
				Country string `json:"country"`
				Code    string `json:"country_code"`
				City    string `json:"city"`
				Region  string `json:"region"`
			} `json:"location"`
		} `json:"providers"`
		Error hostedAPIError `json:"error"`
	}
	seenExcluded := map[string]bool{}
	uniqueExcluded := make([]string, 0, len(excluded))
	for _, id := range excluded {
		id = strings.TrimSpace(id)
		if id != "" && !seenExcluded[id] && len(uniqueExcluded) < 100 {
			seenExcluded[id] = true
			uniqueExcluded = append(uniqueExcluded, id)
		}
	}
	body := map[string]any{"specs": []any{map[string]any{"location_id": selected.ID, "count": count}}, "rank_mode": "quality", "exclude_client_ids": uniqueExcluded}
	if err := hostedAPI(reqCtx, http.MethodPost, "/network/find-providers2", tok, body, &out); err != nil {
		return nil, selected, err
	}
	if out.Error.Message != "" {
		return nil, selected, classifyHTTPAPIError(http.StatusOK, out.Error.Message, out.Error.ClientLimitExceeded, out.Error.UpgradeRequired)
	}
	seen := map[string]bool{}
	providers := make([]hostedProvider, 0, len(out.Providers))
	for _, p := range out.Providers {
		if p.ClientID == "" || seen[p.ClientID] {
			continue
		}
		seen[p.ClientID] = true
		providers = append(providers, hostedProvider{ClientID: p.ClientID, Tier: p.Tier, EstimatedBytes: p.Estimated, HasEstimatedBytes: p.HasEstimated,
			ReputationFailed: p.Failed, Country: p.Location.Country, CountryCode: p.Location.Code, City: p.Location.City, Region: p.Location.Region, Match: p.Match})
	}
	return providers, selected, nil
}

type hostedRemoteProxy struct {
	ClientID    string `json:"client_id"`
	Description string `json:"description,omitempty"`
	CreateTime  string `json:"create_time,omitempty"`
	ProxyClient struct {
		ProxyID  string `json:"proxy_id"`
		HTTPSURL string `json:"https_proxy_url"`
	} `json:"proxy_client"`
}

func (s *Server) remoteHostedProxies(tok string) ([]hostedRemoteProxy, error) {
	return s.remoteHostedProxiesCtx(context.Background(), tok)
}

func (s *Server) remoteHostedProxiesCtx(ctx context.Context, tok string) ([]hostedRemoteProxy, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var out struct {
		Clients []hostedRemoteProxy `json:"clients"`
		Error   hostedAPIError      `json:"error"`
	}
	if err := hostedAPI(reqCtx, http.MethodGet, "/network/proxies", tok, nil, &out); err != nil {
		return nil, err
	}
	if out.Error.Message != "" {
		return nil, classifyHTTPAPIError(http.StatusOK, out.Error.Message, out.Error.ClientLimitExceeded, out.Error.UpgradeRequired)
	}
	return out.Clients, nil
}

func (s *Server) hostedStatus() (map[string]any, error) {
	return s.hostedStatusForAccountAndClient("", "")
}

func (s *Server) hostedStatusForAccount(targetAcctID string) (map[string]any, error) {
	return s.hostedStatusForAccountAndClient(targetAcctID, "")
}

func (s *Server) hostedStatusForAccountAndClient(targetAcctID, targetClientID string) (map[string]any, error) {
	return s.hostedStatusForAccountClientReveal(targetAcctID, targetClientID, false)
}

func (s *Server) hostedStatusForAccountClientReveal(targetAcctID, targetClientID string, reveal bool) (map[string]any, error) {
	c := loadConf()
	target := strings.TrimSpace(targetAcctID)
	inPool := true
	if target != "" {
		if findAccountIndex(c.Accounts, target) < 0 && !(target == "default" && len(c.Accounts) == 0) {
			inPool = false
		}
	}
	acctID, alias, _ := resolveAccountFromConf(c, target)
	var acctRec Account
	if idx := findAccountIndex(c.Accounts, acctID); idx >= 0 {
		acctRec = c.Accounts[idx]
	}
	st := getHostedAccountState(c, acctID)
	allProxies := allHostedProxies(st)
	if !inPool && len(allProxies) == 0 {
		return nil, fmt.Errorf("未找到账号 %s", target)
	}
	local, foundLocal := findHostedProxyInState(st, targetClientID)
	if !foundLocal && strings.TrimSpace(targetClientID) == "" && len(allProxies) > 0 {
		local = allProxies[0]
	}
	if !inPool && local.AccountAlias != "" {
		alias = local.AccountAlias
	}
	cutoff := time.Now().Add(-s.hostedRateLimitWindowDuration())
	recentCreates := 0
	for _, at := range st.CreateTimes {
		if at.After(cutoff) {
			recentCreates++
		}
	}

	var proxies []hostedRemoteProxy
	var remoteErr string
	if !inPool {
		remoteErr = "账号未在当前账号池中（仅本地记录）"
	} else {
		_, tok, err := s.hostedAccountTokenByID(acctID)
		if err != nil {
			if local.ClientID == "" {
				return nil, err
			}
			remoteErr = err.Error()
		} else {
			proxies, err = s.remoteHostedProxies(tok)
			if err != nil {
				remoteErr = err.Error()
			}
		}
	}

	localByID := map[string]bool{}
	for _, lp := range allProxies {
		if lp.ClientID != "" {
			localByID[lp.ClientID] = true
		}
	}
	ids := make([]map[string]any, 0, len(proxies))
	remoteHasLocal := false
	for _, p := range proxies {
		entry := map[string]any{
			"clientId": p.ClientID,
			"proxyId":  p.ProxyClient.ProxyID,
			"inLocal":  localByID[p.ClientID],
		}
		if strings.TrimSpace(p.Description) != "" {
			entry["description"] = strings.TrimSpace(p.Description)
		}
		if strings.TrimSpace(p.CreateTime) != "" {
			entry["createTime"] = strings.TrimSpace(p.CreateTime)
		}
		ids = append(ids, entry)
		if local.ClientID != "" && p.ClientID == local.ClientID {
			remoteHasLocal = true
		}
	}
	remoteMissing := remoteErr == "" && local.ClientID != "" && !remoteHasLocal

	out := map[string]any{
		"accountId":                acctID,
		"accountAlias":             alias,
		"accountInPool":            inPool,
		"accountNetworkId":         acctRec.NetworkID,
		"accountUserId":            acctRec.UserID,
		"accountUserAuth":          maskUserAuth(acctRec.UserAuth),
		"activeCount":              len(proxies),
		"freeActiveCap":            1,
		"freeCreatePerMinute":      5,
		"createsLastMinute":        recentCreates,
		"existing":                 ids,
		"managed":                  local,
		"proxies":                  allProxies,
		"remoteMissing":            remoteMissing,
		"residentialLockAvailable": false,
		"socksAvailable":           false,
	}
	if reveal && strings.TrimSpace(acctRec.UserAuth) != "" {
		out["accountUserAuthFull"] = strings.TrimSpace(acctRec.UserAuth)
	}
	if remoteErr != "" {
		out["remoteError"] = remoteErr
	}
	return out, nil
}

func (s *Server) createHostedProxy(providerID, countryCode string) (hostedProxyState, error) {
	return s.createHostedProxyForAccount(context.Background(), "", providerID, countryCode, 0)
}

func (s *Server) createHostedProxyForAccount(ctx context.Context, targetAcctID, providerID, countryCode string, minDownloadBytes int64) (hostedProxyState, error) {
	providerID = strings.TrimSpace(providerID)
	countryCode = strings.ToUpper(strings.TrimSpace(countryCode))
	if providerID == "" || len(countryCode) != 2 {
		return hostedProxyState{}, errors.New("缺少 provider ID 或国家代码")
	}
	s.hostedMu.Lock()
	defer s.hostedMu.Unlock()
	acctID, tok, err := s.hostedAccountTokenByID(targetAcctID)
	if err != nil {
		return hostedProxyState{}, err
	}
	existing, err := s.remoteHostedProxiesCtx(ctx, tok)
	if err != nil {
		return hostedProxyState{}, err
	}
	c := loadConf()
	st := getHostedAccountState(c, acctID)
	if st.Proxy.Owned && st.Proxy.ClientID != "" {
		for _, p := range existing {
			if p.ClientID == st.Proxy.ClientID {
				return hostedProxyState{}, errors.New("本工具已创建一条测试代理；请先保留或删除这条自建测试代理")
			}
		}
		if !st.Proxy.Kept {
			st.Proxy = hostedProxyState{}
			if err := updateConf(func(conf *savedConf) error {
				migrateAccountsLocked(conf)
				setHostedAccountState(conf, acctID, st)
				return nil
			}); err != nil {
				return hostedProxyState{}, err
			}
		}
	}
	if len(existing) > 0 {
		return hostedProxyState{}, errors.New("账号已有托管代理。为保护现有线路，未创建或替换任何代理；请先在官方面板处理额度")
	}
	now := time.Now().UTC()
	window := s.hostedRateLimitWindowDuration()
	cutoff := now.Add(-window)
	recent := make([]time.Time, 0, len(st.CreateTimes)+1)
	for _, at := range st.CreateTimes {
		if at.After(cutoff) {
			recent = append(recent, at)
		}
	}
	if len(recent) >= 5 {
		sort.Slice(recent, func(i, j int) bool { return recent[i].Before(recent[j]) })
		return hostedProxyState{}, &hostedRateLimitError{
			Message:   "本机已在最近 1 分钟发出 5 次托管代理创建请求；等待速率窗口结束后再试",
			WaitUntil: recent[0].Add(window),
		}
	}
	// Reserve locally before the request: the API counts some refused create
	// attempts against its rate limit, so an ambiguous timeout must stay counted.
	recent = append(recent, now)
	st.CreateTimes = recent
	if err := updateConf(func(conf *savedConf) error {
		migrateAccountsLocked(conf)
		setHostedAccountState(conf, acctID, st)
		return nil
	}); err != nil {
		return hostedProxyState{}, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	var out struct {
		ClientID string `json:"client_id"`
		Result   struct {
			ProxyID  string `json:"proxy_id"`
			HTTPSURL string `json:"https_proxy_url"`
		} `json:"proxy_config_result"`
		Error hostedAPIError `json:"error"`
	}
	body := map[string]any{"description": "urnetd candidate test", "proxy_config": map[string]any{"initial_device_state": map[string]any{"location": map[string]any{"connect_location_id": map[string]string{"client_id": providerID}}}}}
	if err := hostedAPI(reqCtx, http.MethodPost, "/network/auth-client", tok, body, &out); err != nil {
		return hostedProxyState{}, err
	}
	if out.Error.Message != "" {
		return hostedProxyState{}, classifyHTTPAPIError(http.StatusOK, out.Error.Message, out.Error.ClientLimitExceeded, out.Error.UpgradeRequired)
	}
	if out.ClientID == "" || out.Result.HTTPSURL == "" {
		return hostedProxyState{}, errors.New("接口未返回 client_id 或 https_proxy_url；没有保存凭据")
	}
	parsed, err := url.Parse(out.Result.HTTPSURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return hostedProxyState{}, errors.New("接口返回的 https_proxy_url 格式异常")
	}
	state := hostedProxyState{Owned: true, ProviderID: providerID, ProxyID: out.Result.ProxyID, ClientID: out.ClientID, Country: countryCode, HTTPSURL: out.Result.HTTPSURL, CreatedAt: time.Now().UTC()}
	if minDownloadBytes > 0 && minDownloadBytes != 1<<20 {
		state.MinDownloadBytes = minDownloadBytes
	}
	if st.Proxy.Kept && st.Proxy.ClientID != "" && st.Proxy.ClientID != state.ClientID {
		st.Proxies = append([]hostedProxyState{st.Proxy}, st.Proxies...)
	}
	st.Proxy = state
	if err := updateConf(func(conf *savedConf) error {
		migrateAccountsLocked(conf)
		setHostedAccountState(conf, acctID, st)
		return nil
	}); err != nil {
		return state, fmt.Errorf("代理已创建，但本地保存失败；请立即记录 client_id=%s 并在 URnetwork 面板删除该测试代理", out.ClientID)
	}
	return state, nil
}

func (s *Server) removeHostedProxy() error {
	_, err := s.removeHostedProxyForAccount("")
	return err
}

func (s *Server) removeHostedProxyForAccount(targetAcctID string) (string, error) {
	return s.removeHostedProxyForAccountClient(targetAcctID, "", false)
}

func isRemoteClientMissingErr(err error, errMsg string) bool {
	if err != nil {
		var ae *apiError
		if errors.As(err, &ae) && ae.StatusCode == http.StatusNotFound {
			return true
		}
		if containsAnyFold(err.Error(), "does not exist", "not found") {
			return true
		}
	}
	return containsAnyFold(errMsg, "does not exist", "not found")
}

func (s *Server) removeHostedProxyForAccountClient(targetAcctID, targetClientID string, localOnly bool) (string, error) {
	return s.removeHostedProxyForAccountClientWithForce(targetAcctID, targetClientID, localOnly, false)
}

func (s *Server) removeHostedProxyForAccountClientWithForce(targetAcctID, targetClientID string, localOnly, forceRemote bool) (string, error) {
	s.hostedMu.Lock()
	defer s.hostedMu.Unlock()
	acctID := s.resolveHostedAccountID(targetAcctID)
	targetClientID = strings.TrimSpace(targetClientID)
	c := loadConf()
	st := getHostedAccountState(c, acctID)
	p, ok := findHostedProxyInState(st, targetClientID)
	if localOnly {
		if !ok || p.ClientID == "" {
			return acctID, errors.New("没有可移除的本地代理记录")
		}
		if p.Owned && !p.Kept {
			return acctID, errors.New("未保留的自建测试代理需先尝试远端释放，不能仅删除本地记录")
		}
		removeHostedProxyFromState(&st, p.ClientID)
		return acctID, updateConf(func(conf *savedConf) error {
			migrateAccountsLocked(conf)
			setHostedAccountState(conf, acctID, st)
			return nil
		})
	}
	if !ok || p.ClientID == "" {
		if !forceRemote || targetClientID == "" {
			return acctID, errors.New("没有可由本工具删除的测试代理；其他现有代理不会被删除")
		}
	} else {
		if !p.Owned && !forceRemote {
			return acctID, errors.New("没有可由本工具删除的测试代理；其他现有代理不会被删除")
		}
		if p.Kept && !forceRemote {
			return acctID, errors.New("该候选已保留；筛选工具不会自动删除已保留线路，请使用「删除远端并移除」（forceRemote）或在官方面板管理（或仅移除本地记录）")
		}
	}
	clientID := targetClientID
	if ok && p.ClientID != "" {
		clientID = p.ClientID
	}
	if clientID == "" {
		return acctID, errors.New("缺少要删除的 clientId")
	}

	_, tok, err := s.hostedAccountTokenByID(acctID)
	if err != nil {
		return acctID, err
	}
	proxies, proxiesErr := s.remoteHostedProxies(tok)
	if proxiesErr == nil {
		found := false
		for _, item := range proxies {
			if item.ClientID == clientID {
				found = true
				break
			}
		}
		if !found {
			if ok {
				removeHostedProxyFromState(&st, clientID)
				return acctID, updateConf(func(conf *savedConf) error {
					migrateAccountsLocked(conf)
					setHostedAccountState(conf, acctID, st)
					return nil
				})
			}
			return acctID, nil
		}
	} else {
		s.note(fmt.Sprintf("[urnetd] 查询账号 %s /network/proxies 失败（%v），仍直接尝试 /network/remove-client (%s)", acctID, proxiesErr, clientID))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var out struct {
		Error hostedAPIError `json:"error"`
	}
	rmErr := hostedAPI(ctx, http.MethodPost, "/network/remove-client", tok, map[string]string{"client_id": clientID}, &out)
	if rmErr != nil || out.Error.Message != "" {
		if isRemoteClientMissingErr(rmErr, out.Error.Message) {
			if ok {
				removeHostedProxyFromState(&st, clientID)
				return acctID, updateConf(func(conf *savedConf) error {
					migrateAccountsLocked(conf)
					setHostedAccountState(conf, acctID, st)
					return nil
				})
			}
			return acctID, nil
		}
		errDetail := out.Error.Message
		if rmErr != nil {
			errDetail = rmErr.Error()
		}
		if classifyError(rmErr) == errKindAuthInvalid || containsAnyFold(errDetail, "not authorized", "unauthorized", "401") {
			if ok {
				return acctID, fmt.Errorf("远端释放失败（%s）：当前账号凭据无权删除或已失效，未移除本地记录；请在「账号管理」更新凭据后重试，或使用「仅移除本地记录」", errDetail)
			}
			return acctID, fmt.Errorf("远端释放失败（%s）：当前账号凭据无权删除或已失效，请在「账号管理」更新凭据后重试", errDetail)
		}
		if proxiesErr != nil {
			return acctID, fmt.Errorf("远端释放失败（/network/remove-client: %s；/network/proxies: %v）", errDetail, proxiesErr)
		}
		return acctID, errors.New(errDetail)
	}
	if ok {
		removeHostedProxyFromState(&st, clientID)
		return acctID, updateConf(func(conf *savedConf) error {
			migrateAccountsLocked(conf)
			setHostedAccountState(conf, acctID, st)
			return nil
		})
	}
	return acctID, nil
}

func (s *Server) resolveHostedAccountID(targetAcctID string) string {
	acctID, _, _ := resolveAccountFromConf(loadConf(), targetAcctID)
	return acctID
}

func (s *Server) testHostedProxy(phase string) ([]hostedCheck, error) {
	return s.testHostedProxyForAccountClient(context.Background(), "", "", phase, 0)
}

func (s *Server) testHostedProxyForAccount(ctx context.Context, targetAcctID, phase string, minDownloadBytes int64) ([]hostedCheck, error) {
	return s.testHostedProxyForAccountClient(ctx, targetAcctID, "", phase, minDownloadBytes)
}

func (s *Server) testHostedProxyForAccountClient(ctx context.Context, targetAcctID, targetClientID, phase string, minDownloadBytes int64) ([]hostedCheck, error) {
	s.hostedMu.Lock()
	defer s.hostedMu.Unlock()
	acctID := s.resolveHostedAccountID(targetAcctID)
	c := loadConf()
	st := getHostedAccountState(c, acctID)
	p, ok := findHostedProxyInState(st, targetClientID)
	if !ok || p.ClientID == "" || p.HTTPSURL == "" {
		return nil, errors.New("当前没有可测试的托管代理")
	}
	if phase != "initial" && phase != "delayed" {
		return nil, errors.New("phase 只能是 initial 或 delayed")
	}
	if phase == "delayed" {
		if len(p.Checks) != 3 {
			return nil, errors.New("请先完成初次 3 次测试；复测只允许执行一次")
		}
		last := p.Checks[len(p.Checks)-1].At
		if minAge := s.hostedDelayedInterval(); minAge > 0 && time.Since(last) < minAge {
			return nil, errors.New("间隔测试需在初次测试完成 3 分钟后进行")
		}
	} else if len(p.Checks) != 0 {
		return nil, errors.New("初测只能执行一次；已有检测记录请执行间隔复测")
	}
	proxyURL, err := url.Parse(p.HTTPSURL)
	if err != nil || proxyURL.Scheme != "https" {
		return nil, errors.New("保存的 HTTPS 代理地址无效")
	}
	reqDownloadBytes := minDownloadBytes
	if reqDownloadBytes <= 0 {
		if p.MinDownloadBytes > 0 {
			reqDownloadBytes = p.MinDownloadBytes
		} else {
			reqDownloadBytes = 1 << 20
		}
	}
	myIPURL := s.hostedMyIPInfoURL
	if myIPURL == "" {
		myIPURL = "https://api.bringyour.com/my-ip-info"
	}
	httpsURL := s.hostedHTTPSCheckURL
	if httpsURL == "" {
		httpsURL = "https://example.com/"
	}
	dlURL := s.hostedDownloadURL
	if dlURL == "" {
		dlURL = fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", reqDownloadBytes)
	}
	dlLimit := reqDownloadBytes + 1
	if dlLimit < (1<<20)+1 {
		dlLimit = (1 << 20) + 1
	}

	client := s.hostedTestClient(proxyURL)
	checks := make([]hostedCheck, 0, 3)
	for i := 0; i < 3; i++ {
		if err := ctx.Err(); err != nil {
			return checks, err
		}
		item := hostedCheck{At: time.Now().UTC()}
		start := time.Now()
		ipReq, ipReqErr := http.NewRequestWithContext(ctx, http.MethodGet, myIPURL, nil)
		if ipReqErr != nil {
			item.Error = ipReqErr.Error()
		} else {
			resp, reqErr := client.Do(ipReq)
			if reqErr != nil {
				item.Error = reqErr.Error()
			} else {
				var data struct {
					Info struct {
						IP       string `json:"ip"`
						Location struct {
							City    string `json:"city"`
							Country struct {
								Code string `json:"code"`
								Name string `json:"name"`
							} `json:"country"`
						} `json:"location"`
						ASN struct {
							Number       int64  `json:"number"`
							Organization string `json:"organization"`
						} `json:"asn"`
					} `json:"info"`
				}
				if resp.StatusCode < 200 || resp.StatusCode >= 300 {
					item.Error = fmt.Sprintf("IP 查询 HTTP %d", resp.StatusCode)
				} else if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&data); err != nil {
					item.Error = "IP 查询响应解析失败"
				} else {
					item.IP = data.Info.IP
					item.Country = data.Info.Location.Country.Name
					item.CountryCode = strings.ToUpper(data.Info.Location.Country.Code)
					item.City = data.Info.Location.City
					item.ASN = data.Info.ASN.Number
					item.ISP = data.Info.ASN.Organization
				}
				resp.Body.Close()
			}
		}
		item.LatencyMS = time.Since(start).Milliseconds()
		if item.Error == "" {
			pageStart := time.Now()
			pageReq, pageReqErr := http.NewRequestWithContext(ctx, http.MethodGet, httpsURL, nil)
			if pageReqErr != nil {
				item.Error = "HTTPS 网页检查失败：" + pageReqErr.Error()
			} else {
				pageResp, pageErr := client.Do(pageReq)
				if pageErr != nil {
					item.Error = "HTTPS 网页检查失败：" + pageErr.Error()
				} else {
					item.HTTPSStatus = pageResp.StatusCode
					_, _ = io.Copy(io.Discard, io.LimitReader(pageResp.Body, 64<<10))
					pageResp.Body.Close()
					if item.HTTPSStatus < 200 || item.HTTPSStatus >= 400 {
						item.Error = fmt.Sprintf("HTTPS 网页 HTTP %d", item.HTTPSStatus)
					}
				}
			}
			item.LatencyMS += time.Since(pageStart).Milliseconds()
		}
		if item.Error == "" {
			downloadStart := time.Now()
			dlReq, dlReqErr := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
			if dlReqErr != nil {
				item.Error = "小文件下载失败：" + dlReqErr.Error()
			} else {
				downloadResp, downloadErr := client.Do(dlReq)
				if downloadErr != nil {
					item.Error = "小文件下载失败：" + downloadErr.Error()
				} else {
					n, _ := io.Copy(io.Discard, io.LimitReader(downloadResp.Body, dlLimit))
					downloadResp.Body.Close()
					item.DownloadBytes = n
					item.DownloadMS = time.Since(downloadStart).Milliseconds()
					if downloadResp.StatusCode < 200 || downloadResp.StatusCode >= 300 || n < reqDownloadBytes {
						item.Error = fmt.Sprintf("小文件下载不完整（HTTP %d，%d bytes）", downloadResp.StatusCode, n)
					}
				}
			}
		}
		checks = append(checks, item)
		if i < 2 {
			if pause := s.hostedCheckPauseDuration(); pause > 0 {
				timer := time.NewTimer(pause)
				select {
				case <-timer.C:
				case <-ctx.Done():
					timer.Stop()
					return checks, ctx.Err()
				}
			} else if err := ctx.Err(); err != nil {
				return checks, err
			}
		}
	}
	if phase == "initial" {
		p.Checks = append(p.Checks, checks...)
	} else {
		p.Checks = append(p.Checks, checks...)
		p.DelayedAt = time.Now().UTC()
	}
	saveHostedProxyInState(&st, p)
	if err := updateConf(func(conf *savedConf) error {
		migrateAccountsLocked(conf)
		setHostedAccountState(conf, acctID, st)
		return nil
	}); err != nil {
		return checks, err
	}
	return checks, nil
}

// Store external verdicts as operator-entered observations; failed or blank
// lookups remain unverified and are never converted into a pass.
func (s *Server) recordHostedReputation(ping0, shared, scam *int, flags string, residential, proxy, vpn, tor, hosting, blacklist bool) error {
	return s.recordHostedReputationForAccount("", ping0, shared, scam, flags, residential, proxy, vpn, tor, hosting, blacklist)
}

func defaultHostedScamFlags(flags string, residential, proxy, vpn, tor, hosting, blacklist bool) string {
	if trimmed := strings.TrimSpace(flags); trimmed != "" {
		return trimmed
	}
	var parts []string
	if residential {
		parts = append(parts, "residential")
	}
	if proxy {
		parts = append(parts, "proxy")
	}
	if vpn {
		parts = append(parts, "vpn")
	}
	if tor {
		parts = append(parts, "tor")
	}
	if hosting {
		parts = append(parts, "hosting")
	}
	if blacklist {
		parts = append(parts, "blacklist")
	}
	return strings.Join(parts, ",")
}

func (s *Server) recordHostedReputationForAccount(targetAcctID string, ping0, shared, scam *int, flags string, residential, proxy, vpn, tor, hosting, blacklist bool) error {
	return s.recordHostedReputationForAccountClient(targetAcctID, "", ping0, shared, scam, flags, residential, proxy, vpn, tor, hosting, blacklist)
}

func (s *Server) recordHostedReputationForAccountClient(targetAcctID, targetClientID string, ping0, shared, scam *int, flags string, residential, proxy, vpn, tor, hosting, blacklist bool) error {
	s.hostedMu.Lock()
	defer s.hostedMu.Unlock()
	acctID := s.resolveHostedAccountID(targetAcctID)
	c := loadConf()
	st := getHostedAccountState(c, acctID)
	p, ok := findHostedProxyInState(st, targetClientID)
	if !ok || p.ClientID == "" {
		return errors.New("没有活动的候选代理")
	}
	if ping0 != nil && (*ping0 < 0 || *ping0 > 100) {
		return errors.New("Ping0 分数应为 0–100")
	}
	if scam != nil && (*scam < 0 || *scam > 100) {
		return errors.New("Scamalytics 分数应为 0–100")
	}
	if shared != nil && (*shared < 0 || *shared > 100000) {
		return errors.New("Ping0 共享人数估算格式无效")
	}
	p.Ping0Score = ping0
	p.ScamScore = scam
	p.ScamFlags = defaultHostedScamFlags(flags, residential, proxy, vpn, tor, hosting, blacklist)
	p.Ping0Shared = shared
	p.ScamResidential = residential
	p.ScamProxy = proxy
	p.ScamVPN = vpn
	p.ScamTor = tor
	p.ScamHosting = hosting
	p.ScamBlacklist = blacklist
	saveHostedProxyInState(&st, p)
	return updateConf(func(conf *savedConf) error {
		migrateAccountsLocked(conf)
		setHostedAccountState(conf, acctID, st)
		return nil
	})
}

func (s *Server) keepHostedProxyForAccount(targetAcctID string) (string, int, error) {
	return s.keepHostedProxyForAccountClientWithForce(targetAcctID, "", false)
}

func (s *Server) keepHostedProxyForAccountWithForce(targetAcctID string, force bool) (string, int, error) {
	return s.keepHostedProxyForAccountClientWithForce(targetAcctID, "", force)
}

func (s *Server) keepHostedProxyForAccountClientWithForce(targetAcctID, targetClientID string, force bool) (string, int, error) {
	s.hostedMu.Lock()
	defer s.hostedMu.Unlock()
	acctID := s.resolveHostedAccountID(targetAcctID)
	c := loadConf()
	st := getHostedAccountState(c, acctID)
	p, ok := findHostedProxyInState(st, targetClientID)
	if !ok || !p.Owned || p.ClientID == "" {
		return acctID, 409, errors.New("没有本工具创建的测试代理")
	}
	if len(p.Checks) != 6 {
		return acctID, 409, errors.New("需完成首次 3 次和间隔至少 3 分钟后的 3 次出口测试")
	}
	first := p.Checks[0].IP
	if first == "" {
		return acctID, 409, errors.New("出口 IP 测试不完整")
	}
	reqBytes := int64(1 << 20)
	if p.MinDownloadBytes > 0 {
		reqBytes = p.MinDownloadBytes
	}
	for _, check := range p.Checks {
		if check.Error != "" || check.IP == "" || check.IP != first || check.CountryCode != p.Country || check.HTTPSStatus < 200 || check.HTTPSStatus >= 400 || check.DownloadBytes < reqBytes {
			return acctID, 409, errors.New("6 次出口测试中存在失败、国家不符、IP 变化、HTTPS 访问失败或下载不完整；候选未保留为通过")
		}
	}
	p.ScamFlags = defaultHostedScamFlags(p.ScamFlags, p.ScamResidential, p.ScamProxy, p.ScamVPN, p.ScamTor, p.ScamHosting, p.ScamBlacklist)
	if !force {
		if p.Ping0Score == nil || p.Ping0Shared == nil || p.ScamScore == nil || p.ScamFlags == "" {
			return acctID, 409, errors.New("Ping0 风控分/共享人数、Scamalytics 风险分及住宅、代理、VPN、Tor、机房和黑名单标记尚未完整记录")
		}
		if *p.Ping0Score > 10 || *p.ScamScore > 10 {
			return acctID, 409, errors.New("当前评分高于 ≤10 的优选阈值；不自动放宽筛选标准")
		}
		if *p.Ping0Shared > 10 {
			return acctID, 409, errors.New("Ping0 共享人数估算高于 10；不自动放宽筛选标准")
		}
		if !p.ScamResidential || p.ScamProxy || p.ScamVPN || p.ScamTor || p.ScamHosting || p.ScamBlacklist {
			return acctID, 409, errors.New("住宅或风险标记未满足：需 residential 且 proxy/VPN/Tor/hosting/blacklist 均未标记")
		}
	}
	p.Kept = true
	saveHostedProxyInState(&st, p)
	if err := updateConf(func(conf *savedConf) error {
		migrateAccountsLocked(conf)
		setHostedAccountState(conf, acctID, st)
		return nil
	}); err != nil {
		return acctID, 500, err
	}
	return acctID, 200, nil
}

func writeHostedJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleHostedStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		writeHostedJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	out, err := s.hostedStatusForAccountClientReveal(r.URL.Query().Get("accountId"), r.URL.Query().Get("clientId"), parseBoolQuery(r, "reveal"))
	if err != nil {
		writeHostedJSON(w, 502, map[string]string{"error": err.Error()})
		return
	}
	writeHostedJSON(w, 200, out)
}

type hostedRemoteScanItem struct {
	Order        int    `json:"-"`
	AccountID    string `json:"accountId"`
	AccountAlias string `json:"accountAlias"`
	UserAuth     string `json:"userAuth,omitempty"`
	UserAuthFull string `json:"userAuthFull,omitempty"`
	NetworkID    string `json:"networkId,omitempty"`
	UserID       string `json:"userId,omitempty"`
	ClientID     string `json:"clientId"`
	ProxyID      string `json:"proxyId,omitempty"`
	Description  string `json:"description,omitempty"`
	CreateTime   string `json:"createTime,omitempty"`
	InLocal      bool   `json:"inLocal"`
	Owned        bool   `json:"owned,omitempty"`
	Kept         bool   `json:"kept,omitempty"`
}

type hostedRemoteScanErr struct {
	Order        int    `json:"-"`
	AccountID    string `json:"accountId"`
	AccountAlias string `json:"accountAlias"`
	Error        string `json:"error"`
}

func (s *Server) scanRemoteHostedProxies(ctx context.Context, targetAcctID string, reveal bool) map[string]any {
	c := loadConf()
	if migrateAccountsLocked(&c) {
		_ = saveConf(c)
	}
	target := strings.TrimSpace(targetAcctID)
	type scanAcct struct {
		order int
		acct  Account
	}
	var list []scanAcct
	if len(c.Accounts) == 0 {
		if target == "" || target == "default" {
			list = append(list, scanAcct{order: 0, acct: Account{ID: "default", Alias: "默认账号"}})
		}
	} else {
		accts := append([]Account(nil), c.Accounts...)
		sort.SliceStable(accts, func(i, j int) bool {
			if accts[i].Priority != accts[j].Priority {
				return accts[i].Priority < accts[j].Priority
			}
			return accts[i].ID < accts[j].ID
		})
		for i, a := range accts {
			if target != "" && a.ID != target && !strings.EqualFold(a.Alias, target) {
				continue
			}
			list = append(list, scanAcct{order: i, acct: a})
		}
	}

	scanCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	sem := make(chan struct{}, 4)
	var mu sync.Mutex
	var wg sync.WaitGroup
	items := make([]hostedRemoteScanItem, 0)
	errs := make([]hostedRemoteScanErr, 0)

	for _, sa := range list {
		sa := sa
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-scanCtx.Done():
				return
			}
			alias := sa.acct.Alias
			if alias == "" {
				alias = sa.acct.ID
			}
			_, tok, tokErr := s.hostedAccountTokenByID(sa.acct.ID)
			if tokErr != nil {
				mu.Lock()
				errs = append(errs, hostedRemoteScanErr{Order: sa.order, AccountID: sa.acct.ID, AccountAlias: alias, Error: tokErr.Error()})
				mu.Unlock()
				return
			}
			proxies, remErr := s.remoteHostedProxiesCtx(scanCtx, tok)
			if remErr != nil {
				mu.Lock()
				errs = append(errs, hostedRemoteScanErr{Order: sa.order, AccountID: sa.acct.ID, AccountAlias: alias, Error: remErr.Error()})
				mu.Unlock()
				return
			}
			st := getHostedAccountState(c, sa.acct.ID)
			localMap := map[string]hostedProxyState{}
			for _, lp := range allHostedProxies(st) {
				if lp.ClientID != "" {
					localMap[lp.ClientID] = lp
				}
			}
			uaFull := ""
			if reveal && strings.TrimSpace(sa.acct.UserAuth) != "" {
				uaFull = strings.TrimSpace(sa.acct.UserAuth)
			}
			mu.Lock()
			for _, rp := range proxies {
				lp, inLocal := localMap[rp.ClientID]
				items = append(items, hostedRemoteScanItem{
					Order:        sa.order,
					AccountID:    sa.acct.ID,
					AccountAlias: alias,
					UserAuth:     maskUserAuth(sa.acct.UserAuth),
					UserAuthFull: uaFull,
					NetworkID:    sa.acct.NetworkID,
					UserID:       sa.acct.UserID,
					ClientID:     rp.ClientID,
					ProxyID:      rp.ProxyClient.ProxyID,
					Description:  strings.TrimSpace(rp.Description),
					CreateTime:   strings.TrimSpace(rp.CreateTime),
					InLocal:      inLocal,
					Owned:        lp.Owned,
					Kept:         lp.Kept,
				})
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Order != items[j].Order {
			return items[i].Order < items[j].Order
		}
		return items[i].ClientID < items[j].ClientID
	})
	sort.SliceStable(errs, func(i, j int) bool { return errs[i].Order < errs[j].Order })
	return map[string]any{
		"scannedAccounts": len(list),
		"total":           len(items),
		"items":           items,
		"errors":          errs,
	}
}

func (s *Server) handleHostedRemote(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeHostedJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	writeHostedJSON(w, http.StatusOK, s.scanRemoteHostedProxies(r.Context(), r.URL.Query().Get("accountId"), parseBoolQuery(r, "reveal")))
}

func (s *Server) handleHostedLocations(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		writeHostedJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	out, err := s.hostedLocationsForAccount(r.URL.Query().Get("accountId"))
	if err != nil {
		writeHostedJSON(w, 502, map[string]string{"error": err.Error()})
		return
	}
	writeHostedJSON(w, 200, map[string]any{"locations": out})
}

func (s *Server) handleHostedProviders(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		writeHostedJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	var minSpeedKbps float64
	if rawSpeed := strings.TrimSpace(r.URL.Query().Get("minSpeedKbps")); rawSpeed != "" {
		v, err := strconv.ParseFloat(rawSpeed, 64)
		if err != nil || v < 0 {
			writeHostedJSON(w, 400, map[string]string{"error": "minSpeedKbps 必须是非负数字"})
			return
		}
		minSpeedKbps = v
	}
	excluded := strings.Split(r.URL.Query().Get("exclude"), ",")
	out, location, rawCount, inspectedIDs, err := s.hostedProvidersFilteredForAccount(
		r.Context(),
		r.URL.Query().Get("accountId"),
		r.URL.Query().Get("country"),
		10,
		excluded,
		minSpeedKbps,
	)
	if err != nil {
		writeHostedJSON(w, 502, map[string]string{"error": err.Error()})
		return
	}
	writeHostedJSON(w, 200, map[string]any{
		"location":                   location,
		"providers":                  out,
		"rawCount":                   rawCount,
		"filteredCount":              len(out),
		"minSpeedKbps":               minSpeedKbps,
		"inspectedClientIds":         inspectedIDs,
		"rankMode":                   "quality",
		"residentialFilterAvailable": false,
	})
}

func (s *Server) handleHostedCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeHostedJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	var body struct {
		AccountID  string `json:"accountId"`
		ProviderID string `json:"providerId"`
		Country    string `json:"country"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		writeHostedJSON(w, 400, map[string]string{"error": "invalid request"})
		return
	}
	out, err := s.createHostedProxyForAccount(r.Context(), body.AccountID, body.ProviderID, body.Country, 0)
	if err != nil {
		writeHostedJSON(w, 409, map[string]string{"error": err.Error()})
		return
	}
	writeHostedJSON(w, 200, map[string]any{"proxy": out, "note": "HTTPS proxy credential is stored in the local 0600 config. This is not a pinned static residential IP."})
}

func (s *Server) handleHostedRemove(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeHostedJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	var body struct {
		AccountID   string `json:"accountId"`
		ClientID    string `json:"clientId"`
		LocalOnly   bool   `json:"localOnly"`
		ForceRemote bool   `json:"forceRemote"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			writeHostedJSON(w, 400, map[string]string{"error": "invalid request"})
			return
		}
	}
	acctID, err := s.removeHostedProxyForAccountClientWithForce(body.AccountID, body.ClientID, body.LocalOnly, body.ForceRemote)
	if err != nil {
		writeHostedJSON(w, 409, map[string]string{"error": err.Error()})
		return
	}
	s.syncHuntAfterProxyChange(acctID, false, true)
	writeHostedJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleHostedTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeHostedJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	var body struct {
		AccountID string `json:"accountId"`
		ClientID  string `json:"clientId"`
		Phase     string `json:"phase"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			writeHostedJSON(w, 400, map[string]string{"error": "invalid request"})
			return
		}
	}
	out, err := s.testHostedProxyForAccountClient(r.Context(), body.AccountID, body.ClientID, body.Phase, 0)
	if err != nil {
		writeHostedJSON(w, 409, map[string]string{"error": err.Error()})
		return
	}
	writeHostedJSON(w, 200, map[string]any{"checks": out, "manualReputationRequired": true})
}

func (s *Server) handleHostedReputation(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeHostedJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	var body struct {
		AccountID   string `json:"accountId"`
		ClientID    string `json:"clientId"`
		Ping0       *int   `json:"ping0"`
		Shared      *int   `json:"shared"`
		Scam        *int   `json:"scamalytics"`
		Flags       string `json:"flags"`
		Residential bool   `json:"residential"`
		Proxy       bool   `json:"proxy"`
		VPN         bool   `json:"vpn"`
		Tor         bool   `json:"tor"`
		Hosting     bool   `json:"hosting"`
		Blacklist   bool   `json:"blacklist"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		writeHostedJSON(w, 400, map[string]string{"error": "invalid request"})
		return
	}
	if err := s.recordHostedReputationForAccountClient(body.AccountID, body.ClientID, body.Ping0, body.Shared, body.Scam, body.Flags, body.Residential, body.Proxy, body.VPN, body.Tor, body.Hosting, body.Blacklist); err != nil {
		writeHostedJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	writeHostedJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleHostedKeep(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeHostedJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	var body struct {
		AccountID string `json:"accountId"`
		ClientID  string `json:"clientId"`
		Force     bool   `json:"force"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			writeHostedJSON(w, 400, map[string]string{"error": "invalid request"})
			return
		}
	}
	acctID, statusCode, err := s.keepHostedProxyForAccountClientWithForce(body.AccountID, body.ClientID, body.Force)
	if err != nil {
		writeHostedJSON(w, statusCode, map[string]string{"error": err.Error()})
		return
	}
	s.syncHuntAfterProxyChange(acctID, true, false)
	writeHostedJSON(w, 200, map[string]bool{"ok": true})
}

func hostedNodeName(p hostedProxyState) string {
	return "URnetwork-" + p.Country + "-" + hostedProxyDigest(p)
}

func hostedClashFilename(p hostedProxyState) string {
	country := strings.ReplaceAll(strings.TrimSpace(p.Country), " ", "-")
	if country == "" {
		country = "node"
	}
	return "URnetwork-hosted-" + country + ".yaml"
}

func hostedProxyEntryYAML(nodeName string, p hostedProxyState) (string, error) {
	u, err := url.Parse(p.HTTPSURL)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" || u.Port() == "" {
		return "", errors.New("接口返回的 HTTPS 地址无法解析")
	}
	portStr := u.Port()
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return "", errors.New("接口返回的 HTTPS 端口无效")
	}
	var b strings.Builder
	b.WriteString("  - name: " + yamlQuote(nodeName) + "\n")
	b.WriteString("    type: http\n")
	b.WriteString("    server: " + yamlQuote(u.Hostname()) + "\n")
	b.WriteString("    port: " + strconv.Itoa(portNum) + "\n")
	if u.User != nil {
		if user := u.User.Username(); user != "" {
			b.WriteString("    username: " + yamlQuote(user) + "\n")
		}
		if pw, hasPW := u.User.Password(); hasPW {
			b.WriteString("    password: " + yamlQuote(pw) + "\n")
		}
	}
	if sni := strings.TrimSpace(u.Query().Get("sni")); sni != "" {
		b.WriteString("    sni: " + yamlQuote(sni) + "\n")
	}
	b.WriteString("    tls: true\n")
	return b.String(), nil
}

func hostedProxyYAML(p hostedProxyState) (string, string, error) {
	nodeName := hostedNodeName(p)
	entry, err := hostedProxyEntryYAML(nodeName, p)
	if err != nil {
		return "", "", err
	}
	return nodeName, entry, nil
}

func (s *Server) hostedClashYAML(p hostedProxyState, client string) (string, error) {
	nodeName, entryYAML, err := hostedProxyYAML(p)
	if err != nil {
		return "", err
	}
	return renderMihomoConfig(
		client,
		"由 urnetd 生成 — 托管 HTTPS 住宅出口节点 + Shadowrocket 黑名单与去广告规则适配",
		nodeName,
		entryYAML,
	), nil
}

func hostedShadowrocketURIs(p hostedProxyState) (nodeName, srURI, deepLink string, err error) {
	u, err := url.Parse(p.HTTPSURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.Port() == "" {
		return "", "", "", errors.New("接口返回的 HTTPS 地址无法解析")
	}
	nodeName = hostedNodeName(p)
	authority := net.JoinHostPort(u.Hostname(), u.Port())
	if u.User != nil {
		user := u.User.Username()
		pw, hasPW := u.User.Password()
		if user != "" || hasPW {
			authority = user + ":" + pw + "@" + authority
		}
	}
	encoded := base64.URLEncoding.EncodeToString([]byte(authority))
	remarks := strings.ReplaceAll(url.QueryEscape(nodeName), "+", "%20")
	srURI = "https://" + encoded + "?remarks=" + remarks
	deepLink = "shadowrocket://add/" + srURI
	return nodeName, srURI, deepLink, nil
}

func (s *Server) resolveHostedProxyForRequest(r *http.Request) (acctID, alias, clientID string, p hostedProxyState) {
	c := loadConf()
	acctID, alias, _ = resolveAccountFromConf(c, r.URL.Query().Get("accountId"))
	clientID = strings.TrimSpace(r.URL.Query().Get("clientId"))
	st := getHostedAccountState(c, acctID)
	p, _ = findHostedProxyInState(st, clientID)
	if p.AccountAlias != "" && alias == acctID {
		alias = p.AccountAlias
	}
	return acctID, alias, p.ClientID, p
}

func (s *Server) handleHostedClash(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		writeHostedJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	_, _, _, p := s.resolveHostedProxyForRequest(r)
	if !p.Kept || p.HTTPSURL == "" {
		writeHostedJSON(w, 409, map[string]string{"error": "只有完成检查并保留的候选才能导出配置"})
		return
	}
	cfg, err := s.hostedClashYAML(p, r.URL.Query().Get("client"))
	if err != nil {
		writeHostedJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+hostedClashFilename(p)+"\"")
	_, _ = io.WriteString(w, cfg)
}

func (s *Server) handleHostedSub(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/sub/hosted/family/") {
		s.handleHostedFamilySub(w, r)
		return
	}
	tok := strings.TrimPrefix(r.URL.Path, "/sub/hosted/")
	tok = strings.TrimSuffix(tok, ".yaml")
	if !checkSubToken(tok) {
		http.Error(w, "token 不对", http.StatusForbidden)
		return
	}
	_, _, _, p := s.resolveHostedProxyForRequest(r)
	if !p.Kept || p.HTTPSURL == "" {
		writeHostedJSON(w, 409, map[string]string{"error": "只有完成检查并保留的候选才能导出配置"})
		return
	}
	cfg, err := s.hostedClashYAML(p, r.URL.Query().Get("client"))
	if err != nil {
		writeHostedJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+hostedClashFilename(p)+"\"")
	_, _ = io.WriteString(w, cfg)
}

func (s *Server) handleHostedShadowrocket(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		writeHostedJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	acctID, alias, resolvedClientID, p := s.resolveHostedProxyForRequest(r)
	if !p.Kept || p.HTTPSURL == "" {
		writeHostedJSON(w, 409, map[string]string{"error": "只有完成检查并保留的候选才能导出"})
		return
	}
	nodeName, srURI, deepLink, err := hostedShadowrocketURIs(p)
	if err != nil {
		writeHostedJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	writeHostedJSON(w, 200, map[string]string{
		"accountId":     acctID,
		"accountAlias":  alias,
		"clientId":      resolvedClientID,
		"httpsProxyUrl": p.HTTPSURL,
		"uri":           srURI,
		"deepLink":      deepLink,
		"name":          nodeName,
		"manual":        "在 Shadowrocket 中新增 HTTPS Proxy，或扫描二维码 / 使用分享链接直接添加。此动作不切换当前节点。",
	})
}

func (s *Server) handleHostedQR(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		writeHostedJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	_, _, _, p := s.resolveHostedProxyForRequest(r)
	if !p.Kept || p.HTTPSURL == "" {
		writeHostedJSON(w, 409, map[string]string{"error": "只有完成检查并保留的候选才能生成二维码"})
		return
	}
	_, srURI, _, err := hostedShadowrocketURIs(p)
	if err != nil {
		writeHostedJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	png, err := qrcode.Encode(srURI, qrcode.Medium, 560)
	if err != nil {
		writeHostedJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(png)
}

func (s *Server) handleHostedPushShadowrocket(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeHostedJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	acctID, alias, _, p := s.resolveHostedProxyForRequest(r)
	if !p.Kept || p.HTTPSURL == "" {
		writeHostedJSON(w, 409, map[string]string{"error": "只有完成检查并保留的候选才能导入 Shadowrocket"})
		return
	}
	nodeName, srURI, deepLink, err := hostedShadowrocketURIs(p)
	if err != nil {
		writeHostedJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	if !supportsAppImportFn() {
		writeHostedJSON(w, 501, map[string]string{
			"error":        "当前系统没有可直接导入的代理客户端，请扫码或用复制链接",
			"accountId":    acctID,
			"accountAlias": alias,
			"uri":          srURI,
			"deepLink":     deepLink,
		})
		return
	}
	if err := openURLFn(deepLink); err != nil {
		writeHostedJSON(w, 500, map[string]string{
			"error":        err.Error(),
			"accountId":    acctID,
			"accountAlias": alias,
			"uri":          srURI,
			"deepLink":     deepLink,
		})
		return
	}
	s.note("[urnetd] 已把住宅出口推给 Shadowrocket: " + nodeName)
	writeHostedJSON(w, 200, map[string]any{"ok": true, "accountId": acctID, "accountAlias": alias, "uri": srURI, "deepLink": deepLink})
}

func (s *Server) pushHostedSub(w http.ResponseWriter, r *http.Request, scheme, client, clientName string) {
	if r.Method != "POST" {
		writeHostedJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	acctID, _, resolvedClientID, p := s.resolveHostedProxyForRequest(r)
	if !p.Kept || p.HTTPSURL == "" {
		writeHostedJSON(w, 409, map[string]string{"error": "只有完成检查并保留的候选才能导入配置"})
		return
	}
	nodeName, _, err := hostedProxyYAML(p)
	if err != nil {
		writeHostedJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	subURL := "http://127.0.0.1:" + listenPort() + "/sub/hosted/" + subToken() + ".yaml?client=" + url.QueryEscape(client)
	if acctID != "" {
		subURL += "&accountId=" + url.QueryEscape(acctID)
	}
	if resolvedClientID != "" {
		subURL += "&clientId=" + url.QueryEscape(resolvedClientID)
	}
	if !supportsAppImportFn() {
		link := scheme + "://install-config?url=" + url.QueryEscape(subURL) + "&name=" + url.QueryEscape(nodeName)
		writeHostedJSON(w, 501, map[string]string{
			"error":  "当前系统没有可直接导入的代理客户端，请下载配置文件或复制订阅地址",
			"subUrl": subURL,
			"link":   link,
		})
		return
	}
	s.pushInstallConfig(w, scheme, subURL, nodeName, clientName, nodeName)
}

func (s *Server) handleHostedPushClash(w http.ResponseWriter, r *http.Request) {
	s.pushHostedSub(w, r, "clash", "clash", "Clash Verge")
}

func (s *Server) handleHostedPushFlClash(w http.ResponseWriter, r *http.Request) {
	s.pushHostedSub(w, r, "flclash", "flclash", "FlClash")
}

func hostedProxyDigest(p hostedProxyState) string {
	sum := sha256.Sum256([]byte(p.ClientID + "\x00" + p.ProviderID))
	return hex.EncodeToString(sum[:8])
}
