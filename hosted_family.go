package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	hostedFamilyExportFormat  = "urnetd-hosted-family"
	hostedFamilyExportVersion = 1
	maxHostedFamilyImportSize = 4 << 20
	maxHostedFamilyImportRows = 500
)

type hostedFamilyItem struct {
	AccountID          string        `json:"accountId"`
	AccountAlias       string        `json:"accountAlias"`
	NetworkID          string        `json:"networkId,omitempty"`
	NetworkName        string        `json:"networkName,omitempty"`
	UserID             string        `json:"userId,omitempty"`
	UserAuth           string        `json:"userAuth,omitempty"`
	UserAuthFull       string        `json:"userAuthFull,omitempty"`
	AccountStatus      string        `json:"accountStatus,omitempty"`
	AccountActive      bool          `json:"accountActive"`
	AccountMissing     bool          `json:"accountMissing,omitempty"`
	IsPrimary          bool          `json:"isPrimary"`
	Owned              bool          `json:"owned"`
	Kept               bool          `json:"kept"`
	ProviderID         string        `json:"providerId"`
	ProxyID            string        `json:"proxyId,omitempty"`
	ClientID           string        `json:"clientId"`
	Country            string        `json:"country"`
	HasHTTPSURL        bool          `json:"hasHttpsUrl"`
	MaskedHTTPSURL     string        `json:"maskedHttpsUrl,omitempty"`
	CreatedAt          time.Time     `json:"createdAt"`
	DelayedAt          *time.Time    `json:"delayedAt,omitempty"`
	ChecksCount        int           `json:"checksCount"`
	PassedChecks       int           `json:"passedChecks"`
	ExitIP             string        `json:"exitIp,omitempty"`
	ExitCountry        string        `json:"exitCountry,omitempty"`
	ExitCountryCode    string        `json:"exitCountryCode,omitempty"`
	City               string        `json:"city,omitempty"`
	ASN                int64         `json:"asn,omitempty"`
	ISP                string        `json:"isp,omitempty"`
	AvgLatencyMS       int64         `json:"avgLatencyMs,omitempty"`
	Ping0Score         *int          `json:"ping0Score,omitempty"`
	Ping0Shared        *int          `json:"ping0Shared,omitempty"`
	ScamScore          *int          `json:"scamScore,omitempty"`
	ScamFlags          string        `json:"scamFlags,omitempty"`
	ScamResidential    bool          `json:"scamResidential,omitempty"`
	ScamProxy          bool          `json:"scamProxy,omitempty"`
	ScamVPN            bool          `json:"scamVpn,omitempty"`
	ScamTor            bool          `json:"scamTor,omitempty"`
	ScamHosting        bool          `json:"scamHosting,omitempty"`
	ScamBlacklist      bool          `json:"scamBlacklist,omitempty"`
	Checks             []hostedCheck `json:"checks,omitempty"`
}

type hostedFamilyExportRecord struct {
	AccountID    string           `json:"accountId"`
	AccountAlias string           `json:"accountAlias,omitempty"`
	NetworkID    string           `json:"networkId,omitempty"`
	NetworkName  string           `json:"networkName,omitempty"`
	Proxy        hostedProxyState `json:"proxy"`
}

type hostedFamilyExportPayload struct {
	Format     string                     `json:"format"`
	Version    int                        `json:"version"`
	ExportedAt time.Time                  `json:"exportedAt"`
	Records    []hostedFamilyExportRecord `json:"records"`
}

type hostedFamilyImportPayload struct {
	Format  string                     `json:"format"`
	Version int                        `json:"version"`
	Mode    string                     `json:"mode"`
	Records []hostedFamilyExportRecord `json:"records"`
}

func maskHTTPSProxyURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "https://***"
	}
	scheme := u.Scheme
	if scheme == "" {
		scheme = "https"
	}
	if u.User != nil {
		return scheme + "://***@" + u.Host
	}
	return scheme + "://" + u.Host
}

func validateImportedProxyURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return errors.New("缺少 httpsProxyUrl")
	}
	if strings.ContainsAny(raw, " \t\r\n") {
		return errors.New("httpsProxyUrl 不能包含空白字符")
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" {
		return errors.New("httpsProxyUrl 必须是有效的 https:// 地址")
	}
	portStr := u.Port()
	if portStr == "" {
		return errors.New("httpsProxyUrl 必须包含端口号")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return errors.New("httpsProxyUrl 端口号无效")
	}
	if _, err := net.ResolveTCPAddr("tcp", net.JoinHostPort("127.0.0.1", portStr)); err != nil {
		return errors.New("httpsProxyUrl 端口格式无效")
	}
	return nil
}

func summarizeHostedProxyChecks(p hostedProxyState) (passed int, exitIP, exitCountry, exitCC, city string, asn int64, isp string, avgLat int64) {
	reqBytes := int64(1 << 20)
	if p.MinDownloadBytes > 0 {
		reqBytes = p.MinDownloadBytes
	}
	var latSum int64
	var latCount int64
	for _, chk := range p.Checks {
		if chk.IP != "" && exitIP == "" {
			exitIP = chk.IP
		}
		if chk.Country != "" {
			exitCountry = chk.Country
		}
		if chk.CountryCode != "" {
			exitCC = chk.CountryCode
		}
		if chk.City != "" {
			city = chk.City
		}
		if chk.ASN != 0 {
			asn = chk.ASN
		}
		if chk.ISP != "" {
			isp = chk.ISP
		}
		if chk.Error == "" && chk.IP != "" && chk.HTTPSStatus >= 200 && chk.HTTPSStatus < 400 && chk.DownloadBytes >= reqBytes {
			passed++
			latSum += chk.LatencyMS
			latCount++
		}
	}
	if latCount > 0 {
		avgLat = latSum / latCount
	}
	return passed, exitIP, exitCountry, exitCC, city, asn, isp, avgLat
}

func orderedHostedAccounts(c savedConf) ([]string, map[string]Account) {
	acctMap := make(map[string]Account, len(c.Accounts))
	order := make([]string, 0, len(c.Accounts)+len(c.HostedByAccount))
	seen := map[string]bool{}

	sortedAccts := append([]Account(nil), c.Accounts...)
	sort.SliceStable(sortedAccts, func(i, j int) bool {
		if sortedAccts[i].Priority != sortedAccts[j].Priority {
			return sortedAccts[i].Priority < sortedAccts[j].Priority
		}
		return sortedAccts[i].ID < sortedAccts[j].ID
	})
	for _, a := range sortedAccts {
		acctMap[a.ID] = a
		if !seen[a.ID] {
			seen[a.ID] = true
			order = append(order, a.ID)
		}
	}
	if len(c.Accounts) == 0 && (hostedProxyNonEmpty(c.HostedProxy) || len(c.HostedCreateTimes) > 0) && !seen["default"] {
		seen["default"] = true
		order = append(order, "default")
	}
	var extra []string
	for id := range c.HostedByAccount {
		if !seen[id] {
			extra = append(extra, id)
		}
	}
	sort.Strings(extra)
	order = append(order, extra...)
	return order, acctMap
}

func (s *Server) listHostedFamily() map[string]any {
	return s.listHostedFamilyWithReveal(false)
}

func (s *Server) listHostedFamilyWithReveal(reveal bool) map[string]any {
	c := loadConf()
	if migrateAccountsLocked(&c) {
		_ = saveConf(c)
	}
	order, acctMap := orderedHostedAccounts(c)
	items := make([]hostedFamilyItem, 0)
	keptCount := 0
	pendingCount := 0

	for _, acctID := range order {
		st := getHostedAccountState(c, acctID)
		proxies := allHostedProxies(st)
		if len(proxies) == 0 {
			continue
		}
		acct, inPool := acctMap[acctID]
		for idx, p := range proxies {
			alias := acct.Alias
			if alias == "" {
				alias = p.AccountAlias
			}
			if alias == "" {
				if acctID == "default" {
					alias = "默认账号"
				} else {
					alias = acctID
				}
			}
			netName := acct.NetworkName
			if netName == "" {
				netName = p.NetworkName
			}
			passed, exitIP, exitCountry, exitCC, city, asn, isp, avgLat := summarizeHostedProxyChecks(p)
			uaFull := ""
			if reveal && strings.TrimSpace(acct.UserAuth) != "" {
				uaFull = strings.TrimSpace(acct.UserAuth)
			}
			item := hostedFamilyItem{
				AccountID:       acctID,
				AccountAlias:    alias,
				NetworkID:       acct.NetworkID,
				NetworkName:     netName,
				UserID:          acct.UserID,
				UserAuth:        maskUserAuth(acct.UserAuth),
				UserAuthFull:    uaFull,
				AccountStatus:   acct.Status,
				AccountActive:   acctID != "" && acctID == c.ActiveAccountID,
				AccountMissing:  !inPool && !(acctID == "default" && len(c.Accounts) == 0),
				IsPrimary:       idx == 0,
				Owned:           p.Owned,
				Kept:            p.Kept,
				ProviderID:      p.ProviderID,
				ProxyID:         p.ProxyID,
				ClientID:        p.ClientID,
				Country:         p.Country,
				HasHTTPSURL:     p.HTTPSURL != "",
				MaskedHTTPSURL:  maskHTTPSProxyURL(p.HTTPSURL),
				CreatedAt:       p.CreatedAt,
				ChecksCount:     len(p.Checks),
				PassedChecks:    passed,
				ExitIP:          exitIP,
				ExitCountry:     exitCountry,
				ExitCountryCode: exitCC,
				City:            city,
				ASN:             asn,
				ISP:             isp,
				AvgLatencyMS:    avgLat,
				Ping0Score:      p.Ping0Score,
				Ping0Shared:     p.Ping0Shared,
				ScamScore:       p.ScamScore,
				ScamFlags:       p.ScamFlags,
				ScamResidential: p.ScamResidential,
				ScamProxy:       p.ScamProxy,
				ScamVPN:         p.ScamVPN,
				ScamTor:         p.ScamTor,
				ScamHosting:     p.ScamHosting,
				ScamBlacklist:   p.ScamBlacklist,
				Checks:          p.Checks,
			}
			if !p.DelayedAt.IsZero() {
				t := p.DelayedAt
				item.DelayedAt = &t
			}
			if item.Kept {
				keptCount++
			} else {
				pendingCount++
			}
			items = append(items, item)
		}
	}
	return map[string]any{
		"activeAccountId": c.ActiveAccountID,
		"total":           len(items),
		"keptCount":       keptCount,
		"pendingCount":    pendingCount,
		"items":           items,
	}
}

func (s *Server) exportHostedFamily(filterAcctID, filterClientID string) hostedFamilyExportPayload {
	c := loadConf()
	if migrateAccountsLocked(&c) {
		_ = saveConf(c)
	}
	filterAcctID = strings.TrimSpace(filterAcctID)
	filterClientID = strings.TrimSpace(filterClientID)
	order, acctMap := orderedHostedAccounts(c)
	records := make([]hostedFamilyExportRecord, 0)

	for _, acctID := range order {
		if filterAcctID != "" && acctID != filterAcctID {
			continue
		}
		st := getHostedAccountState(c, acctID)
		proxies := allHostedProxies(st)
		if len(proxies) == 0 {
			continue
		}
		acct := acctMap[acctID]
		for _, p := range proxies {
			if filterClientID != "" && p.ClientID != filterClientID {
				continue
			}
			alias := acct.Alias
			if alias == "" {
				alias = p.AccountAlias
			}
			netName := acct.NetworkName
			if netName == "" {
				netName = p.NetworkName
			}
			records = append(records, hostedFamilyExportRecord{
				AccountID:    acctID,
				AccountAlias: alias,
				NetworkID:    acct.NetworkID,
				NetworkName:  netName,
				Proxy:        p,
			})
		}
	}
	return hostedFamilyExportPayload{
		Format:     hostedFamilyExportFormat,
		Version:    hostedFamilyExportVersion,
		ExportedAt: time.Now().UTC(),
		Records:    records,
	}
}

func resolveImportTargetAccount(c savedConf, rec hostedFamilyExportRecord) (acctID, alias, netName string, err error) {
	rawID := strings.TrimSpace(rec.AccountID)
	if rawID != "" {
		if strings.ContainsAny(rawID, "/\\ \t\r\n") || strings.Contains(rawID, "..") {
			return "", "", "", errors.New("accountId 包含非法字符")
		}
		if idx := findAccountIndex(c.Accounts, rawID); idx >= 0 {
			a := c.Accounts[idx]
			return a.ID, a.Alias, a.NetworkName, nil
		}
	}
	if netID := strings.TrimSpace(rec.NetworkID); netID != "" {
		for _, a := range c.Accounts {
			if a.NetworkID != "" && a.NetworkID == netID {
				return a.ID, a.Alias, a.NetworkName, nil
			}
		}
	}
	if rawID != "" {
		return rawID, strings.TrimSpace(rec.AccountAlias), strings.TrimSpace(rec.NetworkName), nil
	}
	if nn := strings.TrimSpace(rec.NetworkName); nn != "" {
		var matches []Account
		for _, a := range c.Accounts {
			if strings.EqualFold(a.NetworkName, nn) {
				matches = append(matches, a)
			}
		}
		if len(matches) == 1 {
			return matches[0].ID, matches[0].Alias, matches[0].NetworkName, nil
		}
	}
	if al := strings.TrimSpace(rec.AccountAlias); al != "" {
		var matches []Account
		for _, a := range c.Accounts {
			if strings.EqualFold(a.Alias, al) {
				matches = append(matches, a)
			}
		}
		if len(matches) == 1 {
			return matches[0].ID, matches[0].Alias, matches[0].NetworkName, nil
		}
	}
	return "", "", "", errors.New("缺少可识别的 accountId / networkId")
}

func cloneIntPtr(v *int) *int {
	if v == nil {
		return nil
	}
	cp := *v
	return &cp
}

func cloneHostedProxy(p hostedProxyState) hostedProxyState {
	cp := p
	cp.Ping0Score = cloneIntPtr(p.Ping0Score)
	cp.Ping0Shared = cloneIntPtr(p.Ping0Shared)
	cp.ScamScore = cloneIntPtr(p.ScamScore)
	if len(p.Checks) > 0 {
		cp.Checks = append([]hostedCheck(nil), p.Checks...)
	}
	return cp
}

func mergeHostedProxyState(existing, imported hostedProxyState) hostedProxyState {
	merged := cloneHostedProxy(existing)
	merged.Owned = existing.Owned || imported.Owned
	merged.Kept = existing.Kept || imported.Kept
	if imported.ProviderID != "" {
		merged.ProviderID = imported.ProviderID
	}
	if imported.ProxyID != "" {
		merged.ProxyID = imported.ProxyID
	}
	if imported.Country != "" {
		merged.Country = imported.Country
	}
	if imported.HTTPSURL != "" {
		merged.HTTPSURL = imported.HTTPSURL
	}
	if imported.AccountAlias != "" && merged.AccountAlias == "" {
		merged.AccountAlias = imported.AccountAlias
	}
	if imported.NetworkName != "" && merged.NetworkName == "" {
		merged.NetworkName = imported.NetworkName
	}
	if merged.CreatedAt.IsZero() || (!imported.CreatedAt.IsZero() && imported.CreatedAt.Before(merged.CreatedAt)) {
		merged.CreatedAt = imported.CreatedAt
	}
	if imported.MinDownloadBytes > 0 && merged.MinDownloadBytes == 0 {
		merged.MinDownloadBytes = imported.MinDownloadBytes
	}
	if len(imported.Checks) > len(merged.Checks) ||
		(len(imported.Checks) == len(merged.Checks) && !imported.DelayedAt.IsZero() && imported.DelayedAt.After(merged.DelayedAt)) {
		merged.Checks = append([]hostedCheck(nil), imported.Checks...)
		if !imported.DelayedAt.IsZero() {
			merged.DelayedAt = imported.DelayedAt
		}
	}
	if imported.Ping0Score != nil {
		merged.Ping0Score = cloneIntPtr(imported.Ping0Score)
	}
	if imported.Ping0Shared != nil {
		merged.Ping0Shared = cloneIntPtr(imported.Ping0Shared)
	}
	if imported.ScamScore != nil {
		merged.ScamScore = cloneIntPtr(imported.ScamScore)
	}
	if imported.ScamResidential || imported.ScamProxy || imported.ScamVPN || imported.ScamTor || imported.ScamHosting || imported.ScamBlacklist || strings.TrimSpace(imported.ScamFlags) != "" {
		merged.ScamResidential = imported.ScamResidential
		merged.ScamProxy = imported.ScamProxy
		merged.ScamVPN = imported.ScamVPN
		merged.ScamTor = imported.ScamTor
		merged.ScamHosting = imported.ScamHosting
		merged.ScamBlacklist = imported.ScamBlacklist
		merged.ScamFlags = defaultHostedScamFlags(imported.ScamFlags, imported.ScamResidential, imported.ScamProxy, imported.ScamVPN, imported.ScamTor, imported.ScamHosting, imported.ScamBlacklist)
	}
	return merged
}

func (s *Server) importHostedFamily(raw []byte, queryMode string) (map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("导入内容为空")
	}

	var payload hostedFamilyImportPayload
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &payload.Records); err != nil {
			return nil, errors.New("导入 JSON 数组格式无效")
		}
	} else {
		if err := json.Unmarshal(trimmed, &payload); err != nil {
			return nil, errors.New("导入 JSON 格式无效")
		}
	}
	if payload.Format != "" && payload.Format != hostedFamilyExportFormat {
		return nil, fmt.Errorf("不支持的导出格式: %s", payload.Format)
	}
	if payload.Version != 0 && payload.Version != hostedFamilyExportVersion {
		return nil, fmt.Errorf("不支持的导出版本: %d", payload.Version)
	}
	mode := strings.TrimSpace(payload.Mode)
	if mode == "" {
		mode = strings.TrimSpace(queryMode)
	}
	if mode == "" {
		mode = "merge"
	}
	if mode != "merge" && mode != "skip_existing" {
		return nil, errors.New("mode 只能是 merge 或 skip_existing")
	}
	if len(payload.Records) == 0 {
		return nil, errors.New("导入数据中没有 records 记录")
	}
	if len(payload.Records) > maxHostedFamilyImportRows {
		return nil, fmt.Errorf("单次最多导入 %d 条记录", maxHostedFamilyImportRows)
	}

	s.hostedMu.Lock()
	defer s.hostedMu.Unlock()

	type validatedEntry struct {
		acctID string
		proxy  hostedProxyState
	}

	cSnap := loadConf()
	validated := make([]validatedEntry, 0, len(payload.Records))
	for i, rec := range payload.Records {
		rowNum := i + 1
		acctID, alias, netName, err := resolveImportTargetAccount(cSnap, rec)
		if err != nil {
			return nil, fmt.Errorf("第 %d 条记录账号无效：%v", rowNum, err)
		}
		p := rec.Proxy
		p.ClientID = strings.TrimSpace(p.ClientID)
		p.ProviderID = strings.TrimSpace(p.ProviderID)
		p.ProxyID = strings.TrimSpace(p.ProxyID)
		p.Country = strings.ToUpper(strings.TrimSpace(p.Country))
		p.HTTPSURL = strings.TrimSpace(p.HTTPSURL)
		if p.ClientID == "" {
			return nil, fmt.Errorf("第 %d 条记录缺少 proxy.clientId", rowNum)
		}
		if !isASCIIUpperCountry(p.Country) {
			return nil, fmt.Errorf("第 %d 条记录（clientId=%s）国家代码无效，需为两位大写字母", rowNum, p.ClientID)
		}
		if err := validateImportedProxyURL(p.HTTPSURL); err != nil {
			return nil, fmt.Errorf("第 %d 条记录（clientId=%s）%v", rowNum, p.ClientID, err)
		}
		if p.Ping0Score != nil && (*p.Ping0Score < 0 || *p.Ping0Score > 100) {
			return nil, fmt.Errorf("第 %d 条记录（clientId=%s）Ping0 分数应为 0–100", rowNum, p.ClientID)
		}
		if p.ScamScore != nil && (*p.ScamScore < 0 || *p.ScamScore > 100) {
			return nil, fmt.Errorf("第 %d 条记录（clientId=%s）Scamalytics 分数应为 0–100", rowNum, p.ClientID)
		}
		if p.Ping0Shared != nil && (*p.Ping0Shared < 0 || *p.Ping0Shared > 100000) {
			return nil, fmt.Errorf("第 %d 条记录（clientId=%s）Ping0 共享人数格式无效", rowNum, p.ClientID)
		}
		p.ScamFlags = defaultHostedScamFlags(p.ScamFlags, p.ScamResidential, p.ScamProxy, p.ScamVPN, p.ScamTor, p.ScamHosting, p.ScamBlacklist)
		if p.CreatedAt.IsZero() {
			p.CreatedAt = time.Now().UTC()
		}
		if p.AccountAlias == "" {
			p.AccountAlias = alias
		}
		if p.NetworkName == "" {
			p.NetworkName = netName
		}
		validated = append(validated, validatedEntry{acctID: acctID, proxy: p})
	}

	added := 0
	updated := 0
	skipped := 0
	if err := updateConf(func(conf *savedConf) error {
		migrateAccountsLocked(conf)
		for _, item := range validated {
			st := getHostedAccountState(*conf, item.acctID)
			existing, found := findHostedProxyInState(st, item.proxy.ClientID)
			if found {
				if mode == "skip_existing" {
					skipped++
					continue
				}
				merged := mergeHostedProxyState(existing, item.proxy)
				if reflect.DeepEqual(existing, merged) {
					skipped++
					continue
				}
				saveHostedProxyInState(&st, merged)
				setHostedAccountState(conf, item.acctID, st)
				updated++
				continue
			}
			all := allHostedProxies(st)
			all = append(all, item.proxy)
			st.Proxy = all[0]
			if len(all) > 1 {
				st.Proxies = append([]hostedProxyState(nil), all[1:]...)
			} else {
				st.Proxies = nil
			}
			setHostedAccountState(conf, item.acctID, st)
			added++
		}
		return nil
	}); err != nil {
		return nil, err
	}

	s.note(fmt.Sprintf("[urnetd] 导入家庭 IP 记录完成：总计 %d，新增 %d，更新 %d，跳过 %d", len(validated), added, updated, skipped))
	return map[string]any{
		"ok":      true,
		"mode":    mode,
		"total":   len(validated),
		"added":   added,
		"updated": updated,
		"skipped": skipped,
	}, nil
}

func (s *Server) handleHostedFamily(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeHostedJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	writeHostedJSON(w, http.StatusOK, s.listHostedFamilyWithReveal(parseBoolQuery(r, "reveal")))
}

func (s *Server) handleHostedFamilyExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeHostedJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	payload := s.exportHostedFamily(r.URL.Query().Get("accountId"), r.URL.Query().Get("clientId"))
	fname := fmt.Sprintf("urnetd-family-ips-%s.json", time.Now().UTC().Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+fname+"\"")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(payload)
}

func (s *Server) handleHostedFamilyImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeHostedJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxHostedFamilyImportSize+1))
	if err != nil {
		writeHostedJSON(w, http.StatusBadRequest, map[string]string{"error": "读取导入内容失败"})
		return
	}
	if int64(len(raw)) > maxHostedFamilyImportSize {
		writeHostedJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "导入文件过大，上限 4 MiB"})
		return
	}
	out, err := s.importHostedFamily(raw, r.URL.Query().Get("mode"))
	if err != nil {
		writeHostedJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeHostedJSON(w, http.StatusOK, out)
}

type hostedFamilyClashOptions struct {
	Client       string
	Scope        string // "kept" (默认) 或 "all"
	AccountID    string
	Query        string
	IncludeLocal bool
	LocalHost    string
}

type hostedFamilyClashResult struct {
	YAML     string
	Filename string
	Count    int
	Scope    string
}

type hostedFamilyClashError struct {
	Status int
	Err    error
}

func (e *hostedFamilyClashError) Error() string {
	return e.Err.Error()
}

func countryFlagEmoji(cc string) string {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
		return ""
	}
	return string(rune(0x1F1E6+int(cc[0]-'A'))) + string(rune(0x1F1E6+int(cc[1]-'A')))
}

func sanitizeClashLabelPart(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	return strings.Join(strings.Fields(s), " ")
}

func hostedFamilyClientTag(p hostedProxyState) string {
	cid := sanitizeClashLabelPart(p.ClientID)
	if cid != "" {
		runes := []rune(cid)
		if len(runes) <= 10 {
			return cid
		}
		return string(runes[len(runes)-6:])
	}
	return hostedProxyDigest(p)[:6]
}

func reserveUniqueClashName(base string, altSuffix string, used map[string]bool) string {
	name := base
	if used[name] {
		if altSuffix != "" && !used[base+" · "+altSuffix] {
			name = base + " · " + altSuffix
		} else {
			for n := 2; ; n++ {
				cand := fmt.Sprintf("%s #%d", base, n)
				if !used[cand] {
					name = cand
					break
				}
			}
		}
	}
	used[name] = true
	return name
}

func hostedFamilyNodeName(alias, country, city, exitIP string, p hostedProxyState, used map[string]bool) string {
	cc := strings.ToUpper(sanitizeClashLabelPart(country))
	flag := countryFlagEmoji(cc)
	countryPart := "NODE"
	switch {
	case flag != "" && cc != "":
		countryPart = flag + " " + cc
	case cc != "":
		countryPart = cc
	}

	parts := []string{countryPart}
	if al := sanitizeClashLabelPart(alias); al != "" {
		parts = append(parts, al)
	}
	if c := sanitizeClashLabelPart(city); c != "" {
		parts = append(parts, c)
	}
	if ip := sanitizeClashLabelPart(exitIP); ip != "" {
		parts = append(parts, ip)
	}
	if tag := hostedFamilyClientTag(p); tag != "" {
		parts = append(parts, tag)
	}

	base := strings.Join(parts, " · ")
	return reserveUniqueClashName(base, hostedProxyDigest(p)[:6], used)
}

func hostedFamilyMatchesQuery(q string, fields ...string) bool {
	if q == "" {
		return true
	}
	for _, f := range fields {
		if f != "" && strings.Contains(strings.ToLower(f), q) {
			return true
		}
	}
	return false
}

func (s *Server) buildHostedFamilyClashConfig(opts hostedFamilyClashOptions) (hostedFamilyClashResult, error) {
	scope := strings.ToLower(strings.TrimSpace(opts.Scope))
	if scope == "" {
		scope = "kept"
	}
	if scope != "kept" && scope != "all" {
		return hostedFamilyClashResult{}, &hostedFamilyClashError{
			Status: http.StatusBadRequest,
			Err:    errors.New("scope 参数只能是 kept 或 all"),
		}
	}

	c := loadConf()
	if migrateAccountsLocked(&c) {
		_ = saveConf(c)
	}
	filterAcctID := strings.TrimSpace(opts.AccountID)
	searchQ := strings.ToLower(strings.TrimSpace(opts.Query))

	order, acctMap := orderedHostedAccounts(c)
	usedNames := map[string]bool{
		"Proxy":  true,
		"自动测速":   true,
		"故障转移":   true,
		"DIRECT": true,
		"REJECT": true,
	}

	type clashNode struct {
		name      string
		entryYAML string
	}
	nodes := make([]clashNode, 0)
	matchedCount := 0

	for _, acctID := range order {
		if filterAcctID != "" && acctID != filterAcctID {
			continue
		}
		st := getHostedAccountState(c, acctID)
		proxies := allHostedProxies(st)
		if len(proxies) == 0 {
			continue
		}
		acct := acctMap[acctID]
		for _, p := range proxies {
			if scope == "kept" && !p.Kept {
				continue
			}
			alias := strings.TrimSpace(acct.Alias)
			if alias == "" {
				alias = strings.TrimSpace(p.AccountAlias)
			}
			if alias == "" {
				if acctID == "default" {
					alias = "默认账号"
				} else {
					alias = acctID
				}
			}
			netName := strings.TrimSpace(acct.NetworkName)
			if netName == "" {
				netName = strings.TrimSpace(p.NetworkName)
			}
			_, exitIP, exitCountry, exitCC, city, _, isp, _ := summarizeHostedProxyChecks(p)
			country := strings.ToUpper(strings.TrimSpace(p.Country))
			if country == "" {
				country = strings.ToUpper(strings.TrimSpace(exitCC))
			}

			if !hostedFamilyMatchesQuery(searchQ,
				alias, acctID, acct.UserAuth, maskUserAuth(acct.UserAuth),
				acct.NetworkID, netName, acct.UserID,
				country, exitIP, exitCountry, city, isp, p.ClientID, p.ProxyID,
			) {
				continue
			}

			matchedCount++
			nodeName := hostedFamilyNodeName(alias, country, city, exitIP, p, usedNames)
			entryYAML, err := hostedProxyEntryYAML(nodeName, p)
			if err != nil {
				// 跳过无效 URL 记录，避免在错误日志中暴露明文凭据
				continue
			}
			nodes = append(nodes, clashNode{name: nodeName, entryYAML: entryYAML})
		}
	}

	if len(nodes) == 0 {
		var msg string
		switch {
		case matchedCount > 0:
			msg = "符合条件的家庭 IP 缺少有效的 HTTPS 代理地址，无法导出配置"
		case filterAcctID != "" || searchQ != "":
			if scope == "kept" {
				msg = "当前筛选条件下没有可导出的已保留家庭 IP"
			} else {
				msg = "当前筛选条件下没有可导出的家庭 IP 记录"
			}
		default:
			if scope == "kept" {
				msg = "暂无可导出的已保留家庭 IP，请先完成测速并保留至少 1 条记录"
			} else {
				msg = "暂无可导出的家庭 IP 记录"
			}
		}
		return hostedFamilyClashResult{}, &hostedFamilyClashError{
			Status: http.StatusConflict,
			Err:    errors.New(msg),
		}
	}

	localNodeName := ""
	localEntryYAML := ""
	if opts.IncludeLocal {
		s.mu.Lock()
		localCountry := s.country
		s.mu.Unlock()
		if localCountry == "" {
			localCountry = loadCountry()
		}
		if localCountry == "" {
			localCountry = "node"
		}
		localBase := "URnetwork-" + localCountry + "-本地SOCKS5"
		localNodeName = reserveUniqueClashName(localBase, "local", usedNames)
		localEntryYAML = s.localSocksNodeYAML(nodeHostFrom(opts.LocalHost), localNodeName)
	}

	var proxiesBuf strings.Builder
	for _, n := range nodes {
		proxiesBuf.WriteString(n.entryYAML)
	}
	if localNodeName != "" {
		proxiesBuf.WriteString(localEntryYAML)
	}

	var groupsBuf strings.Builder
	groupsBuf.WriteString("  - name: Proxy\n")
	groupsBuf.WriteString("    type: select\n")
	groupsBuf.WriteString("    proxies:\n")
	groupsBuf.WriteString("      - " + yamlQuote("自动测速") + "\n")
	groupsBuf.WriteString("      - " + yamlQuote("故障转移") + "\n")
	for _, n := range nodes {
		groupsBuf.WriteString("      - " + yamlQuote(n.name) + "\n")
	}
	if localNodeName != "" {
		groupsBuf.WriteString("      - " + yamlQuote(localNodeName) + "\n")
	}
	groupsBuf.WriteString("      - DIRECT\n")
	groupsBuf.WriteString("      - REJECT\n")

	groupsBuf.WriteString("  - name: " + yamlQuote("自动测速") + "\n")
	groupsBuf.WriteString("    type: url-test\n")
	groupsBuf.WriteString("    url: \"https://www.gstatic.com/generate_204\"\n")
	groupsBuf.WriteString("    interval: 300\n")
	groupsBuf.WriteString("    tolerance: 50\n")
	groupsBuf.WriteString("    proxies:\n")
	for _, n := range nodes {
		groupsBuf.WriteString("      - " + yamlQuote(n.name) + "\n")
	}

	groupsBuf.WriteString("  - name: " + yamlQuote("故障转移") + "\n")
	groupsBuf.WriteString("    type: fallback\n")
	groupsBuf.WriteString("    url: \"https://www.gstatic.com/generate_204\"\n")
	groupsBuf.WriteString("    interval: 300\n")
	groupsBuf.WriteString("    proxies:\n")
	for _, n := range nodes {
		groupsBuf.WriteString("      - " + yamlQuote(n.name) + "\n")
	}

	subtitle := fmt.Sprintf("由 urnetd 生成 — 家庭 IP 汇总（%d 个住宅节点）+ Shadowrocket 黑名单与去广告规则适配", len(nodes))
	yamlCfg := renderMihomoConfigWithGroups(opts.Client, subtitle, proxiesBuf.String(), groupsBuf.String())
	filename := "URnetwork-family.yaml"
	if scope == "all" {
		filename = "URnetwork-family-all.yaml"
	}
	return hostedFamilyClashResult{
		YAML:     yamlCfg,
		Filename: filename,
		Count:    len(nodes),
		Scope:    scope,
	}, nil
}

func hostedFamilyClashOptsFromRequest(r *http.Request) hostedFamilyClashOptions {
	q := r.URL.Query()
	return hostedFamilyClashOptions{
		Client:       q.Get("client"),
		Scope:        q.Get("scope"),
		AccountID:    q.Get("accountId"),
		Query:        q.Get("q"),
		IncludeLocal: parseBoolQuery(r, "includeLocal") || parseBoolQuery(r, "include_local"),
		LocalHost:    q.Get("host"),
	}
}

func (s *Server) serveHostedFamilyClash(w http.ResponseWriter, r *http.Request) {
	res, err := s.buildHostedFamilyClashConfig(hostedFamilyClashOptsFromRequest(r))
	if err != nil {
		var clashErr *hostedFamilyClashError
		if errors.As(err, &clashErr) {
			writeHostedJSON(w, clashErr.Status, map[string]string{"error": clashErr.Error()})
			return
		}
		writeHostedJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+res.Filename+"\"")
	if r.Method == http.MethodHead {
		return
	}
	_, _ = io.WriteString(w, res.YAML)
}

func (s *Server) handleHostedFamilyClash(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeHostedJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	s.serveHostedFamilyClash(w, r)
}

func (s *Server) handleHostedFamilySub(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeHostedJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	tok := strings.TrimPrefix(r.URL.Path, "/sub/hosted/family/")
	tok = strings.TrimSuffix(tok, ".yaml")
	if !checkSubToken(tok) {
		http.Error(w, "token 不对", http.StatusForbidden)
		return
	}
	s.serveHostedFamilyClash(w, r)
}

func (s *Server) pushHostedFamilySub(w http.ResponseWriter, r *http.Request, scheme, client, clientName string) {
	if r.Method != http.MethodPost {
		writeHostedJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	opts := hostedFamilyClashOptsFromRequest(r)
	opts.Client = client
	res, err := s.buildHostedFamilyClashConfig(opts)
	if err != nil {
		var clashErr *hostedFamilyClashError
		if errors.As(err, &clashErr) {
			writeHostedJSON(w, clashErr.Status, map[string]string{"error": clashErr.Error()})
			return
		}
		writeHostedJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	params := url.Values{}
	params.Set("client", client)
	if res.Scope != "" && res.Scope != "kept" {
		params.Set("scope", res.Scope)
	}
	if acctID := strings.TrimSpace(opts.AccountID); acctID != "" {
		params.Set("accountId", acctID)
	}
	if searchQ := strings.TrimSpace(opts.Query); searchQ != "" {
		params.Set("q", searchQ)
	}
	if opts.IncludeLocal {
		params.Set("includeLocal", "1")
		if h := strings.TrimSpace(opts.LocalHost); h != "" {
			params.Set("host", h)
		}
	}

	subURL := "http://127.0.0.1:" + listenPort() + "/sub/hosted/family/" + subToken() + ".yaml?" + params.Encode()
	subName := "URnetwork-Family"
	if res.Scope == "all" {
		subName = "URnetwork-Family-All"
	}
	if !supportsAppImportFn() {
		link := scheme + "://install-config?url=" + url.QueryEscape(subURL) + "&name=" + url.QueryEscape(subName)
		writeHostedJSON(w, http.StatusNotImplemented, map[string]any{
			"error":  "当前系统没有可直接导入的代理客户端，请下载配置文件或复制订阅地址",
			"subUrl": subURL,
			"link":   link,
			"count":  res.Count,
		})
		return
	}
	s.pushInstallConfig(w, scheme, subURL, subName, clientName, fmt.Sprintf("%d 个家庭 IP 节点", res.Count))
}

func (s *Server) handleHostedFamilyPushClash(w http.ResponseWriter, r *http.Request) {
	s.pushHostedFamilySub(w, r, "clash", "clash", "Clash Verge")
}

func (s *Server) handleHostedFamilyPushFlClash(w http.ResponseWriter, r *http.Request) {
	s.pushHostedFamilySub(w, r, "flclash", "flclash", "FlClash")
}
