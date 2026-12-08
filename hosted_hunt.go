package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	huntStatusIdle           = "idle"
	huntStatusRunning        = "running"
	huntStatusAwaitingReview = "awaiting_review"
	huntStatusKept           = "kept"
	huntStatusStopped        = "stopped"
	huntStatusFailed         = "failed"

	huntPhaseSearching        = "searching_providers"
	huntPhaseCreating         = "creating_proxy"
	huntPhaseInitialTesting   = "initial_testing"
	huntPhaseCleaningUp       = "cleaning_up"
	huntPhaseRateLimitedWait  = "rate_limited_wait"
	huntPhaseWaitingDelayed   = "waiting_delayed"
	huntPhaseDelayedTesting   = "delayed_testing"
)

type hostedHuntStartReq struct {
	Country          string `json:"country"`
	MultiAccount     bool   `json:"multiAccount"`
	MaxLatencyMs     int64  `json:"maxLatencyMs"`
	MinDownloadBytes int64  `json:"minDownloadBytes"`
	MaxCandidates    int    `json:"maxCandidates"`
}

type hostedHuntConfig struct {
	Country          string `json:"country"`
	MultiAccount     bool   `json:"multiAccount"`
	MaxLatencyMs     int64  `json:"maxLatencyMs"`
	MinDownloadBytes int64  `json:"minDownloadBytes"`
	MaxCandidates    int    `json:"maxCandidates"`
}

type hostedHuntRejection struct {
	ClientID     string    `json:"clientId"`
	AccountID    string    `json:"accountId,omitempty"`
	AccountAlias string    `json:"accountAlias,omitempty"`
	Phase        string    `json:"phase"`
	Reason       string    `json:"reason"`
	IP           string    `json:"ip,omitempty"`
	CountryCode  string    `json:"countryCode,omitempty"`
	AvgLatencyMs int64     `json:"avgLatencyMs,omitempty"`
	At           time.Time `json:"at"`
}

type hostedHuntCandidate struct {
	AccountID        string        `json:"accountId"`
	AccountAlias     string        `json:"accountAlias"`
	ProviderID       string        `json:"providerId"`
	ProxyID          string        `json:"proxyId,omitempty"`
	ClientID         string        `json:"clientId"`
	Country          string        `json:"country"`
	IP               string        `json:"ip"`
	ExitCountry      string        `json:"exitCountry,omitempty"`
	ExitCountryCode  string        `json:"exitCountryCode,omitempty"`
	City             string        `json:"city,omitempty"`
	ASN              int64         `json:"asn,omitempty"`
	ISP              string        `json:"isp,omitempty"`
	AvgLatencyMs     int64         `json:"avgLatencyMs"`
	MaxLatencyMs     int64         `json:"maxLatencyMs"`
	MinDownloadBytes int64         `json:"minDownloadBytes"`
	PassedChecks     int           `json:"passedChecks"`
	Checks           []hostedCheck `json:"checks"`
	Ping0URL         string        `json:"ping0Url"`
	ScamalyticsURL   string        `json:"scamalyticsUrl"`
	Kept             bool          `json:"kept"`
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

type hostedHuntSnapshot struct {
	Status            string                `json:"status"`
	Phase             string                `json:"phase,omitempty"`
	Config            hostedHuntConfig      `json:"config,omitempty"`
	TriedCount        int                   `json:"triedCount"`
	RejectedCount     int                   `json:"rejectedCount"`
	ExcludedCount     int                   `json:"excludedCount"`
	CurrentAccountID  string                `json:"currentAccountId,omitempty"`
	CurrentAccount    string                `json:"currentAccount,omitempty"`
	CurrentClientID   string                `json:"currentClientId,omitempty"`
	CurrentProviderID string                `json:"currentProviderId,omitempty"`
	WaitUntil         *time.Time            `json:"waitUntil,omitempty"`
	NextCheckAt       *time.Time            `json:"nextCheckAt,omitempty"`
	WaitRemainingSec  int64                 `json:"waitRemainingSec,omitempty"`
	StartedAt         *time.Time            `json:"startedAt,omitempty"`
	UpdatedAt         *time.Time            `json:"updatedAt,omitempty"`
	FinishedAt        *time.Time            `json:"finishedAt,omitempty"`
	LastError         string                `json:"lastError,omitempty"`
	Message           string                `json:"message,omitempty"`
	Rejections        []hostedHuntRejection `json:"rejections,omitempty"`
	SkippedAccounts   []string              `json:"skippedAccounts,omitempty"`
	Candidate         *hostedHuntCandidate  `json:"candidate,omitempty"`
}

type hostedHuntRunner struct {
	status            string
	phase             string
	config            hostedHuntConfig
	triedCount        int
	rejectedCount     int
	excluded          []string
	excludedSet       map[string]bool
	currentAccountID  string
	currentAccount    string
	currentClientID   string
	currentProviderID string
	createdAccountID  string
	createdClientID   string
	waitUntil         *time.Time
	nextCheckAt       *time.Time
	startedAt         *time.Time
	updatedAt         *time.Time
	finishedAt        *time.Time
	lastError         string
	message           string
	rejections        []hostedHuntRejection
	skippedAccounts   []string
	candidate         *hostedHuntCandidate
	cancel            context.CancelFunc
	done              chan struct{}
}

func isASCIIUpperCountry(cc string) bool {
	if len(cc) != 2 {
		return false
	}
	for i := 0; i < 2; i++ {
		if cc[i] < 'A' || cc[i] > 'Z' {
			return false
		}
	}
	return true
}

func normalizeHuntConfig(req hostedHuntStartReq) (hostedHuntConfig, error) {
	cc := strings.ToUpper(strings.TrimSpace(req.Country))
	if !isASCIIUpperCountry(cc) {
		return hostedHuntConfig{}, errors.New("country 必须是两位国家代码（例如 US、JP）")
	}
	if req.MaxLatencyMs < 0 {
		return hostedHuntConfig{}, errors.New("maxLatencyMs 不能为负数")
	}
	if req.MinDownloadBytes < 0 {
		return hostedHuntConfig{}, errors.New("minDownloadBytes 不能为负数")
	}
	if req.MaxCandidates < 0 {
		return hostedHuntConfig{}, errors.New("maxCandidates 不能为负数")
	}
	minDL := req.MinDownloadBytes
	if minDL == 0 {
		minDL = 1 << 20
	}
	maxCand := req.MaxCandidates
	if maxCand == 0 {
		maxCand = 20
	}
	if maxCand > 50 {
		maxCand = 50
	}
	return hostedHuntConfig{
		Country:          cc,
		MultiAccount:     req.MultiAccount,
		MaxLatencyMs:     req.MaxLatencyMs,
		MinDownloadBytes: minDL,
		MaxCandidates:    maxCand,
	}, nil
}

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	cp := *t
	return &cp
}

func (r *hostedHuntRunner) snapshotLocked() hostedHuntSnapshot {
	if r == nil {
		return hostedHuntSnapshot{Status: huntStatusIdle}
	}
	snap := hostedHuntSnapshot{
		Status:            r.status,
		Phase:             r.phase,
		Config:            r.config,
		TriedCount:        r.triedCount,
		RejectedCount:     r.rejectedCount,
		ExcludedCount:     len(r.excluded),
		CurrentAccountID:  r.currentAccountID,
		CurrentAccount:    r.currentAccount,
		CurrentClientID:   r.currentClientID,
		CurrentProviderID: r.currentProviderID,
		WaitUntil:         cloneTimePtr(r.waitUntil),
		NextCheckAt:       cloneTimePtr(r.nextCheckAt),
		StartedAt:         cloneTimePtr(r.startedAt),
		UpdatedAt:         cloneTimePtr(r.updatedAt),
		FinishedAt:        cloneTimePtr(r.finishedAt),
		LastError:         r.lastError,
		Message:           r.message,
	}
	if r.waitUntil != nil {
		rem := int64(math.Ceil(time.Until(*r.waitUntil).Seconds()))
		if rem < 0 {
			rem = 0
		}
		snap.WaitRemainingSec = rem
	}
	if len(r.rejections) > 0 {
		snap.Rejections = make([]hostedHuntRejection, len(r.rejections))
		copy(snap.Rejections, r.rejections)
	}
	if len(r.skippedAccounts) > 0 {
		snap.SkippedAccounts = make([]string, len(r.skippedAccounts))
		copy(snap.SkippedAccounts, r.skippedAccounts)
	}
	if r.candidate != nil {
		cp := *r.candidate
		if len(r.candidate.Checks) > 0 {
			cp.Checks = make([]hostedCheck, len(r.candidate.Checks))
			copy(cp.Checks, r.candidate.Checks)
		}
		snap.Candidate = &cp
	}
	return snap
}

func (s *Server) hostedHuntSnapshot() hostedHuntSnapshot {
	s.huntMu.Lock()
	snap := s.hunt.snapshotLocked()
	s.huntMu.Unlock()

	if snap.Candidate != nil {
		c := loadConf()
		st := getHostedAccountState(c, snap.Candidate.AccountID)
		p := st.Proxy
		if p.ClientID == snap.Candidate.ClientID {
			snap.Candidate.Kept = p.Kept
			snap.Candidate.Ping0Score = p.Ping0Score
			snap.Candidate.Ping0Shared = p.Ping0Shared
			snap.Candidate.ScamScore = p.ScamScore
			snap.Candidate.ScamFlags = p.ScamFlags
			snap.Candidate.ScamResidential = p.ScamResidential
			snap.Candidate.ScamProxy = p.ScamProxy
			snap.Candidate.ScamVPN = p.ScamVPN
			snap.Candidate.ScamTor = p.ScamTor
			snap.Candidate.ScamHosting = p.ScamHosting
			snap.Candidate.ScamBlacklist = p.ScamBlacklist
			if p.Kept && snap.Status == huntStatusAwaitingReview {
				snap.Status = huntStatusKept
				snap.Phase = ""
			}
		}
	}
	return snap
}

func (s *Server) syncHuntAfterProxyChange(acctID string, kept, removed bool) {
	s.huntMu.Lock()
	defer s.huntMu.Unlock()
	if s.hunt == nil || s.hunt.candidate == nil {
		return
	}
	if s.hunt.candidate.AccountID != acctID {
		return
	}
	now := time.Now().UTC()
	if kept {
		s.hunt.candidate.Kept = true
		if s.hunt.status == huntStatusAwaitingReview {
			s.hunt.status = huntStatusKept
			s.hunt.phase = ""
		}
		s.hunt.updatedAt = &now
		s.hunt.message = "候选已通过人工审核并保留"
	} else if removed {
		s.hunt.candidate = nil
		if s.hunt.status == huntStatusAwaitingReview || s.hunt.status == huntStatusKept {
			s.hunt.status = huntStatusIdle
			s.hunt.phase = ""
			s.hunt.updatedAt = &now
			s.hunt.message = "已删除待审候选代理"
		}
	}
}

func (s *Server) startHostedHunt(req hostedHuntStartReq) (hostedHuntSnapshot, int, error) {
	cfg, err := normalizeHuntConfig(req)
	if err != nil {
		return hostedHuntSnapshot{}, 400, err
	}
	s.huntMu.Lock()
	if s.hunt != nil && s.hunt.status == huntStatusRunning {
		snap := s.hunt.snapshotLocked()
		s.huntMu.Unlock()
		return snap, 409, errors.New("已有半自动筛选任务正在运行中")
	}
	ctx, cancel := context.WithCancel(context.Background())
	now := time.Now().UTC()
	r := &hostedHuntRunner{
		status:      huntStatusRunning,
		phase:       huntPhaseSearching,
		config:      cfg,
		excludedSet: map[string]bool{},
		startedAt:   &now,
		updatedAt:   &now,
		message:     fmt.Sprintf("正在启动 %s 住宅出口半自动筛选…", cfg.Country),
		cancel:      cancel,
		done:        make(chan struct{}),
	}
	s.hunt = r
	snap := r.snapshotLocked()
	s.huntMu.Unlock()

	go s.runHostedHunt(ctx, r)
	return snap, 200, nil
}

func (s *Server) stopHostedHunt() hostedHuntSnapshot {
	s.huntMu.Lock()
	r := s.hunt
	if r == nil || r.status != huntStatusRunning {
		snap := r.snapshotLocked()
		s.huntMu.Unlock()
		return snap
	}
	cancel := r.cancel
	done := r.done
	s.huntMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		timer := time.NewTimer(25 * time.Second)
		select {
		case <-done:
			timer.Stop()
		case <-timer.C:
		}
	}
	return s.hostedHuntSnapshot()
}

type huntAccountCandidate struct {
	id       string
	alias    string
	priority int
	active   bool
}

func (s *Server) eligibleHuntAccounts(multiAccount bool) ([]huntAccountCandidate, error) {
	c := loadConf()
	activeID, _, _ := resolveAccountFromConf(c, "")

	if !multiAccount {
		acctID, _, err := s.hostedAccountToken()
		if err != nil {
			return nil, err
		}
		alias := acctID
		if idx := findAccountIndex(c.Accounts, acctID); idx >= 0 && c.Accounts[idx].Alias != "" {
			alias = c.Accounts[idx].Alias
		} else if acctID == "default" {
			alias = "默认账号"
		}
		return []huntAccountCandidate{{id: acctID, alias: alias, active: true}}, nil
	}

	if len(c.Accounts) == 0 {
		acctID, _, err := s.hostedAccountToken()
		if err != nil {
			return nil, err
		}
		return []huntAccountCandidate{{id: acctID, alias: "默认账号", active: true}}, nil
	}

	now := time.Now()
	out := make([]huntAccountCandidate, 0, len(c.Accounts))
	for _, a := range c.Accounts {
		if !a.Enabled {
			continue
		}
		if a.Status == acctStatusBanned || a.Status == acctStatusExpired || a.Status == acctStatusError || a.Status == acctStatusRateLimited {
			continue
		}
		if !a.CooldownUntil.IsZero() && now.Before(a.CooldownUntil) {
			continue
		}
		if _, _, err := s.hostedAccountTokenByID(a.ID); err != nil {
			continue
		}
		alias := a.Alias
		if alias == "" {
			alias = a.ID
		}
		out = append(out, huntAccountCandidate{
			id:       a.ID,
			alias:    alias,
			priority: a.Priority,
			active:   a.ID == activeID,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].priority != out[j].priority {
			return out[i].priority < out[j].priority
		}
		if out[i].active != out[j].active {
			return out[i].active
		}
		return out[i].id < out[j].id
	})
	if len(out) == 0 {
		return nil, errors.New("账号池中没有已启用且健康的可用账号")
	}
	return out, nil
}

func (s *Server) pickHuntAccount(ctx context.Context, cfg hostedHuntConfig, preferredID string, blocked map[string]string, rateLimitedUntil map[string]time.Time, skippedList *[]string, skippedSeen map[string]bool) (acctID, alias, tok string, waitUntil *time.Time, err error) {
	cands, err := s.eligibleHuntAccounts(cfg.MultiAccount)
	if err != nil {
		return "", "", "", nil, err
	}
	if preferredID != "" {
		for i, cand := range cands {
			if cand.id == preferredID && i > 0 {
				reordered := make([]huntAccountCandidate, 0, len(cands))
				reordered = append(reordered, cand)
				reordered = append(reordered, cands[:i]...)
				reordered = append(reordered, cands[i+1:]...)
				cands = reordered
				break
			}
		}
	}

	now := time.Now().UTC()
	window := s.hostedRateLimitWindowDuration()
	conf := loadConf()
	var earliestWait *time.Time
	nonBlockedCount := 0

	addSkip := func(cand huntAccountCandidate, reason string) {
		blocked[cand.id] = reason
		entry := fmt.Sprintf("%s (%s): %s", cand.alias, cand.id, reason)
		if !skippedSeen[entry] {
			skippedSeen[entry] = true
			*skippedList = append(*skippedList, entry)
		}
	}

	for _, cand := range cands {
		if blocked[cand.id] != "" {
			continue
		}
		st := getHostedAccountState(conf, cand.id)
		cutoff := now.Add(-window)
		recent := make([]time.Time, 0, len(st.CreateTimes))
		for _, at := range st.CreateTimes {
			if at.After(cutoff) {
				recent = append(recent, at)
			}
		}
		if len(recent) >= 5 {
			sort.Slice(recent, func(i, j int) bool { return recent[i].Before(recent[j]) })
			until := recent[0].Add(window)
			if cur, ok := rateLimitedUntil[cand.id]; !ok || until.After(cur) {
				rateLimitedUntil[cand.id] = until
			}
		}

		if until, ok := rateLimitedUntil[cand.id]; ok && now.Before(until) {
			nonBlockedCount++
			if earliestWait == nil || until.Before(*earliestWait) {
				u := until
				earliestWait = &u
			}
			continue
		}

		_, tok, tokErr := s.hostedAccountTokenByID(cand.id)
		if tokErr != nil {
			if !cfg.MultiAccount {
				return "", "", "", nil, tokErr
			}
			addSkip(cand, tokErr.Error())
			continue
		}

		existing, remErr := s.remoteHostedProxiesCtx(ctx, tok)
		if remErr != nil {
			if ctx.Err() != nil {
				return "", "", "", nil, ctx.Err()
			}
			kind := classifyError(remErr)
			if kind == errKindRateLimited {
				until := now.Add(window)
				rateLimitedUntil[cand.id] = until
				nonBlockedCount++
				if earliestWait == nil || until.Before(*earliestWait) {
					u := until
					earliestWait = &u
				}
				continue
			}
			if !cfg.MultiAccount {
				return "", "", "", nil, remErr
			}
			addSkip(cand, remErr.Error())
			continue
		}

		if st.Proxy.Owned && st.Proxy.ClientID != "" {
			stillRemote := false
			for _, p := range existing {
				if p.ClientID == st.Proxy.ClientID {
					stillRemote = true
					break
				}
			}
			if !stillRemote && !st.Proxy.Kept {
				st.Proxy = hostedProxyState{}
				_ = updateConf(func(latest *savedConf) error {
					migrateAccountsLocked(latest)
					setHostedAccountState(latest, cand.id, st)
					return nil
				})
			}
		}

		if len(existing) > 0 || (st.Proxy.Kept && st.Proxy.ClientID != "") {
			if !cfg.MultiAccount {
				return "", "", "", nil, errors.New("账号已有托管代理。为保护现有线路，已中止自动筛选，未创建或替换任何代理")
			}
			addSkip(cand, "已有活跃托管代理")
			continue
		}

		return cand.id, cand.alias, tok, nil, nil
	}

	if earliestWait != nil && nonBlockedCount > 0 {
		return "", "", "", earliestWait, nil
	}
	return "", "", "", nil, errors.New("没有可用的空闲健康账号（全部候选账号已有托管代理或不可用）")
}

func validateHuntChecks(checks []hostedCheck, expectedIP, expectedCountry string, minDownloadBytes, maxLatencyMs int64) (firstIP string, avgLatency, maxLatency int64, minDownload int64, failReason string) {
	if len(checks) != 3 {
		return "", 0, 0, 0, fmt.Sprintf("检测次数不足（预期 3 次，实际 %d 次）", len(checks))
	}
	firstIP = expectedIP
	var totalLat int64
	for idx, c := range checks {
		if c.Error != "" {
			return firstIP, 0, 0, 0, fmt.Sprintf("第 %d 次检测失败：%s", idx+1, c.Error)
		}
		if c.IP == "" {
			return firstIP, 0, 0, 0, fmt.Sprintf("第 %d 次检测未返回出口 IP", idx+1)
		}
		if firstIP == "" {
			firstIP = c.IP
		} else if c.IP != firstIP {
			return firstIP, 0, 0, 0, fmt.Sprintf("出口 IP 不一致（%s -> %s）", firstIP, c.IP)
		}
		if !strings.EqualFold(c.CountryCode, expectedCountry) {
			return firstIP, 0, 0, 0, fmt.Sprintf("国家代码不符（期望 %s，实际 %s）", expectedCountry, c.CountryCode)
		}
		if c.HTTPSStatus < 200 || c.HTTPSStatus >= 400 {
			return firstIP, 0, 0, 0, fmt.Sprintf("HTTPS 网页状态异常（HTTP %d）", c.HTTPSStatus)
		}
		if c.DownloadBytes < minDownloadBytes {
			return firstIP, 0, 0, 0, fmt.Sprintf("下载字节不足（%d < %d）", c.DownloadBytes, minDownloadBytes)
		}
		if maxLatencyMs > 0 && c.LatencyMS > maxLatencyMs {
			return firstIP, 0, 0, 0, fmt.Sprintf("延迟超限（%d ms > %d ms）", c.LatencyMS, maxLatencyMs)
		}
		totalLat += c.LatencyMS
		if c.LatencyMS > maxLatency {
			maxLatency = c.LatencyMS
		}
		if minDownload == 0 || c.DownloadBytes < minDownload {
			minDownload = c.DownloadBytes
		}
	}
	avgLatency = totalLat / int64(len(checks))
	return firstIP, avgLatency, maxLatency, minDownload, ""
}

func summarizeChecksLatency(checks []hostedCheck) (avgLatency, maxLatency, minDownload int64) {
	if len(checks) == 0 {
		return 0, 0, 0
	}
	var total int64
	for _, c := range checks {
		total += c.LatencyMS
		if c.LatencyMS > maxLatency {
			maxLatency = c.LatencyMS
		}
		if minDownload == 0 || c.DownloadBytes < minDownload {
			minDownload = c.DownloadBytes
		}
	}
	avgLatency = total / int64(len(checks))
	return avgLatency, maxLatency, minDownload
}

func (s *Server) updateHunt(r *hostedHuntRunner, fn func(*hostedHuntRunner)) {
	s.huntMu.Lock()
	now := time.Now().UTC()
	fn(r)
	r.updatedAt = &now
	s.huntMu.Unlock()
}

func (s *Server) recordHuntRejection(r *hostedHuntRunner, rej hostedHuntRejection) {
	s.updateHunt(r, func(hr *hostedHuntRunner) {
		hr.rejectedCount++
		hr.rejections = append(hr.rejections, rej)
		if len(hr.rejections) > 30 {
			hr.rejections = hr.rejections[len(hr.rejections)-30:]
		}
	})
}

func (s *Server) excludeProviderInHunt(r *hostedHuntRunner, clientID string) {
	if clientID == "" {
		return
	}
	s.updateHunt(r, func(hr *hostedHuntRunner) {
		if !hr.excludedSet[clientID] {
			hr.excludedSet[clientID] = true
			hr.excluded = append(hr.excluded, clientID)
		}
	})
}

func waitHuntUntil(ctx context.Context, until time.Time) bool {
	d := time.Until(until)
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return ctx.Err() == nil
	case <-ctx.Done():
		return false
	}
}

func (s *Server) runHostedHunt(ctx context.Context, r *hostedHuntRunner) {
	defer close(r.done)

	cfg := r.config
	var pool []hostedProvider
	blockedAccounts := map[string]string{}
	rateLimitedUntil := map[string]time.Time{}
	skippedSeen := map[string]bool{}
	var skippedList []string
	preferredAcctID := ""
	consecRateWaits := 0
	consecSearchFails := 0

	cleanupAndReject := func(acctID, acctAlias, clientID, phase, reason, ip, cc string, avgLat int64) bool {
		s.updateHunt(r, func(hr *hostedHuntRunner) {
			hr.phase = huntPhaseCleaningUp
			hr.waitUntil = nil
			hr.nextCheckAt = nil
			hr.message = fmt.Sprintf("淘汰 %s（%s），正在释放临时代理…", clientID, reason)
		})
		_, remErr := s.removeHostedProxyForAccount(acctID)
		s.updateHunt(r, func(hr *hostedHuntRunner) {
			hr.createdAccountID = ""
			hr.createdClientID = ""
			hr.currentClientID = ""
		})
		s.excludeProviderInHunt(r, r.currentProviderID)
		s.recordHuntRejection(r, hostedHuntRejection{
			ClientID:     clientID,
			AccountID:    acctID,
			AccountAlias: acctAlias,
			Phase:        phase,
			Reason:       reason,
			IP:           ip,
			CountryCode:  cc,
			AvgLatencyMs: avgLat,
			At:           time.Now().UTC(),
		})
		if remErr != nil {
			if cfg.MultiAccount {
				blockedAccounts[acctID] = "清理测试代理失败：" + remErr.Error()
				return true
			}
			s.updateHunt(r, func(hr *hostedHuntRunner) {
				hr.status = huntStatusFailed
				hr.phase = ""
				now := time.Now().UTC()
				hr.finishedAt = &now
				hr.lastError = "清理淘汰代理失败：" + remErr.Error()
				hr.message = hr.lastError
			})
			return false
		}
		return true
	}

	failHunt := func(msg string) {
		s.updateHunt(r, func(hr *hostedHuntRunner) {
			now := time.Now().UTC()
			hr.status = huntStatusFailed
			hr.phase = ""
			hr.waitUntil = nil
			hr.nextCheckAt = nil
			hr.finishedAt = &now
			hr.lastError = msg
			hr.message = msg
			if len(skippedList) > 0 {
				hr.skippedAccounts = append([]string(nil), skippedList...)
			}
		})
	}

	for {
		if ctx.Err() != nil {
			break
		}

		s.huntMu.Lock()
		tried := r.triedCount
		excludedCopy := append([]string(nil), r.excluded...)
		s.huntMu.Unlock()

		if tried >= cfg.MaxCandidates {
			failHunt(fmt.Sprintf("已达到最大尝试候选数上限（%d），未找到通过全部检查的住宅出口", cfg.MaxCandidates))
			return
		}

		acctID, acctAlias, tok, waitUntil, pickErr := s.pickHuntAccount(ctx, cfg, preferredAcctID, blockedAccounts, rateLimitedUntil, &skippedList, skippedSeen)
		if ctx.Err() != nil {
			break
		}
		if pickErr != nil {
			failHunt(pickErr.Error())
			return
		}
		if waitUntil != nil {
			consecRateWaits++
			if consecRateWaits > 6 {
				failHunt("连续限频等待次数过多，已中止自动筛选")
				return
			}
			s.updateHunt(r, func(hr *hostedHuntRunner) {
				hr.phase = huntPhaseRateLimitedWait
				hr.waitUntil = cloneTimePtr(waitUntil)
				hr.nextCheckAt = nil
				hr.skippedAccounts = append([]string(nil), skippedList...)
				hr.message = "已达 1 分钟 5 次创建上限，等待限频窗口结束…"
			})
			if !waitHuntUntil(ctx, *waitUntil) {
				break
			}
			s.updateHunt(r, func(hr *hostedHuntRunner) {
				hr.waitUntil = nil
			})
			continue
		}

		preferredAcctID = acctID
		s.updateHunt(r, func(hr *hostedHuntRunner) {
			hr.currentAccountID = acctID
			hr.currentAccount = acctAlias
			hr.skippedAccounts = append([]string(nil), skippedList...)
		})

		if len(pool) == 0 {
			s.updateHunt(r, func(hr *hostedHuntRunner) {
				hr.phase = huntPhaseSearching
				hr.waitUntil = nil
				hr.nextCheckAt = nil
				hr.message = fmt.Sprintf("正在查询 %s 候选 provider（已排除 %d 个）…", cfg.Country, len(excludedCopy))
			})
			providers, _, provErr := s.hostedProvidersCtx(ctx, tok, cfg.Country, 10, excludedCopy)
			if ctx.Err() != nil {
				break
			}
			if provErr != nil {
				kind := classifyError(provErr)
				if kind == errKindRateLimited {
					rateLimitedUntil[acctID] = time.Now().UTC().Add(s.hostedRateLimitWindowDuration())
					preferredAcctID = ""
					continue
				}
				if cfg.MultiAccount && (kind == errKindAuthInvalid || kind == errKindBanned) {
					blockedAccounts[acctID] = provErr.Error()
					preferredAcctID = ""
					continue
				}
				if strings.Contains(provErr.Error(), "没有可用 provider location") || !cfg.MultiAccount && (kind == errKindAuthInvalid || kind == errKindBanned) {
					failHunt(provErr.Error())
					return
				}
				consecSearchFails++
				if consecSearchFails >= 3 {
					failHunt("查询候选 provider 失败：" + provErr.Error())
					return
				}
				if !waitHuntUntil(ctx, time.Now().UTC().Add(time.Second)) {
					break
				}
				continue
			}
			consecSearchFails = 0

			s.huntMu.Lock()
			for _, p := range providers {
				if p.ClientID != "" && !r.excludedSet[p.ClientID] {
					pool = append(pool, p)
				}
			}
			s.huntMu.Unlock()
			if len(pool) == 0 {
				failHunt(fmt.Sprintf("没有更多可用候选 provider（已排除 %d 个）", len(excludedCopy)))
				return
			}
		}

		prov := pool[0]
		pool = pool[1:]
		s.huntMu.Lock()
		alreadyExcluded := r.excludedSet[prov.ClientID]
		s.huntMu.Unlock()
		if alreadyExcluded {
			continue
		}

		s.updateHunt(r, func(hr *hostedHuntRunner) {
			hr.phase = huntPhaseCreating
			hr.currentProviderID = prov.ClientID
			hr.currentClientID = ""
			hr.waitUntil = nil
			hr.nextCheckAt = nil
			hr.message = fmt.Sprintf("正在使用账号 %s 创建测试代理（provider %s）…", acctAlias, prov.ClientID)
		})

		proxyState, createErr := s.createHostedProxyForAccount(ctx, acctID, prov.ClientID, cfg.Country, cfg.MinDownloadBytes)
		if proxyState.ClientID != "" {
			s.updateHunt(r, func(hr *hostedHuntRunner) {
				hr.createdAccountID = acctID
				hr.createdClientID = proxyState.ClientID
				hr.currentClientID = proxyState.ClientID
			})
		}
		if ctx.Err() != nil {
			break
		}
		if createErr != nil {
			var rle *hostedRateLimitError
			if errors.As(createErr, &rle) {
				pool = append([]hostedProvider{prov}, pool...)
				until := rle.WaitUntil
				if until.IsZero() {
					until = time.Now().UTC().Add(s.hostedRateLimitWindowDuration())
				}
				rateLimitedUntil[acctID] = until
				preferredAcctID = ""
				continue
			}
			kind := classifyError(createErr)
			if kind == errKindRateLimited {
				pool = append([]hostedProvider{prov}, pool...)
				rateLimitedUntil[acctID] = time.Now().UTC().Add(s.hostedRateLimitWindowDuration())
				preferredAcctID = ""
				continue
			}
			if kind == errKindAuthInvalid || kind == errKindBanned || strings.Contains(createErr.Error(), "已有托管代理") || strings.Contains(createErr.Error(), "已创建一条测试代理") {
				if cfg.MultiAccount {
					pool = append([]hostedProvider{prov}, pool...)
					blockedAccounts[acctID] = createErr.Error()
					preferredAcctID = ""
					continue
				}
				failHunt(createErr.Error())
				return
			}
			// Provider-level creation error: exclude and try next candidate.
			s.updateHunt(r, func(hr *hostedHuntRunner) {
				hr.triedCount++
			})
			s.excludeProviderInHunt(r, prov.ClientID)
			s.recordHuntRejection(r, hostedHuntRejection{
				ClientID:     prov.ClientID,
				AccountID:    acctID,
				AccountAlias: acctAlias,
				Phase:        huntPhaseCreating,
				Reason:       createErr.Error(),
				At:           time.Now().UTC(),
			})
			continue
		}

		consecRateWaits = 0
		s.updateHunt(r, func(hr *hostedHuntRunner) {
			hr.triedCount++
			hr.phase = huntPhaseInitialTesting
			hr.message = fmt.Sprintf("正在执行初测 3 次（账号 %s · client %s）…", acctAlias, proxyState.ClientID)
		})

		initChecks, initErr := s.testHostedProxyForAccount(ctx, acctID, "initial", cfg.MinDownloadBytes)
		if ctx.Err() != nil {
			break
		}
		if initErr != nil {
			if !cleanupAndReject(acctID, acctAlias, proxyState.ClientID, "initial", initErr.Error(), "", "", 0) {
				return
			}
			continue
		}
		firstIP, avgLat, _, _, failReason := validateHuntChecks(initChecks, "", cfg.Country, cfg.MinDownloadBytes, cfg.MaxLatencyMs)
		if failReason != "" {
			gotCC := ""
			if len(initChecks) > 0 {
				gotCC = initChecks[0].CountryCode
			}
			if !cleanupAndReject(acctID, acctAlias, proxyState.ClientID, "initial", failReason, firstIP, gotCC, avgLat) {
				return
			}
			continue
		}

		lastAt := initChecks[len(initChecks)-1].At
		interval := s.hostedDelayedInterval()
		nextAt := lastAt.Add(interval)
		if interval > 0 {
			nextAt = lastAt.Add(interval + 2*time.Second)
		}
		s.updateHunt(r, func(hr *hostedHuntRunner) {
			hr.phase = huntPhaseWaitingDelayed
			hr.nextCheckAt = &nextAt
			hr.waitUntil = &nextAt
			hr.message = fmt.Sprintf("初测 3 次通过（IP %s，平均 %d ms），等待间隔复测…", firstIP, avgLat)
		})

		if !waitHuntUntil(ctx, nextAt) {
			break
		}

		s.updateHunt(r, func(hr *hostedHuntRunner) {
			hr.phase = huntPhaseDelayedTesting
			hr.nextCheckAt = nil
			hr.waitUntil = nil
			hr.message = fmt.Sprintf("正在执行间隔复测 3 次（账号 %s · IP %s）…", acctAlias, firstIP)
		})

		delayedChecks, delayedErr := s.testHostedProxyForAccount(ctx, acctID, "delayed", cfg.MinDownloadBytes)
		if ctx.Err() != nil {
			break
		}
		if delayedErr != nil {
			if !cleanupAndReject(acctID, acctAlias, proxyState.ClientID, "delayed", delayedErr.Error(), firstIP, cfg.Country, avgLat) {
				return
			}
			continue
		}
		_, dAvgLat, _, _, dFailReason := validateHuntChecks(delayedChecks, firstIP, cfg.Country, cfg.MinDownloadBytes, cfg.MaxLatencyMs)
		if dFailReason != "" {
			gotCC := ""
			if len(delayedChecks) > 0 {
				gotCC = delayedChecks[0].CountryCode
			}
			if !cleanupAndReject(acctID, acctAlias, proxyState.ClientID, "delayed", dFailReason, firstIP, gotCC, dAvgLat) {
				return
			}
			continue
		}

		// Both initial and delayed checks (6 total) passed! Enter awaiting_review and stop without auto-keeping.
		st := getHostedAccountState(loadConf(), acctID)
		allChecks := st.Proxy.Checks
		if len(allChecks) != 6 {
			allChecks = append(append([]hostedCheck(nil), initChecks...), delayedChecks...)
		}
		totalAvg, totalMax, totalMinDL := summarizeChecksLatency(allChecks)
		lastCheck := allChecks[len(allChecks)-1]
		now := time.Now().UTC()
		cand := &hostedHuntCandidate{
			AccountID:        acctID,
			AccountAlias:     acctAlias,
			ProviderID:       proxyState.ProviderID,
			ProxyID:          proxyState.ProxyID,
			ClientID:         proxyState.ClientID,
			Country:          proxyState.Country,
			IP:               firstIP,
			ExitCountry:      lastCheck.Country,
			ExitCountryCode:  lastCheck.CountryCode,
			City:             lastCheck.City,
			ASN:              lastCheck.ASN,
			ISP:              lastCheck.ISP,
			AvgLatencyMs:     totalAvg,
			MaxLatencyMs:     totalMax,
			MinDownloadBytes: totalMinDL,
			PassedChecks:     len(allChecks),
			Checks:           allChecks,
			Ping0URL:         "https://ping0.cc/ip/" + url.PathEscape(firstIP),
			ScamalyticsURL:   "https://scamalytics.com/ip/" + url.PathEscape(firstIP),
			Kept:             false,
		}
		s.updateHunt(r, func(hr *hostedHuntRunner) {
			hr.status = huntStatusAwaitingReview
			hr.phase = ""
			hr.createdAccountID = ""
			hr.createdClientID = ""
			hr.waitUntil = nil
			hr.nextCheckAt = nil
			hr.finishedAt = &now
			hr.candidate = cand
			hr.message = fmt.Sprintf("候选 %s（IP %s，所属账号 %s）已通过 6 次测速，等待人工查询 Ping0 / Scamalytics 后打分保留", proxyState.ClientID, firstIP, acctAlias)
		})
		return
	}

	// Cancelled (manual stop): clean up any in-progress un-reviewed temporary proxy created by this round.
	s.huntMu.Lock()
	cleanAcctID := r.createdAccountID
	cleanClientID := r.createdClientID
	s.huntMu.Unlock()

	var cleanErr string
	if cleanAcctID != "" && cleanClientID != "" {
		s.updateHunt(r, func(hr *hostedHuntRunner) {
			hr.phase = huntPhaseCleaningUp
			hr.waitUntil = nil
			hr.nextCheckAt = nil
			hr.message = fmt.Sprintf("正在停止筛选并清理临时代理 %s…", cleanClientID)
		})
		if _, err := s.removeHostedProxyForAccount(cleanAcctID); err != nil {
			cleanErr = "停止时清理测试代理失败：" + err.Error()
		}
	}
	s.updateHunt(r, func(hr *hostedHuntRunner) {
		now := time.Now().UTC()
		hr.status = huntStatusStopped
		hr.phase = ""
		hr.createdAccountID = ""
		hr.createdClientID = ""
		hr.currentClientID = ""
		hr.waitUntil = nil
		hr.nextCheckAt = nil
		hr.finishedAt = &now
		if cleanErr != "" {
			hr.lastError = cleanErr
			hr.message = cleanErr
		} else {
			hr.message = "已手动停止筛选"
		}
	})
}

func (s *Server) handleHostedHunt(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeHostedJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	writeHostedJSON(w, http.StatusOK, s.hostedHuntSnapshot())
}

func (s *Server) handleHostedHuntStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeHostedJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req hostedHuntStartReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeHostedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	snap, code, err := s.startHostedHunt(req)
	if err != nil {
		writeHostedJSON(w, code, map[string]any{"error": err.Error(), "hunt": snap})
		return
	}
	writeHostedJSON(w, http.StatusOK, map[string]any{"ok": true, "hunt": snap})
}

func (s *Server) handleHostedHuntStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeHostedJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	snap := s.stopHostedHunt()
	writeHostedJSON(w, http.StatusOK, map[string]any{"ok": true, "hunt": snap})
}
