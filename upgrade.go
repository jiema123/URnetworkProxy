package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	defaultUpdateRepo         = "jiema123/URnetworkProxy"
	defaultUpdateWebBase      = "https://github.com"
	defaultCheckIntervalHours = 24
	minCheckIntervalHours     = 1
	maxCheckIntervalHours     = 168
	maxUpgradeArchiveBytes    = 256 << 20 // 256 MiB 上限，防异常响应打满磁盘
)

// UpgradePolicy 持久化在 urnetd.json 中的在线升级策略。
type UpgradePolicy struct {
	AutoCheck          bool   `json:"autoCheck"`
	CheckIntervalHours int    `json:"checkIntervalHours,omitempty"`
	MirrorURL          string `json:"mirrorUrl,omitempty"`
	AutoBackup         bool   `json:"autoBackup"`
}

func defaultUpgradePolicy() UpgradePolicy {
	return UpgradePolicy{
		AutoCheck:          true,
		CheckIntervalHours: defaultCheckIntervalHours,
		MirrorURL:          "",
		AutoBackup:         true,
	}
}

func normalizeUpgradePolicy(p UpgradePolicy, explicitlyConfigured bool) UpgradePolicy {
	def := defaultUpgradePolicy()
	if !explicitlyConfigured && !p.AutoCheck && !p.AutoBackup && p.CheckIntervalHours == 0 && strings.TrimSpace(p.MirrorURL) == "" {
		return def
	}
	if p.CheckIntervalHours < minCheckIntervalHours {
		p.CheckIntervalHours = def.CheckIntervalHours
	} else if p.CheckIntervalHours > maxCheckIntervalHours {
		p.CheckIntervalHours = maxCheckIntervalHours
	}
	p.MirrorURL = strings.TrimSpace(p.MirrorURL)
	if p.MirrorURL != "" {
		if _, err := validateMirrorURL(p.MirrorURL); err != nil {
			p.MirrorURL = ""
		}
	}
	return p
}

// validateMirrorURL 校验可选 GitHub 镜像前缀：仅允许 http:// 或 https://，禁止本地文件协议与控制字符。
func validateMirrorURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return "", errors.New("镜像地址不能包含空白或换行字符")
	}
	u, err := url.ParseRequestURI(trimmed)
	if err != nil {
		return "", fmt.Errorf("镜像地址格式无效: %v", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", errors.New("镜像地址仅允许 http:// 或 https:// 协议")
	}
	if u.Host == "" {
		return "", errors.New("镜像地址缺少主机名")
	}
	return trimmed, nil
}

func applyMirrorURL(targetURL, mirrorPrefix string) string {
	mirrorPrefix = strings.TrimSpace(mirrorPrefix)
	if mirrorPrefix == "" {
		return targetURL
	}
	if strings.HasPrefix(targetURL, mirrorPrefix) {
		return targetURL
	}
	return strings.TrimRight(mirrorPrefix, "/") + "/" + strings.TrimLeft(targetURL, "/")
}

func updateRepo() string {
	repo := strings.TrimSpace(os.Getenv("URNETD_UPDATE_REPO"))
	if repo == "" {
		return defaultUpdateRepo
	}
	parts := strings.Split(repo, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" || strings.ContainsAny(repo, " \t\r\n") {
		return defaultUpdateRepo
	}
	return repo
}

func updateAPIEndpoint() (string, bool, error) {
	repo := updateRepo()
	if custom := strings.TrimSpace(os.Getenv("URNETD_UPDATE_API")); custom != "" {
		u, err := url.ParseRequestURI(custom)
		if err != nil {
			return "", true, fmt.Errorf("URNETD_UPDATE_API 格式无效: %v", err)
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return "", true, errors.New("URNETD_UPDATE_API 仅支持 http/https")
		}
		if u.Path == "" || u.Path == "/" {
			return strings.TrimRight(custom, "/") + "/repos/" + repo + "/releases/latest", true, nil
		}
		return custom, true, nil
	}
	return "https://api.github.com/repos/" + repo + "/releases/latest", false, nil
}

// UpgradeState 为在线升级状态机快照，由独立 upgradeMu 保护。
type UpgradeState struct {
	Status          string `json:"status"`
	CurrentVersion  string `json:"currentVersion"`
	Platform        string `json:"platform"`
	Arch            string `json:"arch"`
	LatestVersion   string `json:"latestVersion"`
	HasUpdate       bool   `json:"hasUpdate"`
	ReleaseNotes    string `json:"releaseNotes"`
	ReleaseURL      string `json:"releaseUrl"`
	PublishedAt     string `json:"publishedAt"`
	AssetName       string `json:"assetName"`
	AssetSize       int64  `json:"assetSize"`
	DownloadedBytes int64  `json:"downloadedBytes"`
	TotalBytes      int64  `json:"totalBytes"`
	Percent         int    `json:"percent"`
	Message         string `json:"message"`
	Error           string `json:"error"`
	LastCheckedAt   string `json:"lastCheckedAt"`
}

const (
	upgradeStatusIdle        = "idle"
	upgradeStatusChecking    = "checking"
	upgradeStatusDownloading = "downloading"
	upgradeStatusVerifying   = "verifying"
	upgradeStatusInstalling  = "installing"
	upgradeStatusRestarting  = "restarting"
	upgradeStatusDone        = "done"
	upgradeStatusFailed      = "failed"
)

func isUpgradeActiveStatus(st string) bool {
	switch st {
	case upgradeStatusChecking, upgradeStatusDownloading, upgradeStatusVerifying, upgradeStatusInstalling, upgradeStatusRestarting:
		return true
	default:
		return false
	}
}

type githubAsset struct {
	Name               string `json:"name"`
	Size               int64  `json:"size"`
	Digest             string `json:"digest"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type githubRelease struct {
	TagName     string        `json:"tag_name"`
	Name        string        `json:"name"`
	Body        string        `json:"body"`
	HTMLURL     string        `json:"html_url"`
	PublishedAt string        `json:"published_at"`
	Draft       bool          `json:"draft"`
	Prerelease  bool          `json:"prerelease"`
	Assets      []githubAsset `json:"assets"`
}

// ---------- SemVer 解析与比较 ----------

type semver struct {
	nums []int
	pre  []string
}

func parseSemver(raw string) (semver, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if s == "" {
		return semver{}, errors.New("空版本号")
	}
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	core := s
	var pre []string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		core = s[:idx]
		preStr := s[idx+1:]
		if preStr == "" {
			return semver{}, fmt.Errorf("无效预发布版本: %q", raw)
		}
		pre = strings.Split(preStr, ".")
	}
	parts := strings.Split(core, ".")
	if len(parts) == 0 {
		return semver{}, fmt.Errorf("无效版本号: %q", raw)
	}
	nums := make([]int, len(parts))
	for i, p := range parts {
		if p == "" {
			return semver{}, fmt.Errorf("无效版本段: %q", raw)
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return semver{}, fmt.Errorf("无效数字版本段 %q: %v", p, err)
		}
		nums[i] = n
	}
	for len(nums) < 3 {
		nums = append(nums, 0)
	}
	return semver{nums: nums, pre: pre}, nil
}

// compareSemver 返回 -1 (a < b), 0 (a == b), 1 (a > b)。
func compareSemver(aStr, bStr string) (int, error) {
	a, err := parseSemver(aStr)
	if err != nil {
		return 0, err
	}
	b, err := parseSemver(bStr)
	if err != nil {
		return 0, err
	}
	maxLen := max(len(a.nums), len(b.nums))
	for i := 0; i < maxLen; i++ {
		va, vb := 0, 0
		if i < len(a.nums) {
			va = a.nums[i]
		}
		if i < len(b.nums) {
			vb = b.nums[i]
		}
		if va < vb {
			return -1, nil
		}
		if va > vb {
			return 1, nil
		}
	}
	if len(a.pre) == 0 && len(b.pre) == 0 {
		return 0, nil
	}
	if len(a.pre) == 0 {
		return 1, nil
	}
	if len(b.pre) == 0 {
		return -1, nil
	}
	minPre := min(len(a.pre), len(b.pre))
	for i := 0; i < minPre; i++ {
		pa, pb := a.pre[i], b.pre[i]
		if pa == pb {
			continue
		}
		na, erra := strconv.Atoi(pa)
		nb, errb := strconv.Atoi(pb)
		switch {
		case erra == nil && errb == nil:
			if na < nb {
				return -1, nil
			}
			return 1, nil
		case erra == nil && errb != nil:
			return -1, nil
		case erra != nil && errb == nil:
			return 1, nil
		default:
			if pa < pb {
				return -1, nil
			}
			return 1, nil
		}
	}
	if len(a.pre) < len(b.pre) {
		return -1, nil
	}
	if len(a.pre) > len(b.pre) {
		return 1, nil
	}
	return 0, nil
}

func formatVersionLabel(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	return v
}

// ---------- Release Asset 匹配 ----------

func selectReleaseAsset(assets []githubAsset, goos, goarch, tagName string) (githubAsset, error) {
	ver := formatVersionLabel(tagName)
	switch goos {
	case "darwin":
		if goarch != "amd64" && goarch != "arm64" {
			return githubAsset{}, fmt.Errorf("当前平台 %s/%s 暂无对应的预编译发布包", goos, goarch)
		}
		if ver != "" {
			want := "urnetd-" + ver + ".dmg"
			for _, a := range assets {
				if strings.EqualFold(a.Name, want) {
					return a, nil
				}
			}
		}
		for _, a := range assets {
			lower := strings.ToLower(a.Name)
			if strings.HasPrefix(lower, "urnetd-") && strings.HasSuffix(lower, ".dmg") {
				return a, nil
			}
		}
		for _, a := range assets {
			if strings.HasSuffix(strings.ToLower(a.Name), ".dmg") {
				return a, nil
			}
		}
		return githubAsset{}, fmt.Errorf("Release %s 中未找到 macOS (.dmg) 安装包", tagName)

	case "linux":
		if goarch != "amd64" && goarch != "arm64" {
			return githubAsset{}, fmt.Errorf("当前平台 %s/%s 暂无对应的预编译发布包", goos, goarch)
		}
		want := "urnetd-linux-" + goarch + ".tar.gz"
		for _, a := range assets {
			if strings.EqualFold(a.Name, want) {
				return a, nil
			}
		}
		for _, a := range assets {
			lower := strings.ToLower(a.Name)
			if strings.Contains(lower, "linux") && strings.Contains(lower, goarch) && strings.HasSuffix(lower, ".tar.gz") {
				return a, nil
			}
		}
		return githubAsset{}, fmt.Errorf("Release %s 中未找到 %s/%s (.tar.gz) 安装包", tagName, goos, goarch)

	case "windows":
		if goarch != "amd64" {
			return githubAsset{}, fmt.Errorf("当前平台 %s/%s 暂无对应的预编译发布包", goos, goarch)
		}
		want := "urnetd-windows-amd64.zip"
		for _, a := range assets {
			if strings.EqualFold(a.Name, want) {
				return a, nil
			}
		}
		for _, a := range assets {
			lower := strings.ToLower(a.Name)
			if strings.Contains(lower, "windows") && strings.Contains(lower, goarch) && strings.HasSuffix(lower, ".zip") {
				return a, nil
			}
		}
		return githubAsset{}, fmt.Errorf("Release %s 中未找到 %s/%s (.zip) 安装包", tagName, goos, goarch)

	default:
		return githubAsset{}, fmt.Errorf("当前平台 %s/%s 暂无对应的预编译发布包", goos, goarch)
	}
}

// ---------- 安全解包与文件原子替换 ----------

func sanitizeArchivePath(destDir, entryName string) (string, error) {
	if entryName == "" || strings.ContainsRune(entryName, '\x00') {
		return "", errors.New("归档包含空或非法文件名")
	}
	norm := strings.ReplaceAll(entryName, `\`, "/")
	if strings.HasPrefix(norm, "/") {
		return "", fmt.Errorf("拒绝绝对路径归档条目: %q", entryName)
	}
	if len(norm) >= 2 && norm[1] == ':' {
		return "", fmt.Errorf("拒绝带盘符归档条目: %q", entryName)
	}
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return "", fmt.Errorf("拒绝路径穿越归档条目: %q", entryName)
		}
	}
	clean := filepath.Clean(filepath.FromSlash(norm))
	if clean == "." {
		return destDir, nil
	}
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || filepath.IsAbs(clean) {
		return "", fmt.Errorf("拒绝越界归档条目: %q", entryName)
	}
	target := filepath.Join(destDir, clean)
	rel, err := filepath.Rel(destDir, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("归档条目越界: %q", entryName)
	}
	return target, nil
}

func extractTarGzSafe(archivePath, destDir string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("无效 gzip 归档: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("读取 tar 条目失败: %w", err)
		}
		target, err := sanitizeArchivePath(destDir, hdr.Name)
		if err != nil {
			return err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			mode := os.FileMode(hdr.Mode) & 0o755
			if mode == 0 {
				mode = 0o644
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
			if err != nil {
				return err
			}
			n, copyErr := io.Copy(out, io.LimitReader(tr, maxUpgradeArchiveBytes+1))
			closeErr := out.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
			if n > maxUpgradeArchiveBytes {
				return fmt.Errorf("归档条目 %q 超过大小限制", hdr.Name)
			}
		case tar.TypeSymlink, tar.TypeLink:
			return fmt.Errorf("安全策略拒绝归档中的链接条目: %q", hdr.Name)
		case tar.TypeXHeader, tar.TypeXGlobalHeader, tar.TypeGNULongName, tar.TypeGNULongLink:
			continue
		default:
			return fmt.Errorf("不支持的 tar 条目类型 %d: %q", hdr.Typeflag, hdr.Name)
		}
	}
	return nil
}

func extractZipSafe(archivePath, destDir string) error {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return fmt.Errorf("打开 zip 归档失败: %w", err)
	}
	defer zr.Close()

	for _, f := range zr.File {
		if f.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("安全策略拒绝 zip 中的符号链接: %q", f.Name)
		}
		target, err := sanitizeArchivePath(destDir, f.Name)
		if err != nil {
			return err
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		mode := f.Mode() & 0o755
		if mode == 0 {
			mode = 0o644
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			rc.Close()
			return err
		}
		n, copyErr := io.Copy(out, io.LimitReader(rc, maxUpgradeArchiveBytes+1))
		closeOut := out.Close()
		closeRC := rc.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeOut != nil {
			return closeOut
		}
		if closeRC != nil {
			return closeRC
		}
		if n > maxUpgradeArchiveBytes {
			return fmt.Errorf("zip 条目 %q 超过大小限制", f.Name)
		}
	}
	return nil
}

func findRegularFile(root string, names ...string) string {
	for _, n := range names {
		p := filepath.Join(root, n)
		if st, err := os.Lstat(p); err == nil && st.Mode().IsRegular() {
			return p
		}
	}
	var found string
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || found != "" {
			return nil
		}
		if d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		for _, n := range names {
			if strings.EqualFold(d.Name(), n) {
				found = p
				return filepath.SkipAll
			}
		}
		return nil
	})
	return found
}

func copyFileToTempInDir(src, dir string, mode os.FileMode) (string, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(dir, ".urnetd-stage-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		tmp.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := io.Copy(tmp, in); err != nil {
		cleanup()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	return tmpName, nil
}

func atomicReplaceFile(src, dst string, mode os.FileMode, autoBackup bool) error {
	if autoBackup {
		if _, err := backupFile(dst); err != nil {
			return fmt.Errorf("备份 %s 失败: %w", dst, err)
		}
	}
	tmp, err := copyFileToTempInDir(src, filepath.Dir(dst), mode)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = os.Chmod(dst, mode)
	return nil
}

func backupFile(dst string) (string, error) {
	st, err := os.Stat(dst)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	if st.IsDir() {
		return "", nil
	}
	bak := dst + ".bak"
	mode := st.Mode().Perm()
	if mode == 0 {
		mode = 0o755
	}
	tmp, err := copyFileToTempInDir(dst, filepath.Dir(dst), mode)
	if err != nil {
		return "", err
	}
	if err := os.Rename(tmp, bak); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return bak, nil
}

// replaceLockedExeAtomic 实现与平台无关的「先改名旧文件为 .old、再放入新文件、失败回滚」逻辑，
// 用于 Windows 运行中 .exe 替换，同时可在全平台单测中直接验证。
func replaceLockedExeAtomic(targetExe, newExe string, autoBackup bool) (oldPath string, err error) {
	if autoBackup {
		if _, err := backupFile(targetExe); err != nil {
			return "", fmt.Errorf("备份 %s 失败: %w", targetExe, err)
		}
	}
	oldPath = targetExe + ".old"
	_ = os.Remove(oldPath)

	tmp, err := copyFileToTempInDir(newExe, filepath.Dir(targetExe), 0o755)
	if err != nil {
		return "", err
	}

	hadTarget := false
	if _, statErr := os.Stat(targetExe); statErr == nil {
		hadTarget = true
		if err := os.Rename(targetExe, oldPath); err != nil {
			_ = os.Remove(tmp)
			return "", fmt.Errorf("重命名旧程序失败: %w", err)
		}
	}

	if err := os.Rename(tmp, targetExe); err != nil {
		_ = os.Remove(tmp)
		if hadTarget {
			_ = os.Rename(oldPath, targetExe)
		}
		return "", fmt.Errorf("写入新程序失败: %w", err)
	}
	return oldPath, nil
}

// ---------- 升级引擎与状态机 ----------

func (s *Server) initUpgradeState() {
	s.upgradeMu.Lock()
	defer s.upgradeMu.Unlock()
	if s.upgrade.Status == "" {
		s.upgrade = UpgradeState{
			Status:         upgradeStatusIdle,
			CurrentVersion: appVersion,
			Platform:       platformName(),
			Arch:           runtime.GOARCH,
			ReleaseURL:     "https://github.com/" + updateRepo() + "/releases",
		}
	}
}

func (s *Server) getUpgradeSnapshot() UpgradeState {
	s.initUpgradeState()
	s.upgradeMu.Lock()
	defer s.upgradeMu.Unlock()
	st := s.upgrade
	if st.CurrentVersion == "" {
		st.CurrentVersion = appVersion
	}
	if st.Platform == "" {
		st.Platform = platformName()
	}
	if st.Arch == "" {
		st.Arch = runtime.GOARCH
	}
	return st
}

func (s *Server) updateUpgradeState(fn func(*UpgradeState)) UpgradeState {
	s.initUpgradeState()
	s.upgradeMu.Lock()
	defer s.upgradeMu.Unlock()
	fn(&s.upgrade)
	return s.upgrade
}

func (s *Server) httpClientForUpgrade(timeout time.Duration) *http.Client {
	if s.upgradeHTTPClient != nil {
		return s.upgradeHTTPClient
	}
	return &http.Client{Timeout: timeout}
}

type githubAPIError struct {
	statusCode int
	msg        string
}

func (e *githubAPIError) Error() string {
	return fmt.Sprintf("GitHub API 返回 HTTP %d: %s", e.statusCode, e.msg)
}

func (e *githubAPIError) isRateLimit() bool {
	if e.statusCode == http.StatusForbidden || e.statusCode == http.StatusTooManyRequests {
		return true
	}
	return strings.Contains(strings.ToLower(e.msg), "rate limit")
}

func (s *Server) updateWebBase() (string, bool, error) {
	if raw := strings.TrimSpace(s.upgradeWebBase); raw != "" {
		v, err := validateMirrorURL(raw)
		if err != nil {
			return "", true, err
		}
		return strings.TrimRight(v, "/"), true, nil
	}
	if raw := strings.TrimSpace(os.Getenv("URNETD_UPDATE_WEB")); raw != "" {
		v, err := validateMirrorURL(raw)
		if err != nil {
			return "", true, err
		}
		return strings.TrimRight(v, "/"), true, nil
	}
	return defaultUpdateWebBase, false, nil
}

var (
	liBlockRe      = regexp.MustCompile(`(?is)<li\b[^>]*>.*?</li>`)
	assetHrefRe    = regexp.MustCompile(`(?i)href=["']([^"']*/releases/download/[^"']+)["']`)
	sha256DigestRe = regexp.MustCompile(`(?i)\bsha256:([0-9a-f]{64})\b`)
	relTimeRe      = regexp.MustCompile(`(?i)<relative-time[^>]*\bdatetime=["']([^"']+)["']`)
	tagPathRe      = regexp.MustCompile(`/releases/tag/([^/?#<>\s"']+)`)
)

func extractTagFromURLOrPath(raw string) string {
	m := tagPathRe.FindStringSubmatch(raw)
	if len(m) < 2 {
		return ""
	}
	tag, err := url.PathUnescape(m[1])
	if err != nil {
		return strings.TrimSpace(m[1])
	}
	return strings.TrimSpace(tag)
}

func parseExpandedAssetsHTML(htmlBytes []byte, webBase, repo, tag string) (githubRelease, error) {
	htmlStr := string(htmlBytes)
	blocks := liBlockRe.FindAllString(htmlStr, -1)
	if len(blocks) == 0 {
		// 兼容精简 HTML：按每个 download 链接切片，直到下一个链接之前
		locs := assetHrefRe.FindAllStringIndex(htmlStr, -1)
		for i, loc := range locs {
			end := len(htmlStr)
			if i+1 < len(locs) {
				end = locs[i+1][0]
			}
			blocks = append(blocks, htmlStr[loc[0]:end])
		}
	}

	var assets []githubAsset
	seen := make(map[string]bool)
	publishedAt := ""
	baseTrimmed := strings.TrimRight(webBase, "/")

	for _, blk := range blocks {
		hm := assetHrefRe.FindStringSubmatch(blk)
		if len(hm) < 2 {
			continue
		}
		href := strings.TrimSpace(hm[1])
		dlURL := href
		if !strings.HasPrefix(href, "http://") && !strings.HasPrefix(href, "https://") {
			dlURL = baseTrimmed + "/" + strings.TrimLeft(href, "/")
		}
		u, err := url.Parse(dlURL)
		if err != nil {
			continue
		}
		rawName := path.Base(u.Path)
		name, err := url.PathUnescape(rawName)
		if err != nil {
			name = rawName
		}
		name = strings.TrimSpace(name)
		if name == "" || name == "." || name == "/" || seen[name] {
			continue
		}
		seen[name] = true

		digest := ""
		if dm := sha256DigestRe.FindStringSubmatch(blk); len(dm) >= 2 {
			digest = "sha256:" + strings.ToLower(dm[1])
		}
		if publishedAt == "" {
			if tm := relTimeRe.FindStringSubmatch(blk); len(tm) >= 2 {
				publishedAt = strings.TrimSpace(tm[1])
			}
		}

		assets = append(assets, githubAsset{
			Name:               name,
			Size:               0,
			Digest:             digest,
			BrowserDownloadURL: dlURL,
		})
	}

	if len(assets) == 0 {
		return githubRelease{}, fmt.Errorf("未从 GitHub Web 页面 (%s) 解析到任何 Release 资产", tag)
	}

	return githubRelease{
		TagName:     tag,
		Name:        tag,
		HTMLURL:     baseTrimmed + "/" + repo + "/releases/tag/" + url.PathEscape(tag),
		PublishedAt: publishedAt,
		Assets:      assets,
	}, nil
}

func (s *Server) fetchLatestReleaseFromWeb(ctx context.Context, webBase, repo, mirror string, isCustomWeb bool) (githubRelease, error) {
	baseClient := s.httpClientForUpgrade(20 * time.Second)
	noRedirClient := &http.Client{
		Transport: baseClient.Transport,
		Timeout:   baseClient.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	fetchTag := func(base string) (string, error) {
		latestURL := strings.TrimRight(base, "/") + "/" + repo + "/releases/latest"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, latestURL, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("User-Agent", "urnetd/"+appVersion)
		resp, err := noRedirClient.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()

		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			loc := strings.TrimSpace(resp.Header.Get("Location"))
			if loc == "" {
				return "", fmt.Errorf("GitHub Web 重定向缺少 Location (HTTP %d)", resp.StatusCode)
			}
			resolved := loc
			if lu, err := url.Parse(loc); err == nil {
				resolved = req.URL.ResolveReference(lu).String()
			}
			if tag := extractTagFromURLOrPath(resolved); tag != "" {
				return tag, nil
			}
			return "", fmt.Errorf("无法从 Location 提取 tag: %q", loc)
		}

		body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		if err != nil {
			return "", err
		}
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("GitHub Web /releases/latest 返回 HTTP %d", resp.StatusCode)
		}
		if tag := extractTagFromURLOrPath(resp.Request.URL.Path); tag != "" {
			return tag, nil
		}
		if tag := extractTagFromURLOrPath(string(body)); tag != "" {
			return tag, nil
		}
		return "", errors.New("无法从 GitHub Web /releases/latest 解析最新 tag")
	}

	fetchExpanded := func(base, tag string) ([]byte, error) {
		expURL := strings.TrimRight(base, "/") + "/" + repo + "/releases/expanded_assets/" + url.PathEscape(tag)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, expURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "urnetd/"+appVersion)
		resp, err := baseClient.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("GitHub Web /releases/expanded_assets/%s 返回 HTTP %d", tag, resp.StatusCode)
		}
		return body, nil
	}

	activeBase := webBase
	tag, err := fetchTag(activeBase)
	if err != nil && !isCustomWeb && mirror != "" {
		mirroredBase := applyMirrorURL(webBase, mirror)
		if tag2, err2 := fetchTag(mirroredBase); err2 == nil {
			tag = tag2
			activeBase = mirroredBase
			err = nil
		}
	}
	if err != nil {
		return githubRelease{}, err
	}

	expandedHTML, err := fetchExpanded(activeBase, tag)
	if err != nil {
		return githubRelease{}, err
	}
	// 资产 BrowserDownloadURL 保持规范的 webBase 根路径，避免下载阶段与 mirror 二次叠加
	return parseExpandedAssetsHTML(expandedHTML, webBase, repo, tag)
}

func (s *Server) fetchLatestRelease(ctx context.Context, mirrorOverride string) (githubRelease, string, error) {
	endpoint, isCustomAPI, err := updateAPIEndpoint()
	if err != nil {
		return githubRelease{}, "", err
	}

	conf := loadConf()
	pol := normalizeUpgradePolicy(conf.UpgradePolicy, conf.UpgradePolicyConfigured)
	mirror := pol.MirrorURL
	if mirrorOverride != "" {
		valid, err := validateMirrorURL(mirrorOverride)
		if err != nil {
			return githubRelease{}, "", err
		}
		mirror = valid
	}

	doFetch := func(rawURL string) (githubRelease, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return githubRelease{}, err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("User-Agent", "urnetd/"+appVersion)
		resp, err := s.httpClientForUpgrade(20 * time.Second).Do(req)
		if err != nil {
			return githubRelease{}, err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		if err != nil {
			return githubRelease{}, err
		}
		if resp.StatusCode != http.StatusOK {
			msg := strings.TrimSpace(string(body))
			if len(msg) > 200 {
				msg = msg[:200]
			}
			return githubRelease{}, &githubAPIError{statusCode: resp.StatusCode, msg: msg}
		}
		var rel githubRelease
		if err := json.Unmarshal(body, &rel); err != nil {
			return githubRelease{}, fmt.Errorf("解析 Release 响应失败: %w", err)
		}
		if strings.TrimSpace(rel.TagName) == "" {
			return githubRelease{}, errors.New("Release 响应缺少 tag_name")
		}
		return rel, nil
	}

	rel, err := doFetch(endpoint)
	if err != nil && !isCustomAPI && mirror != "" {
		// 直连 GitHub API 失败时，回退通过镜像前缀尝试获取元数据
		if rel2, err2 := doFetch(applyMirrorURL(endpoint, mirror)); err2 == nil {
			return rel2, mirror, nil
		} else if apiErr2, ok := err2.(*githubAPIError); ok && apiErr2.isRateLimit() {
			err = apiErr2
		}
	}

	if err != nil {
		var apiErr *githubAPIError
		if errors.As(err, &apiErr) && apiErr.isRateLimit() {
			webBase, isCustomWeb, webBaseErr := s.updateWebBase()
			if webBaseErr == nil && (!isCustomAPI || isCustomWeb) {
				relWeb, webErr := s.fetchLatestReleaseFromWeb(ctx, webBase, updateRepo(), mirror, isCustomWeb)
				if webErr == nil {
					return relWeb, mirror, nil
				}
				return githubRelease{}, mirror, fmt.Errorf("%v（Web 兜底亦失败: %v）", err, webErr)
			}
		}
	}

	return rel, mirror, err
}

func (s *Server) checkForUpgrade(ctx context.Context, mirrorOverride string) (UpgradeState, githubRelease, *githubAsset, error) {
	if mirrorOverride != "" {
		if _, err := validateMirrorURL(mirrorOverride); err != nil {
			return s.getUpgradeSnapshot(), githubRelease{}, nil, err
		}
	}

	s.initUpgradeState()
	s.upgradeMu.Lock()
	if isUpgradeActiveStatus(s.upgrade.Status) {
		snap := s.upgrade
		s.upgradeMu.Unlock()
		return snap, githubRelease{}, nil, errors.New("当前正在执行检查或升级，请稍候")
	}
	prevStatus := s.upgrade.Status
	s.upgrade.Status = upgradeStatusChecking
	s.upgrade.Error = ""
	s.upgrade.Message = "正在检查 GitHub 最新版本…"
	s.upgradeMu.Unlock()

	rel, _, err := s.fetchLatestRelease(ctx, mirrorOverride)
	nowStr := time.Now().Format("2006-01-02 15:04:05")
	if err != nil {
		snap := s.updateUpgradeState(func(st *UpgradeState) {
			if prevStatus == upgradeStatusDone {
				st.Status = upgradeStatusIdle
			} else {
				st.Status = upgradeStatusFailed
			}
			st.LastCheckedAt = nowStr
			st.Error = err.Error()
			st.Message = "检查更新失败"
		})
		return snap, githubRelease{}, nil, err
	}

	latestVer := formatVersionLabel(rel.TagName)
	cmp, cmpErr := compareSemver(appVersion, rel.TagName)
	hasUpdate := cmpErr == nil && cmp < 0

	releaseURL := rel.HTMLURL
	if releaseURL == "" {
		releaseURL = "https://github.com/" + updateRepo() + "/releases/tag/" + url.PathEscape(rel.TagName)
	}

	var matchedAsset *githubAsset
	assetErrMsg := ""
	if a, aErr := selectReleaseAsset(rel.Assets, s.upgradeTargetOS(), s.upgradeTargetArch(), rel.TagName); aErr == nil {
		matchedAsset = &a
	} else {
		assetErrMsg = aErr.Error()
	}

	snap := s.updateUpgradeState(func(st *UpgradeState) {
		st.Status = upgradeStatusIdle
		st.LatestVersion = latestVer
		st.HasUpdate = hasUpdate
		st.ReleaseNotes = strings.TrimSpace(rel.Body)
		st.ReleaseURL = releaseURL
		st.PublishedAt = rel.PublishedAt
		st.LastCheckedAt = nowStr
		st.DownloadedBytes = 0
		st.TotalBytes = 0
		st.Percent = 0
		st.Error = ""
		if matchedAsset != nil {
			st.AssetName = matchedAsset.Name
			st.AssetSize = matchedAsset.Size
		} else {
			st.AssetName = ""
			st.AssetSize = 0
		}
		switch {
		case cmpErr != nil:
			st.Error = fmt.Sprintf("版本号解析失败 (%q): %v", rel.TagName, cmpErr)
			st.Message = "版本解析失败"
		case hasUpdate && assetErrMsg != "":
			st.Error = assetErrMsg
			st.Message = fmt.Sprintf("发现新版本 v%s，但当前平台无匹配安装包", latestVer)
		case hasUpdate:
			st.Message = fmt.Sprintf("发现新版本 v%s", latestVer)
		default:
			st.Message = fmt.Sprintf("当前已是最新版本 v%s", appVersion)
		}
	})
	if cmpErr != nil {
		return snap, rel, matchedAsset, fmt.Errorf("版本号解析失败: %w", cmpErr)
	}
	return snap, rel, matchedAsset, nil
}

func (s *Server) upgradeTargetOS() string {
	if s.upgradeGOOS != "" {
		return s.upgradeGOOS
	}
	return runtime.GOOS
}

func (s *Server) upgradeTargetArch() string {
	if s.upgradeGOARCH != "" {
		return s.upgradeGOARCH
	}
	return runtime.GOARCH
}

func (s *Server) upgradeTargetExe() string {
	if s.upgradeTargetBin != "" {
		return s.upgradeTargetBin
	}
	return selfPath()
}

func defaultSmokeCheckBinary(bin string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "version").CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("新二进制自检失败 (%v): %s", err, msg)
		}
		return fmt.Errorf("新二进制自检失败: %w", err)
	}
	return nil
}

func (s *Server) smokeCheckBinary(bin string) error {
	if s.upgradeSmokeCheckFn != nil {
		return s.upgradeSmokeCheckFn(bin)
	}
	if s.upgradeTargetOS() != runtime.GOOS || s.upgradeTargetArch() != runtime.GOARCH {
		return nil
	}
	return defaultSmokeCheckBinary(bin)
}

func verifySHA256Digest(computedHex, expectedDigest string) error {
	expectedDigest = strings.TrimSpace(expectedDigest)
	if expectedDigest == "" {
		return nil
	}
	const prefix = "sha256:"
	if !strings.HasPrefix(strings.ToLower(expectedDigest), prefix) {
		return fmt.Errorf("不支持的摘要格式: %q", expectedDigest)
	}
	wantHex := strings.ToLower(strings.TrimSpace(expectedDigest[len(prefix):]))
	if len(wantHex) != 64 {
		return fmt.Errorf("SHA-256 摘要长度无效: %q", expectedDigest)
	}
	if _, err := hex.DecodeString(wantHex); err != nil {
		return fmt.Errorf("SHA-256 摘要非有效十六进制: %w", err)
	}
	if !strings.EqualFold(computedHex, wantHex) {
		return fmt.Errorf("SHA-256 校验失败: 期望 %s, 实际 %s", wantHex, computedHex)
	}
	return nil
}

func (s *Server) downloadAndVerifyAsset(ctx context.Context, asset githubAsset, mirror, dstPath string) error {
	downloadURL := applyMirrorURL(asset.BrowserDownloadURL, mirror)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "urnetd/"+appVersion)
	resp, err := s.httpClientForUpgrade(10 * time.Minute).Do(req)
	if err != nil {
		return fmt.Errorf("下载失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("下载失败，HTTP %d", resp.StatusCode)
	}

	total := resp.ContentLength
	if total <= 0 && asset.Size > 0 {
		total = asset.Size
	}
	s.updateUpgradeState(func(st *UpgradeState) {
		st.TotalBytes = total
		st.DownloadedBytes = 0
		st.Percent = 0
	})

	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()

	h := sha256.New()
	buf := make([]byte, 64*1024)
	var downloaded int64
	lastReport := time.Now()

	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			downloaded += int64(n)
			if downloaded > maxUpgradeArchiveBytes {
				return fmt.Errorf("安装包超过最大限制 (%d MiB)", maxUpgradeArchiveBytes>>20)
			}
			if _, wErr := out.Write(buf[:n]); wErr != nil {
				return wErr
			}
			_, _ = h.Write(buf[:n])

			if time.Since(lastReport) >= 120*time.Millisecond || readErr == io.EOF {
				lastReport = time.Now()
				pct := 0
				if total > 0 {
					pct = int(min(100, (downloaded*100)/total))
				}
				s.updateUpgradeState(func(st *UpgradeState) {
					st.DownloadedBytes = downloaded
					if total > 0 {
						st.TotalBytes = total
					}
					st.Percent = pct
					st.Message = fmt.Sprintf("正在下载 %s (%d%%)", asset.Name, pct)
				})
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return fmt.Errorf("读取安装包数据失败: %w", readErr)
		}
	}

	if err := out.Close(); err != nil {
		return err
	}

	s.updateUpgradeState(func(st *UpgradeState) {
		st.Status = upgradeStatusVerifying
		st.DownloadedBytes = downloaded
		if st.TotalBytes <= 0 {
			st.TotalBytes = downloaded
		}
		st.Percent = 100
		st.Message = "正在校验安装包完整性…"
	})

	if asset.Size > 0 && downloaded != asset.Size {
		return fmt.Errorf("安装包大小不匹配: 期望 %d 字节, 实际 %d 字节", asset.Size, downloaded)
	}
	computedHex := hex.EncodeToString(h.Sum(nil))
	if err := verifySHA256Digest(computedHex, asset.Digest); err != nil {
		return err
	}
	return nil
}

// startUpgradeApply 校验条件并原子锁定状态进入下载阶段；shouldUpgrade 为 false 表示无需升级。
func (s *Server) startUpgradeApply(ctx context.Context, force bool, mirrorOverride string) (state UpgradeState, shouldUpgrade bool, err error, conflict bool) {
	if mirrorOverride != "" {
		if _, err := validateMirrorURL(mirrorOverride); err != nil {
			return s.getUpgradeSnapshot(), false, err, false
		}
	}

	s.initUpgradeState()
	s.upgradeMu.Lock()
	if isUpgradeActiveStatus(s.upgrade.Status) {
		snap := s.upgrade
		s.upgradeMu.Unlock()
		return snap, false, errors.New("已有升级任务正在进行中"), true
	}
	s.upgradeMu.Unlock()

	snap, rel, asset, err := s.checkForUpgrade(ctx, mirrorOverride)
	if err != nil {
		return snap, false, err, false
	}
	if !snap.HasUpdate && !force {
		snap = s.updateUpgradeState(func(st *UpgradeState) {
			st.Status = upgradeStatusIdle
			st.Message = fmt.Sprintf("当前已是最新版本 v%s，无需升级", appVersion)
		})
		return snap, false, nil, false
	}
	if asset == nil {
		_, aErr := selectReleaseAsset(rel.Assets, s.upgradeTargetOS(), s.upgradeTargetArch(), rel.TagName)
		if aErr == nil {
			aErr = errors.New("未找到匹配的安装包")
		}
		snap = s.updateUpgradeState(func(st *UpgradeState) {
			st.Status = upgradeStatusFailed
			st.Error = aErr.Error()
			st.Message = "升级失败：无适用安装包"
		})
		return snap, false, aErr, false
	}

	conf := loadConf()
	pol := normalizeUpgradePolicy(conf.UpgradePolicy, conf.UpgradePolicyConfigured)
	mirror := pol.MirrorURL
	if mirrorOverride != "" {
		mirror, _ = validateMirrorURL(mirrorOverride)
	}

	s.upgradeMu.Lock()
	if isUpgradeActiveStatus(s.upgrade.Status) {
		cur := s.upgrade
		s.upgradeMu.Unlock()
		return cur, false, errors.New("已有升级任务正在进行中"), true
	}
	s.upgrade.Status = upgradeStatusDownloading
	s.upgrade.Error = ""
	s.upgrade.AssetName = asset.Name
	s.upgrade.AssetSize = asset.Size
	s.upgrade.DownloadedBytes = 0
	s.upgrade.TotalBytes = asset.Size
	s.upgrade.Percent = 0
	s.upgrade.Message = "准备下载 " + asset.Name
	snap = s.upgrade
	s.upgradeMu.Unlock()

	go s.executeUpgrade(rel, *asset, mirror, pol.AutoBackup)
	return snap, true, nil, false
}

func (s *Server) executeUpgrade(rel githubRelease, asset githubAsset, mirror string, autoBackup bool) {
	fail := func(err error) {
		s.note("[urnetd] 在线升级失败: " + err.Error())
		s.updateUpgradeState(func(st *UpgradeState) {
			st.Status = upgradeStatusFailed
			st.Error = err.Error()
			st.Message = "升级失败"
		})
	}

	tmpDir, err := os.MkdirTemp("", "urnetd-upgrade-*")
	if err != nil {
		fail(err)
		return
	}
	defer os.RemoveAll(tmpDir)

	archivePath := filepath.Join(tmpDir, filepath.Base(asset.Name))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	s.note("[urnetd] 开始下载更新包: " + asset.Name)
	if err := s.downloadAndVerifyAsset(ctx, asset, mirror, archivePath); err != nil {
		fail(err)
		return
	}

	s.updateUpgradeState(func(st *UpgradeState) {
		st.Status = upgradeStatusInstalling
		st.Message = "正在解压并替换程序文件…"
	})

	targetExe := s.upgradeTargetExe()
	stopFn := func() {
		if s.upgradeSkipStopProxy {
			return
		}
		s.Stop()
	}

	restartInfo, err := s.installUpgradePackage(archivePath, targetExe, autoBackup, stopFn)
	if err != nil {
		fail(err)
		return
	}

	ver := formatVersionLabel(rel.TagName)
	s.note(fmt.Sprintf("[urnetd] 新版本 v%s 安装替换完成，准备重启", ver))
	s.updateUpgradeState(func(st *UpgradeState) {
		st.Status = upgradeStatusRestarting
		st.Message = fmt.Sprintf("v%s 安装完成，正在重启服务…", ver)
	})

	if s.upgradeRestartFn != nil {
		if err := s.upgradeRestartFn(targetExe, restartInfo); err != nil {
			fail(err)
			return
		}
		s.updateUpgradeState(func(st *UpgradeState) {
			st.Status = upgradeStatusDone
			st.HasUpdate = false
			st.Message = fmt.Sprintf("已升级至 v%s", ver)
		})
		return
	}

	if err := s.triggerSelfRestart(targetExe, restartInfo); err != nil {
		fail(err)
		return
	}
}

func (s *Server) installUpgradePackage(archivePath, targetExe string, autoBackup bool, stopFn func()) (string, error) {
	if s.upgradeInstallFn != nil {
		return s.upgradeInstallFn(archivePath, targetExe, autoBackup, stopFn)
	}
	return platformInstallUpgrade(s.upgradeTargetOS(), archivePath, targetExe, autoBackup, stopFn, s.smokeCheckBinary)
}

func detectMacAppBundle(exePath string) string {
	slashed := filepath.ToSlash(filepath.Clean(exePath))
	idx := strings.Index(slashed, ".app/Contents/MacOS/")
	if idx < 0 {
		return ""
	}
	bundleSlashed := slashed[:idx+len(".app")]
	parent := filepath.ToSlash(filepath.Dir(filepath.Dir(filepath.Dir(filepath.Clean(exePath)))))
	if parent != bundleSlashed {
		return ""
	}
	return filepath.FromSlash(bundleSlashed)
}

func installLinuxFromTarGz(archivePath, targetExe string, autoBackup bool, stopFn func(), smokeCheck func(string) error) error {
	extractDir, err := os.MkdirTemp("", "urnetd-linux-extract-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(extractDir)

	if err := extractTarGzSafe(archivePath, extractDir); err != nil {
		return err
	}
	extractedUrnetd := findRegularFile(extractDir, "urnetd")
	if extractedUrnetd == "" {
		return errors.New("安装包中未找到 urnetd 可执行文件")
	}
	if err := os.Chmod(extractedUrnetd, 0o755); err != nil {
		return err
	}
	if smokeCheck != nil {
		if err := smokeCheck(extractedUrnetd); err != nil {
			return err
		}
	}

	// 严格忽略 socksproxy.placeholder，仅当存在真实 socksproxy 时才替换
	extractedSocks := findRegularFile(extractDir, "socksproxy")

	if stopFn != nil {
		stopFn()
	}

	if err := atomicReplaceFile(extractedUrnetd, targetExe, 0o755, autoBackup); err != nil {
		return fmt.Errorf("替换 urnetd 失败: %w", err)
	}
	if extractedSocks != "" {
		socksDst := filepath.Join(filepath.Dir(targetExe), "socksproxy")
		if err := atomicReplaceFile(extractedSocks, socksDst, 0o755, autoBackup); err != nil {
			return fmt.Errorf("替换 socksproxy 失败: %w", err)
		}
	}
	return nil
}

func installWindowsFromZip(archivePath, targetExe string, autoBackup bool, stopFn func(), smokeCheck func(string) error) (string, error) {
	extractDir, err := os.MkdirTemp("", "urnetd-win-extract-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(extractDir)

	if err := extractZipSafe(archivePath, extractDir); err != nil {
		return "", err
	}
	extractedUrnetd := findRegularFile(extractDir, "urnetd.exe")
	if extractedUrnetd == "" {
		return "", errors.New("安装包中未找到 urnetd.exe")
	}
	if smokeCheck != nil {
		if err := smokeCheck(extractedUrnetd); err != nil {
			return "", err
		}
	}
	extractedSocks := findRegularFile(extractDir, "socksproxy.exe")

	if stopFn != nil {
		stopFn()
		time.Sleep(300 * time.Millisecond)
	}

	oldPath, err := replaceLockedExeAtomic(targetExe, extractedUrnetd, autoBackup)
	if err != nil {
		return "", err
	}
	if extractedSocks != "" {
		socksDst := filepath.Join(filepath.Dir(targetExe), "socksproxy.exe")
		if err := atomicReplaceFile(extractedSocks, socksDst, 0o755, autoBackup); err != nil {
			if _, err2 := replaceLockedExeAtomic(socksDst, extractedSocks, autoBackup); err2 != nil {
				return oldPath, fmt.Errorf("替换 socksproxy.exe 失败: %w", err2)
			}
		}
	}
	return oldPath, nil
}

func (s *Server) startUpgradeAutoCheckLoop() {
	go func() {
		select {
		case <-time.After(15 * time.Second):
		}
		for {
			conf := loadConf()
			pol := normalizeUpgradePolicy(conf.UpgradePolicy, conf.UpgradePolicyConfigured)
			if pol.AutoCheck {
				snap := s.getUpgradeSnapshot()
				if !isUpgradeActiveStatus(snap.Status) {
					ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
					_, _, _, _ = s.checkForUpgrade(ctx, "")
					cancel()
				}
			}
			interval := time.Duration(pol.CheckIntervalHours) * time.Hour
			if interval < time.Hour {
				interval = defaultCheckIntervalHours * time.Hour
			}
			time.Sleep(interval)
		}
	}()
}

// ---------- HTTP API 处理 ----------

func (s *Server) handleUpgradeStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	conf := loadConf()
	pol := normalizeUpgradePolicy(conf.UpgradePolicy, conf.UpgradePolicyConfigured)
	snap := s.getUpgradeSnapshot()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":          snap.Status,
		"currentVersion":  snap.CurrentVersion,
		"platform":        snap.Platform,
		"arch":            snap.Arch,
		"latestVersion":   snap.LatestVersion,
		"hasUpdate":       snap.HasUpdate,
		"releaseNotes":    snap.ReleaseNotes,
		"releaseUrl":      snap.ReleaseURL,
		"publishedAt":     snap.PublishedAt,
		"assetName":       snap.AssetName,
		"assetSize":       snap.AssetSize,
		"downloadedBytes": snap.DownloadedBytes,
		"totalBytes":      snap.TotalBytes,
		"percent":         snap.Percent,
		"message":         snap.Message,
		"error":           snap.Error,
		"lastCheckedAt":   snap.LastCheckedAt,
		"policy":          pol,
		"repo":            updateRepo(),
	})
}

func (s *Server) handleUpgradeCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		MirrorURL string `json:"mirrorUrl"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "请求参数格式错误"})
			return
		}
	}
	if strings.TrimSpace(body.MirrorURL) != "" {
		if _, err := validateMirrorURL(body.MirrorURL); err != nil {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if isUpgradeActiveStatus(s.getUpgradeSnapshot().Status) {
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "当前正在执行检查或升级，请稍候"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	snap, _, _, err := s.checkForUpgrade(ctx, body.MirrorURL)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": err.Error(),
			"state": snap,
		})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":    true,
		"state": snap,
	})
}

func (s *Server) handleUpgradePolicy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method == http.MethodGet {
		conf := loadConf()
		pol := normalizeUpgradePolicy(conf.UpgradePolicy, conf.UpgradePolicyConfigured)
		_ = json.NewEncoder(w).Encode(map[string]any{"policy": pol})
		return
	}
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		AutoCheck          *bool   `json:"autoCheck"`
		CheckIntervalHours *int    `json:"checkIntervalHours"`
		MirrorURL          *string `json:"mirrorUrl"`
		AutoBackup         *bool   `json:"autoBackup"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "请求参数格式错误"})
		return
	}

	curConf := loadConf()
	next := normalizeUpgradePolicy(curConf.UpgradePolicy, curConf.UpgradePolicyConfigured)
	if body.AutoCheck != nil {
		next.AutoCheck = *body.AutoCheck
	}
	if body.AutoBackup != nil {
		next.AutoBackup = *body.AutoBackup
	}
	if body.CheckIntervalHours != nil {
		if *body.CheckIntervalHours < minCheckIntervalHours || *body.CheckIntervalHours > maxCheckIntervalHours {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": fmt.Sprintf("检查间隔必须在 %d 到 %d 小时之间", minCheckIntervalHours, maxCheckIntervalHours)})
			return
		}
		next.CheckIntervalHours = *body.CheckIntervalHours
	}
	if body.MirrorURL != nil {
		valid, err := validateMirrorURL(*body.MirrorURL)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		next.MirrorURL = valid
	}

	if err := updateConf(func(c *savedConf) error {
		c.UpgradePolicy = next
		c.UpgradePolicyConfigured = true
		return nil
	}); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":     true,
		"policy": next,
	})
}

func (s *Server) handleUpgradeApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Force     bool   `json:"force"`
		MirrorURL string `json:"mirrorUrl"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "请求参数格式错误"})
			return
		}
	}
	if strings.TrimSpace(body.MirrorURL) != "" {
		if _, err := validateMirrorURL(body.MirrorURL); err != nil {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	snap, started, err, conflict := s.startUpgradeApply(ctx, body.Force, body.MirrorURL)
	if conflict {
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": err.Error(),
			"state": snap,
		})
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": err.Error(),
			"state": snap,
		})
		return
	}
	if !started {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":       true,
			"upToDate": true,
			"message":  snap.Message,
			"state":    snap,
		})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":      true,
		"started": true,
		"message": snap.Message,
		"state":   snap,
	})
}

// ---------- CLI 子命令 ----------

func doUpgrade(args []string) {
	sub := "apply"
	force := false
	mirror := ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "check", "status":
			sub = "check"
		case "apply":
			sub = "apply"
		case "--force", "-f":
			force = true
		case "--mirror":
			if i+1 < len(args) {
				mirror = args[i+1]
				i++
			}
		}
	}

	if mirror != "" {
		if _, err := validateMirrorURL(mirror); err != nil {
			fmt.Fprintln(os.Stderr, "镜像地址无效:", err)
			os.Exit(1)
		}
	}

	s := NewServer()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	snap, rel, asset, err := s.checkForUpgrade(ctx, mirror)
	if err != nil {
		fmt.Fprintln(os.Stderr, "检查更新失败:", err)
		os.Exit(1)
	}

	fmt.Printf("当前版本: v%s (%s/%s)\n", appVersion, platformName(), runtime.GOARCH)
	fmt.Printf("最新版本: v%s\n", snap.LatestVersion)
	if snap.ReleaseURL != "" {
		fmt.Printf("发布页面: %s\n", snap.ReleaseURL)
	}
	if snap.AssetName != "" {
		fmt.Printf("对应安装包: %s (%d bytes)\n", snap.AssetName, snap.AssetSize)
	}

	if sub == "check" {
		if snap.HasUpdate {
			fmt.Println("状态: 发现新版本，执行 `urnetd upgrade` 可立即升级")
		} else {
			fmt.Println("状态: 当前已是最新版本")
		}
		return
	}

	if !snap.HasUpdate && !force {
		fmt.Println("当前已是最新版本，无需升级（加 --force 可强制重装）")
		return
	}
	if asset == nil {
		_, aErr := selectReleaseAsset(rel.Assets, s.upgradeTargetOS(), s.upgradeTargetArch(), rel.TagName)
		fmt.Fprintln(os.Stderr, "无法升级:", aErr)
		os.Exit(1)
	}

	conf := loadConf()
	pol := normalizeUpgradePolicy(conf.UpgradePolicy, conf.UpgradePolicyConfigured)
	if mirror == "" {
		mirror = pol.MirrorURL
	}

	tmpDir, err := os.MkdirTemp("", "urnetd-cli-upgrade-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer os.RemoveAll(tmpDir)

	archivePath := filepath.Join(tmpDir, filepath.Base(asset.Name))
	dlCtx, dlCancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer dlCancel()
	fmt.Printf("正在下载 %s ...\n", asset.Name)
	if err := s.downloadAndVerifyAsset(dlCtx, *asset, mirror, archivePath); err != nil {
		fmt.Fprintln(os.Stderr, "下载/校验失败:", err)
		os.Exit(1)
	}
	fmt.Println("SHA-256 校验通过，正在安装替换…")

	targetExe := selfPath()
	restartInfo, err := platformInstallUpgrade(runtime.GOOS, archivePath, targetExe, pol.AutoBackup, func() {
		if portBusy(proxyPort) {
			s.killExternal()
		}
	}, s.smokeCheckBinary)
	if err != nil {
		fmt.Fprintln(os.Stderr, "安装失败:", err)
		os.Exit(1)
	}

	fmt.Printf("已安装 v%s → %s\n", snap.LatestVersion, targetExe)
	if restartServiceIfActive(restartInfo) {
		fmt.Println("已触发系统服务重启。")
		return
	}
	if addrBusy(listenAddr) {
		fmt.Println("提示：检测到后台仍有旧实例在监听 http://" + listenAddr + "，请重启该进程以启用新版本。")
	} else {
		fmt.Println("升级完成，运行 urnetd 即可启动新版本。")
	}
}
