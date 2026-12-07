package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type tarEntrySpec struct {
	name     string
	body     string
	mode     int64
	typeflag byte
	linkname string
}

func buildTestTarGz(t *testing.T, dst string, entries []tarEntrySpec) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		mode := e.mode
		if mode == 0 {
			mode = 0o755
		}
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     mode,
			Size:     int64(len(e.body)),
			Typeflag: tf,
			Linkname: e.linkname,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if tf == tar.TypeReg && len(e.body) > 0 {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	data := buf.Bytes()
	if dst != "" {
		if err := os.WriteFile(dst, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return data
}

type zipEntrySpec struct {
	name string
	body string
	mode os.FileMode
}

func buildTestZip(t *testing.T, dst string, entries []zipEntrySpec) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		hdr := &zip.FileHeader{
			Name:   e.name,
			Method: zip.Deflate,
		}
		if e.mode != 0 {
			hdr.SetMode(e.mode)
		} else {
			hdr.SetMode(0o755)
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	data := buf.Bytes()
	if dst != "" {
		if err := os.WriteFile(dst, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return data
}

func sha256DigestStr(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestCompareSemver(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v1.1.6", "1.1.7", -1},
		{"v1.1.6", "v1.2.0", -1},
		{"1.1.6", "v2.0.0", -1},
		{"v1.1.6", "1.1.6", 0},
		{"1.1.6", "v1.1.5", 1},
		{"1.1.6-beta", "v1.1.6", -1},
		{"v1.1.6", "1.1.6-beta", 1},
		{"1.1.6-beta.1", "1.1.6-beta.2", -1},
		{"1.1.6-alpha", "1.1.6-beta", -1},
		{"v1.1.10", "v1.1.6", 1},
	}
	for _, tc := range cases {
		got, err := compareSemver(tc.a, tc.b)
		if err != nil {
			t.Fatalf("compareSemver(%q, %q) unexpected error: %v", tc.a, tc.b, err)
		}
		if got != tc.want {
			t.Fatalf("compareSemver(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
	if _, err := compareSemver("v1.1.6", "invalid-ver"); err == nil {
		t.Fatalf("expected error for invalid semver")
	}
}

func TestSelectReleaseAsset(t *testing.T) {
	assets := []githubAsset{
		{Name: "urnetd-1.1.7.dmg", Size: 100, Digest: "sha256:" + strings.Repeat("a", 64), BrowserDownloadURL: "https://example/urnetd-1.1.7.dmg"},
		{Name: "urnetd-linux-amd64.tar.gz", Size: 200, Digest: "sha256:" + strings.Repeat("b", 64), BrowserDownloadURL: "https://example/urnetd-linux-amd64.tar.gz"},
		{Name: "urnetd-linux-arm64.tar.gz", Size: 300, Digest: "sha256:" + strings.Repeat("c", 64), BrowserDownloadURL: "https://example/urnetd-linux-arm64.tar.gz"},
		{Name: "urnetd-windows-amd64.zip", Size: 400, Digest: "sha256:" + strings.Repeat("d", 64), BrowserDownloadURL: "https://example/urnetd-windows-amd64.zip"},
	}

	cases := []struct {
		goos, goarch string
		wantName     string
	}{
		{"darwin", "arm64", "urnetd-1.1.7.dmg"},
		{"darwin", "amd64", "urnetd-1.1.7.dmg"},
		{"linux", "amd64", "urnetd-linux-amd64.tar.gz"},
		{"linux", "arm64", "urnetd-linux-arm64.tar.gz"},
		{"windows", "amd64", "urnetd-windows-amd64.zip"},
	}
	for _, tc := range cases {
		got, err := selectReleaseAsset(assets, tc.goos, tc.goarch, "v1.1.7")
		if err != nil {
			t.Fatalf("selectReleaseAsset(%s/%s) failed: %v", tc.goos, tc.goarch, err)
		}
		if got.Name != tc.wantName {
			t.Fatalf("selectReleaseAsset(%s/%s) = %q, want %q", tc.goos, tc.goarch, got.Name, tc.wantName)
		}
	}

	if _, err := selectReleaseAsset(assets, "windows", "arm64", "v1.1.7"); err == nil {
		t.Fatalf("expected error for unsupported windows/arm64")
	}
	if _, err := selectReleaseAsset(assets, "freebsd", "amd64", "v1.1.7"); err == nil {
		t.Fatalf("expected error for unsupported freebsd/amd64")
	}
}

func TestDownloadAndVerifySHA256(t *testing.T) {
	dir, s := setupTestEnv(t)
	payload := []byte("fake-archive-content-v1.1.7")
	goodDigest := sha256DigestStr(payload)
	badDigest := "sha256:" + strings.Repeat("0", 64)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	// 1) 匹配校验通过
	okDst := filepath.Join(dir, "ok.tar.gz")
	assetOK := githubAsset{
		Name:               "urnetd-linux-amd64.tar.gz",
		Size:               int64(len(payload)),
		Digest:             goodDigest,
		BrowserDownloadURL: srv.URL + "/ok.tar.gz",
	}
	if err := s.downloadAndVerifyAsset(context.Background(), assetOK, "", okDst); err != nil {
		t.Fatalf("expected sha256 verification to pass, got: %v", err)
	}
	gotBytes, err := os.ReadFile(okDst)
	if err != nil || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("downloaded bytes mismatch: err=%v len=%d", err, len(gotBytes))
	}

	// 2) SHA-256 不匹配拒绝且绝不替换目标文件
	targetFile := filepath.Join(dir, "urnetd")
	if err := os.WriteFile(targetFile, []byte("original-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	badDst := filepath.Join(dir, "bad.tar.gz")
	assetBad := githubAsset{
		Name:               "urnetd-linux-amd64.tar.gz",
		Size:               int64(len(payload)),
		Digest:             badDigest,
		BrowserDownloadURL: srv.URL + "/bad.tar.gz",
	}
	err = s.downloadAndVerifyAsset(context.Background(), assetBad, "", badDst)
	if err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("expected SHA-256 mismatch error, got: %v", err)
	}
	stillOrig, _ := os.ReadFile(targetFile)
	if string(stillOrig) != "original-binary" {
		t.Fatalf("target binary should remain untouched after digest mismatch")
	}
}

func TestSafeArchiveExtractionAndAtomicReplace(t *testing.T) {
	t.Run("tar-gz path traversal and symlink rejected", func(t *testing.T) {
		dir := t.TempDir()
		travTar := filepath.Join(dir, "trav.tar.gz")
		buildTestTarGz(t, travTar, []tarEntrySpec{
			{name: "../escape.txt", body: "evil"},
		})
		if err := extractTarGzSafe(travTar, filepath.Join(dir, "out1")); err == nil {
			t.Fatalf("expected traversal error for ../escape.txt")
		}

		symTar := filepath.Join(dir, "sym.tar.gz")
		buildTestTarGz(t, symTar, []tarEntrySpec{
			{name: "link", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"},
		})
		if err := extractTarGzSafe(symTar, filepath.Join(dir, "out2")); err == nil {
			t.Fatalf("expected symlink rejection error")
		}
	})

	t.Run("zip path traversal and symlink rejected", func(t *testing.T) {
		dir := t.TempDir()
		travZip := filepath.Join(dir, "trav.zip")
		buildTestZip(t, travZip, []zipEntrySpec{
			{name: "../../evil.exe", body: "evil"},
		})
		if err := extractZipSafe(travZip, filepath.Join(dir, "out1")); err == nil {
			t.Fatalf("expected zip traversal error")
		}

		symZip := filepath.Join(dir, "sym.zip")
		buildTestZip(t, symZip, []zipEntrySpec{
			{name: "sym", body: "/etc/passwd", mode: os.ModeSymlink | 0o777},
		})
		if err := extractZipSafe(symZip, filepath.Join(dir, "out2")); err == nil {
			t.Fatalf("expected zip symlink rejection error")
		}
	})

	t.Run("linux tar.gz atomic replace preserves config and ignores placeholder", func(t *testing.T) {
		dir := t.TempDir()
		installDir := filepath.Join(dir, "opt-urnetd")
		if err := os.MkdirAll(installDir, 0o755); err != nil {
			t.Fatal(err)
		}
		targetUrnetd := filepath.Join(installDir, "urnetd")
		targetSocks := filepath.Join(installDir, "socksproxy")
		userConf := filepath.Join(installDir, "urnetd.json")
		userAuth := filepath.Join(installDir, "auth_state")

		if err := os.WriteFile(targetUrnetd, []byte("old-urnetd"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(targetSocks, []byte("real-old-socks"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(userConf, []byte(`{"country":"Japan"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(userAuth, []byte("secret-auth"), 0o600); err != nil {
			t.Fatal(err)
		}

		// 包含 socksproxy.placeholder 时绝不覆盖真实 socksproxy
		pkgPlaceholder := filepath.Join(dir, "placeholder.tar.gz")
		buildTestTarGz(t, pkgPlaceholder, []tarEntrySpec{
			{name: "urnetd", body: "#!/bin/sh\necho v1.1.7\n"},
			{name: "socksproxy.placeholder", body: "darwin-placeholder"},
		})
		stopped := false
		err := installLinuxFromTarGz(pkgPlaceholder, targetUrnetd, true, func() { stopped = true }, func(bin string) error {
			return nil
		})
		if err != nil {
			t.Fatalf("installLinuxFromTarGz placeholder case failed: %v", err)
		}
		if !stopped {
			t.Fatalf("expected stopFn to be called")
		}
		if b, _ := os.ReadFile(targetUrnetd); !strings.Contains(string(b), "v1.1.7") {
			t.Fatalf("urnetd not updated: %q", string(b))
		}
		if b, _ := os.ReadFile(targetUrnetd + ".bak"); string(b) != "old-urnetd" {
			t.Fatalf("urnetd.bak mismatch: %q", string(b))
		}
		if b, _ := os.ReadFile(targetSocks); string(b) != "real-old-socks" {
			t.Fatalf("real socksproxy was overwritten by placeholder: %q", string(b))
		}
		if b, _ := os.ReadFile(userConf); string(b) != `{"country":"Japan"}` {
			t.Fatalf("user config overwritten: %q", string(b))
		}
		if b, _ := os.ReadFile(userAuth); string(b) != "secret-auth" {
			t.Fatalf("user auth_state overwritten: %q", string(b))
		}

		// 包含真实 socksproxy 时一并替换并保留 .bak
		pkgFull := filepath.Join(dir, "full.tar.gz")
		buildTestTarGz(t, pkgFull, []tarEntrySpec{
			{name: "urnetd", body: "#!/bin/sh\necho v1.1.8\n"},
			{name: "socksproxy", body: "new-linux-socks"},
		})
		if err := installLinuxFromTarGz(pkgFull, targetUrnetd, true, nil, nil); err != nil {
			t.Fatalf("installLinuxFromTarGz full case failed: %v", err)
		}
		if b, _ := os.ReadFile(targetSocks); string(b) != "new-linux-socks" {
			t.Fatalf("socksproxy not updated: %q", string(b))
		}
		if b, _ := os.ReadFile(targetSocks + ".bak"); string(b) != "real-old-socks" {
			t.Fatalf("socksproxy.bak mismatch: %q", string(b))
		}
	})

	t.Run("windows zip atomic replace with .old and .bak", func(t *testing.T) {
		dir := t.TempDir()
		targetExe := filepath.Join(dir, "urnetd.exe")
		targetSocks := filepath.Join(dir, "socksproxy.exe")
		if err := os.WriteFile(targetExe, []byte("old-win-exe"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(targetSocks, []byte("old-win-socks"), 0o755); err != nil {
			t.Fatal(err)
		}

		pkgZip := filepath.Join(dir, "urnetd-windows-amd64.zip")
		buildTestZip(t, pkgZip, []zipEntrySpec{
			{name: "urnetd.exe", body: "new-win-exe"},
			{name: "socksproxy.exe", body: "new-win-socks"},
		})

		oldPath, err := installWindowsFromZip(pkgZip, targetExe, true, nil, nil)
		if err != nil {
			t.Fatalf("installWindowsFromZip failed: %v", err)
		}
		if oldPath != targetExe+".old" {
			t.Fatalf("unexpected oldPath %q", oldPath)
		}
		if b, _ := os.ReadFile(oldPath); string(b) != "old-win-exe" {
			t.Fatalf("expected .old to retain previous binary, got %q", string(b))
		}
		if b, _ := os.ReadFile(targetExe + ".bak"); string(b) != "old-win-exe" {
			t.Fatalf("expected .bak to retain previous binary, got %q", string(b))
		}
		if b, _ := os.ReadFile(targetExe); string(b) != "new-win-exe" {
			t.Fatalf("expected new urnetd.exe, got %q", string(b))
		}
		if b, _ := os.ReadFile(targetSocks); string(b) != "new-win-socks" {
			t.Fatalf("expected new socksproxy.exe, got %q", string(b))
		}
	})
}

func TestMacHelpersDetectAppBundleAndMountPlist(t *testing.T) {
	if got := detectMacAppBundle("/Applications/URnetwork Console.app/Contents/MacOS/urnetd"); got != "/Applications/URnetwork Console.app" {
		t.Fatalf("detectMacAppBundle app path = %q", got)
	}
	if got := detectMacAppBundle("/usr/local/bin/urnetd"); got != "" {
		t.Fatalf("detectMacAppBundle standalone = %q, want empty", got)
	}
	plist := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>system-entities</key>
	<array>
		<dict>
			<key>content-hint</key>
			<string>GUID_partition_scheme</string>
		</dict>
		<dict>
			<key>content-hint</key>
			<string>Apple_HFS</string>
			<key>mount-point</key>
			<string>/Volumes/URnetwork Console</string>
		</dict>
	</array>
</dict>
</plist>`)
	mp, err := parseHdiutilMountPoint(plist)
	if err != nil || mp != "/Volumes/URnetwork Console" {
		t.Fatalf("parseHdiutilMountPoint = (%q, %v)", mp, err)
	}
}

func TestUpgradeHTTPAPIAndConcurrency(t *testing.T) {
	dir, s := setupTestEnv(t)
	if err := setPassword("panel-pass-123"); err != nil {
		t.Fatal(err)
	}

	targetExe := filepath.Join(dir, "urnetd")
	targetSocks := filepath.Join(dir, "socksproxy")
	if err := os.WriteFile(targetExe, []byte("old-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(targetSocks, []byte("old-socks"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 在测试中把升级目标模拟成 linux/amd64 并替换临时目录中的文件，避免触发真实重启或退出测试进程
	s.upgradeGOOS = "linux"
	s.upgradeGOARCH = "amd64"
	s.upgradeTargetBin = targetExe
	s.upgradeSkipStopProxy = true
	s.upgradeSmokeCheckFn = func(bin string) error {
		b, err := os.ReadFile(bin)
		if err != nil || !strings.Contains(string(b), "v9.9.0") {
			return errors.New("smoke check failed")
		}
		return nil
	}
	restarted := make(chan string, 1)
	s.upgradeRestartFn = func(exe, info string) error {
		restarted <- exe
		return nil
	}

	pkgBytes := buildTestTarGz(t, "", []tarEntrySpec{
		{name: "urnetd", body: "#!/bin/sh\necho urnetd v9.9.0\n"},
		{name: "socksproxy", body: "new-socks-v9.9.0"},
	})
	pkgDigest := sha256DigestStr(pkgBytes)

	var dlGateMu sync.Mutex
	var dlWaitCh chan struct{}
	var dlStartedCh chan struct{}
	var srvURL string

	mockGH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/jiema123/URnetworkProxy/releases/latest":
			w.Header().Set("Content-Type", "application/json")
			rel := githubRelease{
				TagName:     "v9.9.0",
				Name:        "v9.9.0",
				Body:        "修复若干问题并支持在线升级",
				HTMLURL:     "https://github.com/jiema123/URnetworkProxy/releases/tag/v9.9.0",
				PublishedAt: "2026-12-07T00:00:00Z",
				Assets: []githubAsset{
					{
						Name:               "urnetd-linux-amd64.tar.gz",
						Size:               int64(len(pkgBytes)),
						Digest:             pkgDigest,
						BrowserDownloadURL: srvURL + "/download/urnetd-linux-amd64.tar.gz",
					},
				},
			}
			_ = json.NewEncoder(w).Encode(rel)
		case "/download/urnetd-linux-amd64.tar.gz":
			dlGateMu.Lock()
			started := dlStartedCh
			waitCh := dlWaitCh
			dlGateMu.Unlock()
			if started != nil {
				select {
				case started <- struct{}{}:
				default:
				}
			}
			if waitCh != nil {
				<-waitCh
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(pkgBytes)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockGH.Close()
	srvURL = mockGH.URL
	t.Setenv("URNETD_UPDATE_API", mockGH.URL)

	mux := http.NewServeMux()
	mux.HandleFunc("/api/login", s.handleLoginPost)
	mux.HandleFunc("/api/state", s.authWrap(s.handleState))
	mux.HandleFunc("/api/upgrade/status", s.authWrap(s.handleUpgradeStatus))
	mux.HandleFunc("/api/upgrade/check", s.authWrap(s.handleUpgradeCheck))
	mux.HandleFunc("/api/upgrade/policy", s.authWrap(s.handleUpgradePolicy))
	mux.HandleFunc("/api/upgrade/apply", s.authWrap(s.handleUpgradeApply))
	ts := httptest.NewServer(mux)
	defer ts.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 10 * time.Second}

	// 未登录受 authWrap 保护
	unauthResp, err := http.Get(ts.URL + "/api/upgrade/status")
	if err != nil {
		t.Fatal(err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when unauthenticated, got %d", unauthResp.StatusCode)
	}

	// 登录
	loginResp, err := client.Post(ts.URL+"/api/login", "application/json", strings.NewReader(`{"password":"panel-pass-123"}`))
	if err != nil {
		t.Fatal(err)
	}
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: %d", loginResp.StatusCode)
	}

	// 1. PUT /api/upgrade/policy 校验非法输入与保存策略
	badPolResp, err := client.Post(ts.URL+"/api/upgrade/policy", "application/json", strings.NewReader(`{"mirrorUrl":"file:///etc/passwd"}`))
	if err != nil {
		t.Fatal(err)
	}
	badPolResp.Body.Close()
	if badPolResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for file:// mirrorUrl, got %d", badPolResp.StatusCode)
	}

	badIntResp, err := client.Post(ts.URL+"/api/upgrade/policy", "application/json", strings.NewReader(`{"checkIntervalHours":999}`))
	if err != nil {
		t.Fatal(err)
	}
	badIntResp.Body.Close()
	if badIntResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for checkIntervalHours=999, got %d", badIntResp.StatusCode)
	}

	putReq, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/upgrade/policy", strings.NewReader(`{"autoCheck":false,"checkIntervalHours":12,"mirrorUrl":"","autoBackup":true}`))
	putReq.Header.Set("Content-Type", "application/json")
	putResp, err := client.Do(putReq)
	if err != nil {
		t.Fatal(err)
	}
	putBody, _ := io.ReadAll(putResp.Body)
	putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /api/upgrade/policy failed: %d %s", putResp.StatusCode, string(putBody))
	}
	conf := loadConf()
	if conf.UpgradePolicy.AutoCheck || conf.UpgradePolicy.CheckIntervalHours != 12 || !conf.UpgradePolicy.AutoBackup {
		t.Fatalf("persisted UpgradePolicy mismatch: %+v", conf.UpgradePolicy)
	}

	// 2. POST /api/upgrade/check 检查更新并核对 /api/state 徽标字段
	chkResp, err := client.Post(ts.URL+"/api/upgrade/check", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	var chkPayload struct {
		OK    bool         `json:"ok"`
		State UpgradeState `json:"state"`
	}
	if err := json.NewDecoder(chkResp.Body).Decode(&chkPayload); err != nil {
		t.Fatal(err)
	}
	chkResp.Body.Close()
	if chkResp.StatusCode != http.StatusOK || !chkPayload.OK || !chkPayload.State.HasUpdate || chkPayload.State.LatestVersion != "9.9.0" {
		t.Fatalf("unexpected check response: code=%d payload=%+v", chkResp.StatusCode, chkPayload)
	}

	stResp, err := client.Get(ts.URL + "/api/state")
	if err != nil {
		t.Fatal(err)
	}
	var stateMap map[string]any
	_ = json.NewDecoder(stResp.Body).Decode(&stateMap)
	stResp.Body.Close()
	if hasUpg, _ := stateMap["hasUpdate"].(bool); !hasUpg {
		t.Fatalf("expected /api/state hasUpdate=true, got %+v", stateMap)
	}

	// 3. 并发重入返回 409，放行后升级执行成功
	dlGateMu.Lock()
	dlStartedCh = make(chan struct{}, 1)
	dlWaitCh = make(chan struct{})
	dlGateMu.Unlock()

	apply1, err := client.Post(ts.URL+"/api/upgrade/apply", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	apply1.Body.Close()
	if apply1.StatusCode != http.StatusOK {
		t.Fatalf("first /api/upgrade/apply failed: %d", apply1.StatusCode)
	}

	select {
	case <-dlStartedCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("download did not start in time")
	}

	apply2, err := client.Post(ts.URL+"/api/upgrade/apply", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	apply2.Body.Close()
	if apply2.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on concurrent apply, got %d", apply2.StatusCode)
	}

	close(dlWaitCh)

	select {
	case gotExe := <-restarted:
		if gotExe != targetExe {
			t.Fatalf("restarted exe = %q, want %q", gotExe, targetExe)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("upgrade did not finish and invoke restart hook in time")
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		sr, err := client.Get(ts.URL + "/api/upgrade/status")
		if err == nil {
			var snap UpgradeState
			_ = json.NewDecoder(sr.Body).Decode(&snap)
			sr.Body.Close()
			if snap.Status == upgradeStatusDone {
				break
			}
			if snap.Status == upgradeStatusFailed {
				t.Fatalf("upgrade failed: %s", snap.Error)
			}
		}
		time.Sleep(50 * time.Millisecond)
	}

	if b, _ := os.ReadFile(targetExe); !strings.Contains(string(b), "v9.9.0") {
		t.Fatalf("targetExe not upgraded: %q", string(b))
	}
	if b, _ := os.ReadFile(targetSocks); string(b) != "new-socks-v9.9.0" {
		t.Fatalf("targetSocks not upgraded: %q", string(b))
	}
	if b, _ := os.ReadFile(targetExe + ".bak"); string(b) != "old-bin" {
		t.Fatalf("targetExe.bak mismatch: %q", string(b))
	}
}

func TestUpgradeWebFallbackOnAPIRateLimit(t *testing.T) {
	dir, s := setupTestEnv(t)
	s.upgradeGOOS = "linux"
	s.upgradeGOARCH = "amd64"

	pkgBytes := buildTestTarGz(t, "", []tarEntrySpec{
		{name: "urnetd", body: "#!/bin/sh\necho urnetd v9.9.0\n"},
		{name: "socksproxy", body: "new-socks-v9.9.0"},
	})
	linuxAMD64Digest := sha256DigestStr(pkgBytes)
	dmgDigest := "sha256:" + strings.Repeat("1", 64)
	armDigest := "sha256:" + strings.Repeat("2", 64)
	winDigest := "sha256:" + strings.Repeat("3", 64)

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"API rate limit exceeded for 1.2.3.4."}`))
	}))
	defer apiSrv.Close()
	t.Setenv("URNETD_UPDATE_API", apiSrv.URL)

	// 1) 未注入 Web Base 时，自定义 URNETD_UPDATE_API 的 403 不应偷偷请求真实 github.com
	if _, _, _, err := s.checkForUpgrade(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 error without web base override, got: %v", err)
	}

	// 2) 注入 Mock Web Base 后，403 限流自动回退到 /releases/latest (302) + /releases/expanded_assets/v9.9.0
	webSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/jiema123/URnetworkProxy/releases/latest":
			w.Header().Set("Location", "/jiema123/URnetworkProxy/releases/tag/v9.9.0")
			w.WriteHeader(http.StatusFound)
		case "/jiema123/URnetworkProxy/releases/expanded_assets/v9.9.0":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			html := `<ul>
<li class="Box-row">
  <a href="/jiema123/URnetworkProxy/releases/download/v9.9.0/urnetd-9.9.0.dmg">urnetd-9.9.0.dmg</a>
  <span class="Truncate-text">` + dmgDigest + `</span>
  <relative-time datetime="2026-12-07T06:00:00Z">2026-12-07T06:00:00Z</relative-time>
</li>
<li class="Box-row">
  <a href="/jiema123/URnetworkProxy/releases/download/v9.9.0/urnetd-linux-amd64.tar.gz">urnetd-linux-amd64.tar.gz</a>
  <span class="Truncate-text">` + linuxAMD64Digest + `</span>
</li>
<li class="Box-row">
  <a href="/jiema123/URnetworkProxy/releases/download/v9.9.0/urnetd-linux-arm64.tar.gz">urnetd-linux-arm64.tar.gz</a>
  <span class="Truncate-text">` + armDigest + `</span>
</li>
<li class="Box-row">
  <a href="/jiema123/URnetworkProxy/releases/download/v9.9.0/urnetd-windows-amd64.zip">urnetd-windows-amd64.zip</a>
  <span class="Truncate-text">` + winDigest + `</span>
</li>
<li class="Box-row">
  <a href="/jiema123/URnetworkProxy/archive/refs/tags/v9.9.0.zip">Source code (zip)</a>
</li>
</ul>`
			_, _ = w.Write([]byte(html))
		case "/jiema123/URnetworkProxy/releases/download/v9.9.0/urnetd-linux-amd64.tar.gz":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(pkgBytes)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer webSrv.Close()
	s.upgradeWebBase = webSrv.URL

	snap, rel, asset, err := s.checkForUpgrade(context.Background(), "")
	if err != nil {
		t.Fatalf("checkForUpgrade with web fallback failed: %v", err)
	}
	if !snap.HasUpdate || snap.LatestVersion != "9.9.0" {
		t.Fatalf("unexpected snap after web fallback: %+v", snap)
	}
	if len(rel.Assets) != 4 {
		t.Fatalf("expected 4 parsed release assets (ignoring source code archive), got %d: %+v", len(rel.Assets), rel.Assets)
	}
	if asset == nil || asset.Name != "urnetd-linux-amd64.tar.gz" {
		t.Fatalf("unexpected selected asset: %+v", asset)
	}
	wantURL := webSrv.URL + "/jiema123/URnetworkProxy/releases/download/v9.9.0/urnetd-linux-amd64.tar.gz"
	if asset.BrowserDownloadURL != wantURL {
		t.Fatalf("asset URL = %q, want %q", asset.BrowserDownloadURL, wantURL)
	}
	if asset.Digest != linuxAMD64Digest {
		t.Fatalf("asset digest = %q, want %q", asset.Digest, linuxAMD64Digest)
	}

	// 验证 Web 回退拿到的资产 URL 与 SHA-256 摘要可直接走通下载校验与安装流程
	dstArchive := filepath.Join(dir, asset.Name)
	if err := s.downloadAndVerifyAsset(context.Background(), *asset, "", dstArchive); err != nil {
		t.Fatalf("downloadAndVerifyAsset on web fallback asset failed: %v", err)
	}
	targetExe := filepath.Join(dir, "urnetd")
	if err := os.WriteFile(targetExe, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := installLinuxFromTarGz(dstArchive, targetExe, true, nil, nil); err != nil {
		t.Fatalf("installLinuxFromTarGz from web fallback failed: %v", err)
	}
	if b, _ := os.ReadFile(targetExe); !strings.Contains(string(b), "v9.9.0") {
		t.Fatalf("targetExe not upgraded via web fallback: %q", string(b))
	}
}

