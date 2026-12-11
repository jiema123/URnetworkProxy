// urnetd — URnetwork 出口管理器（P0）
//
// 一个二进制 = HTTP API + 内嵌前端，只监听 127.0.0.1。
// 它不管代理协议本身，只做四件事：
//  1. 监管 socksproxy 子进程（一个地区一个进程，一个端口）
//  2. 切换地区（停旧起新，失败自动回滚）
//  3. 探测真实出口 IP（自己实现 SOCKS5 握手，不引第三方库）
//  4. 生成节点 URI / 二维码
//
// 编译：go build -o urnetd .
// 运行：./urnetd        # 默认监听 127.0.0.1:8877
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/skip2/go-qrcode"
)

// ---------- 配置 ----------

func home() string {
	h, _ := os.UserHomeDir()
	return h
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

// socksproxy 的文件名（Windows 带 .exe，不然 exec 找不到）
// Windows 上优先找 socksproxy.exe；也认没后缀的 socksproxy
// （旧版兜底路径本身就没写 .exe，用户手动拷过去常常没后缀）
func socksProxyNames() []string {
	if platformName() == "windows" {
		return []string{"socksproxy.exe", "socksproxy"}
	}
	return []string{"socksproxy"}
}

// 找 socksproxy 时探过的路径，报错时打印出来，省得用户猜
var binSearchPaths []string

func binSearchHint() string {
	if len(binSearchPaths) == 0 {
		return ""
	}
	return "（找过这些位置）:\n  " + strings.Join(binSearchPaths, "\n  ")
}

// 按「和 urnetd 同目录」→「app 包里的 Contents/Resources」→ PATH → 老版本固定目录 依次找。
// 不写死绝对路径，否则换机器/换用户名就找不到。
func defaultBinPath() string {
	names := socksProxyNames()
	var dirs []string
	if exe, err := os.Executable(); err == nil {
		if abs, err := filepath.Abs(exe); err == nil {
			exe = abs
		}
		dir := filepath.Dir(exe)
		dirs = append(dirs,
			dir,
			filepath.Join(dir, "..", "Resources"), // macOS .app：Contents/MacOS → Contents/Resources
			filepath.Join(dir, "..", "Resources", "bin"),
		)
	}
	// 老版本把 socksproxy 放在这个固定目录，作为最后兜底
	dirs = append(dirs, filepath.Join(home(), "Dev", "personal", "tools", "bin"))

	var cands []string
	for _, d := range dirs {
		for _, n := range names {
			cands = append(cands, filepath.Join(d, n))
		}
	}
	binSearchPaths = append(binSearchPaths, cands...)
	for _, p := range cands {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			binSearchPaths = append(binSearchPaths, "PATH: "+p)
			return p
		}
	}
	if len(cands) > 0 {
		return cands[0]
	}
	return names[0]
}

// authStateBroken 非空表示凭据文件读不了，这时不要拉 socksproxy（它会在内核里卡死）
var authStateBroken string

// appVersion 打在 release notes 和 banner 里，方便确认对方跑的是哪个版本
const appVersion = "1.3.2"

var (
	binPath    = env("URNET_BIN", defaultBinPath())
	authState  = env("URNET_AUTH_STATE", defaultAuthState())
	socksUser  = env("URNET_SOCKS_USER", "urnet")
	proxyPort  = envInt("URNET_PORT", 9999)
	listenAddr = env("URNETD_LISTEN", "127.0.0.1:8877")
	confFile   = env("URNETD_CONF", defaultConfPath())
	qrCache    = filepath.Join(os.TempDir(), "urnetd-qr.png")
)

// ---------- 状态 ----------

type Ring struct {
	mu    sync.Mutex
	lines []string
	max   int
}

func NewRing(max int) *Ring { return &Ring{max: max} }

func (r *Ring) Add(s string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, s)
	if len(r.lines) > r.max {
		r.lines = r.lines[len(r.lines)-r.max:]
	}
}

// note 记录 urnetd 自己的操作：既进环形日志（页面上能看到），
// 也打到 stdout（落进 /tmp/urnetd.log）。代理的输出量很大，
// 400 行的环形缓冲很快就会被冲掉，单独留一份才查得到。
// tailLog 取最近几条子进程输出，用在报错里
func (s *Server) tailLog(n int) string {
	lines := s.logs.Tail(n)
	if len(lines) == 0 {
		return ""
	}
	return "\nsocksproxy 最后的输出:\n  " + strings.Join(lines, "\n  ")
}

func (s *Server) note(msg string) {
	s.logs.Add(msg)
	fmt.Println(msg)
}

func (r *Ring) Tail(n int) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n <= 0 || n > len(r.lines) {
		n = len(r.lines)
	}
	out := make([]string, n)
	copy(out, r.lines[len(r.lines)-n:])
	return out
}

type Region struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type Server struct {
	opMu     sync.Mutex // 串行化 start/stop/switch/switchAccount（锁序：opMu -> hostedMu -> confMu -> mu）
	hostedMu sync.Mutex // 串行化托管代理创建、测试和清理
	huntMu   sync.Mutex // 仅保护内存中的半自动筛选状态（禁止在等待期间持有 hostedMu/opMu/confMu）

	mu                    sync.Mutex
	cmd                   *exec.Cmd
	done                  chan struct{}
	country               string
	running               bool
	ready                 bool
	busy                  bool
	lastErr               string
	pid                   int
	started               time.Time
	exitIP                string
	exitCity              string
	exitCC                string
	latency               int64
	probeErr              string
	crashes               int
	activeAccountID       string
	switchEpoch           uint64
	consecutiveProbeFails int
	lastProbeReconnectAt  time.Time
	lastAutoSwitchAt      time.Time
	autoSwitchHistory     []time.Time
	ignoreAuthWatchUntil  time.Time
	probeExitFn           func() (ipInfo, int64, error)
	probeWg               sync.WaitGroup

	logs *Ring

	rMu       sync.Mutex
	regions   []Region
	regionsAt time.Time

	hunt                   *hostedHuntRunner
	hostedDelayedMinAge    time.Duration
	hostedRateLimitWindow  time.Duration
	hostedCheckPause       time.Duration
	hostedMyIPInfoURL      string
	hostedHTTPSCheckURL    string
	hostedDownloadURL      string
	hostedTestHTTPClientFn func(*url.URL) *http.Client

	httpSrvMu sync.Mutex
	httpSrv   *http.Server

	upgradeMu            sync.Mutex // 仅保护内存中的在线升级状态（不与 opMu/confMu 嵌套）
	upgrade              UpgradeState
	upgradeHTTPClient    *http.Client
	upgradeWebBase       string
	upgradeGOOS          string
	upgradeGOARCH        string
	upgradeTargetBin     string
	upgradeSmokeCheckFn  func(string) error
	upgradeInstallFn     func(string, string, bool, func()) (string, error)
	upgradeRestartFn     func(string, string) error
	upgradeSkipStopProxy bool
}

func NewServer() *Server {
	s := &Server{logs: NewRing(400)}
	s.initUpgradeState()
	return s
}

type savedConf struct {
	Country    string `json:"country,omitempty"`
	Salt       string `json:"salt,omitempty"`
	PassHash   string `json:"passHash,omitempty"`
	PublicHost string `json:"publicHost,omitempty"`
	SocksPass  string `json:"socksPass,omitempty"`
	// 遗留单账号字段：首次迁移后会迁入 Accounts，并在设置面板密码后静态加密
	UserAuth                string                        `json:"userAuth,omitempty"`
	Password                string                        `json:"password,omitempty"`
	HostedProxy             hostedProxyState              `json:"hostedProxy,omitempty"`
	HostedCreateTimes       []time.Time                   `json:"hostedCreateTimes,omitempty"`
	ActiveAccountID         string                        `json:"activeAccountId,omitempty"`
	Accounts                []Account                     `json:"accounts,omitempty"`
	AutoSwitch              AutoSwitchPolicy              `json:"autoSwitch,omitempty"`
	AutoSwitchConfigured    bool                          `json:"autoSwitchConfigured,omitempty"`
	HostedByAccount         map[string]hostedAccountState `json:"hostedByAccount,omitempty"`
	UpgradePolicy           UpgradePolicy                 `json:"upgradePolicy,omitempty"`
	UpgradePolicyConfigured bool                          `json:"upgradePolicyConfigured,omitempty"`
}

var confMu sync.Mutex

// 老版本代码里写死的 SOCKS5 密码。只在升级已有的旧配置时沿用，
// 保证之前导入到客户端的节点不失效；新装用户一律随机生成。
const legacySocksPass = "0n1fTlEE71Yc76"

var (
	socksPassOnce sync.Once
	socksPassVal  string
)

// socksPassword 决定代理端口用哪个 SOCKS5 密码：环境变量 > 配置 > 新生成
func socksPassword() string {
	if v := os.Getenv("URNET_SOCKS_PASS"); v != "" {
		return v
	}
	socksPassOnce.Do(func() {
		_ = updateConf(func(c *savedConf) error {
			if c.SocksPass != "" {
				socksPassVal = c.SocksPass
				return nil
			}
			if c.PassHash != "" || c.Salt != "" {
				c.SocksPass = legacySocksPass
			} else {
				c.SocksPass = randomPassword(14)
			}
			socksPassVal = c.SocksPass
			return nil
		})
		if socksPassVal == "" {
			socksPassVal = legacySocksPass
		}
	})
	return socksPassVal
}

func loadConfLocked() savedConf {
	// 老版本把配置写在开发目录，发现旧文件就搬过来（密码等设置不丢）。
	// 只在用默认路径时迁移，避免把旧配置误灌进用户自己指定的 URNETD_CONF。
	if confFile == defaultConfPath() {
		if _, err := os.Stat(confFile); os.IsNotExist(err) {
			if legacy := legacyConfPath(); legacy != "" {
				if b, err := os.ReadFile(legacy); err == nil {
					var c savedConf
					if json.Unmarshal(b, &c) == nil {
						_ = saveConfLocked(c)
						return c
					}
				}
			}
		}
	}
	var c savedConf
	if b, err := os.ReadFile(confFile); err == nil {
		json.Unmarshal(b, &c)
	}
	return c
}

func saveConfLocked(c savedConf) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(confFile)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0o700)
	// 含口令哈希与账号凭据，临时文件原子写入并只给属主读写
	tmp := confFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0o600)
	if err := os.Rename(tmp, confFile); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Chmod(confFile, 0o600)
}

func loadConf() savedConf {
	confMu.Lock()
	defer confMu.Unlock()
	return loadConfLocked()
}

func saveConf(c savedConf) error {
	confMu.Lock()
	defer confMu.Unlock()
	return saveConfLocked(c)
}

func updateConf(fn func(*savedConf) error) error {
	confMu.Lock()
	defer confMu.Unlock()
	c := loadConfLocked()
	if err := fn(&c); err != nil {
		return err
	}
	return saveConfLocked(c)
}

// 出口选择里「让网络挑最好的」用这个哨兵值存盘；展示时翻成中文
const bestCountry = "__best__"
const bestLabel = "最佳可用"

func isBestPick(c string) bool { return c == bestCountry || c == bestLabel }

func countryLabel(c string) string {
	if isBestPick(c) {
		return bestLabel
	}
	return c
}

// 老的 socksproxy 没有 --best-available，探测一次缓存结果
var bestProbeDone, bestProbeOK bool

func supportsBestAvailable() bool {
	if bestProbeDone {
		return bestProbeOK
	}
	bestProbeDone = true
	if _, err := os.Stat(binPath); err != nil {
		return false
	}
	out, _ := exec.Command(binPath, "--help").CombinedOutput()
	if len(out) == 0 {
		out, _ = exec.Command(binPath, "-h").CombinedOutput()
	}
	bestProbeOK = strings.Contains(string(out), "best-available")
	return bestProbeOK
}

func loadCountry() string {
	if c := loadConf(); c.Country != "" {
		return c.Country
	}
	return "Japan"
}

// saveCountry 必须是读-改-写：早先直接覆盖整个结构体会把口令字段冲掉
func saveCountry(country string) {
	_ = updateConf(func(c *savedConf) error {
		c.Country = country
		return nil
	})
}

// ---------- 端口与地址工具 ----------

func portBusy(port int) bool {
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 700*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// addrBusy 判断某个监听地址的端口上是否已经有服务
func addrBusy(addr string) bool {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 700*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// 排除 Clash / Surge 之类 TUN 的假 IP 与链路本地地址
func isBadIP(s string) bool {
	return strings.HasPrefix(s, "198.18.") || strings.HasPrefix(s, "198.19.") ||
		strings.HasPrefix(s, "169.254.") || s == "" || s == "<nil>"
}

func lanAddrs() (primary string, all []string) {
	primary = primaryIP()
	ifaces, err := net.Interfaces()
	if err != nil {
		return primary, []string{primary}
	}
	for _, ifc := range ifaces {
		if ignoreIface(ifc.Name) {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipn.IP.To4()
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			s := ip.String()
			if isBadIP(s) {
				continue // Clash 等 TUN 的假 IP
			}
			all = append(all, s)
		}
	}
	if primary != "" && !isBadIP(primary) {
		found := false
		for _, a := range all {
			if a == primary {
				found = true
			}
		}
		if !found {
			all = append([]string{primary}, all...)
		} else {
			sort.SliceStable(all, func(i, j int) bool { return all[i] == primary && all[j] != primary })
		}
	}
	if len(all) == 0 && primary != "" {
		all = []string{primary}
	}
	return primary, all
}

// ---------- JWT ----------

func jwtDaysLeft() int {
	tok, err := readByJwt(NewServer().activeAccountAuthPath())
	if err != nil {
		return -1
	}
	info, err := decodeJwt(tok)
	if err != nil {
		return -1
	}
	return info.DaysLeft
}

// ---------- 极简 SOCKS5 客户端（用户名/密码认证） ----------

func socks5Dial(proxyAddr, user, pass, host string, port int, timeout time.Duration) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, timeout)
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(timeout))
	fail := func(e error) (net.Conn, error) { conn.Close(); return nil, e }

	// greeting: 5, 2 methods: no-auth + user/pass
	if _, err := conn.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
		return fail(err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return fail(err)
	}
	if buf[0] != 0x05 {
		return fail(errors.New("socks 版本不匹配"))
	}
	switch buf[1] {
	case 0x00: // 无需认证
	case 0x02: // RFC1929
		req := []byte{0x01, byte(len(user))}
		req = append(req, user...)
		req = append(req, byte(len(pass)))
		req = append(req, pass...)
		if _, err := conn.Write(req); err != nil {
			return fail(err)
		}
		rep := make([]byte, 2)
		if _, err := io.ReadFull(conn, rep); err != nil {
			return fail(err)
		}
		if rep[1] != 0x00 {
			return fail(errors.New("socks 认证失败"))
		}
	default:
		return fail(fmt.Errorf("socks 不支持的认证方式 %d", buf[1]))
	}

	// CONNECT（域名交给代理端解析）
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, host...)
	req = append(req, byte(port>>8), byte(port&0xff))
	if _, err := conn.Write(req); err != nil {
		return fail(err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return fail(err)
	}
	if head[1] != 0x00 {
		return fail(fmt.Errorf("socks CONNECT 被拒绝，code=%d", head[1]))
	}
	// 吃掉绑定地址
	var skip int
	switch head[3] {
	case 0x01:
		skip = 4
	case 0x04:
		skip = 16
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return fail(err)
		}
		skip = int(l[0])
	default:
		return fail(errors.New("socks 回复地址类型未知"))
	}
	if _, err := io.ReadFull(conn, make([]byte, skip+2)); err != nil {
		return fail(err)
	}
	conn.SetDeadline(time.Time{})
	return conn, nil
}

type ipInfo struct {
	IP      string `json:"ip"`
	City    string `json:"city"`
	Country string `json:"country"`
}

type probeEndpoint struct {
	URL    string
	Format string // "bringyour" | "ipinfo" | "ipify"
}

var defaultProbeEndpoints = []probeEndpoint{
	{URL: "https://api.bringyour.com/my-ip-info", Format: "bringyour"},
	{URL: "https://ipinfo.io/json", Format: "ipinfo"},
	{URL: "https://api.ipify.org?format=json", Format: "ipify"},
}

var (
	probeExitEndpoints   = defaultProbeEndpoints
	probeExitTransportFn func() http.RoundTripper
)

func probeSingleEndpoint(client *http.Client, ep probeEndpoint) (ipInfo, int64, error) {
	start := time.Now()
	resp, err := client.Get(ep.URL)
	if err != nil {
		return ipInfo{}, 0, fmt.Errorf("%s: %w", ep.Format, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return ipInfo{}, 0, fmt.Errorf("%s: HTTP %d", ep.Format, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16384))
	if err != nil {
		return ipInfo{}, 0, fmt.Errorf("%s: %w", ep.Format, err)
	}
	var info ipInfo
	switch ep.Format {
	case "bringyour":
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
			} `json:"info"`
		}
		if err := json.Unmarshal(body, &data); err != nil {
			return ipInfo{}, 0, fmt.Errorf("%s: %w", ep.Format, err)
		}
		info.IP = strings.TrimSpace(data.Info.IP)
		info.City = strings.TrimSpace(data.Info.Location.City)
		info.Country = strings.TrimSpace(data.Info.Location.Country.Name)
		if info.Country == "" {
			info.Country = strings.TrimSpace(data.Info.Location.Country.Code)
		}
	case "ipify":
		var data struct {
			IP string `json:"ip"`
		}
		if err := json.Unmarshal(body, &data); err != nil {
			return ipInfo{}, 0, fmt.Errorf("%s: %w", ep.Format, err)
		}
		info.IP = strings.TrimSpace(data.IP)
	default:
		if err := json.Unmarshal(body, &info); err != nil {
			return ipInfo{}, 0, fmt.Errorf("%s: %w", ep.Format, err)
		}
		info.IP = strings.TrimSpace(info.IP)
		info.City = strings.TrimSpace(info.City)
		info.Country = strings.TrimSpace(info.Country)
	}
	if info.IP == "" {
		return ipInfo{}, 0, fmt.Errorf("%s: empty ip", ep.Format)
	}
	return info, time.Since(start).Milliseconds(), nil
}

func probeExit() (ipInfo, int64, error) {
	var tr http.RoundTripper
	if probeExitTransportFn != nil {
		tr = probeExitTransportFn()
	} else {
		proxyAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(proxyPort))
		tr = &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				h, p, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				pn, _ := strconv.Atoi(p)
				return socks5Dial(proxyAddr, socksUser, socksPassword(), h, pn, 10*time.Second)
			},
		}
	}
	client := &http.Client{Transport: tr, Timeout: 12 * time.Second}
	endpoints := probeExitEndpoints
	if len(endpoints) == 0 {
		endpoints = defaultProbeEndpoints
	}

	var errs []string
	for _, ep := range endpoints {
		info, ms, err := probeSingleEndpoint(client, ep)
		if err == nil {
			return info, ms, nil
		}
		errs = append(errs, err.Error())
	}
	if len(errs) == 0 {
		return ipInfo{}, 0, errors.New("未配置出口探测源")
	}
	return ipInfo{}, 0, errors.New(strings.Join(errs, "; "))
}

// ---------- 进程管理 ----------

func (s *Server) pump(r io.Reader, readyCh chan struct{}) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 256*1024)
	once := sync.Once{}
	for sc.Scan() {
		line := sc.Text()
		s.logs.Add(line)
		// 同时打到 urnetd 自己的 stdout：app / 重定向日志里也能查
		fmt.Println("[socksproxy] " + line)
		if strings.Contains(line, "socks5 server is listening") {
			once.Do(func() { close(readyCh) })
		}
	}
}

func (s *Server) killExternal() {
	// 端口被脚本或旧进程占着时清掉它（平台各自实现）
	if killSquatters(binPath) {
		time.Sleep(600 * time.Millisecond)
	}
}

func (s *Server) startLocked(country string) error {
	if _, err := os.Stat(binPath); err != nil {
		return fmt.Errorf("找不到 socksproxy: %s%s\n把 socksproxy 放到 urnetd 旁边（同一目录），或用 URNET_BIN 指定", binPath, binSearchHint())
	}
	activeAuth := s.activeAccountAuthPath()
	if authStateBroken != "" && activeAuth == authState {
		return fmt.Errorf("凭据文件读不了（%s）。\n"+
			"macOS 不让读另一个 App 容器里的文件，代理没法启动。解决办法：\n"+
			"  1) Finder 里按 Cmd+Shift+G，打开 %s\n"+
			"     把 .auth_state 复制到 %s\n"+
			"  2) 或者给 URnetwork Console 开「完全磁盘访问」后重启 App\n"+
			"  3) 也可以在面板「节点 → 换凭据」用一次性授权码登录",
			authStateBroken, filepath.Dir(activeAuth), filepath.Join(filepath.Dir(confFile), "auth_state"))
	}
	if _, err := os.Stat(activeAuth); err != nil {
		return fmt.Errorf("找不到 auth_state: %s\n%s", activeAuth, authStateHint())
	}
	if portBusy(proxyPort) {
		s.note("[urnetd] 端口 " + strconv.Itoa(proxyPort) + " 被占用，尝试清理旧进程")
		s.killExternal()
		if portBusy(proxyPort) {
			return fmt.Errorf("端口 %d 仍被占用，请先手动停掉", proxyPort)
		}
	}

	args := []string{
		"--auth-state", activeAuth,
		"--addr", fmt.Sprintf("0.0.0.0:%d", proxyPort),
		"--socks-user", socksUser,
		"--socks-password", socksPassword(),
	}
	if isBestPick(country) {
		if !supportsBestAvailable() {
			return fmt.Errorf("当前 socksproxy 不支持 --best-available，请换成 1.1.5 及以后的打包版本")
		}
		args = append(args, "--best-available")
	} else {
		args = append(args, "--country", country)
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		return err
	}
	cmd := exec.Command(binPath, args...)
	cmd.Stdout = pw
	cmd.Stderr = pw
	setProcAttr(cmd)
	if err := cmd.Start(); err != nil {
		pw.Close()
		pr.Close()
		return err
	}
	pw.Close()

	readyCh := make(chan struct{})
	go s.pump(pr, readyCh)
	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()

	select {
	case <-readyCh:
	case err := <-waitCh:
		pr.Close()
		if err != nil {
			return fmt.Errorf("socksproxy 在启动完成前退出（%v）%s", err, s.tailLog(12))
		}
		return fmt.Errorf("socksproxy 在启动完成前退出%s", s.tailLog(12))
	case <-time.After(25 * time.Second):
		stopProc(cmd, true)
		pr.Close()
		logs := s.tailLog(8)
		if strings.Contains(logs, "get locations failed") || strings.Contains(logs, "err=EOF") {
			return errors.New("启动超时：socksproxy 已读到凭据，但启动阶段请求 URnetwork API 失败（日志含 EOF）。请先检查网络/DNS/VPN/防火墙是否能访问 api.bringyour.com；这不是 auth_state 文件权限错误。" + logs)
		}
		return errors.New("启动超时，socksproxy 在 25 秒内没有报告监听状态。若没有 API 错误输出，macOS 跨 App 容器权限可能导致读取 auth_state 卡住。\n" +
			"解决办法（选一个）：\n" +
			"  1) 把下面这个文件复制到 " + filepath.Join(filepath.Dir(confFile), "auth_state") + "，再重启 App：\n" +
			"     " + authState + "\n" +
			"  2) 系统设置 → 隐私与安全性 → 完全磁盘访问，把 URnetwork Console 加进去并勾选\n" +
			"  3) 面板「节点 → 换凭据」里用一次性授权码登录" + logs)
	}

	done := make(chan struct{})
	s.mu.Lock()
	s.cmd = cmd
	s.done = done
	s.pid = cmd.Process.Pid
	s.country = country
	s.running = true
	s.ready = true
	s.started = time.Now()
	s.exitIP, s.exitCity, s.exitCC, s.latency = "", "", "", 0
	s.lastErr = ""
	s.consecutiveProbeFails = 0
	if s.activeAccountID == "" {
		s.mu.Unlock()
		c := loadConf()
		s.mu.Lock()
		if s.activeAccountID == "" {
			s.activeAccountID = c.ActiveAccountID
		}
	}
	epoch := s.switchEpoch
	acctID := s.activeAccountID
	s.mu.Unlock()

	saveCountry(country)
	s.note("[urnetd] 已启动 " + country + "，pid " + strconv.Itoa(cmd.Process.Pid))

	// 唯一的 Wait 点：进程退出后释放管道并更新状态
	go func() {
		<-waitCh
		pr.Close()
		close(done)
		s.handleProxyExit(cmd, epoch, acctID, country)
	}()

	s.probeWg.Add(1)
	go func() {
		defer s.probeWg.Done()
		s.refreshExit()
	}()
	return nil
}

func (s *Server) refreshExit() {
	probeFn := s.probeExitFn
	if probeFn == nil {
		probeFn = probeExit
	}
	s.mu.Lock()
	epochBefore := s.switchEpoch
	s.mu.Unlock()

	info, ms, err := probeFn()
	var thresholdAcct string
	var failCount int

	s.mu.Lock()
	if s.switchEpoch != epochBefore {
		s.mu.Unlock()
		return
	}
	if err != nil {
		// 探测失败只是暂时现象（建连中、切换中），不写进 lastErr，
		// 否则界面上会一直挂着一条已经过期的错误。
		s.probeErr = err.Error()
		if s.running && s.ready && !s.busy {
			s.consecutiveProbeFails++
			failCount = s.consecutiveProbeFails
			thresholdAcct = s.activeAccountID
		}
		s.mu.Unlock()

		policy := normalizePolicy(loadConf().AutoSwitch, loadConf().AutoSwitchConfigured)
		if thresholdAcct != "" && policy.Enabled && failCount >= policy.ProbeFailThreshold {
			go s.handleProbeThreshold(thresholdAcct, failCount)
		}
		return
	}
	s.exitIP = info.IP
	s.exitCity = info.City
	s.exitCC = info.Country
	s.latency = ms
	s.probeErr = ""
	s.lastErr = ""
	s.consecutiveProbeFails = 0
	acctID := s.activeAccountID
	s.mu.Unlock()

	if acctID != "" {
		s.clearAccountTransientHealth(acctID)
	}
}

func (s *Server) stopLocked() {
	s.mu.Lock()
	cmd := s.cmd
	done := s.done
	s.cmd = nil
	s.done = nil
	s.running = false
	s.ready = false
	s.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return
	}
	stopProc(cmd, false)
	if done != nil {
		select {
		case <-done:
		case <-time.After(6 * time.Second):
			stopProc(cmd, true)
			<-done
		}
	}
	s.mu.Lock()
	s.pid = 0
	s.mu.Unlock()
	s.note("[urnetd] 已停止")
}

// Switch 是用户触发的切换：清零崩溃计数后走完整流程
func (s *Server) Switch(country string) {
	s.mu.Lock()
	s.crashes = 0
	s.mu.Unlock()
	s.switchTo(country)
}

func (s *Server) switchTo(country string) {
	s.opMu.Lock()
	defer s.opMu.Unlock()

	s.mu.Lock()
	s.busy = true
	prev := s.country
	s.lastErr = ""
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.busy = false
		s.mu.Unlock()
	}()

	s.stopLocked()
	time.Sleep(400 * time.Millisecond)

	if err := s.startLocked(country); err != nil {
		s.mu.Lock()
		s.lastErr = err.Error()
		s.mu.Unlock()
		s.note("[urnetd] 切换到 " + country + " 失败: " + err.Error())
		if prev != "" && prev != country {
			s.note("[urnetd] 回滚到 " + prev)
			if err2 := s.startLocked(prev); err2 != nil {
				s.note("[urnetd] 回滚也失败: " + err2.Error())
			}
		}
		return
	}
	time.Sleep(700 * time.Millisecond)
	s.refreshExit()
}

// ---------- 地区列表 ----------

func (s *Server) loadRegions(force bool) ([]Region, error) {
	s.rMu.Lock()
	if !force && time.Since(s.regionsAt) < 10*time.Minute && len(s.regions) > 0 {
		out := s.regions
		s.rMu.Unlock()
		return out, nil
	}
	s.rMu.Unlock()

	acctID, tok, _, err := s.activeAccountAndToken()
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequest(http.MethodGet, apiBaseURL()+"/network/provider-locations", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := (&http.Client{Timeout: 25 * time.Second}).Do(req)
	if err != nil {
		return nil, classifyNetworkError(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))

	var payload struct {
		Locations []struct {
			Type  string `json:"location_type"`
			Name  string `json:"name"`
			Count int    `json:"provider_count"`
		} `json:"locations"`
		Error *struct {
			Message             string `json:"message"`
			ClientLimitExceeded bool   `json:"client_limit_exceeded"`
			UpgradeRequired     bool   `json:"upgrade_required"`
		} `json:"error"`
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = json.Unmarshal(body, &payload)
		msg := ""
		var cl, ur bool
		if payload.Error != nil {
			msg = payload.Error.Message
			cl = payload.Error.ClientLimitExceeded
			ur = payload.Error.UpgradeRequired
		}
		ae := classifyHTTPAPIError(resp.StatusCode, msg, cl, ur)
		if ae.Kind == errKindAuthInvalid || ae.Kind == errKindBanned || ae.Kind == errKindRateLimited {
			go s.maybeAutoSwitch(acctID, "load_regions_"+ae.Kind, ae.Kind)
		}
		return nil, ae
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, err
	}
	if payload.Error != nil && payload.Error.Message != "" {
		ae := classifyHTTPAPIError(resp.StatusCode, payload.Error.Message, payload.Error.ClientLimitExceeded, payload.Error.UpgradeRequired)
		if ae.Kind == errKindAuthInvalid || ae.Kind == errKindBanned || ae.Kind == errKindRateLimited {
			go s.maybeAutoSwitch(acctID, "load_regions_"+ae.Kind, ae.Kind)
		}
		return nil, ae
	}
	var out []Region
	for _, l := range payload.Locations {
		if l.Type == "country" {
			out = append(out, Region{Name: l.Name, Count: l.Count})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })

	s.rMu.Lock()
	s.regions = out
	s.regionsAt = time.Now()
	s.rMu.Unlock()
	return out, nil
}

// ---------- 二维码 ----------

func makeQR(uri string) error {
	// 纯 Go 实现，不再依赖 python3 / qrencode，打包成 app 也能独立工作
	png, err := qrcode.Encode(uri, qrcode.Medium, 560)
	if err != nil {
		return err
	}
	return os.WriteFile(qrCache, png, 0o644)
}

// ---------- HTTP ----------

func (s *Server) nodeURI(host string) string {
	s.mu.Lock()
	c := s.country
	s.mu.Unlock()
	if c == "" {
		c = "unknown"
	}
	name := strings.ReplaceAll("URnetwork-"+c, " ", "%20")
	return fmt.Sprintf("socks5://%s:%s@%s:%d#%s", socksUser, socksPassword(), host, proxyPort, name)
}

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	primary, addrs := lanAddrs()
	conf := loadConf()
	activeID, activeAlias, activeAuth := resolveAccountFromConf(conf, "")
	days := -1
	if tok, err := readByJwt(activeAuth); err == nil {
		if info, err := decodeJwt(tok); err == nil {
			days = info.DaysLeft
		}
	}
	policy := normalizePolicy(conf.AutoSwitch, conf.AutoSwitchConfigured)
	upg := s.getUpgradeSnapshot()

	s.mu.Lock()
	state := map[string]any{
		"version":           appVersion,
		"hasUpdate":         upg.HasUpdate,
		"latestVersion":     upg.LatestVersion,
		"country":           countryLabel(s.country),
		"best":              isBestPick(s.country),
		"bestSupported":     supportsBestAvailable(),
		"authState":         activeAuth,
		"authLocal":         filepath.Join(filepath.Dir(confFile), "auth_state"),
		"activeAccountId":   activeID,
		"activeAccount":     activeAlias,
		"accountCount":      len(conf.Accounts),
		"autoSwitchEnabled": policy.Enabled,
		"running":           s.running,
		"ready":             s.ready,
		"busy":              s.busy,
		"pid":               s.pid,
		"port":              proxyPort,
		"exitIp":            s.exitIP,
		"exitCity":          s.exitCity,
		"exitCC":            s.exitCC,
		"latencyMs":         s.latency,
		"lastErr":           s.lastErr,
		"probeErr":          s.probeErr,
		"primary":           primary,
		"addrs":             addrs,
		"jwtDays":           days,
		"canPush":           supportsAppImport(),
		"platform":          platformName(),
		"publicHost":        conf.PublicHost,
		"nodeHost":          nodeHostFrom(""),
	}
	if !s.started.IsZero() {
		state["uptimeSec"] = int(time.Since(s.started).Seconds())
	}
	s.mu.Unlock()

	s.rMu.Lock()
	state["regionCount"] = len(s.regions)
	s.rMu.Unlock()

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(state)
}

func (s *Server) handleRegions(w http.ResponseWriter, r *http.Request) {
	list, err := s.loadRegions(r.URL.Query().Get("refresh") == "1")
	if err != nil {
		w.WriteHeader(502)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(list)
}

func (s *Server) handleSwitch(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	var body struct {
		Country string `json:"country"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Country) == "" {
		w.WriteHeader(400)
		json.NewEncoder(w).Encode(map[string]string{"error": "缺少 country"})
		return
	}
	s.mu.Lock()
	busy := s.busy
	s.mu.Unlock()
	if busy {
		w.WriteHeader(409)
		json.NewEncoder(w).Encode(map[string]string{"error": "正在切换，请稍候"})
		return
	}
	go s.Switch(strings.TrimSpace(body.Country))
	json.NewEncoder(w).Encode(map[string]any{"ok": true, "started": body.Country})
}

func (s *Server) Stop() {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.stopLocked()
}

func (s *Server) setHTTPServer(srv *http.Server) {
	s.httpSrvMu.Lock()
	s.httpSrv = srv
	s.httpSrvMu.Unlock()
}

func (s *Server) closeHTTP() {
	s.httpSrvMu.Lock()
	srv := s.httpSrv
	s.httpSrvMu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
}

func (s *Server) handleStop(w http.ResponseWriter, r *http.Request) {
	s.Stop()
	json.NewEncoder(w).Encode(map[string]any{"ok": true})
}

func (s *Server) handleStart(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	busy := s.busy
	running := s.running
	c := s.country
	s.mu.Unlock()
	if busy || running {
		w.WriteHeader(409)
		json.NewEncoder(w).Encode(map[string]string{"error": "已在运行或正在切换"})
		return
	}
	if c == "" {
		c = loadCountry()
	}
	go s.Switch(c)
	json.NewEncoder(w).Encode(map[string]any{"ok": true, "country": c})
}

// ---------- 对外地址（远端部署时手机要用的那个地址） ----------

var (
	pubMu  sync.Mutex
	pubVal string
	pubAt  time.Time
)

// publicIP 问公共接口要本机的公网出口 IP（直连，不走自己的代理）
func publicIP() string {
	pubMu.Lock()
	defer pubMu.Unlock()
	if pubVal != "" && time.Since(pubAt) < 10*time.Minute {
		return pubVal
	}
	resp, err := (&http.Client{Timeout: 6 * time.Second}).Get("https://api.ipify.org")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
	ip := strings.TrimSpace(string(b))
	if net.ParseIP(ip) == nil {
		return ""
	}
	pubVal, pubAt = ip, time.Now()
	return ip
}

// configuredHost 取配置里的对外地址，auto 表示自动查公网 IP
func configuredHost() string {
	h := os.Getenv("URNET_PUBLIC_HOST")
	if h == "" {
		h = loadConf().PublicHost
	}
	if h == "auto" {
		return publicIP()
	}
	return h
}

// nodeHostFrom 决定二维码/URI 里写哪个地址：
// 显式传入 > 配置的对外地址 > 默认路由网卡地址
func nodeHostFrom(explicit string) string {
	if explicit != "" {
		return explicit
	}
	if h := configuredHost(); h != "" {
		return h
	}
	primary, _ := lanAddrs()
	return primary
}

func isHostname(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if part == "" || len(part) > 63 {
			return false
		}
		for _, r := range part {
			ok := r == '-' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
			if !ok {
				return false
			}
		}
	}
	return true
}

func (s *Server) handlePublicHost(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method == "POST" {
		var body struct {
			Host string `json:"host"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": "参数错误"})
			return
		}
		h := strings.TrimSpace(body.Host)
		if h != "" && h != "auto" && net.ParseIP(h) == nil && !isHostname(h) {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": "不是合法的 IP 或域名"})
			return
		}
		if err := updateConf(func(c *savedConf) error {
			c.PublicHost = h
			return nil
		}); err != nil {
			w.WriteHeader(500)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
	}
	json.NewEncoder(w).Encode(map[string]string{
		"publicHost": loadConf().PublicHost,
		"effective":  configuredHost(),
	})
}

func (s *Server) handleNode(w http.ResponseWriter, r *http.Request) {
	host := nodeHostFrom(r.URL.Query().Get("host"))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(map[string]string{"uri": s.nodeURI(host), "host": host})
}

func (s *Server) handleQR(w http.ResponseWriter, r *http.Request) {
	host := nodeHostFrom(r.URL.Query().Get("host"))
	uri := s.nodeURI(host)
	if err := makeQR(uri); err != nil {
		w.WriteHeader(501)
		w.Write([]byte(err.Error()))
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	http.ServeFile(w, r, qrCache)
}

// 本机一键导入：Shadowrocket 注册了 socks5:// scheme，
// 用 open 把 URI 交给系统即可弹出「添加节点」确认框。
func (s *Server) handlePush(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	host := nodeHostFrom(r.URL.Query().Get("host"))
	uri := s.nodeURI(host)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if !supportsAppImport() {
		w.WriteHeader(501)
		json.NewEncoder(w).Encode(map[string]string{
			"error": "当前系统没有可直接导入的代理客户端，请扫码或用复制 URI",
			"uri":   uri,
		})
		return
	}
	if err := openURL(uri); err != nil {
		w.WriteHeader(500)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error(), "uri": uri})
		return
	}
	s.note("[urnetd] 已推送到 Shadowrocket: " + host)
	json.NewEncoder(w).Encode(map[string]any{"ok": true, "uri": uri})
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method == "POST" {
		var body struct {
			Token string `json:"token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": "参数错误"})
			return
		}
		jwt, ok := extractJwt(body.Token)
		if !ok {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": "没有识别到 JWT，请粘贴完整 token 或 .auth_state 内容"})
			return
		}
		info, err := s.syncActiveCredentialFromAPI("import", jwt, "", "", false, false)
		if err != nil {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		// 换凭据后必须重启代理，否则新 token 不会被用上
		s.mu.Lock()
		c := s.country
		s.mu.Unlock()
		if c == "" {
			c = loadCountry()
		}
		go s.Switch(c)
		s.note("[urnetd] 凭据已更新，重启代理以生效")
		json.NewEncoder(w).Encode(map[string]any{
			"ok":         true,
			"expiresAt":  info.ExpiresAt.Format("2006-01-02 15:04"),
			"daysLeft":   info.DaysLeft,
			"expired":    info.Expired,
			"network":    info.NetworkName,
			"restarting": true,
		})
		return
	}

	activePath := s.activeAccountAuthPath()
	info, tok, err := tokenStatusForPath(activePath)
	c := loadConf()
	hasCred := c.UserAuth != ""
	uaDisplay := maskUserAuth(c.UserAuth)
	if idx := findAccountIndex(c.Accounts, c.ActiveAccountID); idx >= 0 {
		hasCred = c.Accounts[idx].UserAuth != "" && c.Accounts[idx].Password != ""
		uaDisplay = maskUserAuth(c.Accounts[idx].UserAuth)
	}
	if err != nil {
		json.NewEncoder(w).Encode(map[string]any{"valid": false, "error": err.Error(), "path": activePath, "hasCred": hasCred})
		return
	}
	json.NewEncoder(w).Encode(map[string]any{
		"valid":     !info.Expired,
		"expiresAt": info.ExpiresAt.Format("2006-01-02 15:04"),
		"daysLeft":  info.DaysLeft,
		"network":   info.NetworkName,
		"finger":    fingerprint(tok),
		"path":      activePath,
		"hasCred":   hasCred,
		"userAuth":  uaDisplay,
	})
}

func (s *Server) handleAuthCode(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	var body struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(400)
		json.NewEncoder(w).Encode(map[string]string{"error": "参数错误"})
		return
	}
	jwt, err := authCodeLoginFn(body.Code)
	if err != nil {
		s.note("[urnetd] 授权码登录失败: " + err.Error())
		w.WriteHeader(400)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	info, err := s.syncActiveCredentialFromAPI("auth_code", jwt, "", "", false, false)
	if err != nil {
		w.WriteHeader(500)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	s.mu.Lock()
	country := s.country
	s.mu.Unlock()
	if country == "" {
		country = loadCountry()
	}
	go s.Switch(country)
	s.note("[urnetd] 授权码登录成功，凭据已更新（剩 " + strconv.Itoa(info.DaysLeft) + " 天）")
	json.NewEncoder(w).Encode(map[string]any{
		"ok":        true,
		"network":   info.NetworkName,
		"expiresAt": info.ExpiresAt.Format("2006-01-02 15:04"),
		"daysLeft":  info.DaysLeft,
	})
}

func (s *Server) handleLoginCred(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	var body struct {
		UserAuth string `json:"userAuth"`
		Password string `json:"password"`
		Remember bool   `json:"remember"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(400)
		json.NewEncoder(w).Encode(map[string]string{"error": "参数错误"})
		return
	}
	body.UserAuth = strings.TrimSpace(body.UserAuth)
	if body.UserAuth == "" || body.Password == "" {
		w.WriteHeader(400)
		json.NewEncoder(w).Encode(map[string]string{"error": "账号和密码都要填"})
		return
	}
	jwt, network, err := passwordLoginFn(body.UserAuth, body.Password)
	if err != nil {
		s.note("[urnetd] 账号密码登录失败: " + err.Error())
		w.WriteHeader(400)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	info, err := s.syncActiveCredentialFromAPI("password", jwt, body.UserAuth, body.Password, body.Remember, true)
	if err != nil {
		w.WriteHeader(500)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	s.mu.Lock()
	country := s.country
	s.mu.Unlock()
	if country == "" {
		country = loadCountry()
	}
	go s.Switch(country)
	s.note("[urnetd] 账号密码登录成功，凭据已更新（" + network + "）")
	json.NewEncoder(w).Encode(map[string]any{
		"ok":        true,
		"network":   network,
		"expiresAt": info.ExpiresAt.Format("2006-01-02 15:04"),
		"daysLeft":  info.DaysLeft,
		"remember":  body.Remember,
	})
}

// 面板上的「停止并退出」：停掉代理后整个进程退出。
// 注意：如果装了开机自启（launchd / systemd 的 KeepAlive），会被重新拉起，
// 那种情况下要先 uninstall 才停得掉。
func (s *Server) handleShutdown(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(map[string]any{"ok": true, "bye": true})
	s.note("[urnetd] 收到退出请求，正在停止")
	go func() {
		time.Sleep(200 * time.Millisecond)
		s.stopHostedHunt()
		s.opMu.Lock()
		s.stopLocked()
		s.opMu.Unlock()
		time.Sleep(300 * time.Millisecond)
		os.Exit(0)
	}()
}

// ---------- Clash / mihomo 订阅 ----------

func yamlQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

//go:embed assets/mihomo_rules.yaml.gz
var mihomoRulesGZ []byte

var (
	mihomoRulesOnce sync.Once
	mihomoRulesText string
	mihomoRulesErr  error
	mihomoRulesFn   = loadMihomoRules
)

func decompressMihomoRules(gz []byte) (string, error) {
	r, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return "", err
	}
	defer r.Close()
	b, err := io.ReadAll(r)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func loadMihomoRules() (string, error) {
	mihomoRulesOnce.Do(func() {
		mihomoRulesText, mihomoRulesErr = decompressMihomoRules(mihomoRulesGZ)
	})
	return mihomoRulesText, mihomoRulesErr
}

func mihomoClientHeader(client string) string {
	switch strings.ToLower(strings.TrimSpace(client)) {
	case "clash":
		return "# Client: Clash Verge Rev"
	case "flclash":
		return "# Client: FlClash"
	default:
		return "# Client: Mihomo (Clash Verge Rev / FlClash)"
	}
}

// renderMihomoConfigWithGroups 生成统一基础模板（头部注释 + Mihomo DNS/通用配置 + 节点列表 + 策略组 + 内置 7.6 万条规则）。
func renderMihomoConfigWithGroups(client, subtitle, proxyEntriesYAML, proxyGroupsYAML string) string {
	rules, rulesErr := mihomoRulesFn()
	var b strings.Builder
	b.Grow(len(rules) + len(proxyEntriesYAML) + len(proxyGroupsYAML) + 1024)
	b.WriteString(mihomoClientHeader(client) + "\n")
	if subtitle != "" {
		if !strings.HasPrefix(subtitle, "#") {
			b.WriteString("# ")
		}
		b.WriteString(subtitle + "\n\n")
	} else {
		b.WriteByte('\n')
	}
	b.WriteString("mixed-port: 7897\n")
	b.WriteString("allow-lan: false\n")
	b.WriteString("mode: rule\n")
	b.WriteString("log-level: info\n")
	b.WriteString("ipv6: false\n")
	b.WriteString("unified-delay: true\n\n")
	b.WriteString("profile:\n")
	b.WriteString("  store-selected: true\n\n")
	b.WriteString("dns:\n")
	b.WriteString("  enable: true\n")
	b.WriteString("  ipv6: false\n")
	b.WriteString("  enhanced-mode: fake-ip\n")
	b.WriteString("  respect-rules: true\n")
	b.WriteString("  default-nameserver:\n")
	b.WriteString("    - 223.5.5.5\n")
	b.WriteString("    - 119.29.29.29\n")
	b.WriteString("  nameserver:\n")
	b.WriteString("    - https://dns.alidns.com/dns-query\n")
	b.WriteString("    - https://doh.pub/dns-query\n")
	b.WriteString("  proxy-server-nameserver:\n")
	b.WriteString("    - 223.5.5.5\n")
	b.WriteString("    - 119.29.29.29\n\n")
	b.WriteString("proxies:\n")
	b.WriteString(proxyEntriesYAML)
	if !strings.HasSuffix(proxyEntriesYAML, "\n") {
		b.WriteByte('\n')
	}
	b.WriteString("proxy-groups:\n")
	b.WriteString(proxyGroupsYAML)
	if !strings.HasSuffix(proxyGroupsYAML, "\n") {
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	if rulesErr == nil && rules != "" {
		b.WriteString(rules)
		if !strings.HasSuffix(rules, "\n") {
			b.WriteByte('\n')
		}
	} else {
		b.WriteString("rules:\n")
		b.WriteString("  - MATCH,Proxy\n")
	}
	return b.String()
}

// renderMihomoConfig 生成统一基础模板（单节点便捷封装）。
func renderMihomoConfig(client, subtitle, nodeName, proxyEntryYAML string) string {
	var gb strings.Builder
	gb.WriteString("  - name: Proxy\n")
	gb.WriteString("    type: select\n")
	gb.WriteString("    proxies:\n")
	gb.WriteString("      - " + yamlQuote(nodeName) + "\n")
	gb.WriteString("      - DIRECT\n")
	gb.WriteString("      - REJECT\n")
	return renderMihomoConfigWithGroups(client, subtitle, proxyEntryYAML, gb.String())
}

func (s *Server) localSocksNodeYAML(host, name string) string {
	var pb strings.Builder
	pb.WriteString("  - name: " + yamlQuote(name) + "\n")
	pb.WriteString("    type: socks5\n")
	pb.WriteString("    server: " + yamlQuote(host) + "\n")
	pb.WriteString("    port: " + strconv.Itoa(proxyPort) + "\n")
	pb.WriteString("    username: " + yamlQuote(socksUser) + "\n")
	pb.WriteString("    password: " + yamlQuote(socksPassword()) + "\n")
	pb.WriteString("    udp: true\n")
	return pb.String()
}

// clashYAML 生成带本地 SOCKS5 节点与内置 Shadowrocket 黑名单/去广告规则的 Mihomo 配置。
func (s *Server) clashYAML(host, client string) string {
	s.mu.Lock()
	country := s.country
	s.mu.Unlock()
	if country == "" {
		country = loadCountry()
	}
	name := "URnetwork-" + country
	return renderMihomoConfig(
		client,
		"由 urnetd 生成 — 本地 SOCKS5 节点 + Shadowrocket 黑名单与去广告规则适配",
		name,
		s.localSocksNodeYAML(host, name),
	)
}

// handleSub 订阅地址：/sub/<token>.yaml，用令牌代替登录态
func (s *Server) handleSub(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimPrefix(r.URL.Path, "/sub/")
	tok = strings.TrimSuffix(tok, ".yaml")
	if !checkSubToken(tok) {
		http.Error(w, "token 不对", http.StatusForbidden)
		return
	}
	host := nodeHostFrom(r.URL.Query().Get("host"))
	client := r.URL.Query().Get("client")
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	// 客户端多半拿文件名当订阅名，所以带上地区
	s.mu.Lock()
	country := s.country
	s.mu.Unlock()
	if country == "" {
		country = "node"
	}
	fn := "URnetwork-" + strings.ReplaceAll(country, " ", "-") + ".yaml"
	w.Header().Set("Content-Disposition", "attachment; filename=\""+fn+"\"")
	w.Write([]byte(s.clashYAML(host, client)))
}

var (
	openURLFn           = openURL
	supportsAppImportFn = supportsAppImport
)

func listenPort() string {
	_, port, err := net.SplitHostPort(listenAddr)
	if err != nil || port == "" {
		return "8877"
	}
	return port
}

func (s *Server) pushInstallConfig(w http.ResponseWriter, scheme, subURL, subName, clientName, logTarget string) {
	link := scheme + "://install-config?url=" + url.QueryEscape(subURL)
	if subName != "" {
		link += "&name=" + url.QueryEscape(subName)
	}
	if err := openURLFn(link); err != nil {
		w.WriteHeader(500)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error(), "subUrl": subURL, "link": link})
		return
	}
	s.note("[urnetd] 已把订阅推给 " + clientName + ": " + logTarget)
	json.NewEncoder(w).Encode(map[string]any{"ok": true, "subUrl": subURL, "link": link})
}

// pushSub 把订阅地址用某个客户端的深链推过去。
// Clash 系客户端都认 <scheme>://install-config?url=<订阅地址>，自己来拉配置。
func (s *Server) pushSub(w http.ResponseWriter, r *http.Request, scheme, client, clientName string) {
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	host := nodeHostFrom(r.URL.Query().Get("host"))
	subURL := "http://127.0.0.1:" + listenPort() + "/sub/" + subToken() + ".yaml?host=" + url.QueryEscape(host) + "&client=" + url.QueryEscape(client)
	s.mu.Lock()
	country := s.country
	s.mu.Unlock()
	subName := ""
	if country != "" {
		subName = "URnetwork-" + country
	}
	s.pushInstallConfig(w, scheme, subURL, subName, clientName, host)
}

// 一键导入 Clash Verge
func (s *Server) handlePushClash(w http.ResponseWriter, r *http.Request) {
	s.pushSub(w, r, "clash", "clash", "Clash Verge")
}

// 一键导入 FlClash（它同时注册了 clash / clashmeta / flclash，用 flclash 才不歧义）
func (s *Server) handlePushFlClash(w http.ResponseWriter, r *http.Request) {
	s.pushSub(w, r, "flclash", "flclash", "FlClash")
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	n := 200
	if v := r.URL.Query().Get("tail"); v != "" {
		if x, err := strconv.Atoi(v); err == nil {
			n = x
		}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(s.logs.Tail(n))
}

const urnetdLabel = "com.fangjiefeng.urnetd"

func selfPath() string {
	p, err := os.Executable()
	if err != nil {
		return "urnetd"
	}
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

func httpAlive() bool {
	c, err := net.DialTimeout("tcp", listenAddr, 800*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func main() {
	cmd := ""
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "install":
		doInstall()
	case "uninstall":
		doUninstall()
	case "version", "-v", "--version":
		fmt.Println("urnetd", appVersion, "("+platformName()+")")
		fmt.Println("  可执行文件:", selfPath())
		fmt.Println("  socksproxy:", binPath)
		if len(binSearchPaths) > 1 {
			fmt.Println("  查找顺序:")
			for _, p := range binSearchPaths {
				mark := " "
				if p == binPath {
					mark = "✓"
				}
				fmt.Println("   ", mark, p)
			}
		}
	case "token":
		doToken(os.Args[2:])
	case "account":
		doAccount(os.Args[2:])
	case "upgrade", "update":
		doUpgrade(os.Args[2:])
	case "set-password":
		pw := ""
		if len(os.Args) > 2 {
			pw = os.Args[2]
		}
		if pw == "" {
			pw = randomPassword(12)
			fmt.Println("生成随机密码:", pw)
		}
		if len(pw) < 6 {
			fmt.Fprintln(os.Stderr, "密码太短，至少 6 位")
			os.Exit(1)
		}
		if err := setPassword(pw); err != nil {
			fmt.Fprintln(os.Stderr, "写入失败:", err)
			os.Exit(1)
		}
		fmt.Println("面板密码已更新（旧会话立即失效，正在运行的服务无需重启）")
	case "-h", "--help", "help":
		fmt.Println("urnetd — URnetwork 出口管理器")
		fmt.Println()
		fmt.Println("用法:")
		fmt.Println("  ./urnetd              前台运行，默认 http://" + listenAddr)
		fmt.Println("  ./urnetd install      装成 LaunchAgent，登录自动启动")
		fmt.Println("  ./urnetd uninstall    卸载开机自启")
		fmt.Println("  ./urnetd app-start    同前台运行（launchd 用）")
		fmt.Println("  ./urnetd set-password <密码>   设置/修改面板密码（不带参数则随机生成）")
		fmt.Println("  ./urnetd token         查看凭据有效期")
		fmt.Println("  ./urnetd token show    打印完整 JWT（拷到别的机器用）")
		fmt.Println("  ./urnetd token import <文件|->   导入 JWT 或 .auth_state")
		fmt.Println("  ./urnetd account <list|add|use|remove|check>  多账号管理与切换")
		fmt.Println("  ./urnetd upgrade [check]  检查或从 GitHub Releases 在线升级")
		fmt.Println()
		fmt.Println("环境变量: URNETD_LISTEN / URNET_PORT / URNET_BIN / URNET_AUTH_STATE")
		fmt.Println("          URNET_SOCKS_USER / URNET_SOCKS_PASS / URNETD_UPDATE_REPO / URNETD_UPDATE_API")
	default:
		serve()
	}
}

//go:embed help/authcode.png
var authCodeHelpEmbedded []byte

//go:embed help/volt.gif
var voltGIF []byte

// helpImage 优先读磁盘上的同目录文件，方便替换示意图而不用重新编译；
// 读不到就退回编译进二进制的那份。
//
// 可替换位置（按优先级）：
//
//	$URNET_HELP_IMG
//	<可执行文件目录>/help/authcode.png          （命令行版）
//	<.app>/Contents/Resources/help/authcode.png （app 版）
func helpImage() []byte {
	cands := []string{}
	if p := os.Getenv("URNET_HELP_IMG"); p != "" {
		cands = append(cands, p)
	}
	if exe, err := os.Executable(); err == nil {
		d := filepath.Dir(exe)
		cands = append(cands,
			filepath.Join(d, "help", "authcode.png"),
			filepath.Join(d, "..", "Resources", "help", "authcode.png"),
		)
	}
	for _, p := range cands {
		if b, err := os.ReadFile(p); err == nil && len(b) > 0 {
			return b
		}
	}
	return authCodeHelpEmbedded
}

func serve() {
	// 已经有实例在跑：不要再起一个（会撞端口），直接把浏览器叫起来
	if addrBusy(listenAddr) {
		fmt.Println("urnetd 已经在运行，直接打开面板:", "http://"+listenAddr)
		if os.Getenv("__CFBundleIdentifier") != "" {
			openURL("http://" + listenAddr)
		}
		return
	}

	cleanupOldWindowsBinary()
	s := NewServer()

	if err := os.MkdirAll(filepath.Dir(confFile), 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
	fmt.Printf("urnetd %s 监听 http://%s\n", appVersion, listenAddr)
	fmt.Printf("  socksproxy: %s\n", binPath)
	fmt.Printf("  auth_state: %s\n", authState)
	fmt.Printf("  代理端口:   %d\n", proxyPort)

	// 首次启动没有密码：如果是环境变量给了就直接用，否则提示去页面里设
	if ensurePassword() {
		fmt.Println("  面板密码已按 URNETD_PASSWORD 写入")
	} else if loadConf().PassHash == "" {
		fmt.Println()
		if isLoopbackListen() {
			fmt.Println("  首次使用：浏览器打开 http://" + listenAddr + " 会引导你设置面板密码")
		} else {
			fmt.Println("  注意：还没设置面板密码，非本机访问会被拒绝")
			fmt.Println("  先执行: urnetd set-password <你的密码>")
		}
		fmt.Println()
	}

	// 双击 .app 启动时，LaunchServices 会注入 __CFBundleIdentifier。
	// 那种情况下启动完顺手把浏览器打开；由 launchd 用 app-start 拉起时不会触发。
	if os.Getenv("__CFBundleIdentifier") != "" {
		go func() {
			time.Sleep(900 * time.Millisecond)
			openURL("http://" + listenAddr)
		}()
	}

	// 启动时先把凭据弄到本地并迁移进多账号池（macOS 跨 App 容器可能读不了）
	authStateMissing := ""
	if len(loadConf().Accounts) == 0 {
		if p, err := ensureAuthState(authState); err != nil {
			authStateMissing = err.Error()
			fmt.Printf("  提示：读不到 URnetwork App 的凭据（%v），代理可能起不来。\n  手动把 .auth_state 复制到 %s 再重启即可。\n", err, filepath.Join(filepath.Dir(confFile), "auth_state"))
		} else if p != authState {
			authState = p
			fmt.Println("  凭据已复制到本地:", p)
		}
	}
	_ = ensureAccountsMigrated()
	if curConf := loadConf(); curConf.ActiveAccountID != "" {
		s.mu.Lock()
		s.activeAccountID = curConf.ActiveAccountID
		s.mu.Unlock()
		if p := s.activeAccountAuthPath(); p != "" {
			if st, err := os.Stat(p); err == nil && st.Size() > 0 {
				authStateMissing = ""
			}
		}
	}
	authStateBroken = authStateMissing

	// 启动时若端口已被外部进程占用，先接管
	if portBusy(proxyPort) {
		fmt.Println("  端口已被占用，尝试接管…")
		s.killExternal()
	}

	go func() {
		time.Sleep(300 * time.Millisecond)
		s.Switch(loadCountry())
	}()

	// 启动后后台为缺少 UserAuth 的既有账号按官方 /network/user 补全邮箱展示
	go func() {
		time.Sleep(1500 * time.Millisecond)
		s.syncMissingAccountEmails()
	}()

	// 预载地区列表，同时每 10 分钟自动刷新一次
	go func() {
		time.Sleep(2 * time.Second)
		s.loadRegions(false)
		for range time.Tick(10 * time.Minute) {
			s.loadRegions(true)
		}
	}()

	// 每 30 秒重新探测出口 IP（出口是随机分配的，会变）
	go func() {
		for range time.Tick(30 * time.Second) {
			s.mu.Lock()
			ok := s.running && s.ready && !s.busy
			s.mu.Unlock()
			if ok {
				s.refreshExit()
			}
		}
	}()

	// 监视活跃凭据文件与配置变更：App 刷新或命令行 `urnetd token` / `urnetd account use` 后自动生效
	go func() {
		watchedPath := s.activeAccountAuthPath()
		var last time.Time
		if st, err := os.Stat(watchedPath); err == nil {
			last = st.ModTime()
		}
		for range time.Tick(30 * time.Second) {
			confActive := loadConf().ActiveAccountID
			if confActive != "" && confActive != s.currentActiveAccountID() {
				s.note("[urnetd] 检测到活跃账号配置变更，切换至 " + confActive)
				_, _ = s.SwitchAccount(confActive, "config_watch")
				watchedPath = s.activeAccountAuthPath()
				if st, err := os.Stat(watchedPath); err == nil {
					last = st.ModTime()
				}
				continue
			}

			curPath := s.activeAccountAuthPath()
			if curPath != watchedPath {
				watchedPath = curPath
				if st, err := os.Stat(watchedPath); err == nil {
					last = st.ModTime()
				}
				continue
			}
			st, err := os.Stat(watchedPath)
			if err != nil || !st.ModTime().After(last) {
				continue
			}
			last = st.ModTime()
			if s.shouldIgnoreAuthWatch() {
				continue
			}
			s.mu.Lock()
			running, c := s.running, s.country
			s.mu.Unlock()
			if !running || c == "" {
				continue
			}
			s.note("[urnetd] 凭据文件已变动，重启代理以生效")
			go s.Switch(c)
		}
	}()

	// 每 6 小时巡检账号池内所有启用账号，接近过期时按官方接口续期或回退账号密码
	go func() {
		for range time.Tick(6 * time.Hour) {
			s.renewAccountPool()
		}
	}()

	// 后台按策略自动只读检查 GitHub Releases 新版本（仅提示，不自动静默重启）
	s.startUpgradeAutoCheckLoop()

	mux := http.NewServeMux()
	// 免登录：登录页与登录/登出接口
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			s.handleLoginPost(w, r)
			return
		}
		s.handleLoginPage(w, r)
	})
	mux.HandleFunc("/api/login", s.handleLoginPost)
	// 首次使用：还没设密码时，本机访问会被引到这里自己设一个
	mux.HandleFunc("/setup", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			s.handleSetupPost(w, r)
			return
		}
		s.handleSetupPage(w, r)
	})
	mux.HandleFunc("/logout", s.handleLogout)
	mux.HandleFunc("/api/logout", s.handleLogout)

	// 其余一律要登录
	mux.HandleFunc("/api/state", s.authWrap(s.handleState))
	mux.HandleFunc("/api/regions", s.authWrap(s.handleRegions))
	mux.HandleFunc("/api/switch", s.authWrap(s.handleSwitch))
	mux.HandleFunc("/api/stop", s.authWrap(s.handleStop))
	mux.HandleFunc("/api/start", s.authWrap(s.handleStart))
	mux.HandleFunc("/api/node", s.authWrap(s.handleNode))
	mux.HandleFunc("/api/qr", s.authWrap(s.handleQR))
	mux.HandleFunc("/api/push", s.authWrap(s.handlePush))
	mux.HandleFunc("/api/push-clash", s.authWrap(s.handlePushClash))
	mux.HandleFunc("/api/push-flclash", s.authWrap(s.handlePushFlClash))
	// 订阅地址用令牌鉴权，Clash 拉取时没有登录态
	mux.HandleFunc("/sub/hosted/family/", s.handleHostedFamilySub)
	mux.HandleFunc("/sub/hosted/", s.handleHostedSub)
	mux.HandleFunc("/sub/", s.handleSub)
	mux.HandleFunc("/api/logs", s.authWrap(s.handleLogs))
	mux.HandleFunc("/api/shutdown", s.authWrap(s.handleShutdown))
	mux.HandleFunc("/api/host", s.authWrap(s.handlePublicHost))
	mux.HandleFunc("/api/token", s.authWrap(s.handleToken))
	mux.HandleFunc("/api/login-cred", s.authWrap(s.handleLoginCred))
	mux.HandleFunc("/api/auth-code", s.authWrap(s.handleAuthCode))
	mux.HandleFunc("/api/accounts", s.authWrap(s.handleAccounts))
	mux.HandleFunc("/api/accounts/switch", s.authWrap(s.handleAccountSwitch))
	mux.HandleFunc("/api/accounts/check", s.authWrap(s.handleAccountCheck))
	mux.HandleFunc("/api/accounts/policy", s.authWrap(s.handleAccountPolicy))
	mux.HandleFunc("/api/accounts/", s.authWrap(s.handleAccountItem))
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
	mux.HandleFunc("/api/hosted/hunt", s.authWrap(s.handleHostedHunt))
	mux.HandleFunc("/api/hosted/hunt/start", s.authWrap(s.handleHostedHuntStart))
	mux.HandleFunc("/api/hosted/hunt/stop", s.authWrap(s.handleHostedHuntStop))
	mux.HandleFunc("/api/hosted/family", s.authWrap(s.handleHostedFamily))
	mux.HandleFunc("/api/hosted/family/export", s.authWrap(s.handleHostedFamilyExport))
	mux.HandleFunc("/api/hosted/family/import", s.authWrap(s.handleHostedFamilyImport))
	mux.HandleFunc("/api/hosted/family/clash.yaml", s.authWrap(s.handleHostedFamilyClash))
	mux.HandleFunc("/api/hosted/family/push-clash", s.authWrap(s.handleHostedFamilyPushClash))
	mux.HandleFunc("/api/hosted/family/push-flclash", s.authWrap(s.handleHostedFamilyPushFlClash))
	mux.HandleFunc("/api/upgrade/status", s.authWrap(s.handleUpgradeStatus))
	mux.HandleFunc("/api/upgrade/check", s.authWrap(s.handleUpgradeCheck))
	mux.HandleFunc("/api/upgrade/policy", s.authWrap(s.handleUpgradePolicy))
	mux.HandleFunc("/api/upgrade/apply", s.authWrap(s.handleUpgradeApply))
	// 获取授权码的示意图（编译进二进制，离线也能看）
	mux.HandleFunc("/help/authcode.png", s.authWrap(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(helpImage())
	}))
	// 悬浮球用的动图
	mux.HandleFunc("/help/volt.gif", s.authWrap(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/gif")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(voltGIF)
	}))
	mux.HandleFunc("/", s.authWrap(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// 页面内嵌在二进制里，别让浏览器缓存旧版本
		w.Header().Set("Cache-Control", "no-store, must-revalidate")
		w.Write([]byte(page))
	}))

	srv := &http.Server{Addr: listenAddr, Handler: mux}
	s.setHTTPServer(srv)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// 自启管理、路由探测、打开链接等平台相关实现见 platform_*.go

const page = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>URnetwork 控制台</title>
<style>
:root{
  --bg:#141518; --side:#0e0f12; --card:#202227; --card2:#282b31; --line:rgba(255,255,255,.07);
  --text:#e9eaec; --muted:#8b8e95; --dim:#5f636b;
  --accent:#3b82f6; --ok:#34c759; --warn:#f5a524; --danger:#ef4444;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
  font:14px/1.55 -apple-system,BlinkMacSystemFont,"PingFang SC",Helvetica,sans-serif;
  -webkit-font-smoothing:antialiased}
.app{display:flex;min-height:100vh}
.side{width:210px;flex:0 0 210px;background:var(--side);border-right:1px solid var(--line);
  display:flex;flex-direction:column;padding:16px 12px;position:sticky;top:0;height:100vh}
.brand{display:flex;align-items:center;gap:9px;padding:2px 6px 18px}
.brand img{width:32px;height:32px;object-fit:contain}
.brand b{font-size:14px;font-weight:600}
.brand span{color:var(--dim);font-size:11px}
.nav{display:flex;align-items:center;gap:10px;padding:9px 10px;border-radius:10px;cursor:pointer;
  color:var(--muted);font-size:13.5px;user-select:none;margin-bottom:2px}
.nav:hover{background:rgba(255,255,255,.04);color:var(--text)}
.nav.on{background:var(--card2);color:var(--text);font-weight:500}
.nav svg{width:17px;height:17px;flex:0 0 17px}
.nav-badge{margin-left:auto;font-size:10px;line-height:1;padding:2px 6px;border-radius:999px;
  background:rgba(245,165,36,.2);color:#f7c46b;border:1px solid rgba(245,165,36,.38);display:none}
.nav-badge.on{display:inline-flex}
.sidefoot{margin-top:auto;display:grid;gap:8px}
.refchip{font-family:ui-monospace,Menlo,monospace;font-size:11.5px;color:#9ac0fb;
  background:rgba(59,130,246,.12);border:1px solid rgba(59,130,246,.3);border-radius:8px;
  padding:6px 8px;cursor:pointer;text-align:center}
.refchip:hover{background:rgba(59,130,246,.2)}
main{flex:1;min-width:0;padding:18px 22px 96px}
.top{display:flex;align-items:center;gap:12px;margin-bottom:16px;flex-wrap:wrap}
.top h1{font-size:17px;font-weight:600;margin:0}
.acctbar{display:inline-flex;align-items:center;gap:8px;background:var(--card);border:1px solid var(--line);border-radius:999px;padding:4px 10px;font-size:12px;margin-left:auto}
.acctbar select{padding:3px 8px;font-size:12px;border-radius:8px;background:#16181c;max-width:170px}
.status{display:inline-flex;align-items:center;gap:7px;font-size:12.5px;
  color:var(--muted);background:var(--card);border:1px solid var(--line);border-radius:999px;padding:5px 12px}
.dot{width:7px;height:7px;border-radius:50%;background:var(--dim);display:inline-block}
.dot.on{background:var(--ok);box-shadow:0 0 0 3px rgba(52,199,89,.15)}
.dot.busy{background:var(--warn);box-shadow:0 0 0 3px rgba(245,165,36,.15)}
.dot.err{background:var(--danger);box-shadow:0 0 0 3px rgba(239,68,68,.15)}
.view{display:none}
.view.on{display:block}
</style>
<style>
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:16px}
.grid{display:grid;gap:14px;margin-bottom:14px}
.g3{grid-template-columns:1.7fr 1fr 1fr}
.g2{grid-template-columns:1.2fr 1fr}
@media(max-width:980px){.g3,.g2{grid-template-columns:1fr}}
.hd{display:flex;align-items:center;gap:8px;font-size:12.5px;color:var(--muted);margin-bottom:12px}
.hd .right{margin-left:auto;display:flex;gap:8px;align-items:center}
.big{font-size:26px;font-weight:600;letter-spacing:-.4px;line-height:1.25}
.sub{color:var(--muted);font-size:12px;margin-top:3px}
.chip{display:inline-flex;align-items:center;gap:5px;font-size:11.5px;padding:2px 9px;border-radius:999px;
  background:rgba(255,255,255,.06);color:var(--muted)}
.chip.ok{background:rgba(52,199,89,.14);color:#7ee2a0}
.chip.warn{background:rgba(245,165,36,.14);color:#f7c46b}
.chip.bad{background:rgba(239,68,68,.14);color:#ff8f8f}
.kv{display:flex;justify-content:space-between;gap:12px;font-size:12.5px;padding:5px 0;color:var(--muted)}
.kv b{color:var(--text);font-weight:500;max-width:64%;text-align:right;overflow:hidden;
  text-overflow:ellipsis;white-space:nowrap}
.bar{height:6px;border-radius:99px;background:rgba(255,255,255,.08);overflow:hidden;margin-top:12px}
.bar i{display:block;height:100%;width:0;border-radius:99px;
  background:linear-gradient(90deg,#3b82f6,#60a5fa);transition:width .4s}
.orb{width:72px;height:72px;border-radius:50%;border:1px solid rgba(255,255,255,.12);
  background:rgba(255,255,255,.05);display:grid;place-items:center;cursor:pointer;
  transition:.18s;flex:0 0 72px}
.orb:hover{background:rgba(255,255,255,.1);border-color:rgba(255,255,255,.2)}
.orb svg{width:26px;height:26px;fill:#e9eaec}
.orb.on{border-color:rgba(59,130,246,.5);background:rgba(59,130,246,.14)}
.orb.on svg{fill:#9ac0fb}
.btn{background:var(--card2);border:1px solid var(--line);color:var(--text);border-radius:10px;
  padding:8px 12px;font-size:12.5px;cursor:pointer;white-space:nowrap}
.btn:hover{border-color:rgba(255,255,255,.18);background:#2f3238}
.btn.p{background:var(--accent);border-color:var(--accent);color:#fff}
.btn.p:hover{background:#4b8ef7}
.btn.d{background:rgba(239,68,68,.12);border-color:rgba(239,68,68,.3);color:#ff9d9d}
.btn:disabled{opacity:.55;cursor:default}
input,select{font:inherit;font-size:13px;color:var(--text);background:#1a1c20;
  border:1px solid var(--line);border-radius:10px;padding:9px 11px;outline:none;min-width:0}
input:focus,select:focus{border-color:rgba(59,130,246,.55)}
input::placeholder{color:var(--dim)}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.row>input,.row>select{flex:1}
.rlist{display:grid;grid-template-columns:1fr 1fr;gap:4px;max-height:62vh;overflow:auto}
@media(max-width:980px){.rlist{grid-template-columns:1fr}}
.ritem{display:flex;align-items:center;gap:10px;padding:9px 12px;border-radius:10px;
  cursor:pointer;font-size:13px}
.ritem:hover{background:rgba(255,255,255,.05)}
.ritem.on{background:rgba(59,130,246,.16);color:#bcd7ff}
.ritem i{width:6px;height:6px;border-radius:50%;background:var(--dim);flex:0 0 6px}
.ritem.on i{background:var(--accent)}
.ritem span{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ritem b{font-weight:400;color:var(--dim);font-size:11.5px}
.ritem.on b{color:#8fb9f7}
.uri{font-family:ui-monospace,Menlo,monospace;font-size:11.5px;background:#1a1c20;
  border:1px solid var(--line);border-radius:10px;padding:10px 12px;word-break:break-all;color:#c9ccd2}
#qr,#hosted-qr{display:block;width:166px;height:166px;background:#fff;border-radius:12px;padding:6px;margin:4px auto 8px}
pre{margin:0;background:#16181c;border:1px solid var(--line);border-radius:12px;padding:10px;
  font-size:11.5px;line-height:1.5;max-height:250px;overflow:auto;white-space:pre-wrap;
  word-break:break-all;color:#9aa0a9}
.err{color:#ff9d9d;font-size:12px;min-height:16px;margin-top:8px}
.err.ok{color:#7ee2a0;background:rgba(52,199,89,.1);border:1px solid rgba(52,199,89,.28);border-radius:8px;padding:7px 10px}
.err.bad{color:#ff9d9d;background:rgba(239,68,68,.1);border:1px solid rgba(239,68,68,.28);border-radius:8px;padding:7px 10px}
.muted{color:var(--muted);font-size:12px}
.field label{display:block;font-size:11.5px;color:var(--muted);margin-bottom:6px}
.cols2{display:grid;grid-template-columns:1fr 1fr;gap:8px}
@media(max-width:560px){.cols2{grid-template-columns:1fr}}
.chk{display:flex;align-items:center;gap:7px;font-size:12px;color:var(--muted);cursor:pointer}
.chk input{width:auto;padding:0;margin:0;accent-color:var(--accent)}
details.adv{margin-top:14px;border-top:1px solid var(--line);padding-top:12px}
details.adv summary{cursor:pointer;list-style:none;font-size:12.5px;color:var(--muted);
  display:flex;align-items:center;gap:7px}
details.adv summary::-webkit-details-marker{display:none}
details.adv summary::before{content:"\203A";font-size:15px;color:var(--dim);transition:.15s}
details.adv[open] summary::before{transform:rotate(90deg)}
details.adv summary:hover{color:var(--text)}
details.adv .advbody{display:grid;gap:14px;margin-top:14px}
details.howto{margin-top:10px}
details.howto summary{cursor:pointer;list-style:none;font-size:12px;color:#7fb0f7;
  display:inline-flex;align-items:center;gap:6px}
details.howto summary::-webkit-details-marker{display:none}
details.howto summary::before{content:"?";display:inline-grid;place-items:center;width:15px;height:15px;
  border:1px solid rgba(59,130,246,.5);border-radius:50%;font-size:10px}
details.howto ol{margin:10px 0 8px;padding-left:20px;font-size:12px;color:var(--muted);line-height:1.8}
details.howto ol b{color:var(--text);font-weight:500}
details.howto a{color:#7fb0f7}
details.howto img{display:block;width:100%;max-width:290px;border-radius:10px;
  border:1px solid var(--line);margin-top:6px}
.guide{display:flex;gap:14px;align-items:flex-start}
.guide .steps{display:grid;gap:9px;flex:1}
.guide .st{display:flex;gap:9px;font-size:13px;line-height:1.55;align-items:baseline}
.guide .n{width:19px;height:19px;flex:0 0 19px;border-radius:50%;background:rgba(59,130,246,.18);
  color:#9ac0fb;font-size:11px;display:inline-grid;place-items:center;position:relative;top:2px}
.guide a{color:#7fb0f7;text-decoration:none}
.guide a:hover{text-decoration:underline}
.guide code{font-family:ui-monospace,Menlo,monospace;background:rgba(59,130,246,.14);
  border-radius:5px;padding:1px 6px;color:#9ac0fb}
.guide .x{background:none;border:none;color:var(--dim);cursor:pointer;font-size:12px;padding:2px 4px}
.guide .x:hover{color:var(--text)}
.ball{position:fixed;right:24px;bottom:24px;width:78px;height:78px;border-radius:50%;cursor:grab;
  z-index:60;touch-action:none;user-select:none;filter:drop-shadow(0 10px 24px rgba(0,0,0,.55));
  transition:transform .16s}
.ball:active{cursor:grabbing}
.ball img{width:100%;height:100%;object-fit:contain;pointer-events:none}
.ball:hover{transform:scale(1.05)}
.ballmenu{position:fixed;right:26px;bottom:114px;width:236px;background:rgba(32,34,39,.98);
  border:1px solid var(--line);border-radius:14px;padding:12px;z-index:61;
  box-shadow:0 18px 40px rgba(0,0,0,.55);display:none}
.ballmenu.on{display:block}
.ballmenu .t{font-size:12px;color:var(--muted)}
.ballmenu .row{margin-top:8px}
</style>
</head>
<body>
<div class="app">
  <aside class="side">
    <div class="brand">
      <img src="/help/volt.gif" alt="">
      <div><b>URnetwork</b><br><span>控制台</span></div>
    </div>
    <div class="nav on" data-view="dash">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><rect x="3" y="3" width="7" height="7" rx="1.6"/><rect x="14" y="3" width="7" height="7" rx="1.6"/><rect x="3" y="14" width="7" height="7" rx="1.6"/><rect x="14" y="14" width="7" height="7" rx="1.6"/></svg>
      仪表盘
    </div>
    <div class="nav" data-view="regions">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 2.5 15.4 0 18M12 3c-2.5 2.6-2.5 15.4 0 18"/></svg>
      地区
    </div>
    <div class="nav" data-view="node">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><rect x="4" y="4" width="6" height="6" rx="1.4"/><rect x="14" y="14" width="6" height="6" rx="1.4"/><path d="M10 7h4a3 3 0 0 1 3 3v4"/></svg>
      节点
    </div>
    <div class="nav" data-view="hosted">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M4 18h16M6 14a8 8 0 1 1 12 0M9 14a4 4 0 1 1 6 0M12 14v4"/></svg>
      住宅出口
    </div>
    <div class="nav" data-view="family">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M3 10.5L12 3l9 7.5"/><path d="M5 9.5V20h14V9.5"/><path d="M9.5 20v-6h5v6"/></svg>
      家庭 IP
    </div>
    <div class="nav" data-view="accounts">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><circle cx="9" cy="8" r="3.2"/><path d="M3.5 19c0-3 2.5-5 5.5-5s5.5 2 5.5 5"/><circle cx="17" cy="9" r="2.3"/><path d="M16.5 14.3c2.2.3 4 1.8 4 4.2"/></svg>
      账号
    </div>
    <div class="nav" data-view="settings">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><circle cx="12" cy="12" r="3"/><path d="M20 12h1M3 12h1M12 3v1M12 20v1M17.7 6.3l.7-.7M5.6 18.4l.7-.7M17.7 17.7l.7.7M5.6 5.6l.7.7"/></svg>
      <span>设置</span>
      <span class="nav-badge" id="nav-upg-badge">新版本</span>
    </div>
    <div class="sidefoot">
      <div class="refchip" id="refchip" title="点击复制推荐码">推荐码 5CAI7C</div>
      <div class="muted" id="ver" style="text-align:center;font-size:11px">—</div>
      <button class="btn" id="logout">退出登录</button>
    </div>
  </aside>

  <main>
    <div class="top">
      <h1 id="page-title">仪表盘</h1>
      <div class="acctbar" id="top-acct">
        <span class="muted">账号</span>
        <select id="top-acct-sel" title="快速切换活跃账号"><option value="">—</option></select>
        <span class="chip" id="top-acct-chip">—</span>
        <span class="muted" id="top-acct-days">—</span>
        <button class="btn" id="top-acct-manage" style="padding:3px 8px;font-size:11.5px">管理</button>
      </div>
      <span class="status"><i class="dot" id="dot"></i><span id="stext">连接中…</span></span>
    </div>
    <div class="err" id="top-acct-err" style="margin:-8px 0 10px;display:none"></div>
    <section class="view on" id="view-dash">
      <div class="card guide" id="guide" style="margin-bottom:14px">
        <div class="steps">
          <div class="st"><span class="n">1</span><span>打开 <a href="https://ur.io/" target="_blank" rel="noopener">ur.io</a> 登录（用 Google 账号），点右上角头像 → ACCOUNT TOOLS → <b>Copy Auth Code</b>；还没账号先注册，推荐码 <code>5CAI7C</code>（双方有奖励）</span></div>
          <div class="st"><span class="n">2</span><span>把授权码粘到「节点」页的「换凭据」里，60 秒内点「用授权码登录」<span class="muted">（码只能用一次）</span></span></div>
          <div class="st"><span class="n">3</span><span>装 <a href="https://apps.apple.com/us/app/shadowrocket/id932747118" target="_blank" rel="noopener">Shadowrocket</a> <span class="muted">（付费，需美区账号）</span>，扫节点二维码导入，分流规则在客户端里配</span></div>
        </div>
        <button class="x" id="guide-x">收起</button>
      </div>

      <div class="grid g3">
        <div class="card">
          <div class="hd"><span>状态</span><span class="chip" id="c-status">未运行</span></div>
          <div style="display:flex;align-items:center;gap:18px">
            <div style="min-width:0;flex:1">
              <div class="big" id="s-country">—</div>
              <div class="sub" id="s-exit">出口 IP</div>
              <div style="display:flex;gap:22px;margin-top:14px">
                <div><div class="muted" style="font-size:11px">运行时长</div><div id="s-up" style="font-size:14px">—</div></div>
                <div><div class="muted" style="font-size:11px">端口 / PID</div><div id="s-pid" style="font-size:14px">—</div></div>
              </div>
            </div>
            <div class="orb" id="orb" title="启动 / 停止"><svg viewBox="0 0 24 24"><path d="M8 5.5v13l11-6.5z"/></svg></div>
          </div>
        </div>

        <div class="card">
          <div class="hd"><span>探测耗时</span></div>
          <div class="big sm" id="s-lat">—</div>
          <div class="sub">走代理请求 ipinfo，含建连</div>
        </div>

        <div class="card">
          <div class="hd"><span>凭据</span><span class="chip" id="c-jwt">—</span></div>
          <div class="big sm" id="s-jwt">—</div>
          <div class="sub">接近到期时尝试官方接口续期；失败时重新授权</div>
          <div class="bar"><i id="jwtbar"></i></div>
        </div>
      </div>

      <div class="grid g2">
        <div class="card">
          <div class="hd"><span>快速切换出口</span><div class="right"><span class="muted" id="seg-now">—</span></div></div>
          <div class="row" id="quick"></div>
          <div class="muted" style="margin-top:12px">点一下即切换出口，「最佳可用」交给网络自己挑当前最好用的节点；失败会自动回滚。完整列表在「地区」页。</div>
        </div>
        <div class="card">
          <div class="hd"><span>本地入口</span></div>
          <div class="kv"><span>代理端口</span><b>socks5 · 9999</b></div>
          <div class="kv"><span>面板地址</span><b id="s-panel">—</b></div>
          <div class="row" style="margin-top:10px">
            <button class="btn" id="copy2">复制节点地址</button>
            <button class="btn" id="goto-node">去节点页</button>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="hd"><span>实时日志</span><div class="right"><span class="muted">每 2.5 秒刷新</span></div></div>
        <pre id="logs"></pre>
      </div>
    </section>
    <section class="view" id="view-regions">
      <div class="card">
        <div class="hd"><span>出口地区</span><div class="right"><span class="muted" id="region-count"></span></div></div>
        <div class="row" style="margin-bottom:12px">
          <input id="q" placeholder="搜索地区，点一下即切换">
          <button class="btn" id="refresh">刷新列表</button>
          <button class="btn" id="start">启动</button>
          <button class="btn d" id="stop">停止</button>
        </div>
        <div class="rlist" id="regions"></div>
      </div>
    </section>

    <section class="view" id="view-node">
      <div class="grid g2">
        <div class="card">
          <div class="hd"><span>节点</span></div>
          <div class="row" style="margin-bottom:10px">
            <select id="host"></select>
            <button class="btn" id="copy">复制 URI</button>
          </div>
          <div class="row" style="margin-bottom:10px">
            <button class="btn p" id="push">导入 Shadowrocket</button>
            <button class="btn" id="pushclash">导入 Clash Verge</button>
            <button class="btn" id="pushflclash">导入 FlClash</button>
          </div>
          <div class="muted" style="font-size:12px;margin-bottom:10px">「导入 Clash Verge / FlClash」会推送内置 Shadowrocket 黑名单分流与去广告规则（约 7.6 万条）的 Mihomo 配置，自动接管本地 SOCKS5 节点。</div>
          <div class="uri" id="uri">—</div>
          <div class="err" id="err"></div>

          <div class="field" style="margin-top:16px">
            <label>换凭据：粘贴授权码（App → Account Tools → Copy Auth Code，1 分钟有效）</label>
            <div class="row">
              <input id="authcode" placeholder="粘贴一次性授权码，越快越好">
              <button class="btn p" id="docode">用授权码登录</button>
            </div>
            <details class="howto">
              <summary>怎么获取授权码？</summary>
              <ol>
                <li>浏览器打开 <a href="https://ur.io/" target="_blank" rel="noopener">ur.io</a> 并登录（Google 账号即可）。</li>
                <li>点右上角头像（显示你的账户名），展开账户面板。</li>
                <li>往下拉到 <b>ACCOUNT TOOLS</b>，点 <b>Copy Auth Code</b>。</li>
                <li>回到这里粘贴，60 秒内点「用授权码登录」。码只能用一次，过期就再复制一个。</li>
              </ol>
              <img src="/help/authcode.png" alt="ACCOUNT TOOLS 里 Copy Auth Code 按钮的位置">
            </details>
          </div>
        </div>

        <div class="card">
          <div class="hd"><span>扫码导入</span></div>
          <img id="qr" alt="节点二维码">
          <div class="muted" style="text-align:center">手机：用 Shadowrocket 扫这张图</div>
        </div>
      </div>
    </section>

    <section class="view" id="view-hosted">
      <div class="card">
        <div class="hd"><span>托管 HTTPS 住宅出口筛选</span><span class="chip warn" id="hosted-cross-chip" style="display:none">跨账号操作（未切主 SOCKS5）</span><button class="btn" id="hosted-refresh">刷新账号额度</button><button class="btn" id="hosted-goto-family">全部家庭 IP</button><button class="btn" id="hosted-goto-acct" style="margin-left:auto">账号管理</button></div>
        <div class="muted" style="line-height:1.8">免费账号当前最多 1 条活跃托管代理、每分钟最多新建 5 条；HTTPS 可用，SOCKS5 与强制住宅筛选属于 Pro。闲置约 30 天的代理可能被回收。为保护现有线路，账号已有代理时本页不会创建、替换或删除它。住宅标签及风险评分需在 Ping0 / Scamalytics 人工核验，未核验会保持未通过。</div>
        <div class="kv" style="margin-top:12px"><span>当前操作账号（不切换全局 SOCKS5）</span><div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;justify-content:flex-end"><select id="hosted-acct-sel" style="padding:4px 8px;font-size:12px;max-width:210px" title="选择要操作住宅出口的目标账号（不会切换全局 SOCKS5 主账号）"></select><b id="hosted-acct">—</b></div></div>
        <div class="kv"><span>账号托管代理占用</span><b id="hosted-count">读取中…</b></div>
        <div class="kv"><span>近一分钟创建次数</span><b id="hosted-rate">— / 5</b></div>
        <div class="kv"><span>本服务测试代理</span><b id="hosted-owned">无</b></div>
        <div id="hosted-existing-box" style="display:none;margin-top:10px;padding:10px 12px;border-radius:10px;border:1px solid var(--line);background:#181a1f"></div>
        <div class="err" id="hosted-error"></div>
      </div>
      <div class="card" style="margin-top:14px">
        <div class="hd"><span>半自动筛选（Auto Hunt）</span><span class="chip" id="hunt-status-chip">空闲</span></div>
        <div class="muted" style="margin-bottom:10px">自动串联抽样 → 建代理 → 初测 3 次 → 淘汰释放 → 等待 3 分钟复测 3 次；全部通过后停在「待人工终审」，绝不自动保留或切换全局 SOCKS5 主账号。</div>
        <div class="row" style="margin-bottom:8px">
          <select id="hunt-country"><option value="">选择国家</option></select>
          <input id="hunt-max-cand" type="number" min="1" max="50" value="20" placeholder="最大尝试数 (默认20/上限50)" title="最大尝试候选数 (1-50)">
          <input id="hunt-max-lat" type="number" min="0" placeholder="延迟上限 ms（可选，0=不限）" title="单次测试延迟上限 ms">
        </div>
        <div class="row" style="margin-bottom:10px">
          <label class="chk"><input type="checkbox" id="hunt-multi"><span>多账号空闲轮询（遇到限频或已有代理自动切换池内空闲健康账号，不切主 SOCKS5）</span></label>
          <button class="btn p" id="hunt-start" style="margin-left:auto">开始自动筛选</button>
          <button class="btn d" id="hunt-stop" disabled>停止筛选</button>
        </div>
        <div class="kv"><span>当前阶段</span><b id="hunt-phase">—</b></div>
        <div class="kv"><span>进度（已试 / 淘汰 / 已排除）</span><b id="hunt-progress">0 / 0 / 0</b></div>
        <div class="kv"><span>当前筛选账号</span><b id="hunt-account">—</b></div>
        <div class="kv"><span>等待 / 复测倒计时</span><b id="hunt-countdown">—</b></div>
        <div class="muted" id="hunt-msg" style="margin-top:8px"></div>
        <div class="err" id="hunt-error"></div>
        <div id="hunt-review-box" style="display:none;margin-top:12px;padding:12px;border-radius:12px;border:1px solid rgba(52,199,89,.45);background:rgba(52,199,89,.08)">
          <div class="hd" style="margin-bottom:8px"><span style="color:#7ee2a0;font-weight:600">待人工终审候选（6 次测速全部通过）</span><span class="chip ok" id="hunt-review-acct">所属账号：—</span></div>
          <div class="kv"><span>出口 IP</span><b id="hunt-review-ip">—</b></div>
          <div class="kv"><span>地区 / ASN / ISP</span><b id="hunt-review-net">—</b></div>
          <div class="kv"><span>6 次测速摘要</span><b id="hunt-review-perf">—</b></div>
          <div class="row" style="margin-top:10px">
            <a class="btn p" id="hunt-ping-link" target="_blank" rel="noopener">打开 Ping0 核查</a>
            <a class="btn p" id="hunt-scam-link" target="_blank" rel="noopener">打开 Scamalytics 核查</a>
            <button class="btn" id="hunt-review-focus" style="display:none">查看/审核待审候选</button>
            <span class="muted" id="hunt-review-hint">核查后请在下方「当前候选」填写风控分并点「通过并保留」</span>
          </div>
        </div>
        <details class="adv" style="margin-top:10px">
          <summary>最近淘汰与跳过记录</summary>
          <div class="advbody">
            <pre id="hunt-rejections">暂无淘汰记录</pre>
          </div>
        </details>
      </div>
      <div class="card" style="margin-top:14px">
        <div class="hd"><span>按国家抽样 provider（quality 排序）</span></div>
        <div class="row" style="margin-bottom:10px">
          <select id="hosted-country"><option value="">选择国家</option></select>
          <input id="hosted-min-speed" type="number" min="0" step="1" placeholder="估计速度 &gt; KiB/s（可选）" style="max-width:205px" title="筛选估计速度大于设定值的候选（KiB/s），留空或 <= 0 表示不限制">
          <button class="btn p" id="hosted-search">查询候选</button>
          <button class="btn" id="hosted-more" disabled>排除已显示候选，再抽一批</button>
        </div>
        <div class="muted" style="margin-bottom:10px">免费账号不能要求平台只返回住宅出口。查询只读；生成候选 HTTPS 代理会占用账号唯一免费名额。可输入估计速度阈值（KiB/s），仅保留大于该值的候选。</div>
        <div id="hosted-providers" class="muted">尚未查询</div>
      </div>
      <div id="hosted-detail-slot">
      <div class="card" id="hosted-current-card" style="display:none;margin-top:14px">
        <div class="hd"><span>当前候选</span><span class="chip warn">HTTPS 托管代理</span><span class="chip ok" id="hosted-kept-chip" style="display:none">已保留</span></div>
        <div class="kv" id="hosted-multi-proxy-row" style="display:none"><span>该账号下记录</span><select id="hosted-cand-sel" style="padding:4px 8px;font-size:12px;max-width:260px"></select></div>
        <div class="kv"><span>候选所属账号</span><b id="hosted-cand-acct">—</b></div>
        <div class="kv"><span>Provider client ID</span><b id="hosted-provider-id">—</b></div><div class="kv"><span>托管代理 ID</span><b id="hosted-proxy-id">—</b></div>
        <div id="hosted-current" class="uri" style="margin-bottom:12px">—</div>
        <div class="row" style="margin-bottom:10px">
          <button class="btn" id="hosted-test-initial">初测 3 次</button><button class="btn" id="hosted-test-delayed">间隔复测 3 次</button><button class="btn" id="hosted-copy">复制 HTTPS URL</button>
          <a class="btn" id="hosted-clash" href="/api/hosted/clash.yaml?client=clash">下载 Clash Verge 配置</a>
          <a class="btn" id="hosted-flclash" href="/api/hosted/clash.yaml?client=flclash">下载 FlClash 配置</a>
        </div>
        <div class="row" style="margin-bottom:12px">
          <button class="btn p" id="hosted-push-sr">导入 Shadowrocket</button>
          <button class="btn" id="hosted-push-clash">导入 Clash Verge</button>
          <button class="btn" id="hosted-push-flclash">导入 FlClash</button>
        </div>
        <div id="hosted-qr-box" style="display:none;margin-bottom:12px;padding:12px;border-radius:12px;border:1px solid var(--line);background:#181a1f">
          <div class="hd" style="margin-bottom:8px"><span>Shadowrocket 二维码添加</span><span class="chip ok">HTTPS 节点</span></div>
          <div class="cols2" style="align-items:center;gap:14px">
            <div style="text-align:center">
              <img id="hosted-qr" alt="住宅出口 Shadowrocket 二维码">
              <div class="muted">手机：用 Shadowrocket 扫描此二维码直接添加 HTTPS 节点</div>
            </div>
            <div>
              <div class="muted" style="margin-bottom:6px">Shadowrocket 分享链接（扫码或点上方「导入 Shadowrocket」即可添加）</div>
              <div class="uri" id="hosted-sr-uri" style="margin-bottom:8px">—</div>
              <div class="row">
                <button class="btn" id="hosted-copy-sr">复制 Shadowrocket 链接</button>
              </div>
              <div class="muted" style="margin-top:8px">「导入 Clash Verge / FlClash」或下载配置均包含内置 Shadowrocket 黑名单分流与去广告规则（约 7.6 万条），仅添加住宅出口节点，不切换当前本地 SOCKS5 连接。</div>
            </div>
          </div>
        </div>
        <div class="muted" style="margin-bottom:10px">每轮会查询出口 3 次、验证 HTTPS 网页，并下载 3 个约 1 MiB 的小文件。间隔复测需在初测至少 3 分钟后。只有 6 次出口一致、目标国家匹配且风险检查通过后才能保留。保留只标记本地候选，不固定静态 IP。</div>
        <pre id="hosted-checks">暂无检测结果</pre>
        <div class="field" style="margin-top:14px">
          <label>人工记录 Ping0 / Scamalytics（页面查询失败就留空；不能按未查到视为安全）</label>
          <div class="cols2"><input id="hosted-ping0" type="number" min="0" max="100" placeholder="Ping0 风控分"><input id="hosted-shared" type="number" min="0" placeholder="Ping0 共享人数估算"></div>
          <input id="hosted-scam" type="number" min="0" max="100" placeholder="Scamalytics 欺诈分" style="width:100%;margin-top:8px">
          <input id="hosted-flags" style="width:100%;margin-top:8px" placeholder="人工核验标记，需含 residential；记录 proxy/VPN/Tor/hosting/黑名单结果">
          <div class="row" style="margin-top:8px"><label class="chk"><input type="checkbox" id="hosted-residential">住宅</label><label class="chk"><input type="checkbox" id="hosted-proxy-flag">Proxy</label><label class="chk"><input type="checkbox" id="hosted-vpn-flag">VPN</label><label class="chk"><input type="checkbox" id="hosted-tor-flag">Tor</label><label class="chk"><input type="checkbox" id="hosted-hosting-flag">机房</label><label class="chk"><input type="checkbox" id="hosted-blacklist-flag">黑名单</label></div>
          <div class="row" style="margin-top:8px"><a class="btn" id="hosted-ping-link" target="_blank" rel="noopener">打开 Ping0</a><a class="btn" id="hosted-scam-link" target="_blank" rel="noopener">打开 Scamalytics</a><button class="btn" id="hosted-save-reputation">保存检测记录</button><button class="btn p" id="hosted-keep">通过并保留</button><button class="btn d" id="hosted-remove">删除远端并移除</button><button class="btn" id="hosted-remove-local" style="display:none">仅移除本地记录</button></div>
          <div class="err" id="hosted-cand-error"></div>
          <div class="muted" style="margin-top:8px">只有点击「通过并保留」后，才能启用 Shadowrocket 扫码/一键导入以及 Clash Verge / FlClash 订阅推送和配置下载（含约 7.6 万条黑名单与去广告规则），不会自动切换当前节点。</div>
        </div>
      </div>
      </div>
    </section>

    <section class="view" id="view-family">
      <div class="card">
        <div class="hd">
          <span>全局家庭 IP 管理</span>
          <span class="chip" id="family-total-chip">0 条</span>
          <span class="chip ok" id="family-kept-chip">已保留 0</span>
          <span class="chip warn" id="family-pending-chip">待核验 0</span>
          <div class="right">
            <label class="chk" style="font-size:12px"><input type="checkbox" id="family-reveal-email"><span>显示完整邮箱</span></label>
            <button class="btn" id="family-scan-remote">扫描远端节点</button>
            <button class="btn" id="family-refresh">刷新</button>
            <button class="btn" id="family-export">导出 JSON</button>
            <button class="btn p" id="family-import-toggle">导入 JSON</button>
            <button class="btn" id="family-goto-hosted">去住宅出口筛选</button>
          </div>
        </div>
        <div class="muted" style="line-height:1.7;margin-bottom:10px">集中查看并管理所有账号已生成的家庭 / 住宅 IP 记录。所有操作均按目标账号与代理 ID 执行，无需切换当前主 SOCKS5 账号，也不会影响当前代理连接。</div>
        <div class="row">
          <input id="family-q" placeholder="搜索账号别名、邮箱、accountId、networkId、国家、出口 IP、城市、ISP 或 clientId">
          <select id="family-filter" style="max-width:170px">
            <option value="all">全部状态</option>
            <option value="kept">仅已保留</option>
            <option value="pending">仅未保留/测试中</option>
          </select>
        </div>
        <div id="family-clash-bar" style="margin-top:10px;padding:10px 12px;border:1px solid var(--line);border-radius:10px;background:#181a1f;display:flex;align-items:center;gap:8px;flex-wrap:wrap">
          <span style="font-size:12.5px;font-weight:600">汇总导出至 Clash</span>
          <span class="chip ok" id="family-export-count-chip">可导出 0 个节点</span>
          <label class="chk" style="font-size:12px" title="勾选后仅导出当前搜索关键词命中的节点"><input type="checkbox" id="family-export-match-filter"><span>仅按当前搜索词</span></label>
          <label class="chk" style="font-size:12px" title="勾选后同时包含未保留的测试中节点（需已有有效 HTTPS 地址）"><input type="checkbox" id="family-export-include-pending"><span>包含未保留</span></label>
          <div style="margin-left:auto;display:flex;gap:8px;flex-wrap:wrap">
            <button class="btn" id="family-clash-dl">下载汇总 Clash Verge 配置</button>
            <button class="btn" id="family-flclash-dl">下载汇总 FlClash 配置</button>
            <button class="btn p" id="family-push-clash">一键导入 Clash Verge</button>
            <button class="btn p" id="family-push-flclash">一键导入 FlClash</button>
          </div>
        </div>
        <div class="muted" id="family-clash-hint" style="margin-top:6px;font-size:12px;line-height:1.6"></div>
        <div class="err" id="family-msg"></div>
      </div>

      <div class="card" id="family-import-box" style="display:none;margin-top:14px">
        <div class="hd">
          <span>导入家庭 IP 记录（JSON）</span>
          <button class="btn" id="family-import-cancel" style="margin-left:auto">收起</button>
        </div>
        <div class="row" style="margin-bottom:10px">
          <input type="file" id="family-import-file" accept=".json,application/json" style="flex:1">
          <select id="family-import-mode" style="max-width:240px">
            <option value="merge">智能去重合并（保留未冲突数据）</option>
            <option value="skip_existing">跳过已存在同 clientId 记录</option>
          </select>
        </div>
        <textarea id="family-import-text" rows="6" placeholder="选择上方 JSON 文件或直接粘贴导出的家庭 IP JSON 内容…" style="width:100%;font-family:ui-monospace,Menlo,monospace;font-size:12px;color:var(--text);background:#1a1c20;border:1px solid var(--line);border-radius:10px;padding:10px;resize:vertical"></textarea>
        <div class="row" style="margin-top:10px">
          <button class="btn p" id="family-import-submit">执行导入</button>
          <span class="muted">将严格校验格式、国家代码、HTTPS 地址和风控字段，去重后原子保存至本地 0600 配置。</span>
        </div>
        <div class="err" id="family-import-msg"></div>
      </div>

      <div class="card" id="family-remote-box" style="display:none;margin-top:14px">
        <div class="hd">
          <span>URnetwork 远端节点实时扫描</span>
          <span class="chip" id="family-remote-chip">0 条</span>
          <button class="btn" id="family-remote-close" style="margin-left:auto;padding:5px 10px;font-size:12px">收起</button>
        </div>
        <div class="muted" style="margin-bottom:10px">直接查询账号池内各账号在 URnetwork 远端登记的托管代理（<code>/network/proxies</code>），可直接向远端发起释放（即使本地无记录或已保留）。</div>
        <div id="family-remote-list" class="muted">尚未扫描</div>
      </div>

      <div id="family-detail-wrap" style="display:none;margin-top:14px">
        <div class="card" style="padding:10px 16px;margin-bottom:-2px;border-bottom-left-radius:0;border-bottom-right-radius:0;background:#1a1c20">
          <div class="row">
            <b style="font-size:13px" id="family-detail-title">家庭 IP 详情管理（跨账号免切换）</b>
            <button class="btn" id="family-detail-close" style="margin-left:auto;padding:5px 10px;font-size:12px">收起详情</button>
          </div>
        </div>
        <div id="family-detail-slot"></div>
      </div>

      <div class="card" style="margin-top:14px">
        <div class="hd">
          <span>已生成家庭 IP 列表</span>
          <span class="muted" id="family-list-count">0 条</span>
        </div>
        <div id="family-list" class="muted">加载中…</div>
      </div>
    </section>

    <section class="view" id="view-accounts">
      <div class="grid g2">
        <div class="card">
          <div class="hd"><span>添加账号</span><span class="muted">独立 0600 凭据存储</span></div>
          <div class="field" style="margin-bottom:10px">
            <label>添加方式</label>
            <div class="row">
              <select id="acct-mode">
                <option value="auth_code">一次性授权码（推荐）</option>
                <option value="password">账号密码登录</option>
                <option value="token">粘贴 JWT / .auth_state</option>
              </select>
              <input id="acct-alias" placeholder="别名（可选，默认网络名）">
            </div>
          </div>
          <div class="field" id="acct-box-code" style="margin-bottom:10px">
            <label>授权码（App → Account Tools → Copy Auth Code，1 分钟内有效）</label>
            <input id="acct-code" style="width:100%" placeholder="粘贴一次性授权码">
          </div>
          <div class="field" id="acct-box-pass" style="display:none;margin-bottom:10px">
            <label>URnetwork 账号与密码</label>
            <div class="cols2">
              <input id="acct-ua" placeholder="账号（邮箱 / 用户 ID）">
              <input id="acct-pw" type="password" placeholder="密码" autocomplete="off">
            </div>
            <label class="chk" style="margin-top:8px"><input type="checkbox" id="acct-remember" checked><span>保存备用凭据（JWT 刷新失败时回退；设面板密码时静态加密）</span></label>
          </div>
          <div class="field" id="acct-box-token" style="display:none;margin-bottom:10px">
            <label>JWT 或 .auth_state 内容</label>
            <input id="acct-token" style="width:100%" placeholder="粘贴完整 JWT 或 .auth_state JSON">
          </div>
          <div class="row" style="margin-bottom:10px">
            <div style="width:110px">
              <label style="display:block;font-size:11px;color:var(--muted);margin-bottom:4px">优先级(小优先)</label>
              <input id="acct-prio" type="number" min="1" value="1" style="width:100%">
            </div>
            <label class="chk" style="margin-top:16px"><input type="checkbox" id="acct-add-enabled" checked><span>参与自动切换</span></label>
            <label class="chk" style="margin-top:16px"><input type="checkbox" id="acct-activate"><span>添加后立即切为活跃</span></label>
            <button class="btn p" id="acct-add-btn" style="margin-left:auto;margin-top:14px">添加账号</button>
          </div>
          <div class="err" id="acct-msg"></div>
        </div>

        <div class="card">
          <div class="hd"><span>自动切换策略</span><span class="muted">保守防抖 · 断网不误切</span></div>
          <div class="row" style="margin-bottom:12px">
            <label class="chk"><input type="checkbox" id="pol-enabled"><span>启用故障自动切换账号</span></label>
          </div>
          <div class="cols2" style="margin-bottom:10px">
            <div class="field">
              <label>选号策略</label>
              <select id="pol-strategy" style="width:100%">
                <option value="priority">优先级优先 (priority)</option>
                <option value="round_robin">顺序轮询 (round_robin)</option>
              </select>
            </div>
            <div class="field">
              <label>最小切换防抖（秒）</label>
              <input id="pol-debounce" type="number" min="5" value="60" style="width:100%">
            </div>
          </div>
          <div class="cols2" style="margin-bottom:12px">
            <div class="field">
              <label>连续探测失败阈值</label>
              <input id="pol-probe" type="number" min="1" value="3" style="width:100%">
            </div>
            <div class="field">
              <label>10 分钟内熔断上限</label>
              <input id="pol-max10" type="number" min="1" value="5" style="width:100%">
            </div>
          </div>
          <div class="row">
            <button class="btn p" id="pol-save">保存策略</button>
            <span class="muted" id="pol-msg"></span>
          </div>
          <div class="muted" style="margin-top:12px;line-height:1.7">仅在认证失效（401/403 且续期失败）、账号封禁/配额耗尽或排除本地断网后的连续故障时触发切换；「住宅出口」创建限流不会触发全局切号。</div>
        </div>
      </div>

      <div class="card">
        <div class="hd">
          <span>账号池</span>
          <span class="muted" id="acct-summary-count">0 个账号</span>
          <div class="right">
            <label class="chk" style="font-size:12px"><input type="checkbox" id="acct-reveal-email"><span>显示完整邮箱</span></label>
            <button class="btn" id="acct-check-all">全部校验</button>
            <button class="btn" id="acct-refresh">刷新</button>
          </div>
        </div>
        <div class="err" id="acct-list-err" style="margin-top:0;margin-bottom:10px"></div>
        <div id="acct-list" class="muted">加载中…</div>
      </div>
    </section>

    <section class="view" id="view-settings">
      <div class="card">
        <div class="hd"><span>版本</span><div class="right"><span class="chip" id="upg-chip">未检查</span></div></div>
        <div class="kv"><span>urnetd</span><b id="ver2">—</b></div>
        <div class="kv"><span>平台</span><b id="plat">—</b></div>

        <div style="border-top:1px solid var(--line);margin:14px 0;padding-top:14px">
          <div class="hd">
            <span>在线升级与策略</span>
            <div class="right">
              <a class="btn" id="upg-release-link" href="https://github.com/jiema123/URnetworkProxy/releases" target="_blank" rel="noopener" style="padding:4px 9px;font-size:11.5px;text-decoration:none">Release 页面</a>
            </div>
          </div>
          <div class="kv"><span>GitHub 最新版本</span><b id="upg-latest">未检查</b></div>
          <div class="kv"><span>上次检查时间</span><b id="upg-checked-at">—</b></div>
          <div class="kv"><span>匹配安装包</span><b id="upg-asset">—</b></div>
          <div class="row" style="margin-top:10px">
            <button class="btn" id="upg-check">检查更新</button>
            <button class="btn" id="upg-apply">立即升级</button>
            <button class="btn p" id="upg-reload" style="display:none">刷新页面</button>
          </div>
          <div id="upg-progress-wrap" style="display:none;margin-top:10px">
            <div class="kv"><span id="upg-stage">准备中…</span><b id="upg-pct">0%</b></div>
            <div class="bar" style="margin-top:4px"><i id="upg-bar"></i></div>
          </div>
          <div class="err" id="upg-msg"></div>
          <details class="adv" id="upg-notes-box" style="margin-top:10px;display:none">
            <summary>查看发布说明摘要</summary>
            <div class="advbody"><pre id="upg-notes">暂无说明</pre></div>
          </details>

          <div class="field" style="border-top:1px solid var(--line);margin-top:14px;padding-top:14px">
            <label>升级策略</label>
            <div class="row" style="margin-bottom:8px">
              <label class="chk"><input type="checkbox" id="upg-auto" checked><span>后台自动检查新版本（仅提示，不自动重启代理）</span></label>
              <label class="chk"><input type="checkbox" id="upg-backup" checked><span>替换前自动保留 .bak 备份</span></label>
            </div>
            <div class="cols2">
              <div class="field">
                <label>检查间隔（小时，1-168）</label>
                <input id="upg-interval" type="number" min="1" max="168" value="24" style="width:100%">
              </div>
              <div class="field">
                <label>GitHub 下载镜像前缀（可选，留空直连）</label>
                <input id="upg-mirror" placeholder="例如 https://ghproxy.example.com/" style="width:100%">
              </div>
            </div>
            <div class="row" style="margin-top:10px">
              <button class="btn" id="upg-save-pol">保存策略</button>
              <span class="muted" id="upg-pol-msg"></span>
            </div>
          </div>
        </div>

        <div class="hd" style="border-top:1px solid var(--line);padding-top:14px"><span>凭据与地址</span><div class="right"><span class="muted" id="tokeninfo"></span></div></div>
        <div class="advbody" style="display:grid;gap:14px">
          <div class="field">
            <label>对外地址（手机 / 远端要用哪个地址）</label>
            <div class="row"><input id="pubhost" placeholder="IP / 域名 / auto"><button class="btn" id="savehost">保存</button></div>
          </div>
          <div class="field">
            <label>凭据 JWT</label>
            <div class="row"><input id="token" placeholder="粘贴 JWT 或 .auth_state 内容"><button class="btn" id="savetoken">更新</button></div>
          </div>
          <div class="field">
            <label>或者用账号密码向官方接口换凭据</label>
            <div class="cols2"><input id="uauser" placeholder="账号（邮箱/用户 ID）"><input id="uapass" type="password" placeholder="密码" autocomplete="off"></div>
            <div class="row" style="margin-top:8px">
              <label class="chk"><input type="checkbox" id="remember"><span>记住账号密码，JWT 接口续期失败时作为备用</span></label>
              <button class="btn" id="dologin" style="margin-left:auto">账号登录</button>
            </div>
          </div>
          <div class="field" style="border-top:1px solid var(--line);padding-top:14px">
            <label>凭据文件（auth_state）</label>
            <div class="uri" id="aspath" style="font-size:11px">—</div>
            <div class="muted" style="margin-top:6px" id="ashint"></div>
            <div class="row" style="margin-top:8px"><button class="btn" id="ascopy">打开所在文件夹</button></div>
          </div>
          <div class="field" style="border-top:1px solid var(--line);padding-top:14px">
            <label>进程</label>
            <div class="row"><button class="btn d" id="shutdown">停止服务并退出</button></div>
            <div class="muted" style="margin-top:6px">装过开机自启的话停掉会被拉起；要彻底停先执行 urnetd uninstall</div>
          </div>
        </div>
      </div>
    </section>
  </main>
</div>

<div class="ball" id="ball"><img src="/help/volt.gif" alt="Volt"></div>
<div class="ballmenu" id="ballmenu">
  <div class="t">快捷操作</div>
  <div class="row"><span class="chip" id="bm-status">—</span><span class="muted" id="bm-region">—</span></div>
  <div class="muted" id="bm-acct" style="font-size:11.5px;margin-top:6px">账号：—</div>
  <div class="row">
    <button class="btn p" id="bm-toggle" style="flex:1">启动</button>
    <button class="btn" id="bm-node" style="flex:1">节点</button>
    <button class="btn" id="bm-accounts" style="flex:1">账号</button>
  </div>
</div>
<script>
var S=null, HOST='', REG=[], lastNodeKey='';
function $(id){return document.getElementById(id)}
function setText(id,v){var e=$(id); if(e) e.textContent=v}
function setHTML(id,v){var e=$(id); if(e) e.innerHTML=v}
async function get(u){var r=await fetch(u); if(r.status===401){location.href='/login';throw new Error('401')} return r.json()}
async function req(m,u,b){var o={method:m}; if(b!==undefined){o.headers={'Content-Type':'application/json'};o.body=JSON.stringify(b)} var r=await fetch(u,o); if(r.status===401){location.href='/login';throw new Error('401')} return r.json()}
function post(u,b){return req('POST',u,b||{})}
async function postWithStatus(u,b){var r=await fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})});if(r.status===401){location.href='/login';throw new Error('401')}var data={};try{data=await r.json()}catch(e){}return {status:r.status,data:data}}
function fmtUp(s){if(s==null||s<0) return '—'; var h=Math.floor(s/3600),m=Math.floor(s%3600/60); return (h?h+'h ':'')+m+'m'}
function esc(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;')}

var TITLES={dash:'仪表盘',regions:'地区',node:'节点',hosted:'住宅出口',family:'家庭 IP',accounts:'账号管理',settings:'设置'};
var ACCT={activeAccountId:'',policy:null,accounts:[]}, acctSwitching=false, lastActiveAcctKey='', lastActiveAcctId=null, currentViewName='dash';
function isEmailRevealOn(){
  try{ return localStorage.getItem('urnetdRevealEmail')!=='0'; }catch(e){ return true; }
}
function syncRevealEmailToggles(){
  var on=isEmailRevealOn();
  if($('acct-reveal-email')) $('acct-reveal-email').checked=on;
  if($('family-reveal-email')) $('family-reveal-email').checked=on;
}
function displayAccountEmail(obj){
  if(!obj) return '';
  var masked=obj.userAuth||obj.accountUserAuth||'';
  var full=obj.userAuthFull||obj.accountUserAuthFull||'';
  return isEmailRevealOn() ? (full||masked) : masked;
}
function shortUUID(s){
  s=String(s||'').trim();
  if(!s) return '—';
  if(s.length<=16) return s;
  return s.slice(0,8)+'…'+s.slice(-6);
}
function setEmailReveal(on){
  try{ localStorage.setItem('urnetdRevealEmail', on?'1':'0'); }catch(e){}
  syncRevealEmailToggles();
  loadAccounts();
  familyRefresh();
  hostedRefresh(true);
  if(currentViewName==='family' && familySelected) openFamilyDetail(familySelected.accountId, familySelected.clientId, true);
  if($('family-remote-box') && $('family-remote-box').style.display!=='none') scanFamilyRemote();
}
function mountHostedDetailCard(v){
  var card=$('hosted-current-card'), hSlot=$('hosted-detail-slot'), fSlot=$('family-detail-slot'), fWrap=$('family-detail-wrap');
  if(!card||!hSlot) return;
  if(v==='family' && familySelected && fSlot && fWrap){
    if(card.parentNode!==fSlot) fSlot.appendChild(card);
    fWrap.style.display='block';
  }else{
    if(fWrap) fWrap.style.display='none';
    if(card.parentNode!==hSlot) hSlot.appendChild(card);
  }
}
function showView(v){
  currentViewName=v;
  var i, vs=document.querySelectorAll('.view');
  for(i=0;i<vs.length;i++) vs[i].classList.remove('on');
  var t=$('view-'+v); if(t) t.classList.add('on');
  var ns=document.querySelectorAll('.nav');
  for(i=0;i<ns.length;i++) ns[i].classList.toggle('on', ns[i].getAttribute('data-view')===v);
  setText('page-title', TITLES[v]||'仪表盘');
  try{ localStorage.setItem('urnetdView', v); }catch(e){}
  mountHostedDetailCard(v);
  if(v==='node'){ lastNodeKey=''; paintNode(); }
  if(v==='dash'){ paintQuick(); }
  if(v==='accounts'){ loadAccounts(); }
  if(v==='hosted'){ paintHostedAccountSel(); hostedRefresh(); huntRefresh(); }
  if(v==='family'){ familyRefresh(); }
  if(v==='settings'){ loadUpgradeStatus(); }
}

var QUICK=['Japan','United States','Singapore','Germany'];
function paintQuick(){
  if(!S) return;
  var html='', i, c;
  if(S.bestSupported!==false){
    html+='<button class="btn '+(S.best?'p':'')+'" data-c="__best__" title="让网络自己挑当前最好用的出口">🏆 最佳可用</button>';
  }
  for(i=0;i<QUICK.length;i++){
    c=QUICK[i];
    html+='<button class="btn '+((!S.best&&c===S.country)?'p':'')+'" data-c="'+esc(c)+'">'+esc(c)+'</button>';
  }
  setHTML('quick', html);
  setText('seg-now', S.country?('当前 '+S.country):'—');
}

function paint(){
  if(!S) return;
  var d=$('dot'), t=$('stext');
  var online=S.running&&S.ready;
  if(d){ d.className='dot'+(S.busy?' busy':(S.lastErr&&!S.running?' err':(online?' on':''))); }
  setText('stext', S.busy?'切换中…':(S.lastErr&&!S.running?'异常':(online?'运行中':(S.running?'启动中…':'已停止'))));
  var cs=$('c-status');
  if(cs){ cs.className='chip '+(S.busy?'warn':(online?'ok':'bad')); cs.textContent=S.busy?'切换中':(online?'运行中':(S.running?'启动中':'未运行')); }
  setText('s-country', S.country||'—');
  setText('s-exit', S.exitIp?(S.exitIp+(S.exitCity?' · '+S.exitCity:'')):'还没有探测到出口');
  setText('s-up', S.uptimeSec!=null?fmtUp(S.uptimeSec):'—');
  setText('s-pid', (S.port||'—')+' / '+(S.pid||'—'));
  setText('s-lat', S.latencyMs?S.latencyMs+' ms':'—');
  setText('s-jwt', S.jwtDays>=0?S.jwtDays+' 天':'未知');
  setText('s-panel', 'http://127.0.0.1:'+(location.port||'8877'));
  var cj=$('c-jwt');
  if(cj){ cj.className='chip '+(S.jwtDays<0?'':(S.jwtDays<7?'warn':'ok')); cj.textContent=S.jwtDays<0?'未知':(S.jwtDays<7?'即将过期':'有效'); }
  var b=$('jwtbar'); if(b){ var p=Math.max(0,Math.min(100,Math.round((S.jwtDays/30)*100))); b.style.width=(S.jwtDays<0?0:p)+'%'; }
  var orb=$('orb'); if(orb){ orb.classList.toggle('on', !!online); }
  setText('err', S.lastErr||'');
  var push=$('push'); if(push){ push.style.display=(S.canPush===false)?'none':'inline-block'; }
  paintQuick();
  buildHosts(); paintRegions(); paintNode();
  var bm=$('bm-status'); if(bm){ bm.className='chip '+(online?'ok':'bad'); bm.textContent=online?'运行中':'未运行'; }
  setText('bm-region', S.country||'');
  setText('bm-acct', '账号：'+(S.activeAccount||S.activeAccountId||'未设置'));
  setText('bm-toggle', online?'停止':'启动');
  setText('region-count', S.regionCount?('共 '+S.regionCount+' 个地区'):'');
  paintAuth();
  paintTopAccount();
  paintHostedAccountSel();
  var curAcctId=S.activeAccountId||'';
  if(lastActiveAcctId!==null && curAcctId!==lastActiveAcctId){
    var prevActive=lastActiveAcctId;
    lastActiveAcctId=curAcctId;
    if(!hostedTargetAccountId || hostedTargetAccountId===prevActive){
      hostedTargetAccountId='';
      hostedTargetClientId='';
      resetHostedViewState();
      hostedRefresh();
    }
    huntRefresh();
  }else if(lastActiveAcctId===null){
    lastActiveAcctId=curAcctId;
    hostedReadiness();
  }
  var curAcctKey=curAcctId+'|'+(S.accountCount||0);
  if(curAcctKey!==lastActiveAcctKey){
    lastActiveAcctKey=curAcctKey;
    loadAccounts();
    loadToken();
    loadRegions(false);
  }
  setText('ver', S.version?('v'+S.version):'—');
  setText('ver2', S.version?('v'+S.version):'—');
  setText('plat', S.platform?(S.platform+(UPG&&UPG.arch?(' / '+UPG.arch):'')):'—');
  paintUpgradeBadge((UPG&&UPG.hasUpdate)||(S&&S.hasUpdate));
}
function buildHosts(){
  if(!S.addrs) return;
  var sel=$('host'); if(!sel) return;
  var list=S.addrs.slice();
  if(S.nodeHost && list.indexOf(S.nodeHost)<0) list.unshift(S.nodeHost);
  if(!HOST) HOST=S.nodeHost||S.primary||list[0];
  if(list.indexOf(HOST)<0) list.unshift(HOST);
  var want=list.join(',');
  if(sel.getAttribute('data-list')!==want){
    sel.innerHTML='';
    for(var i=0;i<list.length;i++){
      var a=list[i], o=document.createElement('option');
      o.value=a;
      o.textContent=a+(a===S.nodeHost?'（对外地址）':(a===S.primary?'（主网卡）':''));
      sel.appendChild(o);
    }
    sel.setAttribute('data-list',want);
  }
  sel.value=HOST;
  var ph=$('pubhost'); if(ph && document.activeElement!==ph) ph.value=S.publicHost||'';
}

async function paintNode(){
  if(!S) return;
  var key=(S.country||'')+'|'+HOST;
  if(key===lastNodeKey) return;
  lastNodeKey=key;
  try{
    var r=await get('/api/node?host='+encodeURIComponent(HOST));
    setText('uri', r.uri);
    var q=$('qr');
    if(q){ q.src='/api/qr?host='+encodeURIComponent(HOST)+'&t='+Date.now(); q.style.display='block'; }
  }catch(e){}
}

function paintRegions(){
  var box=$('regions'); if(!box) return;
  var q=($('q')&&$('q').value||'').toLowerCase();
  var cur=S?S.country:'';
  var html='';
  if(S && S.bestSupported!==false && !q){
    html+='<div class="ritem'+(S.best?' on':'')+'" data-n="__best__"><i></i><span>🏆 最佳可用</span><b>自动挑</b></div>';
  }
  for(var i=0;i<REG.length;i++){
    var r=REG[i];
    if(q && r.name.toLowerCase().indexOf(q)<0) continue;
    var on=(!S || !S.best) && r.name===cur;
    html+='<div class="ritem'+(on?' on':'')+'" data-n="'+esc(r.name)+'"><i></i><span>'+esc(r.name)+'</span><b>'+r.count+'</b></div>';
  }
  box.innerHTML=html||'<div class="muted" style="padding:10px">没有匹配的地区</div>';
}

async function loadRegions(force){
  try{ REG=await get('/api/regions'+(force?'?refresh=1':'')); paintRegions(); }catch(e){}
}

async function poll(){
  try{ S=await get('/api/state'); paint(); }
  catch(e){ setText('stext','后端无响应'); }
}

var lock=false;
async function switchTo(name){
  if(lock) return;
  lock=true;
  setText('stext','切换到 '+name+'…');
  try{ await post('/api/switch',{country:name}); }catch(e){}
  setTimeout(function(){lock=false},2000);
}

async function logs(){
  try{
    var L=await get('/api/logs?tail=120');
    var el=$('logs'); if(!el) return;
    var bottom=(el.scrollTop+el.clientHeight>=el.scrollHeight-24);
    el.textContent=(L||[]).join('\n');
    if(bottom) el.scrollTop=el.scrollHeight;
  }catch(e){}
}

async function loadToken(){
  try{
    var t=await get('/api/token');
    if(t.userAuth){ if($('uauser')) $('uauser').value=t.userAuth; if($('remember')) $('remember').checked=true; }
    var auto=t.hasCred?'　· 官方续期失败时可用已存账号回退':'　· 将尝试官方 JWT 自动续期';
    var box=$('tokeninfo');
    if(box){
      if(t.error){ box.textContent='凭据: 读不到 —— '+t.error; box.style.color='#ff9d9d'; }
      else if(t.valid===false){ box.textContent='凭据已过期（'+t.expiresAt+'），请更新'+auto; box.style.color='#ff9d9d'; }
      else { box.textContent='有效期至 '+t.expiresAt+'（剩 '+t.daysLeft+' 天）· '+t.network+auto; box.style.color=''; }
    }
  }catch(e){}
}
function bindPush(id, endpoint, label, confirmText){
  var b=$(id); if(!b) return;
  b.addEventListener('click',async function(){
    if(confirmText && !confirm(confirmText)) return;
    b.disabled=true; b.textContent='发送中…';
    try{
      var r=await post(endpoint+'?host='+encodeURIComponent(HOST));
      if(r.ok){ b.textContent='已发送，去弹窗确认'; setText('err','订阅地址: '+r.subUrl); }
      else { b.textContent='导入失败'; setText('err', (r.error||'open 失败')); }
    }catch(e){ b.textContent='导入失败'; }
    setTimeout(function(){b.textContent=label;b.disabled=false},2500);
  });
}

function on(id, ev, fn){ var e=$(id); if(e) e.addEventListener(ev, fn); }

on('regions','click',function(e){
  var n=e.target.closest('.ritem');
  if(n && n.getAttribute('data-n')) switchTo(n.getAttribute('data-n'));
});
on('quick','click',function(e){
  var b=e.target.closest('button');
  if(b && b.getAttribute('data-c')) switchTo(b.getAttribute('data-c'));
});
on('q','input',paintRegions);
on('refresh','click',function(){loadRegions(true)});
on('host','change',function(){HOST=this.value;lastNodeKey='';paintNode()});
on('copy','click',function(){ copyText($('uri').textContent, this, '复制 URI'); });
on('copy2','click',function(){ copyText($('uri').textContent, this, '复制节点地址'); });
function copyText(t, btn, label){
  if(!t) return;
  if(navigator.clipboard) navigator.clipboard.writeText(t);
  btn.textContent='已复制';
  setTimeout(function(){btn.textContent=label},1200);
}
on('goto-node','click',function(){ showView('node'); });
function paintAuth(){
  if(!S) return;
  setText('aspath', S.authState||'—');
  var local = S.authLocal||'';
  var usingLocal = local && S.authState===local;
  setText('ashint', usingLocal
    ? '正在用这个目录里的副本。'
    : '如果代理一直起不来，多半是系统不让读这个文件（跨 App 容器权限）。把 .auth_state 复制到 ' + local + ' 再重启 App 即可。');
}
on('ascopy','click',function(){
  if(!S) return;
  var p = S.authLocal||S.authState||'';
  var i = p.lastIndexOf('/');
  var dir = i>0 ? p.slice(0,i) : p;
  copyText(dir, this, '打开所在文件夹');
});
on('orb','click',async function(){
  if(!S) return;
  if(S.running) await fetch('/api/stop',{method:'POST'});
  else await fetch('/api/start',{method:'POST'});
  poll();
});
on('stop','click',async function(){ await fetch('/api/stop',{method:'POST'}); poll(); });
on('start','click',async function(){ await fetch('/api/start',{method:'POST'}); poll(); });
on('logout','click',async function(){ try{ await fetch('/api/logout',{method:'POST'}); }catch(e){} location.href='/login'; });
on('refchip','click',function(){
  var b=this; if(navigator.clipboard) navigator.clipboard.writeText('5CAI7C');
  b.textContent='已复制 5CAI7C';
  setTimeout(function(){b.textContent='推荐码 5CAI7C'},1400);
});
on('guide-x','click',function(){ $('guide').style.display='none'; try{localStorage.setItem('urnetdGuide','0')}catch(e){} });
on('savehost','click',async function(){
  var b=this, old='保存';
  b.textContent='保存中…';
  try{
    var r=await post('/api/host',{host:$('pubhost').value.trim()});
    if(r.error){ setText('err', r.error); b.textContent='失败'; }
    else { b.textContent='已保存'; HOST=''; lastNodeKey=''; poll(); }
  }catch(e){ b.textContent='失败'; }
  setTimeout(function(){b.textContent=old},1400);
});
on('savetoken','click',async function(){
  var b=this, old='更新', t=$('token').value.trim();
  if(!t){ setText('err','先粘贴 token'); return; }
  b.textContent='校验中…';
  try{
    var r=await post('/api/token',{token:t});
    if(r.error){ setText('err', r.error); b.textContent='失败'; }
    else { b.textContent='已更新'; $('token').value=''; setText('tokeninfo','已更新至 '+r.expiresAt); loadToken(); loadAccounts(); setTimeout(poll,1500); }
  }catch(e){ b.textContent='失败'; }
  setTimeout(function(){b.textContent=old},1600);
});
on('docode','click',async function(){
  var b=this, old='用授权码登录', c=$('authcode').value.trim();
  if(!c){ setText('err','先粘贴授权码（1 分钟内有效）'); return; }
  b.textContent='登录中…';
  try{
    var r=await post('/api/auth-code',{code:c});
    if(r.error){ setText('err','授权码登录失败: '+r.error); b.textContent='失败'; }
    else { b.textContent='已登录'; $('authcode').value=''; setText('err','登录成功，凭据至 '+r.expiresAt+'，代理重启中…'); loadToken(); loadAccounts(); setTimeout(poll,1500); }
  }catch(e){ b.textContent='失败'; }
  setTimeout(function(){b.textContent=old},1800);
});
on('dologin','click',async function(){
  var b=this, old='账号登录';
  var ua=$('uauser').value.trim(), pw=$('uapass').value;
  if(!ua||!pw){ setText('err','账号和密码都要填'); return; }
  b.textContent='登录中…'; setText('err','');
  try{
    var r=await post('/api/login-cred',{userAuth:ua,password:pw,remember:$('remember').checked});
    if(r.error){ setText('err','登录失败: '+r.error); b.textContent='失败'; }
    else { b.textContent='已登录'; $('uapass').value=''; setText('err','登录成功，凭据至 '+r.expiresAt); loadToken(); loadAccounts(); setTimeout(poll,1500); }
  }catch(e){ b.textContent='失败'; }
  setTimeout(function(){b.textContent=old},1800);
});
on('shutdown','click',async function(){
  if(!confirm('停止代理并退出 urnetd？之后需要重新打开 app 才会恢复。')) return;
  try{ await fetch('/api/shutdown',{method:'POST'}); }catch(e){}
  document.body.innerHTML='<div style="padding:80px 20px;text-align:center;color:#8b8e95;font-size:14px">服务已停止，可以关闭这个页面了。<br><span style="font-size:12px">重新打开控制台：双击 URnetwork Console.app</span></div>';
});
var HOSTED=null, HUNT=null, FAMILY=null, FAMILY_HOSTED=null, familySelected=null;
var HOSTED_EXCLUDED=[], HOSTED_COUNTRY='', HOSTED_PROVIDERS=[], HOSTED_RAW_COUNT=0, HOSTED_LAST_RAW_COUNT=0;
var lastHostedFormKey='', lastHostedQRKey='', hostedReqSeq=0, huntReviewFocus=false, hostedTargetAccountId='', hostedTargetClientId='';
function hostedEffectiveAccountId(){ return hostedTargetAccountId || (S&&S.activeAccountId) || ''; }
function paintHostedAccountSel(){
  var sel=$('hosted-acct-sel'), cross=$('hosted-cross-chip');
  var list=(ACCT&&ACCT.accounts)||[], activeId=(S&&S.activeAccountId)||'', effId=hostedEffectiveAccountId();
  if(sel){
    var sig=list.map(function(a){return a.id+':'+a.alias}).join('|');
    if(sel.getAttribute('data-sig')!==sig){
      sel.innerHTML='';
      if(!list.length){
        var o0=document.createElement('option'); o0.value=''; o0.textContent='默认账号'; sel.appendChild(o0);
      }else{
        for(var i=0;i<list.length;i++){
          var a=list[i], o=document.createElement('option');
          o.value=a.id;
          o.textContent=a.alias+(a.networkName&&a.networkName!==a.alias?' ('+a.networkName+')':'');
          sel.appendChild(o);
        }
      }
      sel.setAttribute('data-sig',sig);
    }
    if(effId) sel.value=effId;
  }
  var label='默认';
  for(var j=0;j<list.length;j++){
    if(list[j].id===effId){ label=list[j].alias+' ('+list[j].id+')'; break; }
  }
  if(label==='默认'){
    if(effId && (!activeId || effId===activeId) && S && S.activeAccount) label=S.activeAccount+' ('+effId+')';
    else if(effId) label=effId;
    else if(S&&S.activeAccount) label=S.activeAccount+(S.activeAccountId?' ('+S.activeAccountId+')':'');
  }
  setText('hosted-acct', label);
  if(cross) cross.style.display=(effId && activeId && effId!==activeId)?'inline-flex':'none';
}
function resetHostedViewState(){ huntReviewFocus=false; HOSTED=null; lastHostedFormKey=''; lastHostedQRKey=''; hostedReqSeq++; var qb=$('hosted-qr-box'); if(qb) qb.style.display='none'; setText('hosted-sr-uri','—'); }
function hostedError(msg,isInfo){
  if(msg && !isInfo && /limit|额度|代理|1 分钟|429/i.test(msg)) msg+='（提示：若此账号托管额度受限，可在右上角或「账号」页手动切换其他账号）';
  var cls='err'+(msg?(isInfo?' ok':' bad'):'');
  ['hosted-error','hosted-cand-error'].forEach(function(id){
    var el=$(id);
    if(!el) return;
    el.className=cls;
    el.textContent=msg||'';
  });
}
function hostedComposeFlags(){
  var flags=$('hosted-flags').value.trim();
  if(flags) return flags;
  var parts=[];
  if($('hosted-residential').checked) parts.push('residential');
  if($('hosted-proxy-flag').checked) parts.push('proxy');
  if($('hosted-vpn-flag').checked) parts.push('vpn');
  if($('hosted-tor-flag').checked) parts.push('tor');
  if($('hosted-hosting-flag').checked) parts.push('hosting');
  if($('hosted-blacklist-flag').checked) parts.push('blacklist');
  flags=parts.join(',');
  if(flags) $('hosted-flags').value=flags;
  return flags;
}
function hostedReputationBody(cand){
  var ping=$('hosted-ping0').value,shared=$('hosted-shared').value,scam=$('hosted-scam').value;
  var body={ping0:ping===''?null:Number(ping),shared:shared===''?null:Number(shared),scamalytics:scam===''?null:Number(scam),flags:hostedComposeFlags(),residential:$('hosted-residential').checked,proxy:$('hosted-proxy-flag').checked,vpn:$('hosted-vpn-flag').checked,tor:$('hosted-tor-flag').checked,hosting:$('hosted-hosting-flag').checked,blacklist:$('hosted-blacklist-flag').checked};
  if(cand&&cand.accountId) body.accountId=cand.accountId;
  if(cand&&cand.clientId) body.clientId=cand.clientId;
  return body;
}
function hostedNormalizeManaged(src){
  if(!src || !src.managed || !src.managed.clientId) return null;
  var p=src.managed;
  return {
    accountId: src.accountId||'',
    accountAlias: src.accountAlias||src.accountId||'当前账号',
    accountUserAuth: src.accountUserAuth||'',
    accountUserAuthFull: src.accountUserAuthFull||'',
    accountNetworkId: src.accountNetworkId||'',
    accountUserId: src.accountUserId||'',
    owned: !!p.owned,
    providerId: p.providerId||'',
    proxyId: p.proxyId||'',
    clientId: p.clientId||'',
    country: p.country||'',
    httpsProxyUrl: p.httpsProxyUrl||'',
    checks: p.checks||[],
    kept: !!p.kept,
    ping0Score: p.ping0Score,
    ping0Shared: p.ping0Shared,
    scamScore: p.scamScore,
    scamFlags: p.scamFlags,
    scamResidential: !!p.scamResidential,
    scamProxy: !!p.scamProxy,
    scamVpn: !!p.scamVpn,
    scamTor: !!p.scamTor,
    scamHosting: !!p.scamHosting,
    scamBlacklist: !!p.scamBlacklist,
    fromHunt: false,
    proxies: src.proxies||[]
  };
}
function hostedDisplayCandidate(){
  if(currentViewName==='family' && familySelected){
    return hostedNormalizeManaged(FAMILY_HOSTED);
  }
  var effId=hostedEffectiveAccountId();
  var review=HUNT&&HUNT.status==='awaiting_review'&&HUNT.candidate&&HUNT.candidate.clientId&&!HUNT.candidate.kept&&(HUNT.candidate.accountId===effId||huntReviewFocus);
  if(review){
    var c=HUNT.candidate;
    var sameAcct=HOSTED && HOSTED.accountId===c.accountId && HOSTED.managed && HOSTED.managed.clientId===c.clientId;
    return {
      accountId: c.accountId||'',
      accountAlias: c.accountAlias||c.accountId||'',
      providerId: c.providerId||'',
      proxyId: c.proxyId||'',
      clientId: c.clientId||'',
      country: c.country||'',
      httpsProxyUrl: sameAcct ? (HOSTED.managed.httpsProxyUrl||'') : '',
      checks: c.checks||[],
      kept: !!c.kept,
      ping0Score: c.ping0Score,
      ping0Shared: c.ping0Shared,
      scamScore: c.scamScore,
      scamFlags: c.scamFlags,
      scamResidential: !!c.scamResidential,
      scamProxy: !!c.scamProxy,
      scamVpn: !!c.scamVpn,
      scamTor: !!c.scamTor,
      scamHosting: !!c.scamHosting,
      scamBlacklist: !!c.scamBlacklist,
      fromHunt: true
    };
  }
  if(HOSTED && (!effId || HOSTED.accountId===effId) && HOSTED.managed && HOSTED.managed.clientId){
    return hostedNormalizeManaged(HOSTED);
  }
  return null;
}
function renderHostedExistingBox(){
  var box=$('hosted-existing-box');
  if(!box) return;
  var ex=(HOSTED&&HOSTED.existing)||[];
  if(!ex.length){
    box.style.display='none';
    box.innerHTML='';
    return;
  }
  box.style.display='block';
  var html='<div class="hd" style="margin-bottom:6px"><span>远端活跃托管代理（/network/proxies）</span><span class="chip warn">共 '+ex.length+' 条</span></div>';
  html+='<div style="display:grid;gap:8px">';
  for(var i=0;i<ex.length;i++){
    var item=ex[i];
    var meta=[];
    if(item.proxyId) meta.push('Proxy '+item.proxyId);
    if(item.description) meta.push(item.description);
    if(item.createTime) meta.push(item.createTime);
    meta.push(item.inLocal?'已关联本地记录':'仅远端存在（本地无记录）');
    html+='<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:6px 8px;border:1px solid var(--line);border-radius:8px;background:#14161a">';
    html+='<div style="flex:1;min-width:220px"><div style="font-size:12.5px"><b>Client ID:</b> <code>'+esc(item.clientId)+'</code></div><div class="muted" style="font-size:11.5px">'+esc(meta.join(' · '))+'</div></div>';
    html+='<button class="btn d" data-hosted-remote-del="'+esc(item.clientId)+'" style="padding:5px 10px;font-size:12px">删除远端节点</button>';
    html+='</div>';
  }
  html+='</div>';
  box.innerHTML=html;
}
function hostedReadiness(){
  mountHostedDetailCard(currentViewName);
  var p=hostedDisplayCandidate();
  var focus=$('hunt-review-focus');
  var crossReview=HUNT&&HUNT.status==='awaiting_review'&&HUNT.candidate&&!HUNT.candidate.kept&&HUNT.candidate.accountId!==hostedEffectiveAccountId();
  if(focus){focus.style.display=crossReview?'inline-flex':'none';focus.onclick=function(){huntReviewFocus=true;hostedReadiness();};}
  $('hosted-current-card').style.display=(p&&p.clientId)?'block':'none';
  if(HOSTED && HOSTED.managed && HOSTED.managed.clientId){
    var m=HOSTED.managed;
    setText('hosted-owned',(m.kept?'已保留 · ':'测试中 · ')+m.country+' · client '+m.clientId);
  }else if(HOSTED && HOSTED.existing && HOSTED.existing.length){
    setText('hosted-owned','无本地记录（远端存在 '+HOSTED.existing.length+' 条，可在下方直接删除远端节点）');
  }else{
    setText('hosted-owned','无');
  }
  renderHostedExistingBox();
  var multiRow=$('hosted-multi-proxy-row'), candSel=$('hosted-cand-sel');
  if(multiRow && candSel){
    var plist=(p&&!p.fromHunt&&p.proxies&&p.proxies.length>1)?p.proxies:[];
    if(plist.length>1 && currentViewName!=='family'){
      multiRow.style.display='flex';
      var psig=plist.map(function(x){return x.clientId+':'+(x.kept?'1':'0')}).join('|');
      if(candSel.getAttribute('data-sig')!==psig){
        candSel.innerHTML='';
        for(var pi=0;pi<plist.length;pi++){
          var xp=plist[pi], op=document.createElement('option');
          op.value=xp.clientId;
          op.textContent=(xp.country||'—')+' · '+xp.clientId+(xp.kept?' (已保留)':' (测试中)');
          candSel.appendChild(op);
        }
        candSel.setAttribute('data-sig',psig);
      }
      candSel.value=p.clientId;
    }else{
      multiRow.style.display='none';
    }
  }
  if(!p||!p.clientId){ lastHostedFormKey=''; lastHostedQRKey=''; return; }
  var srcStatus=(currentViewName==='family'&&familySelected)?FAMILY_HOSTED:HOSTED;
  if(srcStatus&&srcStatus.remoteError) hostedError('住宅出口本地记录已保留；远端状态暂不可核对（'+srcStatus.remoteError+'）。',true);
  else if(srcStatus&&srcStatus.remoteMissing) hostedError('住宅出口本地记录已保留；远端暂未找到对应连接。',true);
  var activeId=(S&&S.activeAccountId)||'';
  var isCross=activeId && p.accountId && p.accountId!==activeId;
  var candEmail=displayAccountEmail(p);
  var candLabel=(p.accountAlias||p.accountId||'—') + (candEmail?' · '+candEmail:'') + (p.accountId?' ('+p.accountId+')':'') + (p.accountNetworkId?' · net '+shortUUID(p.accountNetworkId):'') + (isCross?' · 跨账号管理（未切主 SOCKS5）':'');
  setText('hosted-cand-acct', candLabel);
  setText('hosted-provider-id',p.providerId||'—'); setText('hosted-proxy-id',p.proxyId||'—');
  setText('hosted-current',p.httpsProxyUrl||(p.fromHunt?'保留后点击“复制 HTTPS URL”或“下载 Clash 配置”获取（凭据仅存本机 0600 配置）':'接口未返回 HTTPS URL'));
  $('hosted-ping-link').href=p.checks&&p.checks.length?'https://ping0.cc/ip/'+encodeURIComponent(p.checks[0].ip):'https://ping0.cc/';
  $('hosted-scam-link').href=p.checks&&p.checks.length?'https://scamalytics.com/ip/'+encodeURIComponent(p.checks[0].ip):'https://scamalytics.com/';
  setText('hosted-checks',p.checks&&p.checks.length?JSON.stringify(p.checks,null,2):'暂无检测结果');
  var formKey=(p.accountId||'')+'|'+p.clientId;
  if(formKey!==lastHostedFormKey){
    lastHostedFormKey=formKey;
    $('hosted-ping0').value=p.ping0Score==null?'':p.ping0Score; $('hosted-shared').value=p.ping0Shared==null?'':p.ping0Shared; $('hosted-scam').value=p.scamScore==null?'':p.scamScore; $('hosted-flags').value=p.scamFlags||'';
    $('hosted-residential').checked=!!p.scamResidential; $('hosted-proxy-flag').checked=!!p.scamProxy; $('hosted-vpn-flag').checked=!!p.scamVpn; $('hosted-tor-flag').checked=!!p.scamTor; $('hosted-hosting-flag').checked=!!p.scamHosting; $('hosted-blacklist-flag').checked=!!p.scamBlacklist;
  }
  var keptEl=$('hosted-kept-chip'); if(keptEl) keptEl.style.display=p.kept?'inline-flex':'none';
  var rmBtn=$('hosted-remove'), rmLocalBtn=$('hosted-remove-local');
  if(rmBtn){
    rmBtn.textContent=(p.kept || p.owned===false)?'删除远端并移除':'淘汰并删除远端';
    rmBtn.disabled=!!(srcStatus && srcStatus.accountInPool===false);
    rmBtn.title=(srcStatus && srcStatus.accountInPool===false)?'该账号不在当前账号池中，无法调用远端删除':'调用 URnetwork /network/remove-client 释放远端节点并移除本地记录';
  }
  if(rmLocalBtn){
    var canLocal=(!p.fromHunt) && (!!p.kept || p.owned===false);
    rmLocalBtn.style.display=canLocal?'inline-flex':'none';
  }
  $('hosted-test-initial').disabled=!!p.fromHunt||(p.checks&&p.checks.length>0);
  $('hosted-test-delayed').disabled=!!p.fromHunt||!(p.checks&&p.checks.length===3);
  var qStr=hostedQueryForCand(p), qAnd=qStr?('&'+qStr.slice(1)):'';
  var clashUrl='/api/hosted/clash.yaml?client=clash'+qAnd;
  var flclashUrl='/api/hosted/clash.yaml?client=flclash'+qAnd;
  $('hosted-copy').disabled=!p.kept;
  if($('hosted-copy-sr')) $('hosted-copy-sr').disabled=!p.kept;
  if($('hosted-push-sr')) $('hosted-push-sr').disabled=!p.kept||$('hosted-push-sr').getAttribute('data-busy')==='1';
  if($('hosted-push-clash')) $('hosted-push-clash').disabled=!p.kept||$('hosted-push-clash').getAttribute('data-busy')==='1';
  if($('hosted-push-flclash')) $('hosted-push-flclash').disabled=!p.kept||$('hosted-push-flclash').getAttribute('data-busy')==='1';
  $('hosted-clash').href=clashUrl;
  $('hosted-clash').style.pointerEvents=p.kept?'auto':'none'; $('hosted-clash').style.opacity=p.kept?'1':'.5';
  if($('hosted-flclash')){
    $('hosted-flclash').href=flclashUrl;
    $('hosted-flclash').style.pointerEvents=p.kept?'auto':'none'; $('hosted-flclash').style.opacity=p.kept?'1':'.5';
  }
  var qrBox=$('hosted-qr-box');
  var qrKey=(p.accountId||'')+'|'+p.clientId+'|'+(p.kept?'1':'0');
  if(p.kept){
    if(qrBox) qrBox.style.display='block';
    if(qrKey!==lastHostedQRKey){
      lastHostedQRKey=qrKey;
      var qImg=$('hosted-qr');
      if(qImg){ qImg.src='/api/hosted/qr?'+(qStr?(qStr.slice(1)+'&'):'')+'t='+Date.now(); }
      loadHostedShadowrocketURI(p.accountId||'', p.clientId||'', qrKey);
    }
  }else{
    lastHostedQRKey='';
    if(qrBox) qrBox.style.display='none';
    setText('hosted-sr-uri','—');
    var qImg2=$('hosted-qr'); if(qImg2) qImg2.removeAttribute('src');
  }
}
async function hostedRefresh(keepMsg){
  var seq=++hostedReqSeq, acct=hostedEffectiveAccountId(), cid=hostedTargetClientId||'';
  paintHostedAccountSel();
  var u='/api/hosted/status';
  var qs=[];
  if(acct) qs.push('accountId='+encodeURIComponent(acct));
  if(cid) qs.push('clientId='+encodeURIComponent(cid));
  if(isEmailRevealOn()) qs.push('reveal=1');
  if(qs.length) u+='?'+qs.join('&');
  try{
    var data=await get(u);
    if(seq!==hostedReqSeq||acct!==hostedEffectiveAccountId())return;
    HOSTED=data;
    if(HOSTED.error)throw new Error(HOSTED.error);
    setText('hosted-count',(HOSTED.activeCount||0)+' / '+(HOSTED.freeActiveCap||1)+'（免费名额）');
    setText('hosted-rate',(HOSTED.createsLastMinute||0)+' / '+(HOSTED.freeCreatePerMinute||5));
    if(keepMsg!==true)hostedError('');
    hostedReadiness();
    document.querySelectorAll('[data-hosted-create]').forEach(function(b){b.disabled=(HOSTED.activeCount||0)>0||!!(HOSTED.managed&&HOSTED.managed.clientId)});
  }
  catch(e){
    if(seq!==hostedReqSeq)return;
    HOSTED=null; hostedReadiness(); hostedError(e.message||'读取额度失败'); setText('hosted-count','读取失败');
  }
}
async function hostedLoadLocations(){try{var q=hostedEffectiveAccountId()?('?accountId='+encodeURIComponent(hostedEffectiveAccountId())):'';var out=await get('/api/hosted/locations'+q);var select=$('hosted-country'), hSelect=$('hunt-country');if(select)select.innerHTML='<option value="">选择国家</option>';if(hSelect)hSelect.innerHTML='<option value="">选择国家</option>';(out.locations||[]).forEach(function(l){var label=l.name+' · '+l.countryCode+' · '+l.count;var o=document.createElement('option');o.value=l.countryCode;o.textContent=label;select.appendChild(o);if(hSelect){var o2=document.createElement('option');o2.value=l.countryCode;o2.textContent=label;hSelect.appendChild(o2);}})}catch(e){hostedError(e.message||'读取国家列表失败')}}
on('hosted-refresh','click',hostedRefresh);
on('hosted-acct-sel','change',function(){hostedTargetAccountId=this.value||'';hostedTargetClientId='';resetHostedViewState();hostedRefresh();});
on('hosted-cand-sel','change',function(){hostedTargetClientId=this.value||'';lastHostedFormKey='';lastHostedQRKey='';hostedRefresh(true);});
function hostedMinSpeedValue(){
  var el=$('hosted-min-speed');
  if(!el) return 0;
  var v=Number(el.value);
  return (v>0 && Number.isFinite(v))?v:0;
}
function hostedRenderProviders(){
  if(!HOSTED_COUNTRY) return;
  var minK=hostedMinSpeedValue();
  var list=HOSTED_PROVIDERS.filter(function(p){
    if(minK<=0) return true;
    return p.has_estimated_bytes_per_second && p.estimated_bytes_per_second > minK*1024;
  });
  var summary=minK>0
    ? ('筛选命中 '+list.length+' / 已抽样 '+HOSTED_RAW_COUNT+' 个候选（估计速度 > '+minK+' KiB/s）· 已排除 '+HOSTED_EXCLUDED.length+' 个 provider')
    : ('共显示 '+list.length+' 个候选 · 已排除 '+HOSTED_EXCLUDED.length+' 个 provider');
  if(!list.length){
    var emptyMsg=HOSTED_RAW_COUNT>0
      ? ('<div class="muted" style="margin-bottom:8px">'+summary+'</div><div class="muted">当前已抽样 '+HOSTED_RAW_COUNT+' 个候选，暂无估计速度 > '+minK+' KiB/s 的结果；可调低阈值或点击「排除已显示候选，再抽一批」。</div>')
      : '当前国家没有返回候选';
    setHTML('hosted-providers', emptyMsg);
    return;
  }
  var html='<div class="muted" style="margin-bottom:8px">'+summary+'</div><div style="overflow:auto"><table style="width:100%;border-collapse:collapse;font-size:12px"><thead><tr><th align="left">Provider ID</th><th>Tier</th><th>国家 / 城市</th><th>估计速度</th><th>平台信誉记录</th><th></th></tr></thead><tbody>';
  list.forEach(function(p){
    html+='<tr><td style="padding:8px 4px;word-break:break-all">'+esc(p.client_id)+'</td><td align="center">'+esc(p.tier)+'</td><td>'+esc(p.country||'')+' '+esc(p.city||'')+'</td><td align="center">'+(p.has_estimated_bytes_per_second?Math.round(p.estimated_bytes_per_second/1024)+' KiB/s':'未测')+'</td><td>'+esc(p.reputation_failed||'无记录')+'</td><td><button class="btn" data-hosted-create="'+esc(p.client_id)+'">创建测试代理</button></td></tr>';
  });
  html+='</tbody></table></div>';
  setHTML('hosted-providers',html);
  var dis=(HOSTED&&((HOSTED.activeCount||0)>0||!!(HOSTED.managed&&HOSTED.managed.clientId)));
  document.querySelectorAll('[data-hosted-create]').forEach(function(b){b.disabled=!!dis;});
}
async function hostedLoadProviders(next){
  var cc=$('hosted-country').value;
  if(!cc){hostedError('先选目标国家');return}
  if(!next){HOSTED_EXCLUDED=[];HOSTED_PROVIDERS=[];HOSTED_RAW_COUNT=0;HOSTED_LAST_RAW_COUNT=0;HOSTED_COUNTRY=cc;setText('hosted-providers','查询中…')}
  else if(cc!==HOSTED_COUNTRY){hostedError('目标国家已改变，请点“查询候选”开始新一轮');return}
  $('hosted-more').disabled=true;hostedError('');
  try{
    var minK=hostedMinSpeedValue(), acct=hostedEffectiveAccountId();
    var q='/api/hosted/providers?country='+encodeURIComponent(cc);
    if(acct) q+='&accountId='+encodeURIComponent(acct);
    if(minK>0) q+='&minSpeedKbps='+encodeURIComponent(String(minK));
    if(HOSTED_EXCLUDED.length) q+='&exclude='+encodeURIComponent(HOSTED_EXCLUDED.join(','));
    var data=await get(q);
    if(data.error) throw new Error(data.error);
    var ps=data.providers||[], inspected=data.inspectedClientIds||[];
    inspected.forEach(function(id){if(id&&HOSTED_EXCLUDED.indexOf(id)<0)HOSTED_EXCLUDED.push(id);});
    ps.forEach(function(p){
      if(p.client_id&&HOSTED_EXCLUDED.indexOf(p.client_id)<0)HOSTED_EXCLUDED.push(p.client_id);
      var exists=HOSTED_PROVIDERS.some(function(x){return x.client_id===p.client_id});
      if(!exists) HOSTED_PROVIDERS.push(p);
    });
    var rawC=(data.rawCount!=null)?data.rawCount:ps.length;
    HOSTED_RAW_COUNT+=rawC;
    HOSTED_LAST_RAW_COUNT=rawC;
    hostedRenderProviders();
    $('hosted-more').disabled=(rawC===0);
    hostedRefresh(true);
  }catch(e){hostedError(e.message||'provider 查询失败')}
}
on('hosted-search','click',function(){hostedLoadProviders(false)});
on('hosted-more','click',function(){hostedLoadProviders(true)});
on('hosted-min-speed','input',function(){if(HOSTED_COUNTRY && HOSTED_RAW_COUNT>0) hostedRenderProviders();});
on('hosted-providers','click',async function(e){
  var b=e.target.closest('[data-hosted-create]');if(!b)return;
  if(!confirm('将创建一条 HTTPS 托管测试代理，占用当前操作账号的唯一免费名额。不会切换全局 SOCKS5 主账号，也不会修改现有代理。继续？'))return;
  b.disabled=true;hostedError('创建测试代理中…',true);
  try{
    var body={providerId:b.getAttribute('data-hosted-create'),country:$('hosted-country').value};
    var acct=hostedEffectiveAccountId(); if(acct) body.accountId=acct;
    var r=await post('/api/hosted/create',body);
    if(r.error)throw new Error(r.error);
    hostedTargetClientId=(r.proxy&&r.proxy.clientId)||'';
    await Promise.all([hostedRefresh(true),loadAccounts(),familyRefresh()]);
    hostedError('已创建；URL 凭据仅写入本机权限受限配置。',true);
  }catch(e){hostedError(e.message||'创建失败');b.disabled=false}
});
async function hostedAfterDetailMutation(){
  var tasks=[huntRefresh(),loadAccounts(),familyRefresh()];
  if(currentViewName==='family' && familySelected){
    tasks.push(openFamilyDetail(familySelected.accountId, familySelected.clientId, true));
  }else{
    tasks.push(hostedRefresh(true));
  }
  await Promise.all(tasks);
}
async function hostedTest(phase){
  var cand=hostedDisplayCandidate();
  hostedError(phase==='initial'?'正在通过候选代理连续查询 3 次…':'正在进行间隔复测…',true);
  try{
    var body={phase:phase};
    if(cand&&cand.accountId) body.accountId=cand.accountId;
    if(cand&&cand.clientId) body.clientId=cand.clientId;
    var r=await post('/api/hosted/test',body);
    if(r.error)throw new Error(r.error);
    await hostedAfterDetailMutation();
    hostedError('测试完成；核对国家和 IP 是否一致，再人工查 Ping0 / Scamalytics。',true);
  }catch(e){hostedError(e.message||'测试失败')}
}
on('hosted-test-initial','click',function(){hostedTest('initial')});on('hosted-test-delayed','click',function(){hostedTest('delayed')});
on('hosted-save-reputation','click',async function(){
  var cand=hostedDisplayCandidate();
  try{
    var body=hostedReputationBody(cand);
    var r=await post('/api/hosted/reputation',body);
    if(r.error)throw new Error(r.error);
    lastHostedFormKey='';
    await hostedAfterDetailMutation();
    hostedError('已保存人工检测记录。',true);
  }catch(e){hostedError(e.message||'保存失败')}
});
on('hosted-keep','click',async function(){
  var cand=hostedDisplayCandidate();
  try{
    var repBody=hostedReputationBody(cand);
    var repRes=await post('/api/hosted/reputation',repBody);
    if(repRes.error)throw new Error(repRes.error);
    var body={};
    if(cand&&cand.accountId)body.accountId=cand.accountId;
    if(cand&&cand.clientId)body.clientId=cand.clientId;
    var res=await postWithStatus('/api/hosted/keep',body);
    if(res.status===409){
      var errMsg=(res.data&&res.data.error)||'候选尚未通过门槛';
      hostedError(errMsg);
      var canForce=!/没有本工具创建的测试代理|需完成首次|出口 IP 测试不完整|6 次出口测试中存在失败/.test(errMsg);
      if(canForce&&confirm(errMsg+'\n\n是否忽略 Ping0/Scamalytics 门槛，强制保留这条已通过 6 次测速的候选（可立即导出 Shadowrocket / Clash）？')){
        body.force=true;
        res=await postWithStatus('/api/hosted/keep',body);
        if(res.status>=400||(res.data&&res.data.error))throw new Error((res.data&&res.data.error)||'强制保留失败');
      }else{return}
    }else if(res.status>=400||(res.data&&res.data.error)){throw new Error((res.data&&res.data.error)||'候选尚未通过门槛')}
    lastHostedFormKey='';
    await hostedAfterDetailMutation();
    hostedError('候选已保留，可以复制到 Shadowrocket 或下载 Clash 配置。',true);
  }catch(e){hostedError(e.message||'候选尚未通过门槛')}
});
on('hosted-remove','click',async function(){
  var cand=hostedDisplayCandidate();
  if(!cand||!cand.clientId) return;
  var msg=cand.kept
    ? ('⚠️ 该节点当前为「已保留」状态！\n确定向 URnetwork 远端发起删除（/network/remove-client）并移除本地记录吗？\n所属账号：'+(cand.accountAlias||cand.accountId)+'\nClient ID：'+cand.clientId+'\n\n释放后节点将立即失效且不可恢复，继续？')
    : ('确定向 URnetwork 远端发起删除（/network/remove-client）并移除本地记录？\nClient ID：'+cand.clientId+'\n\n此操作不可撤销，继续？');
  if(!confirm(msg))return;
  try{
    var body={forceRemote:true};
    if(cand.accountId)body.accountId=cand.accountId;
    if(cand.clientId)body.clientId=cand.clientId;
    var r=await post('/api/hosted/remove',body);
    if(r.error)throw new Error(r.error);
    lastHostedFormKey='';
    if(currentViewName==='family') closeFamilyDetail();
    hostedTargetClientId='';
    await Promise.all([hostedRefresh(true),huntRefresh(),loadAccounts(),familyRefresh()]);
    hostedError('远端节点已释放，本地记录已移除。',true);
  }catch(e){hostedError(e.message||'删除远端失败')}
});
on('hosted-remove-local','click',async function(){
  var cand=hostedDisplayCandidate();
  if(!cand||!cand.clientId) return;
  if(!confirm('仅从本机配置移除该记录（不调用 URnetwork 远端释放，远端节点如仍存在将继续占用账号名额）。继续？')) return;
  try{
    var body={localOnly:true};
    if(cand.accountId)body.accountId=cand.accountId;
    if(cand.clientId)body.clientId=cand.clientId;
    var r=await post('/api/hosted/remove',body);
    if(r.error)throw new Error(r.error);
    lastHostedFormKey='';
    if(currentViewName==='family') closeFamilyDetail();
    hostedTargetClientId='';
    await Promise.all([hostedRefresh(true),huntRefresh(),loadAccounts(),familyRefresh()]);
    hostedError('已仅移除本地记录。',true);
  }catch(e){hostedError(e.message||'移除本地记录失败')}
});
on('hosted-existing-box','click',async function(e){
  var b=e.target.closest('[data-hosted-remote-del]'); if(!b) return;
  var cli=b.getAttribute('data-hosted-remote-del')||'';
  var acct=(HOSTED&&HOSTED.accountId)||hostedEffectiveAccountId();
  if(!cli) return;
  if(!confirm('确定向 URnetwork 远端发起删除（/network/remove-client）释放该节点？\n所属账号：'+((HOSTED&&HOSTED.accountAlias)||acct)+'\nClient ID：'+cli+'\n\n若本机有关联记录也会一并移除，此操作不可撤销，继续？')) return;
  b.disabled=true;
  try{
    var r=await post('/api/hosted/remove',{accountId:acct,clientId:cli,forceRemote:true});
    if(r.error) throw new Error(r.error);
    lastHostedFormKey='';
    if(hostedTargetClientId===cli) hostedTargetClientId='';
    await Promise.all([hostedRefresh(true),huntRefresh(),loadAccounts(),familyRefresh()]);
    hostedError('远端节点 '+cli+' 已释放。',true);
  }catch(err){
    hostedError(err.message||'删除远端节点失败');
    b.disabled=false;
  }
});
function hostedQueryForCand(cand){
  var qs=[];
  if(cand&&cand.accountId) qs.push('accountId='+encodeURIComponent(cand.accountId));
  if(cand&&cand.clientId) qs.push('clientId='+encodeURIComponent(cand.clientId));
  return qs.length?('?'+qs.join('&')):'';
}
async function loadHostedShadowrocketURI(acctId, clientId, expectedKey){
  setText('hosted-sr-uri','—');
  try{
    var qs=[];
    if(acctId) qs.push('accountId='+encodeURIComponent(acctId));
    if(clientId) qs.push('clientId='+encodeURIComponent(clientId));
    var u='/api/hosted/shadowrocket'+(qs.length?('?'+qs.join('&')):'');
    var r=await get(u);
    if(lastHostedQRKey!==expectedKey) return;
    if(r && !r.error){ setText('hosted-sr-uri', r.uri||r.httpsProxyUrl||'—'); }
  }catch(e){}
}
function bindHostedPush(id, endpoint, label, confirmText){
  var b=$(id); if(!b) return;
  b.addEventListener('click',async function(){
    var cand=hostedDisplayCandidate();
    if(!cand||!cand.kept){ hostedError('只有通过检查并保留的候选才能导入配置'); return; }
    if(confirmText && !confirm(confirmText)) return;
    b.setAttribute('data-busy','1');
    b.disabled=true; b.textContent='发送中…';
    try{
      var res=await postWithStatus(endpoint+hostedQueryForCand(cand), {});
      if(res.status<400 && res.data && res.data.ok){
        b.textContent='已发送，去弹窗确认';
        hostedError(res.data.subUrl?('订阅地址: '+res.data.subUrl):'已推送到 Shadowrocket，请在弹窗中确认添加节点。', true);
      }else{
        b.textContent='导入失败';
        hostedError((res.data&&res.data.error)||'导入失败');
      }
    }catch(e){
      b.textContent='导入失败';
      hostedError(e.message||'导入失败');
    }
    setTimeout(function(){
      b.removeAttribute('data-busy');
      b.textContent=label;
      var c2=hostedDisplayCandidate();
      b.disabled=!(c2&&c2.kept);
    },2500);
  });
}
on('hosted-copy','click',async function(){var cand=hostedDisplayCandidate();try{var u='/api/hosted/shadowrocket'+hostedQueryForCand(cand);var r=await get(u);if(r.error)throw new Error(r.error);await navigator.clipboard.writeText(r.httpsProxyUrl);hostedError('HTTPS URL 已复制；在 Shadowrocket 新增 HTTPS Proxy，不会切换当前连接。',true)}catch(e){hostedError(e.message||'复制失败')}});
on('hosted-copy-sr','click',async function(){var cand=hostedDisplayCandidate();try{var u='/api/hosted/shadowrocket'+hostedQueryForCand(cand);var r=await get(u);if(r.error)throw new Error(r.error);await navigator.clipboard.writeText(r.uri||r.httpsProxyUrl);hostedError('Shadowrocket 链接已复制；可在 Shadowrocket 通过 URL 添加，不会切换当前连接。',true)}catch(e){hostedError(e.message||'复制失败')}});
bindHostedPush('hosted-push-sr','/api/hosted/push-shadowrocket','导入 Shadowrocket','');
bindHostedPush('hosted-push-clash','/api/hosted/push-clash','导入 Clash Verge','会把当前住宅出口节点订阅加进 Clash Verge 并切换为当前配置（含内置 Shadowrocket 黑名单分流与约 7.6 万条去广告规则）。\n原配置不会被删除，之后可以切回去。继续？');
bindHostedPush('hosted-push-flclash','/api/hosted/push-flclash','导入 FlClash','会把当前住宅出口节点订阅加进 FlClash 并切换为当前配置（含内置 Shadowrocket 黑名单分流与约 7.6 万条去广告规则）。\n原配置不会被删除，之后可以切回去。继续？');
on('hosted-goto-acct','click',function(){showView('accounts')});
on('hosted-goto-family','click',function(){showView('family')});
async function openHostedForAccount(acctId, clientId, focusDetail){
  hostedTargetAccountId=acctId||'';
  hostedTargetClientId=clientId||'';
  huntReviewFocus=false;
  lastHostedFormKey='';
  lastHostedQRKey='';
  paintHostedAccountSel();
  showView('hosted');
  await hostedRefresh(true);
  if(focusDetail){
    var card=$('hosted-current-card');
    if(card && card.style.display!=='none'){ card.scrollIntoView({behavior:'smooth',block:'start'}); return; }
  }
  var sel=$('hosted-country');
  if(sel) sel.focus();
}

function huntPhaseLabel(st,ph){
  var sm={idle:'空闲',running:'筛选中',awaiting_review:'待人工终审',stopped:'已停止',failed:'已结束(未通过)'};
  var pm={searching_providers:'查询候选 provider',creating_proxy:'创建测试代理',initial_testing:'初测 3 次中',cleaning_up:'淘汰清理中',rate_limited_wait:'限频冷却等待',waiting_delayed:'等待 3 分钟复测',delayed_testing:'间隔复测 3 次中'};
  if(st==='running') return pm[ph]||ph||'运行中';
  return sm[st]||st||'空闲';
}
function huntFmtSec(sec){
  if(sec==null||sec<=0) return '—';
  var m=Math.floor(sec/60), s=sec%60;
  return (m>0?(m+'m '):'')+s+'s';
}
function huntUpdateCountdown(){
  if(!HUNT||HUNT.status!=='running'){ setText('hunt-countdown','—'); return; }
  var target=HUNT.waitUntil||HUNT.nextCheckAt;
  if(!target){ setText('hunt-countdown','—'); return; }
  var rem=Math.max(0,Math.ceil((new Date(target).getTime()-Date.now())/1000));
  setText('hunt-countdown', (HUNT.phase==='rate_limited_wait'?'限频等待 ':'复测倒计时 ')+huntFmtSec(rem));
}
function huntPaint(){
  var chip=$('hunt-status-chip');
  if(!HUNT){
    if(chip){ chip.className='chip'; chip.textContent='空闲'; }
    return;
  }
  var st=HUNT.status||'idle';
  var running=st==='running';
  if(chip){
    chip.className='chip '+(st==='awaiting_review'?'ok':(running?'warn':(st==='failed'?'bad':'')));
    var cm={idle:'空闲',running:'运行中',awaiting_review:'待人工终审',kept:'已保留',stopped:'已停止',failed:'失败'};
    chip.textContent=cm[st]||st;
  }
  setText('hunt-phase', huntPhaseLabel(st, HUNT.phase));
  var maxC=(HUNT.config&&HUNT.config.maxCandidates)||0;
  setText('hunt-progress', (HUNT.triedCount||0)+(maxC?(' / '+maxC):'')+' 次尝试 · '+(HUNT.rejectedCount||0)+' 淘汰 · '+(HUNT.excludedCount||0)+' 排除');
  setText('hunt-account', HUNT.currentAccount ? (HUNT.currentAccount+(HUNT.currentAccountID?' ('+HUNT.currentAccountID+')':'')) : '—');
  huntUpdateCountdown();
  setText('hunt-msg', HUNT.message||'');
  setText('hunt-error', HUNT.lastError||'');
  if($('hunt-start')) $('hunt-start').disabled=running;
  if($('hunt-stop')) $('hunt-stop').disabled=!running;
  if($('hunt-country')) $('hunt-country').disabled=running;
  if($('hunt-max-cand')) $('hunt-max-cand').disabled=running;
  if($('hunt-max-lat')) $('hunt-max-lat').disabled=running;
  if($('hunt-multi')) $('hunt-multi').disabled=running;
  var rbox=$('hunt-review-box');
  if(rbox){
    if(st==='awaiting_review' && HUNT.candidate){
      var c=HUNT.candidate;
      rbox.style.display='block';
      setText('hunt-review-acct', '所属账号：'+(c.accountAlias||c.accountId)+' ('+c.accountId+')'+(c.kept?' · 已保留':''));
      setText('hunt-review-ip', (c.ip||'—')+(c.exitCountryCode?' ('+c.exitCountryCode+')':''));
      setText('hunt-review-net', (c.exitCountry||'')+(c.city?' · '+c.city:'')+(c.asn?' · AS'+c.asn:'')+(c.isp?' · '+c.isp:''));
      setText('hunt-review-perf', (c.passedChecks||6)+'/6 通过 · 平均 '+(c.avgLatencyMs||0)+' ms · 最大 '+(c.maxLatencyMs||0)+' ms · 最小下载 '+Math.round((c.minDownloadBytes||0)/1024)+' KiB');
      if($('hunt-ping-link')) $('hunt-ping-link').href=c.ping0Url||'https://ping0.cc/';
      if($('hunt-scam-link')) $('hunt-scam-link').href=c.scamalyticsUrl||'https://scamalytics.com/';
    }else{
      rbox.style.display='none';
    }
  }
  var rejLines=[];
  (HUNT.skippedAccounts||[]).forEach(function(s){ rejLines.push('[跳过账号] '+s); });
  (HUNT.rejections||[]).slice().reverse().forEach(function(r){
    rejLines.push('['+(r.phase||'')+'] '+r.clientId+(r.accountAlias?' ('+r.accountAlias+')':'')+' -> '+r.reason+(r.ip?' [IP '+r.ip+(r.countryCode?'/'+r.countryCode:'')+']':''));
  });
  setText('hunt-rejections', rejLines.length?rejLines.join('\n'):'暂无淘汰记录');
  hostedReadiness();
}
async function huntRefresh(){
  try{
    var prevStatus=HUNT&&HUNT.status;
    HUNT=await get('/api/hosted/hunt');
    huntPaint();
    if(prevStatus==='running' && HUNT && HUNT.status!=='running'){ hostedRefresh(); }
  }catch(e){}
}
on('hunt-start','click',async function(){
  var cc=($('hunt-country')&&$('hunt-country').value)||($('hosted-country')&&$('hosted-country').value)||'';
  if(!cc){ setText('hunt-error','请先选择目标国家'); return; }
  setText('hunt-error','');
  var body={
    country:cc,
    multiAccount:!!($('hunt-multi')&&$('hunt-multi').checked),
    maxCandidates:Number($('hunt-max-cand')&&$('hunt-max-cand').value)||20,
    maxLatencyMs:Number($('hunt-max-lat')&&$('hunt-max-lat').value)||0
  };
  try{
    var r=await post('/api/hosted/hunt/start',body);
    if(r.error) throw new Error(r.error);
    HUNT=r.hunt;
    huntPaint();
  }catch(e){ setText('hunt-error',e.message||'启动自动筛选失败'); }
});
on('hunt-stop','click',async function(){
  $('hunt-stop').disabled=true;
  setText('hunt-msg','正在停止并清理未完成测试代理…');
  try{
    var r=await post('/api/hosted/hunt/stop',{});
    if(r.error) throw new Error(r.error);
    HUNT=r.hunt;
    huntPaint();
    await hostedRefresh();
  }catch(e){ setText('hunt-error',e.message||'停止失败'); }
});
hostedLoadLocations();hostedRefresh();huntRefresh();
setInterval(function(){
  var hv=$('view-hosted');
  if((hv&&hv.classList.contains('on')) || (HUNT&&HUNT.status==='running')){ huntRefresh(); }
},2000);
setInterval(huntUpdateCountdown,1000);

function acctChipClass(st){
  if(st==='healthy') return 'ok';
  if(st==='expiring'||st==='rate_limited') return 'warn';
  if(st==='expired'||st==='banned'||st==='error') return 'bad';
  return '';
}
function acctStatusLabel(st){
  var m={healthy:'健康',expiring:'快过期',expired:'已过期',rate_limited:'限流冷却',banned:'已封禁',error:'异常',unknown:'未知'};
  return m[st]||st||'未知';
}
function setTopAcctErr(msg){
  var el=$('top-acct-err'); if(!el) return;
  el.textContent=msg||''; el.style.display=msg?'block':'none';
}
function paintTopAccount(){
  var sel=$('top-acct-sel'), chip=$('top-acct-chip'), days=$('top-acct-days');
  if(!sel) return;
  var list=ACCT.accounts||[];
  var activeId=ACCT.activeAccountId||(S&&S.activeAccountId)||'';
  var curObj=null;
  var sig=list.map(function(a){return a.id+':'+a.alias+':'+a.status+':'+a.daysLeft}).join('|');
  if(sel.getAttribute('data-sig')!==sig){
    sel.innerHTML='';
    if(!list.length){
      var o0=document.createElement('option'); o0.value=''; o0.textContent='无账号'; sel.appendChild(o0);
    }else{
      for(var i=0;i<list.length;i++){
        var a=list[i], o=document.createElement('option');
        o.value=a.id;
        o.textContent=a.alias+(a.networkName&&a.networkName!==a.alias?' ('+a.networkName+')':'');
        sel.appendChild(o);
      }
    }
    sel.setAttribute('data-sig',sig);
  }
  for(var j=0;j<list.length;j++){ if(list[j].id===activeId){ curObj=list[j]; break; } }
  if(activeId) sel.value=activeId;
  sel.disabled=acctSwitching||list.length===0;
  if(chip){
    if(acctSwitching){ chip.className='chip warn'; chip.textContent='切换中…'; }
    else if(curObj){ chip.className='chip '+acctChipClass(curObj.status); chip.textContent=acctStatusLabel(curObj.status); }
    else { chip.className='chip'; chip.textContent='—'; }
  }
  if(days){
    var dl=curObj?curObj.daysLeft:(S&&S.jwtDays!=null?S.jwtDays:-1);
    days.textContent=dl>=0?(dl+' 天'):'—';
  }
}
function paintPolicy(){
  var p=ACCT.policy; if(!p) return;
  if($('pol-enabled')) $('pol-enabled').checked=!!p.enabled;
  if($('pol-strategy') && document.activeElement!==$('pol-strategy')) $('pol-strategy').value=p.strategy||'priority';
  if($('pol-debounce') && document.activeElement!==$('pol-debounce')) $('pol-debounce').value=p.debounceSec||60;
  if($('pol-probe') && document.activeElement!==$('pol-probe')) $('pol-probe').value=p.probeFailThreshold||3;
  if($('pol-max10') && document.activeElement!==$('pol-max10')) $('pol-max10').value=p.maxSwitchesPer10Min||5;
}
function paintAccountsList(){
  var box=$('acct-list'), list=ACCT.accounts||[];
  setText('acct-summary-count', list.length+' 个账号');
  if(!box) return;
  if(!list.length){
    setHTML('acct-list','<div class="muted" style="padding:10px 0">账号池为空，请在上方添加 URnetwork 账号。</div>');
    return;
  }
  var html='<div style="display:grid;gap:10px">';
  for(var i=0;i<list.length;i++){
    var a=list[i];
    var cdText='';
    if(a.cooldownUntil){
      var ms=new Date(a.cooldownUntil).getTime()-Date.now();
      if(ms>0) cdText='冷却剩 '+Math.ceil(ms/60000)+' 分钟';
    }
    html+='<div style="background:#181a1f;border:1px solid '+(a.active?'rgba(59,130,246,.55)':'var(--line)')+';border-radius:12px;padding:12px">';
    html+='<div class="row" style="margin-bottom:6px">';
    html+='<b style="font-size:14px">'+esc(a.alias)+'</b>';
    if(a.active) html+='<span class="chip ok">当前活跃</span>';
    html+='<span class="chip '+acctChipClass(a.status)+'">'+esc(acctStatusLabel(a.status))+'</span>';
    if(!a.enabled) html+='<span class="chip">已禁用自动池</span>';
    html+='<span class="muted" style="margin-left:auto">优先级 #'+esc(a.priority)+'</span>';
    html+='</div>';
    var emailDisp=displayAccountEmail(a);
    html+='<div class="muted" style="line-height:1.7">';
    html+='网络: '+esc(a.networkName||'—')+' · 来源: '+esc(a.source||'—')+' · 邮箱: '+(emailDisp?('<b style="color:var(--text)">'+esc(emailDisp)+'</b>'):'<span class="muted">未填（点「编辑邮箱」补充）</span>')+(a.finger?' · 指纹: '+esc(a.finger):'');
    html+='<br>Network ID: <code>'+esc(a.networkId||'—')+'</code> · User ID: <code>'+esc(a.userId||'—')+'</code>';
    html+='<br>有效期: '+(a.daysLeft>=0?(esc(a.daysLeft)+' 天 ('+esc(a.expiresAt||'')+')'):'未知')+(a.hasCred?' · 已存续期备用凭据':'')+(cdText?' · <span style="color:#f7c46b">'+esc(cdText)+'</span>':'');
    if(a.lastError) html+='<br><span style="color:#ff9d9d">最近错误'+(a.lastErrorCode?' ['+esc(a.lastErrorCode)+']':'')+': '+esc(a.lastError)+'</span>';
    if(a.hosted && a.hosted.hasProxy){
      var h=a.hosted;
      var hBadge=h.kept?'<span class="chip ok">家庭 IP 已保留</span>':'<span class="chip warn">住宅 IP 测试中 ('+(h.passedChecks||0)+'/6)</span>';
      var hMeta='国家 '+(h.country||'—')+(h.exitIp?(' · 出口 '+h.exitIp):'')+(h.city?(' ('+h.city+')'):'')+' · 测速 '+(h.passedChecks||0)+'/6';
      if(h.avgLatencyMs) hMeta+=' · '+h.avgLatencyMs+'ms';
      if(h.ping0Score!=null || h.scamScore!=null) hMeta+=' · Ping0:'+(h.ping0Score!=null?h.ping0Score:'—')+'/Scam:'+(h.scamScore!=null?h.scamScore:'—');
      if(h.proxyCount>1) hMeta+=' · 共 '+h.proxyCount+' 条记录';
      html+='<div style="margin-top:6px;display:flex;align-items:center;gap:8px;flex-wrap:wrap">'+hBadge+'<span>'+esc(hMeta)+' · client '+esc(h.clientId||'—')+'</span></div>';
    }else{
      html+='<br>家庭 IP: 尚未生成';
    }
    html+='</div>';
    html+='<div class="row" style="margin-top:10px">';
    html+='<button class="btn p" data-act="switch" data-id="'+esc(a.id)+'"'+(a.active||acctSwitching?' disabled':'')+'>'+(a.active?'使用中':'设为活跃')+'</button>';
    if(a.hosted && a.hosted.hasProxy){
      html+='<button class="btn" data-act="hosted-detail" data-id="'+esc(a.id)+'" data-cli="'+esc(a.hosted.clientId||'')+'">管理家庭 IP</button>';
    }else{
      html+='<button class="btn" data-act="hosted-manage" data-id="'+esc(a.id)+'">添加/筛选住宅 IP</button>';
    }
    html+='<button class="btn" data-act="check" data-id="'+esc(a.id)+'">校验/续期</button>';
    html+='<button class="btn" data-act="toggle" data-id="'+esc(a.id)+'" data-en="'+(a.enabled?'1':'0')+'">'+(a.enabled?'移出自动池':'加入自动池')+'</button>';
    html+='<button class="btn" data-act="up" data-id="'+esc(a.id)+'" data-pr="'+esc(a.priority)+'"'+(i===0?' disabled':'')+'>上移</button>';
    html+='<button class="btn" data-act="down" data-id="'+esc(a.id)+'" data-pr="'+esc(a.priority)+'"'+(i===list.length-1?' disabled':'')+'>下移</button>';
    html+='<button class="btn" data-act="rename" data-id="'+esc(a.id)+'" data-al="'+esc(a.alias)+'">改别名</button>';
    html+='<button class="btn" data-act="edit-email" data-id="'+esc(a.id)+'" data-al="'+esc(a.alias)+'" data-hc="'+(a.hasCred?'1':'0')+'">编辑邮箱</button>';
    if(a.status!=='healthy'||a.cooldownUntil||a.consecutiveFailures>0){
      html+='<button class="btn" data-act="reset" data-id="'+esc(a.id)+'">重置健康</button>';
    }
    html+='<button class="btn d" data-act="del" data-id="'+esc(a.id)+'" data-al="'+esc(a.alias)+'" data-actv="'+(a.active?'1':'0')+'" style="margin-left:auto">删除</button>';
    html+='</div></div>';
  }
  html+='</div>';
  setHTML('acct-list',html);
}
async function loadAccounts(){
  try{
    var r=await get('/api/accounts'+(isEmailRevealOn()?'?reveal=1':''));
    if(r && !r.error){ ACCT=r; paintTopAccount(); paintPolicy(); paintAccountsList(); paintHostedAccountSel(); }
  }catch(e){}
}
async function switchAccountTo(id){
  if(!id||acctSwitching) return;
  resetHostedViewState();
  acctSwitching=true; setTopAcctErr(''); setText('acct-list-err','正在切换活跃账号并重启代理…'); paintTopAccount(); paintAccountsList();
  try{
    var r=await post('/api/accounts/switch',{id:id});
    if(r.error) throw new Error(r.error);
    setText('acct-list-err','');
    await Promise.all([poll(),loadAccounts(),loadToken()]);
    loadRegions(true); hostedRefresh(); huntRefresh();
  }catch(e){
    var msg='切换账号失败: '+(e.message||'未知错误');
    setTopAcctErr(msg); setText('acct-list-err',msg);
    await loadAccounts();
  }finally{
    acctSwitching=false; paintTopAccount(); paintAccountsList();
  }
}
function updateAcctModeBox(){
  var m=$('acct-mode')?$('acct-mode').value:'auth_code';
  if($('acct-box-code')) $('acct-box-code').style.display=(m==='auth_code')?'block':'none';
  if($('acct-box-pass')) $('acct-box-pass').style.display=(m==='password')?'block':'none';
  if($('acct-box-token')) $('acct-box-token').style.display=(m==='token')?'block':'none';
}
on('acct-mode','change',updateAcctModeBox);
on('top-acct-sel','change',function(){ switchAccountTo(this.value); });
on('top-acct-manage','click',function(){ showView('accounts'); });
on('acct-reveal-email','change',function(){ setEmailReveal(!!this.checked); });
on('family-reveal-email','change',function(){ setEmailReveal(!!this.checked); });
on('acct-refresh','click',loadAccounts);
on('acct-add-btn','click',async function(){
  var b=this, m=$('acct-mode').value;
  var body={
    mode:m,
    code:$('acct-code').value.trim(),
    token:$('acct-token').value.trim(),
    userAuth:$('acct-ua').value.trim(),
    password:$('acct-pw').value,
    alias:$('acct-alias').value.trim(),
    priority:Number($('acct-prio').value)||1,
    enabled:$('acct-add-enabled').checked,
    remember:$('acct-remember').checked,
    activate:$('acct-activate').checked
  };
  b.disabled=true; setText('acct-msg','提交中…');
  try{
    var r=await post('/api/accounts',body);
    if(r.error) throw new Error(r.error);
    $('acct-code').value=''; $('acct-token').value=''; $('acct-pw').value=''; $('acct-alias').value='';
    setText('acct-msg','账号已保存：'+(r.account&&r.account.alias||''));
    await Promise.all([poll(),loadAccounts(),loadToken()]);
  }catch(e){
    setText('acct-msg','添加失败: '+(e.message||'未知错误'));
  }finally{ b.disabled=false; }
});
on('pol-save','click',async function(){
  var b=this; b.disabled=true; setText('pol-msg','保存中…');
  try{
    var cur=ACCT.policy||{};
    var body={
      enabled:$('pol-enabled').checked,
      strategy:$('pol-strategy').value,
      debounceSec:Number($('pol-debounce').value)||60,
      probeFailThreshold:Number($('pol-probe').value)||3,
      cooldownBaseSec:cur.cooldownBaseSec||300,
      cooldownMaxSec:cur.cooldownMaxSec||3600,
      maxSwitchesPer10Min:Number($('pol-max10').value)||5
    };
    var r=await req('PUT','/api/accounts/policy',body);
    if(r.error) throw new Error(r.error);
    ACCT.policy=r.policy; paintPolicy();
    setText('pol-msg','策略已保存');
    setTimeout(function(){setText('pol-msg','')},2000);
  }catch(e){ setText('pol-msg','保存失败: '+(e.message||'')); }
  finally{ b.disabled=false; }
});
on('acct-check-all','click',async function(){
  var b=this; b.disabled=true; setText('acct-list-err','正在校验全部账号…');
  try{
    var r=await post('/api/accounts/check',{});
    if(r.error) throw new Error(r.error);
    setText('acct-list-err','全部账号校验完成');
    await loadAccounts();
  }catch(e){ setText('acct-list-err','校验失败: '+(e.message||'')); }
  finally{ b.disabled=false; }
});
on('acct-list','click',async function(e){
  var b=e.target.closest('button[data-act]'); if(!b) return;
  var act=b.getAttribute('data-act'), id=b.getAttribute('data-id');
  setText('acct-list-err','');
  if(act==='switch'){ switchAccountTo(id); return; }
  if(act==='hosted-detail'){ openHostedForAccount(id, b.getAttribute('data-cli')||'', true); return; }
  if(act==='hosted-manage'){ openHostedForAccount(id, '', false); return; }
  if(act==='check'){
    b.disabled=true; setText('acct-list-err','正在校验账号…');
    try{
      var rc=await post('/api/accounts/check',{id:id});
      if(rc.error) throw new Error(rc.error);
      await loadAccounts(); setText('acct-list-err','');
    }catch(err){ setText('acct-list-err','校验失败: '+(err.message||'')); }
    finally{ b.disabled=false; }
    return;
  }
  if(act==='toggle'){
    var en=b.getAttribute('data-en')!=='1';
    try{
      var rt=await req('PATCH','/api/accounts/'+encodeURIComponent(id),{enabled:en});
      if(rt.error) throw new Error(rt.error);
      await loadAccounts();
    }catch(err){ setText('acct-list-err',err.message||'操作失败'); }
    return;
  }
  if(act==='up'||act==='down'){
    var list=ACCT.accounts||[], idx=-1;
    for(var i=0;i<list.length;i++){ if(list[i].id===id){idx=i;break;} }
    var swapIdx=act==='up'?idx-1:idx+1;
    if(idx<0||swapIdx<0||swapIdx>=list.length) return;
    var curA=list[idx], othA=list[swapIdx];
    var pCur=othA.priority, pOth=curA.priority;
    if(pCur===pOth){ pCur=act==='up'?Math.max(1,curA.priority-1):curA.priority+1; }
    try{
      await req('PATCH','/api/accounts/'+encodeURIComponent(curA.id),{priority:pCur});
      await req('PATCH','/api/accounts/'+encodeURIComponent(othA.id),{priority:pOth});
      await loadAccounts();
    }catch(err){ setText('acct-list-err',err.message||'调整优先级失败'); }
    return;
  }
  if(act==='rename'){
    var curAl=b.getAttribute('data-al')||'';
    var nextAl=prompt('输入新的账号别名：',curAl);
    if(nextAl===null) return;
    nextAl=nextAl.trim();
    if(!nextAl){ setText('acct-list-err','别名不能为空'); return; }
    try{
      var rr=await req('PATCH','/api/accounts/'+encodeURIComponent(id),{alias:nextAl});
      if(rr.error) throw new Error(rr.error);
      await Promise.all([poll(),loadAccounts()]);
    }catch(err){ setText('acct-list-err',err.message||'改名失败'); }
    return;
  }
  if(act==='edit-email'){
    var curAl=b.getAttribute('data-al')||id, hasCred=b.getAttribute('data-hc')==='1';
    var curUa='';
    try{
      var fullList=ACCT&&ACCT.accounts||[];
      for(var fi=0;fi<fullList.length;fi++){
        if(fullList[fi].id===id && fullList[fi].userAuthFull!==undefined){ curUa=fullList[fi].userAuthFull||''; break; }
      }
      if(!curUa){
        var rFull=await get('/api/accounts?reveal=1');
        var fl=(rFull&&rFull.accounts)||[];
        for(var fj=0;fj<fl.length;fj++){
          if(fl[fj].id===id){ curUa=fl[fj].userAuthFull||''; break; }
        }
      }
    }catch(errUa){}
    var hint='为账号「'+curAl+'」补充或修改邮箱备注（留空确定即清空）：';
    if(hasCred) hint='账号「'+curAl+'」已保存密码续期凭据，请填写有效登录邮箱（留空确定会清空账号备注）：';
    var nextUa=prompt(hint, curUa);
    if(nextUa===null) return;
    nextUa=nextUa.trim();
    if(hasCred && nextUa===''){
      if(!confirm('该账号已保存密码续期凭据，清空邮箱/账号将停用密码自动续期 fallback，确定清空？')) return;
    }
    try{
      var ru=await req('PATCH','/api/accounts/'+encodeURIComponent(id)+(isEmailRevealOn()?'?reveal=1':''),{userAuth:nextUa});
      if(ru.error) throw new Error(ru.error);
      await Promise.all([loadAccounts(), loadToken(), familyRefresh()]);
    }catch(err){ setText('acct-list-err',err.message||'保存邮箱失败'); }
    return;
  }
  if(act==='reset'){
    try{
      var rrs=await req('PATCH','/api/accounts/'+encodeURIComponent(id),{resetHealth:true});
      if(rrs.error) throw new Error(rrs.error);
      await loadAccounts();
    }catch(err){ setText('acct-list-err',err.message||'重置失败'); }
    return;
  }
  if(act==='del'){
    var total=(ACCT.accounts||[]).length, isAct=b.getAttribute('data-actv')==='1', al=b.getAttribute('data-al')||id;
    var warn='确定删除账号「'+al+'」？此操作会移除本地 auth_state 凭据文件。';
    if(total<=1) warn='这是池中最后一个账号！删除后代理将停止且无可用凭据，确定继续？';
    else if(isAct) warn='「'+al+'」是当前活跃账号，删除后将自动切换或重启代理，确定继续？';
    if(!confirm(warn)) return;
    try{
      var rd=await req('DELETE','/api/accounts/'+encodeURIComponent(id));
      if(rd.error) throw new Error(rd.error);
      await Promise.all([poll(),loadAccounts(),loadToken()]);
    }catch(err){ setText('acct-list-err',err.message||'删除失败'); }
  }
});

function setFamilyMsg(msg, isOk){
  var el=$('family-msg'); if(!el) return;
  el.className='err'+(msg?(isOk?' ok':' bad'):'');
  el.textContent=msg||'';
}
function setFamilyImportMsg(msg, isOk){
  var el=$('family-import-msg'); if(!el) return;
  el.className='err'+(msg?(isOk?' ok':' bad'):'');
  el.textContent=msg||'';
}
function closeFamilyDetail(){
  familySelected=null;
  FAMILY_HOSTED=null;
  lastHostedFormKey='';
  lastHostedQRKey='';
  mountHostedDetailCard(currentViewName);
  hostedReadiness();
}
async function openFamilyDetail(acctId, clientId, keepScroll){
  familySelected={accountId:acctId||'', clientId:clientId||''};
  lastHostedFormKey='';
  lastHostedQRKey='';
  mountHostedDetailCard(currentViewName);
  setText('family-detail-title', '家庭 IP 详情管理 · 账号 '+acctId+(clientId?(' · '+clientId):''));
  try{
    var qs=[];
    if(acctId) qs.push('accountId='+encodeURIComponent(acctId));
    if(clientId) qs.push('clientId='+encodeURIComponent(clientId));
    if(isEmailRevealOn()) qs.push('reveal=1');
    var data=await get('/api/hosted/status'+(qs.length?('?'+qs.join('&')):''));
    if(data.error) throw new Error(data.error);
    FAMILY_HOSTED=data;
    hostedReadiness();
    if(!keepScroll){
      var wrap=$('family-detail-wrap');
      if(wrap) wrap.scrollIntoView({behavior:'smooth',block:'start'});
    }
  }catch(e){
    setFamilyMsg(e.message||'读取家庭 IP 详情失败', false);
  }
}
function familyRenderList(){
  var box=$('family-list'); if(!box) return;
  var all=(FAMILY&&FAMILY.items)||[];
  setText('family-total-chip', '共 '+all.length+' 条');
  setText('family-kept-chip', '已保留 '+(FAMILY&&FAMILY.keptCount||0));
  setText('family-pending-chip', '待核验 '+(FAMILY&&FAMILY.pendingCount||0));
  var q=(($('family-q')&&$('family-q').value)||'').trim().toLowerCase();
  var flt=($('family-filter')&&$('family-filter').value)||'all';
  var items=all.filter(function(it){
    if(flt==='kept' && !it.kept) return false;
    if(flt==='pending' && it.kept) return false;
    if(!q) return true;
    var hay=[it.accountAlias,it.accountId,it.userAuth,it.userAuthFull,it.networkId,it.networkName,it.userId,it.country,it.exitIp,it.exitCountry,it.city,it.isp,it.clientId,it.proxyId].join(' ').toLowerCase();
    return hay.indexOf(q)>=0;
  });
  setText('family-list-count', items.length+' / '+all.length+' 条');
  familyUpdateExportSummary();
  if(!all.length){
    setHTML('family-list','<div class="muted" style="padding:10px 0">暂无已生成的家庭 / 住宅 IP 记录，可在「住宅出口」筛选生成，或点击上方「导入 JSON」。</div>');
    return;
  }
  if(!items.length){
    setHTML('family-list','<div class="muted" style="padding:10px 0">没有匹配的家庭 IP 记录。</div>');
    return;
  }
  var html='<div style="display:grid;gap:10px">';
  for(var i=0;i<items.length;i++){
    var it=items[i];
    var isSel=familySelected && familySelected.accountId===it.accountId && familySelected.clientId===it.clientId;
    var stChip=it.kept?'<span class="chip ok">已保留</span>':'<span class="chip warn">未保留 ('+(it.passedChecks||0)+'/6)</span>';
    var acctChip=it.accountActive?'<span class="chip ok">主 SOCKS5 活跃</span>':(it.accountMissing?'<span class="chip">仅本地记录</span>':'<span class="chip">非主号</span>');
    var locParts=[];
    if(it.country) locParts.push(it.country);
    if(it.exitIp) locParts.push('出口 '+it.exitIp);
    if(it.city) locParts.push(it.city);
    if(it.asn) locParts.push('AS'+it.asn);
    if(it.isp) locParts.push(it.isp);
    var scoreParts=[];
    if(it.ping0Score!=null) scoreParts.push('Ping0 '+it.ping0Score+(it.ping0Shared!=null?(' (共享 '+it.ping0Shared+')'):''));
    if(it.scamScore!=null) scoreParts.push('Scam '+it.scamScore);
    if(it.scamFlags) scoreParts.push('标记: '+it.scamFlags);
    var createdStr=it.createdAt?new Date(it.createdAt).toLocaleString():'—';
    var itEmail=displayAccountEmail(it);
    html+='<div style="background:#181a1f;border:1px solid '+(isSel?'rgba(59,130,246,.65)':'var(--line)')+';border-radius:12px;padding:12px">';
    html+='<div class="row" style="margin-bottom:6px">';
    html+='<b style="font-size:14px">'+esc(it.accountAlias||it.accountId)+'</b>';
    if(itEmail) html+='<span class="chip" style="border-color:rgba(59,130,246,.4)">'+esc(itEmail)+'</span>';
    html+='<span class="muted">('+esc(it.accountId)+')</span>';
    html+=acctChip+stChip;
    if(!it.owned) html+='<span class="chip">导入记录</span>';
    html+='<span class="muted" style="margin-left:auto">'+esc(createdStr)+'</span>';
    html+='</div>';
    html+='<div class="muted" style="line-height:1.75">';
    html+='账号标识: Network '+esc(shortUUID(it.networkId))+(it.userId?(' · User '+esc(shortUUID(it.userId))):'')+(itEmail?(' · 邮箱 '+esc(itEmail)):'');
    html+='<br>出口信息: '+esc(locParts.join(' · ')||'尚未测速')+' · 测速 '+(it.passedChecks||0)+'/6'+(it.avgLatencyMs?(' · 平均 '+it.avgLatencyMs+' ms'):'');
    html+='<br>Client ID: '+esc(it.clientId)+(it.proxyId?(' · Proxy ID: '+esc(it.proxyId)):'')+(it.maskedHttpsUrl?(' · 代理: '+esc(it.maskedHttpsUrl)):'');
    if(scoreParts.length) html+='<br>风控核验: '+esc(scoreParts.join(' · '));
    html+='</div>';
    html+='<div class="row" style="margin-top:10px">';
    html+='<button class="btn p" data-fact="detail" data-acct="'+esc(it.accountId)+'" data-cli="'+esc(it.clientId)+'">管理详情</button>';
    html+='<button class="btn" data-fact="copy" data-acct="'+esc(it.accountId)+'" data-cli="'+esc(it.clientId)+'"'+(it.kept?'':' disabled')+'>复制 HTTPS URL</button>';
    html+='<button class="btn" data-fact="clash" data-acct="'+esc(it.accountId)+'" data-cli="'+esc(it.clientId)+'"'+(it.kept?'':' disabled')+'>下载 Clash</button>';
    html+='<button class="btn" data-fact="flclash" data-acct="'+esc(it.accountId)+'" data-cli="'+esc(it.clientId)+'"'+(it.kept?'':' disabled')+'>下载 FlClash</button>';
    html+='<button class="btn" data-fact="push-sr" data-acct="'+esc(it.accountId)+'" data-cli="'+esc(it.clientId)+'"'+(it.kept?'':' disabled')+'>导入 Shadowrocket</button>';
    html+='<span style="margin-left:auto;display:flex;gap:8px;flex-wrap:wrap">';
    if(!it.accountMissing){
      html+='<button class="btn d" data-fact="remove-remote" data-acct="'+esc(it.accountId)+'" data-cli="'+esc(it.clientId)+'" data-kept="'+(it.kept?'1':'0')+'" data-al="'+esc(it.accountAlias||it.accountId)+'">'+(it.kept||!it.owned?'删除远端并移除':'淘汰并删除远端')+'</button>';
    }
    if(it.kept || !it.owned){
      html+='<button class="btn" data-fact="remove-local" data-acct="'+esc(it.accountId)+'" data-cli="'+esc(it.clientId)+'">仅移除本地记录</button>';
    }
    html+='</span></div></div>';
  }
  html+='</div>';
  setHTML('family-list', html);
}
async function familyRefresh(){
  try{
    var r=await get('/api/hosted/family'+(isEmailRevealOn()?'?reveal=1':''));
    if(r.error) throw new Error(r.error);
    FAMILY=r;
    familyRenderList();
  }catch(e){
    setFamilyMsg(e.message||'读取家庭 IP 列表失败', false);
  }
}
async function scanFamilyRemote(){
  var box=$('family-remote-box'), listEl=$('family-remote-list'), btn=$('family-scan-remote');
  if(!box || !listEl) return;
  box.style.display='block';
  listEl.textContent='正在并发查询账号池远端节点 (/network/proxies)…';
  if(btn) btn.disabled=true;
  try{
    var r=await get('/api/hosted/remote'+(isEmailRevealOn()?'?reveal=1':''));
    if(r.error) throw new Error(r.error);
    var items=r.items||[], errs=r.errors||[];
    setText('family-remote-chip', items.length+' 条'+(errs.length?(' · '+errs.length+' 异常'):''));
    var html='';
    if(!items.length){
      html='<div class="muted">远端未返回任何托管代理（已扫描 '+(r.scannedAccounts||0)+' 个账号）。</div>';
    }else{
      html+='<div style="display:grid;gap:8px">';
      for(var i=0;i<items.length;i++){
        var it=items[i], em=displayAccountEmail(it);
        html+='<div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;padding:10px;border:1px solid var(--line);border-radius:10px;background:#181a1f">';
        html+='<div style="flex:1;min-width:240px">';
        html+='<div><b>'+esc(it.accountAlias||it.accountId)+'</b>'+(em?' <span class="chip">'+esc(em)+'</span>':'')+(it.inLocal?' <span class="chip ok">已本地记录</span>':' <span class="chip warn">仅远端存在</span>')+(it.kept?' <span class="chip ok">已保留</span>':'')+'</div>';
        html+='<div class="muted" style="font-size:12px;margin-top:4px">Client ID: <code>'+esc(it.clientId)+'</code>'+(it.proxyId?' · Proxy ID: <code>'+esc(it.proxyId)+'</code>':'')+(it.networkId?' · Network: <code>'+esc(shortUUID(it.networkId))+'</code>':'')+'</div>';
        html+='</div>';
        html+='<button class="btn d" data-fremote-del="1" data-acct="'+esc(it.accountId)+'" data-cli="'+esc(it.clientId)+'" data-al="'+esc(it.accountAlias||it.accountId)+'" data-kept="'+(it.kept?'1':'0')+'">删除远端节点</button>';
        html+='</div>';
      }
      html+='</div>';
    }
    if(errs.length){
      html+='<div style="margin-top:10px;font-size:12px;color:#ff9d9d"><b>部分账号远端查询失败：</b><br>';
      for(var j=0;j<errs.length;j++){
        html+=esc(errs[j].accountAlias||errs[j].accountId)+': '+esc(errs[j].error)+'<br>';
      }
      html+='</div>';
    }
    listEl.innerHTML=html;
  }catch(e){
    listEl.innerHTML='<span style="color:#ff9d9d">'+esc(e.message||'扫描远端节点失败')+'</span>';
  }finally{
    if(btn) btn.disabled=false;
  }
}
on('family-scan-remote','click',scanFamilyRemote);
on('family-remote-close','click',function(){ var b=$('family-remote-box'); if(b) b.style.display='none'; });
on('family-remote-list','click',async function(e){
  var b=e.target.closest('button[data-fremote-del]'); if(!b) return;
  var acct=b.getAttribute('data-acct')||'', cli=b.getAttribute('data-cli')||'', al=b.getAttribute('data-al')||acct, kept=b.getAttribute('data-kept')==='1';
  var msg=(kept?'⚠️ 该节点本地标记为「已保留」！\n':'')+'确定向 URnetwork 远端发起删除（/network/remove-client）释放该节点？\n所属账号：'+al+'\nClient ID：'+cli+'\n\n若本机有关联记录也会一并移除，此操作不可撤销，继续？';
  if(!confirm(msg)) return;
  b.disabled=true;
  try{
    var r=await post('/api/hosted/remove',{accountId:acct,clientId:cli,forceRemote:true});
    if(r.error) throw new Error(r.error);
    if(familySelected && familySelected.accountId===acct && familySelected.clientId===cli) closeFamilyDetail();
    setFamilyMsg('远端节点 '+cli+' 已释放。', true);
    await Promise.all([familyRefresh(), loadAccounts(), hostedRefresh(true), huntRefresh(), scanFamilyRemote()]);
  }catch(err){
    setFamilyMsg(err.message||'删除远端节点失败', false);
    b.disabled=false;
  }
});
on('family-refresh','click',function(){ setFamilyMsg('',true); familyRefresh(); });
on('family-goto-hosted','click',function(){ showView('hosted'); });
on('family-detail-close','click',closeFamilyDetail);
on('family-q','input',familyRenderList);
on('family-filter','change',familyRenderList);
function familyExportContext(){
  var all=(FAMILY&&FAMILY.items)||[];
  var qEl=$('family-q'), fltEl=$('family-filter'), matchEl=$('family-export-match-filter'), pendEl=$('family-export-include-pending');
  var rawQ=(qEl&&qEl.value||'').trim(), q=rawQ.toLowerCase();
  var flt=(fltEl&&fltEl.value)||'all';
  var matchFilter=!!(matchEl&&matchEl.checked);
  var includePending=!!(pendEl&&pendEl.checked);
  var scope=includePending?'all':'kept';
  var items=all.filter(function(it){
    if(!it.hasHttpsUrl) return false;
    if(scope==='kept' && !it.kept) return false;
    if(matchFilter && q){
      var hay=[it.accountAlias,it.accountId,it.userAuth,it.userAuthFull,it.networkId,it.networkName,it.userId,it.country,it.exitIp,it.exitCountry,it.city,it.isp,it.clientId,it.proxyId].join(' ').toLowerCase();
      if(hay.indexOf(q)<0) return false;
    }
    return true;
  });
  var accts={};
  for(var i=0;i<items.length;i++) accts[items[i].accountId]=1;
  var params=[];
  if(scope!=='kept') params.push('scope='+encodeURIComponent(scope));
  if(matchFilter && rawQ) params.push('q='+encodeURIComponent(rawQ));
  return {items:items, count:items.length, accountCount:Object.keys(accts).length, scope:scope, matchFilter:matchFilter, query:rawQ, hasListFilter:!!(rawQ||flt!=='all'), params:params};
}
function familyUpdateExportSummary(){
  var ctx=familyExportContext();
  var chip=$('family-export-count-chip'), hint=$('family-clash-hint');
  if(chip){
    chip.className='chip '+(ctx.count>0?'ok':'warn');
    chip.textContent=ctx.count>0?('可导出 '+ctx.count+' 个节点（'+ctx.accountCount+' 个账号）'):'可导出 0 个节点';
  }
  if(hint){
    if(ctx.count>0){
      var msg='本次汇总将包含 '+ctx.count+' 个家庭 IP 节点（来自 '+ctx.accountCount+' 个账号，'+(ctx.scope==='all'?'含未保留节点':'仅已保留节点')+'），含「自动测速」「故障转移」策略组与内置约 7.6 万条黑名单/去广告规则；节点名自动附带国家、账号别名、出口 IP 与 clientId 短后缀以防重名。';
      if(!ctx.matchFilter && ctx.hasListFilter){
        msg+=' 当前列表已开启搜索/状态筛选，未勾选“仅按当前搜索词”时仍会导出全部'+(ctx.scope==='all'?'可用':'已保留')+'节点。';
      }
      hint.textContent=msg;
    }else{
      hint.textContent=(ctx.matchFilter && ctx.query)
        ? '当前搜索条件下没有可导出的'+(ctx.scope==='all'?'可用':'已保留')+'家庭 IP，请调整搜索词或取消勾选“仅按当前搜索词”。'
        : '暂无可导出的已保留家庭 IP，请先完成测速并保留至少 1 条记录（或勾选“包含未保留”）。';
    }
  }
}
async function familyDownloadClash(client){
  var ctx=familyExportContext();
  setFamilyMsg('',true);
  if(!ctx.count){
    setFamilyMsg('暂无可导出的'+(ctx.scope==='all'?'可用':'已保留')+'家庭 IP，请先保留至少 1 条记录。', false);
    return;
  }
  var btn=$(client==='flclash'?'family-flclash-dl':'family-clash-dl');
  if(btn) btn.disabled=true;
  try{
    var qs=['client='+encodeURIComponent(client)].concat(ctx.params).join('&');
    var r=await fetch('/api/hosted/family/clash.yaml?'+qs);
    if(r.status===401){ location.href='/login'; return; }
    if(!r.ok){
      var errMsg='导出配置失败 (HTTP '+r.status+')';
      try{ var ed=await r.json(); if(ed&&ed.error) errMsg=ed.error; }catch(e2){}
      throw new Error(errMsg);
    }
    var txt=await r.text();
    var blob=new window.Blob([txt],{type:'text/yaml;charset=utf-8'});
    var url=URL.createObjectURL(blob);
    var a=document.createElement('a');
    a.href=url;
    a.download='URnetwork-family-'+(client==='flclash'?'flclash':'clash')+(ctx.scope==='all'?'-all':'')+'.yaml';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function(){URL.revokeObjectURL(url);},1500);
    setFamilyMsg('已导出 '+(client==='flclash'?'FlClash':'Clash Verge')+' 汇总配置（共 '+ctx.count+' 个家庭 IP 节点）。', true);
  }catch(e){
    setFamilyMsg(e.message||'导出配置失败', false);
  }finally{
    if(btn) btn.disabled=false;
  }
}
async function familyPushClash(btnId, endpoint, clientName, label){
  var ctx=familyExportContext();
  setFamilyMsg('',true);
  if(!ctx.count){
    setFamilyMsg('暂无可导入的'+(ctx.scope==='all'?'可用':'已保留')+'家庭 IP，请先保留至少 1 条记录。', false);
    return;
  }
  var msg='会把「URnetwork-Family」汇总订阅（共 '+ctx.count+' 个家庭 IP 节点）加进 '+clientName+' 并切换为当前配置（含「自动测速」「故障转移」策略组与内置 Shadowrocket 黑名单分流、约 7.6 万条去广告规则）。\n原配置不会被删除，之后可以切回去。继续？';
  if(!confirm(msg)) return;
  var b=$(btnId);
  if(b){ b.disabled=true; b.textContent='发送中…'; }
  try{
    var qs=ctx.params.length?('?'+ctx.params.join('&')):'';
    var res=await postWithStatus(endpoint+qs, {});
    if(res.status<400 && res.data && res.data.ok){
      if(b) b.textContent='已发送，去弹窗确认';
      setFamilyMsg('已推送 '+ctx.count+' 个家庭 IP 到 '+clientName+'（订阅地址: '+res.data.subUrl+'）。', true);
    }else{
      if(b) b.textContent='导入失败';
      setFamilyMsg((res.data&&res.data.error)||('导入 '+clientName+' 失败'), false);
    }
  }catch(e){
    if(b) b.textContent='导入失败';
    setFamilyMsg(e.message||('导入 '+clientName+' 失败'), false);
  }finally{
    setTimeout(function(){
      if(b){ b.disabled=false; b.textContent=label; }
    },2500);
  }
}
on('family-export-match-filter','change',familyUpdateExportSummary);
on('family-export-include-pending','change',familyUpdateExportSummary);
on('family-clash-dl','click',function(){ familyDownloadClash('clash'); });
on('family-flclash-dl','click',function(){ familyDownloadClash('flclash'); });
on('family-push-clash','click',function(){ familyPushClash('family-push-clash','/api/hosted/family/push-clash','Clash Verge','一键导入 Clash Verge'); });
on('family-push-flclash','click',function(){ familyPushClash('family-push-flclash','/api/hosted/family/push-flclash','FlClash','一键导入 FlClash'); });
on('family-export','click',async function(){
  var b=this; b.disabled=true; setFamilyMsg('',true);
  try{
    var r=await fetch('/api/hosted/family/export');
    if(r.status===401){ location.href='/login'; return; }
    if(!r.ok) throw new Error('导出失败 (HTTP '+r.status+')');
    var txt=await r.text();
    var blob=new window.Blob([txt],{type:'application/json;charset=utf-8'});
    var url=URL.createObjectURL(blob);
    var a=document.createElement('a');
    a.href=url;
    a.download='urnetd-family-ips-'+new Date().toISOString().slice(0,10)+'.json';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function(){URL.revokeObjectURL(url);},1500);
    setFamilyMsg('已导出所有家庭 IP 记录 JSON 文件。', true);
  }catch(e){
    setFamilyMsg(e.message||'导出失败', false);
  }finally{ b.disabled=false; }
});
on('family-import-toggle','click',function(){
  var box=$('family-import-box'); if(!box) return;
  var show=box.style.display==='none';
  box.style.display=show?'block':'none';
  if(show) setFamilyImportMsg('',true);
});
on('family-import-cancel','click',function(){
  var box=$('family-import-box'); if(box) box.style.display='none';
});
on('family-import-file','change',async function(){
  var f=this.files&&this.files[0];
  if(!f) return;
  try{
    var txt=await f.text();
    if($('family-import-text')) $('family-import-text').value=txt;
    setFamilyImportMsg('已读取文件 '+f.name+'，请确认后点「执行导入」。', true);
  }catch(e){
    setFamilyImportMsg('读取文件失败', false);
  }
});
on('family-import-submit','click',async function(){
  var raw=($('family-import-text')&&$('family-import-text').value||'').trim();
  if(!raw){ setFamilyImportMsg('请先选择 JSON 文件或粘贴 JSON 内容', false); return; }
  var parsed;
  try{ parsed=JSON.parse(raw); }catch(e){ setFamilyImportMsg('JSON 解析失败：'+e.message, false); return; }
  var mode=($('family-import-mode')&&$('family-import-mode').value)||'merge';
  var b=this; b.disabled=true; setFamilyImportMsg('正在校验并导入…', true);
  try{
    var body=Array.isArray(parsed)?{records:parsed,mode:mode}:Object.assign({},parsed,{mode:mode});
    var res=await postWithStatus('/api/hosted/family/import', body);
    if(res.status>=400 || (res.data&&res.data.error)) throw new Error((res.data&&res.data.error)||'导入失败');
    var d=res.data||{};
    setFamilyImportMsg('导入完成：共 '+(d.total||0)+' 条，新增 '+(d.added||0)+'，更新 '+(d.updated||0)+'，跳过 '+(d.skipped||0)+'。', true);
    if($('family-import-text')) $('family-import-text').value='';
    if($('family-import-file')) $('family-import-file').value='';
    await Promise.all([familyRefresh(), loadAccounts(), hostedRefresh(true)]);
  }catch(e){
    setFamilyImportMsg(e.message||'导入失败', false);
  }finally{ b.disabled=false; }
});
on('family-list','click',async function(e){
  var b=e.target.closest('button[data-fact]'); if(!b) return;
  var act=b.getAttribute('data-fact'), acct=b.getAttribute('data-acct')||'', cli=b.getAttribute('data-cli')||'';
  setFamilyMsg('',true);
  var qs='?accountId='+encodeURIComponent(acct)+'&clientId='+encodeURIComponent(cli);
  if(act==='detail'){ openFamilyDetail(acct, cli, false); return; }
  if(act==='copy'){
    try{
      var r=await get('/api/hosted/shadowrocket'+qs);
      if(r.error) throw new Error(r.error);
      await navigator.clipboard.writeText(r.httpsProxyUrl);
      setFamilyMsg('HTTPS URL 已复制（账号 '+acct+'）。', true);
    }catch(err){ setFamilyMsg(err.message||'复制失败', false); }
    return;
  }
  if(act==='clash'||act==='flclash'){
    location.href='/api/hosted/clash.yaml?client='+encodeURIComponent(act)+'&accountId='+encodeURIComponent(acct)+'&clientId='+encodeURIComponent(cli);
    return;
  }
  if(act==='push-sr'){
    b.disabled=true;
    try{
      var pr=await postWithStatus('/api/hosted/push-shadowrocket'+qs, {});
      if(pr.status<400 && pr.data && pr.data.ok) setFamilyMsg('已推送到 Shadowrocket，请在客户端确认。', true);
      else setFamilyMsg((pr.data&&pr.data.error)||'导入 Shadowrocket 失败', false);
    }catch(err){ setFamilyMsg(err.message||'导入失败', false); }
    finally{ b.disabled=false; }
    return;
  }
  if(act==='remove-remote'||act==='remove-local'){
    var isLocal=act==='remove-local';
    var isKept=b.getAttribute('data-kept')==='1', al=b.getAttribute('data-al')||acct;
    var warn=isLocal
      ? '仅从本机记录中移除该家庭 IP（不会删除 URnetwork 远端代理，远端如仍存在将继续占用名额）。继续？'
      : (isKept
          ? ('⚠️ 该节点当前为「已保留」状态！\n确定向 URnetwork 远端发起删除（/network/remove-client）并移除本地记录吗？\n所属账号：'+al+'\nClient ID：'+cli+'\n\n释放后节点将立即失效且不可恢复，继续？')
          : ('确定向 URnetwork 远端发起删除（/network/remove-client）并移除本地记录？\nClient ID：'+cli+'\n\n此操作不可撤销，继续？'));
    if(!confirm(warn)) return;
    try{
      var payload={accountId:acct, clientId:cli};
      if(isLocal) payload.localOnly=true;
      else payload.forceRemote=true;
      var rr=await post('/api/hosted/remove', payload);
      if(rr.error) throw new Error(rr.error);
      if(familySelected && familySelected.accountId===acct && familySelected.clientId===cli) closeFamilyDetail();
      await Promise.all([familyRefresh(), loadAccounts(), hostedRefresh(true), huntRefresh()]);
      setFamilyMsg(isLocal?'已移除本地记录。':'远端节点已释放，本地记录已移除。', true);
    }catch(err){ setFamilyMsg(err.message||'操作失败', false); }
  }
});

bindPush('push','/api/push','导入 Shadowrocket','');
bindPush('pushclash','/api/push-clash','导入 Clash Verge','会把「URnetwork」订阅加进 Clash Verge 并切换为当前配置（含本地 SOCKS5 节点与内置 Shadowrocket 黑名单分流、去广告规则）。\n原配置不会被删除，之后可以切回去。继续？');
bindPush('pushflclash','/api/push-flclash','导入 FlClash','会把「URnetwork」订阅加进 FlClash 并切换为当前配置（含本地 SOCKS5 节点与内置 Shadowrocket 黑名单分流、去广告规则）。\n原配置不会被删除，之后可以切回去。继续？');

var navs=document.querySelectorAll('.nav');
for(var i=0;i<navs.length;i++){
  navs[i].addEventListener('click',function(){ showView(this.getAttribute('data-view')); });
}

(function(){
  var ball=$('ball'), menu=$('ballmenu');
  if(!ball||!menu) return;
  var pos=null;
  try{ pos=JSON.parse(localStorage.getItem('urnetdBallPos')||'null'); }catch(e){}
  if(pos && typeof pos.r==='number' && typeof pos.b==='number'){
    ball.style.right=pos.r+'px'; ball.style.bottom=pos.b+'px';
    menu.style.right=(pos.r+2)+'px'; menu.style.bottom=(pos.b+90)+'px';
  }
  var dragging=false, moved=false, sx=0, sy=0, sr=0, sb=0;
  ball.addEventListener('pointerdown',function(e){
    dragging=true; moved=false;
    sx=e.clientX; sy=e.clientY;
    sr=parseInt(getComputedStyle(ball).right,10)||24;
    sb=parseInt(getComputedStyle(ball).bottom,10)||24;
    ball.setPointerCapture(e.pointerId);
  });
  ball.addEventListener('pointermove',function(e){
    if(!dragging) return;
    var dx=sx-e.clientX, dy=sy-e.clientY;
    if(Math.abs(dx)>6||Math.abs(dy)>6) moved=true;
    if(!moved) return;
    var r=Math.max(8,Math.min(window.innerWidth-90, sr+dx));
    var b=Math.max(8,Math.min(window.innerHeight-90, sb+dy));
    ball.style.right=r+'px'; ball.style.bottom=b+'px';
    menu.style.right=(r+2)+'px'; menu.style.bottom=(b+90)+'px';
  });
  ball.addEventListener('pointerup',function(e){
    if(!dragging) return;
    dragging=false;
    if(moved){
      try{
        localStorage.setItem('urnetdBallPos', JSON.stringify({
          r:parseInt(ball.style.right,10), b:parseInt(ball.style.bottom,10)
        }));
      }catch(err){}
      return;
    }
    menu.classList.toggle('on');
  });
  on('bm-toggle','click',async function(){
    if(!S) return;
    if(S.running) await fetch('/api/stop',{method:'POST'});
    else await fetch('/api/start',{method:'POST'});
    poll();
  });
  on('bm-node','click',function(){ showView('node'); menu.classList.remove('on'); });
  on('bm-accounts','click',function(){ showView('accounts'); menu.classList.remove('on'); });
  document.addEventListener('click',function(e){
    if(!menu.classList.contains('on')) return;
    if(menu.contains(e.target)||ball.contains(e.target)) return;
    menu.classList.remove('on');
  });
})();

(function(){
  var hideGuide=false;
  try{ hideGuide=localStorage.getItem('urnetdGuide')==='0'; }catch(e){}
  if(hideGuide && $('guide')) $('guide').style.display='none';
  syncRevealEmailToggles();
  var v='dash';
  try{ v=localStorage.getItem('urnetdView')||'dash'; }catch(e){}
  if(!TITLES[v]) v='dash';
  showView(v);
})();

var UPG=null, upgPolicyLoaded=false, upgPolling=false, upgWaitRestart=false, upgSawDisconnect=false, upgOldVersion='';
function fmtBytes(n){
  if(!n||n<=0) return '0 B';
  if(n<1024) return n+' B';
  if(n<1048576) return (n/1024).toFixed(1)+' KiB';
  return (n/1048576).toFixed(2)+' MiB';
}
function upgIsBusy(st){
  return st==='checking'||st==='downloading'||st==='verifying'||st==='installing'||st==='restarting';
}
function paintUpgradeBadge(has){
  var nb=$('nav-upg-badge');
  if(nb) nb.classList.toggle('on', !!has);
}
function upgSetMsg(msg, kind){
  var el=$('upg-msg'); if(!el) return;
  el.className='err'+(msg?(kind==='ok'?' ok':(kind==='bad'?' bad':'')):'');
  el.textContent=msg||'';
}
function paintUpgrade(){
  if(!UPG) return;
  var st=UPG.status||'idle', busy=upgIsBusy(st);
  paintUpgradeBadge(UPG.hasUpdate||(S&&S.hasUpdate));
  var chip=$('upg-chip');
  if(chip){
    if(busy){
      var bm={checking:'检查中…',downloading:'下载中…',verifying:'校验中…',installing:'安装中…',restarting:'重启中…'};
      chip.className='chip warn'; chip.textContent=bm[st]||st;
    }else if(st==='failed'){
      chip.className='chip bad'; chip.textContent='异常';
    }else if(UPG.hasUpdate){
      chip.className='chip warn'; chip.textContent='发现新版本';
    }else if(UPG.lastCheckedAt){
      chip.className='chip ok'; chip.textContent='已是最新';
    }else{
      chip.className='chip'; chip.textContent='未检查';
    }
  }
  setText('upg-latest', UPG.latestVersion?('v'+UPG.latestVersion):'未检查');
  setText('upg-checked-at', UPG.lastCheckedAt||'—');
  setText('upg-asset', UPG.assetName?(UPG.assetName+(UPG.assetSize?' ('+fmtBytes(UPG.assetSize)+')':'')):'—');
  var rlink=$('upg-release-link');
  if(rlink && UPG.releaseUrl) rlink.href=UPG.releaseUrl;
  var applyBtn=$('upg-apply'), checkBtn=$('upg-check');
  if(checkBtn) checkBtn.disabled=busy||upgWaitRestart;
  if(applyBtn){
    applyBtn.disabled=busy||upgWaitRestart;
    applyBtn.className='btn'+(UPG.hasUpdate?' p':'');
    applyBtn.textContent=UPG.hasUpdate?('立即升级至 v'+UPG.latestVersion):'立即升级';
  }
  var pwrap=$('upg-progress-wrap'), pbar=$('upg-bar');
  if(pwrap){
    var showProg=(st==='downloading'||st==='verifying'||st==='installing'||st==='restarting'||st==='done');
    pwrap.style.display=showProg?'block':'none';
    if(showProg){
      var pct=UPG.percent||0;
      var stageTxt=UPG.message||'';
      if(st==='downloading' && UPG.totalBytes>0){
        stageTxt='正在下载 '+fmtBytes(UPG.downloadedBytes)+' / '+fmtBytes(UPG.totalBytes);
      }
      setText('upg-stage', stageTxt);
      setText('upg-pct', pct+'%');
      if(pbar) pbar.style.width=pct+'%';
    }
  }
  var notesBox=$('upg-notes-box');
  if(notesBox){
    if(UPG.releaseNotes){
      notesBox.style.display='block';
      setText('upg-notes', UPG.releaseNotes);
    }else{
      notesBox.style.display='none';
    }
  }
  if(!upgWaitRestart){
    if(UPG.error) upgSetMsg(UPG.error,'bad');
    else if(st==='done') upgSetMsg(UPG.message||'升级完成','ok');
    else if(UPG.hasUpdate) upgSetMsg('发现新版本 v'+UPG.latestVersion+'，点击「立即升级」将下载校验并自动重启服务','ok');
    else upgSetMsg(UPG.message||'','');
  }
  if(UPG.policy && !upgPolicyLoaded){
    upgPolicyLoaded=true;
    if($('upg-auto')) $('upg-auto').checked=!!UPG.policy.autoCheck;
    if($('upg-backup')) $('upg-backup').checked=!!UPG.policy.autoBackup;
    if($('upg-interval')) $('upg-interval').value=UPG.policy.checkIntervalHours||24;
    if($('upg-mirror')) $('upg-mirror').value=UPG.policy.mirrorUrl||'';
  }
}
async function upgPollTick(){
  if(upgWaitRestart){
    try{
      var r=await fetch('/api/upgrade/status');
      if(r.status===401){ location.href='/login'; return; }
      if(r.ok){
        var data=await r.json();
        if(upgSawDisconnect || (data.currentVersion && upgOldVersion && data.currentVersion!==upgOldVersion) || data.status==='idle' || data.status==='done'){
          UPG=data;
          upgWaitRestart=false;
          upgPolling=false;
          upgSawDisconnect=false;
          paintUpgrade();
          upgSetMsg('新版本服务已重新上线（当前 v'+(data.currentVersion||'—')+'），请点击「刷新页面」加载最新界面。','ok');
          if($('upg-reload')) $('upg-reload').style.display='inline-block';
          poll();
          return;
        }
      }
    }catch(e){
      upgSawDisconnect=true;
    }
    setTimeout(upgPollTick, 900);
    return;
  }
  try{
    UPG=await get('/api/upgrade/status');
    paintUpgrade();
    if(UPG.status==='restarting'){
      upgWaitRestart=true;
      setTimeout(upgPollTick, 900);
      return;
    }
    if(upgIsBusy(UPG.status)){
      setTimeout(upgPollTick, 600);
      return;
    }
  }catch(e){}
  upgPolling=false;
}
function ensureUpgPolling(){
  if(upgPolling) return;
  upgPolling=true;
  setTimeout(upgPollTick, 600);
}
async function loadUpgradeStatus(){
  try{
    UPG=await get('/api/upgrade/status');
    paintUpgrade();
    if(UPG && upgIsBusy(UPG.status)){
      if(UPG.status==='restarting'){ upgWaitRestart=true; }
      ensureUpgPolling();
    }
  }catch(e){}
}
on('upg-check','click',async function(){
  upgSetMsg('正在检查 GitHub 最新 Release…','');
  var b=this; b.disabled=true;
  try{
    var m=$('upg-mirror')?$('upg-mirror').value.trim():'';
    var res=await postWithStatus('/api/upgrade/check',{mirrorUrl:m});
    if(res.data && res.data.state){ UPG=res.data.state; paintUpgrade(); }
    if(res.status>=400 || (res.data&&res.data.error)){
      upgSetMsg((res.data&&res.data.error)||'检查更新失败','bad');
    }else{
      await loadUpgradeStatus();
    }
  }catch(e){ upgSetMsg('检查更新失败: '+(e.message||'网络错误'),'bad'); }
  finally{ b.disabled=false; }
});
on('upg-apply','click',async function(){
  var hasUpd=!!(UPG&&UPG.hasUpdate);
  var msg=hasUpd
    ? ('确认立即下载并升级至 v'+UPG.latestVersion+'？\n升级过程中代理会短暂中断并在替换完成后自动重启服务。')
    : '当前未检测到更新版本，是否仍要从 GitHub Release 重新下载并覆盖安装当前版本？';
  if(!confirm(msg)) return;
  upgOldVersion=(UPG&&UPG.currentVersion)||(S&&S.version)||'';
  upgSawDisconnect=false;
  upgWaitRestart=false;
  if($('upg-reload')) $('upg-reload').style.display='none';
  try{
    var m=$('upg-mirror')?$('upg-mirror').value.trim():'';
    var res=await postWithStatus('/api/upgrade/apply',{force:!hasUpd,mirrorUrl:m});
    if(res.data && res.data.state){ UPG=res.data.state; paintUpgrade(); }
    if(res.status>=400 || (res.data&&res.data.error)){
      upgSetMsg((res.data&&res.data.error)||'启动升级失败','bad');
      return;
    }
    if(res.data && res.data.upToDate){
      upgSetMsg(res.data.message||'当前已是最新版本','ok');
      return;
    }
    ensureUpgPolling();
  }catch(e){ upgSetMsg('启动升级失败: '+(e.message||'网络错误'),'bad'); }
});
on('upg-reload','click',function(){ location.reload(); });
on('upg-save-pol','click',async function(){
  var b=this; b.disabled=true; setText('upg-pol-msg','保存中…');
  try{
    var body={
      autoCheck:!!($('upg-auto')&&$('upg-auto').checked),
      autoBackup:!!($('upg-backup')&&$('upg-backup').checked),
      checkIntervalHours:Number($('upg-interval')&&$('upg-interval').value)||24,
      mirrorUrl:$('upg-mirror')?$('upg-mirror').value.trim():''
    };
    var r=await req('PUT','/api/upgrade/policy',body);
    if(r.error) throw new Error(r.error);
    if(UPG) UPG.policy=r.policy;
    setText('upg-pol-msg','策略已保存');
    setTimeout(function(){setText('upg-pol-msg','')},2200);
  }catch(e){ setText('upg-pol-msg','保存失败: '+(e.message||'')); }
  finally{ b.disabled=false; }
});

poll(); loadRegions(false); logs(); loadToken(); loadAccounts(); loadUpgradeStatus();
setInterval(poll,2000);
setInterval(logs,2500);
</script>
</body>
</html>
`
