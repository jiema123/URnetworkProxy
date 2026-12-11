# URnetwork 面板（urnetd）

把 [URnetwork](https://ur.io/) 的去中心化出口桥接成本地 SOCKS5，并给你一个网页面板来切换地区、生成节点、导入 Shadowrocket。

![工作流](docs/img/flow.png)

> 一个本地入口，背后是几万个随机出口；分流规则仍然在你自己的客户端里配。

## 下载

安装包在 [Releases](https://github.com/jiema123/URnetworkProxy/releases/latest) 里（不放进 git 历史，避免仓库被几十 MB 的二进制撑大）：

| 平台 | 文件 |
| --- | --- |
| macOS（Intel + Apple Silicon 通用） | `urnetd-x.y.z.dmg` |
| Linux amd64 | `urnetd-linux-amd64.tar.gz` |
| Linux arm64 | `urnetd-linux-arm64.tar.gz` |
| Windows x64 | `urnetd-windows-amd64.zip` |

---

## 为什么需要它

URnetwork 是 P2P 网络：出口是你家宽带上的**真人设备**，地址随机、随时变化，
所以它给不出「节点列表」——你没法把 `IP:端口 + 密码` 填进 Shadowrocket / Clash / sing-box。

可行做法只有一个：在本机跑一个桥接进程，让它**对外只暴露一个 SOCKS5 端口**，
出口由平台按你选的地区实时分配。这个面板就是管这个桥接进程的。

| 常见误解 | 实际情况 |
| --- | --- |
| 面板里是一堆可选节点 | 只是一个入口 + 一个地区条件 |
| 切换地区 = 换个节点 | 是重启桥接进程，让平台重新挑出口 |
| 换 IP 要改配置 | 每次建连都可能是新出口，端口和账号不变 |

## 架构

![架构](docs/img/arch.png)

- **出口层**：URnetwork 平台按地区挑出真实设备做出口，随机且会变
- **桥接层**：`socksproxy` 子进程（官方 `urnetwork/proxy` 的 socks 实现），负责把 SOCKS5 流量送进 P2P 网络
- **客户端层**：Shadowrocket / Clash 把本机端口当成普通 SOCKS5 节点用，分流规则在这里配

面板（`urnetd`）本身不转发流量，它只做四件事：管进程、切地区、探真实出口、发节点。

## 功能

- **网页面板**：点地区即切换，失败自动回滚到上一个地区
- **真实出口探测**：内置极简 SOCKS5 客户端（RFC1929），走代理查 `ipinfo.io`，显示出口 IP / 城市 / 耗时
- **节点分发**：生成节点 URI 和二维码；macOS 上可以把节点一键推进 Shadowrocket，也可以推进 Clash Verge / FlClash（走订阅地址）
- **生成与管理住宅 IP（家庭 IP）**：支持按国家与「估计速度（KiB/s）」筛选托管 HTTPS 住宅出口、初测 3 次 + 3 分钟间隔复测 3 次、Auto Hunt 半自动筛选编排器、Ping0 / Scamalytics 人工风控核验，以及全局「家庭 IP」跨账号集中管理与 JSON 导入/导出
- **家庭 IP 汇总导出至 Clash Verge / FlClash**：支持单节点导入 Shadowrocket / Clash Verge / FlClash，也可在「家庭 IP」页一键汇总所有账号住宅节点生成 Mihomo 配置或订阅，自带 `Proxy` / `自动测速` / `故障转移` 策略组与内置分流规则
- **多账号池与邮箱管理**：支持授权码 / 账号密码 / JWT 三种方式管理多账号，自动同步账号邮箱、支持明文/脱敏切换与手动编辑邮箱备注、账号卡片直达住宅 IP 管理，以及故障自动切换与回滚
- **授权码登录**：App 里点一下 Copy Auth Code，粘到面板就换到新凭据，不用找密码、不用拷文件
- **面板密码**：加盐 SHA-256 ×10 万轮存储，会话用 HMAC 签名，改密码即让旧会话失效
- **开机自启**：macOS 用 LaunchAgent，Linux 用 systemd user unit，一个命令装/卸
- **真·单文件**：Go 标准库 + 一个纯 Go 二维码库，前端内嵌，无打包步骤；macOS 出通用二进制（Intel + Apple Silicon）
- **GitHub Releases 在线升级**：支持 macOS / Linux / Windows 三平台在「设置」页或命令行检查更新、校验 SHA-256、保留 `.bak` 备份、平滑替换重启（不覆盖用户配置），并可配置后台自动检查周期与 GitHub 下载镜像前缀。

## 快速开始

### macOS（dmg）

1. 从 [Releases](https://github.com/jiema123/URnetworkProxy/releases/latest) 下载 `urnetd-x.y.z.dmg`，把 **URnetwork Console.app** 拖进「应用程序」
2. 首次打开要绕过 Gatekeeper（无 Apple 开发者签名）：右键 app →「打开」→ 再点「打开」
3. 它会起服务并打开浏览器（默认 `http://127.0.0.1:8877`），**第一次会引导你设一个面板密码**
4. 到面板里粘授权码、选地区、扫码导入节点

app 是纯后台服务（`LSUIElement`），没有 Dock 图标也没有菜单栏图标。想再打开面板：

- 双击 dmg 里的 **打开控制台.command**
- 或者浏览器收藏 `http://127.0.0.1:8877`
- 或者再双击一次 app —— 检测到已在运行会直接打开面板

### Linux（tar.gz）

从 [Releases](https://github.com/jiema123/URnetworkProxy/releases/latest) 下载对应架构的包：

```bash
sudo mkdir -p /opt/urnetd
sudo tar -xzf urnetd-linux-arm64.tar.gz -C /opt/urnetd
sudo chmod +x /opt/urnetd/urnetd /opt/urnetd/socksproxy

/opt/urnetd/urnetd              # 前台跑，默认 http://127.0.0.1:8877
/opt/urnetd/urnetd install      # 装 systemd user unit 并立即启动
```

服务器场景（面板要监听对外地址时）必须先设密码，因为网页端不能自助设置：

```bash
/opt/urnetd/urnetd set-password '你的密码'
URNETD_LISTEN=0.0.0.0:8877 /opt/urnetd/urnetd
sudo loginctl enable-linger $USER   # 没登录会话也让服务常驻
```

### Windows（zip）

1. 解压到任意目录（例如 `D:\urnetd`），**两个 exe 必须放在同一个文件夹**
2. 双击 `1-start.bat`（或直接双击 `urnetd.exe`）；出现 SmartScreen 提示就点「更多信息 → 仍要运行」
3. 它会起服务并打开浏览器（`http://127.0.0.1:8877`），第一次会让你设面板密码
4. 拿授权码粘到面板「节点 → 换凭据」里

包里还带了几个小工具（都是双击即用）：

| 文件 | 作用 |
| --- | --- |
| `1-start.bat` | 启动服务并打开面板，先帮你检查两个 exe 在不在 |
| `2-fix-path.bat` | 两个 exe 放散了？双击它自动找回 `socksproxy.exe` 并放到一起 |
| `3-install-autostart.bat` | 写注册表 Run 项，登录后自动启动 |
| `4-uninstall-autostart.bat` | 移除自启 |
| `5-diagnose.bat` | 出问题时双击：打印目录、端口占用和启动日志 |

命令行等价写法：`urnetd.exe install` / `urnetd.exe uninstall`。
`urnetd` 会按「同目录 → app 包 Resources → PATH」的顺序找 `socksproxy.exe`，
也可以用 `URNET_BIN` 指定绝对路径。

Windows 上没有 Shadowrocket，用 Clash Verge / FlClash，面板里点对应按钮就能导入。

### 从源码构建

```bash
go build -o urnetd .          # 需要 Go 1.27+
./urnetd
```

三个平台都是纯 Go，交叉编译即可：

```bash
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o urnetd.exe .
CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -o urnetd .
```

打包（产物在 `dist/`、`linux/`）：

```bash
./package-macos.sh     # 出 .app + dmg，两个二进制都是 arm64+x86_64
./package-linux.sh     # 出 amd64 / arm64 tar.gz
./package-windows.sh   # 出 windows-amd64 zip
./release.sh 1.1.0     # 打包三平台 + 打 tag + 发 Release
```

## 第一次用：拿授权码

面板要的是 URnetwork 的凭据（JWT），它不是密码，只能由官方登录签发。JWT 本身不是永久凭据；官方 API 提供 network JWT 与 client JWT 各自的刷新接口。
最省事的做法是拿一次性授权码换：

![授权码位置](help/authcode.png)

1. 浏览器打开 <https://ur.io/> 登录（Google 账号即可）；还没账号先注册，注册时填推荐码 `5CAI7C`（双方有奖励）
2. 点右上角头像，展开账户面板
3. 拉到 **ACCOUNT TOOLS**，点 **Copy Auth Code**（码 1 分钟内有效、只能用一次）
4. 回面板「换凭据」粘上，60 秒内点「用授权码登录」

也可以换别的路：

```bash
urnetd token code            # 粘贴授权码
urnetd token login 账号 密码  # 账号有密码时（走官方 /auth/login-with-password）
urnetd token import 文件      # 从别的机器拷 .auth_state 过来
urnetd token                 # 看还剩几天
```

## macOS 上「代理起不来」的排查

面板能打开、但节点一直是「未运行」或启动超时，可能是跨 App 凭据文件访问受限，也可能是代理启动前访问 URnetwork API 失败。日志如果出现 `using existing jwt`，说明 socksproxy 已读到 JWT；随后 `get locations failed` / `err=EOF` 应优先排查到 API 的网络连接，不要只按文件权限处理。新版会在 25 秒内捕获子进程提前退出，并在 EOF 场景明确提示 API 网络问题。

跨 App 容器的读取仍可能被 macOS 拦住，代码会尝试用限时复制把凭据放到本地配置目录：

判断方法：设置页「凭据文件」那一栏显示的路径如果是
`~/Library/Containers/network.ur/.../.auth_state`，且代理起不来，那就是这个原因。

两种解法，任选一种：

1. **把凭据拷一份出来**（最快）
   - Finder 里 `Cmd+Shift+G`，粘贴
     `~/Library/Containers/network.ur/Data/Documents/network_spaces/ur.network/main/.by/`
   - 把 `.auth_state` 复制到
     `~/Library/Application Support/urnetd/auth_state`
   - 重启 App，设置页那栏会变成这个新路径，代理就能起来了
2. **给完全磁盘访问**：系统设置 → 隐私与安全性 → 完全磁盘访问，把 URnetwork Console 加进去并勾选

只要 `~/Library/Application Support/urnetd/auth_state` 存在，App 就优先用它，
以后哪怕 URnetwork App 重装、容器权限变来变去都不受影响。

## 生成住宅 IP（托管 HTTPS 住宅出口筛选）

除了把 URnetwork P2P 网络桥接成本地 SOCKS5 入口之外，面板的**「住宅出口」**页还支持按国家挑选优质节点（provider）、创建托管 HTTPS 代理、执行两阶段稳定性测速与人工风控核验，最终沉淀为可独立导入 Clash / Shadowrocket 的「家庭 IP」。

![住宅出口筛选与 Auto Hunt](docs/images/hosted-auto-hunt.png)

### 额度规则与安全保护

- **平台额度**：URnetwork 免费层当前每天 30 GiB、最多 **1 条**活跃托管代理、每分钟最多新建 **5 条**；仅支持 HTTPS 代理，SOCKS5 / WireGuard 与平台强制住宅 `exit_class=residential` 属于 UR Pro 功能（以 [官方价格页](https://ur.io/products) 与 [Hosted proxies 文档](https://ur.io/docs/hosted-proxies) 为准）。
- **回收机制**：闲置约 30 天的托管代理可能被平台自动回收；需要长期保留时请定期使用并在账号面板确认状态。
- **跨账号隔离与防误删**：顶部提供「当前操作账号（不切换全局 SOCKS5）」下拉框，可在不切换主 SOCKS5 代理的前提下操作账号池内任意账号的住宅出口；创建前会查询 `/network/proxies`，若该账号远端已有代理会停止创建并展示远端节点卡片（支持手动「删除远端节点」）。
- **本地凭据保护**：托管 HTTPS 代理 URL 带有鉴权凭据，仅以 `0600` 权限保存在本机配置文件中。**不要分享、截图或写入公开配置仓库**；绑定 provider 也不等于静态独享 IP，家宽离线或地址变更仍会影响结果。

### 手动筛选与生成步骤

1. **选择操作账号与国家**：在「当前操作账号」下拉选中目标账号，在「按国家抽样 provider（quality 排序）」中选择国家。
2. **按估计速度阈值过滤**：可选填写「**估计速度 > KiB/s**」（例如 `1500`），点击「查询候选」后后端会调用 `/network/provider-locations` 与 `/network/find-providers2`（`rank_mode=quality`），仅保留 `estimated_bytes_per_second` 大于设定阈值的候选（最多自动抽样 3 轮，也可点「排除已显示候选，再抽一批」继续翻批，或在输入框实时调整阈值重筛）。
3. **创建测试代理**：点击候选行右侧「创建测试代理」，生成绑定该 `provider_id` 的托管 HTTPS 代理并显示在下方「当前候选」详情卡片中。
4. **两阶段 6 次稳定性测速**：
   - 点击「**初测 3 次**」：连续 3 次走该代理查询出口 IP、国家代码、HTTPS 网页可达性及约 `1 MiB` 小文件下载速度。
   - **等待至少 3 分钟**后点击「**间隔复测 3 次**」：再次执行 3 次探测，验证 6 次出口 IP 一致、目标国家匹配且下载完整。
5. **Ping0 / Scamalytics 人工风控核验与保留**：
   - 点击「打开 Ping0」与「打开 Scamalytics」人工查看 IP 风险与住宅属性（查询失败或留空不算通过）。
   - 填写「Ping0 风控分」「Ping0 共享人数估算」「Scamalytics 欺诈分」并勾选风险标记，点击「保存检测记录」或「**通过并保留**」。
   - 默认保留门槛要求：6 次测速全部通过、Ping0 与 Scamalytics 分数均 **≤ 10**、Ping0 共享人数估算 **≤ 10**、勾选「住宅」且 Proxy / VPN / Tor / 机房 / 黑名单均未标记。若 6 次测速已通过但风控分未达标，可在弹窗二次确认后强制保留；若不满意则点击「**淘汰并删除远端**」释放远端代理。

![住宅出口代理详情与风控核验](docs/images/hosted-filter-detail.png)

> 只有点击「通过并保留」后，详情卡片才会启用「复制 HTTPS URL」、Shadowrocket 二维码/分享链接与一键导入，以及 Clash Verge / FlClash 单节点配置下载与订阅导入。

注意：旧教程所说的「免费 5 个活跃代理」已过时；`find-providers2` 的平台级 residential 过滤同样需要 Pro，免费候选需结合上述 6 次测速与外部风控页人工核验。

### 住宅出口半自动筛选（Auto Hunt）

在「住宅出口」页中部提供受控的后台半自动筛选编排器，自动串联「**抽样 → 建代理 → 初测 3 次 → 不达标自动释放 → 等待 3 分钟复测 3 次**」，并在全部通过后停在 **`awaiting_review`（待人工终审）**，绝不自动绕过人工 Ping0 / Scamalytics 核验与保留门槛：

- **可配置参数**：目标两位国家代码 `country`、最大尝试候选数 `maxCandidates`（默认 `20`，上限 `50`）、可选单次延迟上限 `maxLatencyMs`（ms，`0` 表示不限）、最小下载字节数 `minDownloadBytes`（默认 `1 MiB`）以及「**多账号空闲轮询**」开关 `multiAccount`。
- **保护现有线路**：创建前检查远程 `/network/proxies`；单账号模式若账号已有托管代理则直接中止并保留原线路；开启 `multiAccount` 后仅使用池中「已启用、健康且空闲（`activeCount == 0`）」账号的 token 与 `HostedByAccount[acctID]` 状态，遇到已有代理或 1 分钟 5 次创建限频时自动跳过/切换其他空闲账号，**绝不切换全局 SOCKS5 主账号**。
- **自动淘汰与限频冷却**：初测或 3 分钟复测中任一次出现错误、IP 漂移、国家代码不一致、下载不完整或超过延迟上限，自动调用 `/network/remove-client` 释放临时代理并将 `client_id` 累积加入 `exclude_client_ids`；所有可用账号均命中 1 分钟限频时进入 `rate_limited_wait` 倒计时等待；手动点「停止筛选」时若仍处于未终审的试测阶段，自动清理本轮创建的临时代理（已进入 `awaiting_review` 的候选则保留供人工决定删留）。
- **人工终审闭环**：进入 `awaiting_review` 后面板高亮展示候选 IP、地区、ASN/ISP、6 次测速摘要、所属账号与 Ping0 / Scamalytics 核查链接，支持针对命中账号直接提交人工打分、「通过并保留」（`/api/hosted/keep`）或「淘汰并删除远端」（`/api/hosted/remove`）。

## 全局「家庭 IP」集中管理与客户端导出

点击左侧栏**「家庭 IP」**（或「住宅出口」页顶部的「全部家庭 IP」），即可在不切换全局 SOCKS5 主账号的前提下，集中管理账号池内所有账号已生成的住宅 IP：

![全局家庭 IP 管理与 Clash 汇总导出](docs/images/family-ip-hub.png)

- **跨账号总览与筛选**：顶部徽标实时汇总「共 N 条 / 已保留 / 待核验」；支持按账号别名、邮箱、`accountId`、`networkId`、国家、出口 IP、城市、ISP、`clientId`、`proxyId` 关键词搜索，并按「全部状态 / 仅已保留 / 仅未保留/测试中」过滤；右上角提供「**显示完整邮箱**」勾选框，可随时在脱敏邮箱与完整邮箱之间切换。
- **原位详情管理与清理**：点击卡片上的「**管理详情**」即可在当前页面展开完整详情面板（执行初测/复测、填写 Ping0/Scamalytics 评分、保留或生成二维码）；卡片支持「**删除远端并移除**」（向官方 `/network/remove-client` 释放远端并清理本地）或「**仅移除本地记录**」（仅从本机列表移除，不动远端代理）；点击顶部「**扫描远端节点**」可并发查询账号池内各账号远端 `/network/proxies` 记录并一键释放孤立远端节点。
- **JSON 备份与导入合并**：
  - 点击「**导出 JSON**」（`GET /api/hosted/family/export`）可导出格式为 `urnetd-hosted-family`（`version: 1`）的 JSON 文件（支持按 `?accountId=` / `?clientId=` 过滤）。
  - 点击「**导入 JSON**」（`POST /api/hosted/family/import`）可上传文件或粘贴 JSON 文本（单次上限 `4 MiB` / `500` 条），支持 **智能去重合并（`merge`）** 与 **跳过已存在同 `clientId` 记录（`skip_existing`）** 两种模式，按 `accountId` / `networkId` / `networkName` / `alias` 自动匹配本地账号并严格校验格式、国家代码、HTTPS 地址与风控字段。
- **单节点与汇总导出至 Clash Verge / FlClash / Shadowrocket**：
  - **单节点导出**：在「住宅出口」详情区或「家庭 IP」列表卡片中，已保留节点支持「复制 HTTPS URL」、「导入 Shadowrocket」（扫码或 `shadowrocket://add/...` 深链）、「下载 Clash Verge / FlClash 配置」以及「一键导入 Clash Verge / FlClash」（不切换当前主 SOCKS5 连接）。
  - **汇总导出至 Clash Verge / FlClash**：在「家庭 IP」页的「**汇总导出至 Clash**」工具栏，可实时查看当前可导出节点与所属账号数，勾选「仅按当前搜索词」或「包含未保留」（需已有有效 HTTPS 地址）后，点击「**下载汇总 Clash Verge 配置**」「**下载汇总 FlClash 配置**」或「**一键导入 Clash Verge**」「**一键导入 FlClash**」（订阅名称为 `URnetwork-Family` 或 `URnetwork-Family-All`，订阅地址 `/sub/hosted/family/<token>.yaml`）。
  - **汇总配置特性**：所有节点按 `<国旗> <CC> · <账号别名> · <城市> · <出口IP> · <clientId后缀>` 命名并自动防重名，生成 `Proxy`（手动选择）、`自动测速`（`url-test`，300 秒测速，50ms 容差）和 `故障转移`（`fallback`，300 秒探测）三个策略组，内置约 7.6 万条 Shadowrocket 黑名单分流与去广告规则；调用接口时还可通过 `includeLocal=1` 一并附带本地 SOCKS5 节点。

## 多账号管理与手动/自动切换

一个本地 SOCKS5 入口（默认 `9999`）背后只跑一个 `socksproxy` 子进程，多账号池通过**热切换当前活跃账号**让下游 Shadowrocket / Clash 订阅无感复用同一本地入口。

- **独立凭据落盘与静态加密**：配置目录为 `0700`，每个账号在 `<配置目录>/accounts/<id>.auth_state` 单独存放 `0600` 凭据文件（从旧版单账号配置首次启动会自动无损迁移）。若设置了面板管理密码，保存的备用账号密码会以面板密码派生密钥做 AES-GCM 静态加密；未设面板密码时以 `0600` 文件权限保护。所有 `/api/accounts*` 响应均默认严格脱敏，不返回完整 JWT、明文密码或托管代理 URL（仅在显式勾选「显示完整邮箱」时附加 `userAuthFull` 供查看与编辑）。
- **账号邮箱自动同步与编辑**：通过授权码或 JWT 添加账号，或服务启动后后台巡检时，会自动调用官方 `/network/user` 拉取账号绑定的邮箱；也可在账号卡片点击「**编辑邮箱**」手动补充或修改邮箱备注，并在「账号」页与「家庭 IP」页通过「显示完整邮箱」开关切换明文/脱敏展示。
- **手动切换与失败回滚**：可在面板顶部快速切换器、「账号」页或 CLI `urnetd account use <id|别名>` 切换活跃账号。切换过程中 `socksproxy` 若启动失败会自动回滚到原活跃账号，同时刷新地区列表缓存与退出探测。
- **保守自动切换策略**（默认开启，可切换 `priority` 优先级或 `round_robin` 轮询）：
  - **仅在主 SOCKS5 链路故障时触发**：认证失效（HTTP 401/403 且续期失败）、账号封禁/配额耗尽、或确认本机直连 URnetwork API 正常后的连续进程崩溃 / 连续 3 次出口探测失败。
  - **防误切与防雪崩**：带 60 秒最小切换防抖与指数退避冷却（5m → 15m → 60m）；检测到本机断网（如 `err=EOF` / 直连 API 不可达）时不会轮流打坏账号池；10 分钟内切换过频或全池账号耗尽时触发熔断停止代理。
  - **住宅出口隔离**：托管 HTTPS 代理状态与每分钟创建限频按账号隔离存储；「住宅出口」限流只会提示可手动切号，不会自动切换全局 SOCKS5 账号。
  - **全池后台巡检**：后台每 6 小时遍历所有启用账号，在剩余有效期 ≤ 5 天时优先调用官方刷新接口续期。

## 出口选择

- **最佳可用**：不指定国家，把选择权交回网络 —— 由它挑当前最好用的出口。面板「快速切换出口」和「地区」页都有这个入口。
- **指定国家**：点哪个国家就从哪个国家出，实时显示该国家的在线出口数。
- 切换失败会自动回滚到原来的地区，面板上会写出失败原因。

> 「最佳可用」需要 1.1.5 及以后的打包版（内置的 socksproxy 加了 `--best-available`）。
> 用自己编译的老 socksproxy 时，这个选项会自动隐藏。

## 和官方 App 的功能对照

官方 iOS App 里有几个开关，能不能搬过来取决于 `socksproxy` 这个命令行客户端支持到哪：

| App 里的功能 | 面板 | 说明 |
| --- | --- | --- |
| 最佳可用提供商 | ✅ 已支持 | 走协议的 `ProviderSpec.best_available` |
| 连接 / 断开 | ✅ 已有 | 仪表盘上的圆形启停按钮 |
| 地区切换 | ✅ 已有 | 还能看到每个国家的在线出口数 |
| 固定 IP | ⚠️ 部分 | 协议里是「钉住某个 provider」，CLI 有 `--provider-id`，但没有 provider 列表；钉住后对方下线就断 |
| 强匿名化 | ❌ 做不了 | 需要多跳 / 匿名路由，当前客户端没实现 |
| 后量子加密 | ❌ 做不了 | 同上，握手层没编译进这个 CLI |
| 连接选项（自动 / 网页 / 流媒体） | ❌ 做不了 | 那是 App 端的流量调度，CLI 没有对应能力 |
| Provide 模式（把自己的带宽贡献出去） | ❌ 做不了 | CLI 只做出口，不做提供者 |
| 客户端统计（上下行字节） | ⏳ 可以加 | 要在数据通路上加计数，收益一般，先没做 |

## 面板长什么样

左侧栏切换视图：仪表盘 / 地区 / 节点 / 住宅出口 / 家庭 IP / 账号 / 设置，顶栏提供当前活跃账号状态徽标与快速切换下拉，右下角还有个可拖拽的 Volt 悬浮球（含账号快捷跳转）。

### 账号管理

![账号管理与住宅 IP 直达入口](docs/images/accounts-pool.png)

在「账号」页可完成：
- **添加账号**：支持一次性授权码、账号密码（可选加密保存备用凭据）、粘贴 JWT / `.auth_state` 三种方式，并可设置别名、优先级与是否加入自动池。
- **账号池与邮箱管理**：查看每个账号的健康状态（健康 / 快过期 / 已过期 / 限流冷却 / 已封禁）、JWT 剩余天数、冷却倒计时与最近错误；支持切换「显示完整邮箱」与点击「编辑邮箱」维护账号邮箱备注；支持一键设为活跃、单账号/全池在线校验续期、启停自动池、上移/下移优先级、改别名、重置健康与删除。
- **住宅 IP 状态摘要与直达入口**：每张账号卡片实时展示该账号已生成的住宅 IP 状态（`家庭 IP 已保留` / `住宅 IP 测试中 (x/6)` / `尚未生成`）、出口 IP 与风控得分，提供「**管理家庭 IP**」或「**添加/筛选住宅 IP**」按钮直达对应账号的住宅出口页面。
- **自动切换策略**：开启/关闭故障自动切换，配置 `priority` / `round_robin` 选号策略、防抖秒数、探测失败阈值与 10 分钟熔断上限。

### 仪表盘

![仪表盘](docs/img/panel.png)

一张状态大卡（当前地区、真实出口 IP、运行时长、端口/PID，右侧圆钮一键启停）+
探测耗时 + 凭据剩余天数与进度条 + 快速切换出口 + 本地入口 + 实时日志。

### 地区

![地区](docs/img/panel-regions.png)

带在线出口数、可搜索；点一下即切换到该地区，失败会自动回滚，完整列表两列排布。

### 节点

![节点](docs/img/panel-node.png)

地址下拉、复制 URI、三个一键导入、二维码；「换凭据」直接粘授权码，
下面折叠着「怎么获取授权码？」的图文说明。悬浮球点开是快捷面板（状态 / 启停 / 去节点）。

点「导入 Shadowrocket」之后，节点会直接出现在小火箭里（SOCKS5 / UDP）：

![Shadowrocket 里导入后的节点](docs/img/shadowrocket.png)

分流规则在小火箭的「配置」里配 —— 哪些域名 / IP 走这个节点、哪些直连，都由它决定，
本工具只负责把出口稳定地挂在一个本地 SOCKS5 端口上。

### 用 Clash / mihomo（含 Clash Verge、FlClash）

- **Clash Verge / FlClash**：面板点「导入 Clash Verge」或「导入 FlClash」，会通过
  `clash://install-config` / `flclash://install-config` 深链把对应客户端订阅（自动附带 `client=clash` / `client=flclash`）加进去并切换为当前配置。
  原来那份配置不会被删，之后可以在客户端里切回去。弹窗里点确认即可。
- **其他客户端**（mihomo / sing-box / openclash 等）：把订阅地址填进去就行。地址在点导入按钮后会显示，
  也可以自己拼：`http://127.0.0.1:8877/sub/<token>.yaml?host=<对外地址>&client=clash`（或 `client=flclash`；不传 `client` 则使用通用 Mihomo 头部注释）。
  token 由面板密码派生（改密码即失效），所以订阅地址不需要也不带登录态。
- 生成的配置对齐 Mihomo 基础模板：包含 `mixed-port: 7897`、`dns`（`fake-ip`、`respect-rules: true`、`default-nameserver`、`nameserver`、`proxy-server-nameserver`）、真实本地 `socks5` 节点（`URnetwork-<地区>`）、`Proxy` 选择组（优先选该节点，含 `DIRECT` / `REJECT`），以及内置 gzip 压缩的 Shadowrocket 黑名单分流（`,Proxy`）、去广告拦截（`,REJECT`）、`apple-news` `rule-providers` 与末尾 `MATCH,DIRECT`（共约 7.6 万条规则）。
- 订阅名来自响应头里的文件名，会是 `URnetwork-<地区>.yaml`。

## 在线升级与策略

可在控制台「设置 → 在线升级与策略」或通过命令行 `urnetd upgrade` 从 GitHub Releases（默认仓库 `jiema123/URnetworkProxy`）检查并应用更新：

- **后台自动检查（仅提示）**：默认开启，启动约 15 秒后及每隔 24 小时（可配 `1..168` 小时）只读检查最新 Release；发现新版本时在左侧栏「设置」旁与设置页展示提示徽标，**绝不自动静默重启打断代理**。
- **完整性校验与安全解包**：优先核对 GitHub Release Asset 自带的 `sha256:...` 摘要与文件大小；解压 `.tar.gz` / `.zip` 严格拦截路径穿越与符号链接逃逸；macOS `.dmg` 通过只读无界面挂载并在结束时自动卸载；Linux 自动跳过 `socksproxy.placeholder` 占位文件；所有平台均**绝不覆盖** `urnetd.json`、`auth_state`、`accounts/` 等用户配置目录。
- **平滑替换与重启**：替换前先停止 `socksproxy` 子进程并按策略保留 `.bak` 备份；macOS `.app` 形态替换整个 `URnetwork Console.app`（独立二进制形态替换 `urnetd` 与同目录 `socksproxy`），Linux 替换二进制并支持 `systemctl --user restart urnetd.service`，Windows 先将运行中的 `.exe` 改名为 `.old` 再写入新文件并在退出释放端口后拉起新进程并清理 `.old`。
- **可选下载镜像前缀**：支持在升级策略中配置 `http://` 或 `https://` GitHub 加速前缀（拒绝 `file://` 等非 HTTP 协议），留空则直连 GitHub。

## 命令行

```
urnetd                          前台运行（默认 127.0.0.1:8877）
urnetd app-start                同上，供 launchd / systemd 调用
urnetd install | uninstall      装/卸开机自启
urnetd set-password [密码]      设/改面板密码，不带参数则随机生成
urnetd token [--account <id|别名>] [status]           看凭据有效期、网络名、指纹
urnetd token [--account <id|别名>] show               打印完整 JWT
urnetd token [--account <id|别名>] import <文件|->     导入 JWT 或 .auth_state
urnetd token [--account <id|别名>] code <授权码|->     用一次性授权码换凭据
urnetd token [--account <id|别名>] login <账号> <密码|->  用账号密码换凭据
urnetd account list                                   列出账号池与健康/冷却状态
urnetd account add token <文件|-> [--alias 别名] [--priority 1] [--activate]
urnetd account add code <授权码|-> [--alias 别名] [--priority 1] [--activate]
urnetd account add login <账号> <密码|-> [--alias 别名] [--remember] [--activate]
urnetd account use <id|别名>                          切换活跃账号（后台服务 30 秒内热生效）
urnetd account remove <id|别名>                       删除账号及其本地凭据文件
urnetd account check [id|别名]                        校验指定或全部账号在线状态与续期
urnetd upgrade [check] [--force] [--mirror <前缀>]    检查或从 GitHub Releases 在线升级
```

## HTTP API

面板全部功能都是这套接口，方便自己接脚本。除 `/login`、`/setup`、`/api/login*` 外都需要登录会话。

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/state` | 运行状态、出口、凭据天数、可用地址 |
| GET | `/api/regions` | 地区列表（`?refresh=1` 强制刷新） |
| POST | `/api/switch` | `{"country":"Germany"}` 切换地区 |
| POST | `/api/start` `/api/stop` | 启停桥接进程 |
| GET | `/api/node?host=` | 节点 URI |
| GET | `/api/qr?host=` | 节点二维码 PNG |
| POST | `/api/push?host=` | 把节点推给本机客户端（macOS，Shadowrocket） |
| POST | `/api/push-clash?host=` | 把订阅推给 Clash Verge（走 `clash://` 深链，订阅 URL 带 `client=clash`） |
| POST | `/api/push-flclash?host=` | 把订阅推给 FlClash（走 `flclash://` 深链，订阅 URL 带 `client=flclash`） |
| GET | `/sub/<token>.yaml?host=&client=` | Mihomo / Clash 订阅（令牌鉴权，不需要登录态；`client` 支持 `clash` / `flclash`） |
| GET | `/api/logs?tail=` | 最近日志 |
| GET/POST | `/api/host` | 读写对外地址（`auto` = 自动查公网 IP） |
| GET/POST | `/api/token` | 看/写当前活跃账号 JWT |
| POST | `/api/auth-code` | `{"code":"..."}` 授权码登录（同步当前活跃账号） |
| POST | `/api/login-cred` | `{"userAuth","password","remember"}` 账号登录（同步当前活跃账号） |
| GET/POST | `/api/accounts` | 获取账号池与策略（`?reveal=1` 附带完整邮箱） / 添加账号（`mode`: `auth_code`/`password`/`token`） |
| PATCH/DELETE | `/api/accounts/{id}` | 修改账号别名、优先级、启用状态、邮箱备注（`userAuth`）、重置健康 / 删除账号 |
| POST | `/api/accounts/switch` | `{"id"` 或 `"target"}` 手动切换活跃账号（失败自动回滚） |
| POST | `/api/accounts/check` | `{"id"}` 在线校验与按需续期（省略 `id` 则校验全池） |
| GET/PUT | `/api/accounts/policy` | 读取或更新自动切换策略 |
| GET | `/api/hosted/status` | 获取指定账号与 `clientId` 的托管代理状态与额度（支持 `accountId` / `clientId` / `reveal=1`） |
| GET | `/api/hosted/remote` | 并发扫描账号池在 URnetwork 远端 `/network/proxies` 的活跃托管节点 |
| GET | `/api/hosted/locations` | 获取可用的托管出口国家列表与在线数量 |
| GET | `/api/hosted/providers` | 按国家抽样 provider（支持 `country`、`accountId`、`minSpeedKbps`、`exclude`） |
| POST | `/api/hosted/create` | 为指定账号与 `providerId` 创建托管 HTTPS 测试代理 |
| POST | `/api/hosted/test` | 执行 `initial`（初测 3 次）或 `delayed`（3 分钟间隔复测 3 次）测速 |
| POST | `/api/hosted/reputation` | 保存人工 Ping0 / Scamalytics 分数与风险标记 |
| POST | `/api/hosted/keep` | 校验通过后标记保留（`{"force":true}` 可忽略风控分数门槛强制保留） |
| POST | `/api/hosted/remove` | 删除远端节点并移除本地记录（`localOnly:true` 仅删本地，`forceRemote:true` 允许删除已保留节点） |
| GET | `/api/hosted/clash.yaml` | 下载单条已保留住宅 IP 的 Clash Verge / FlClash YAML 配置（`?client=clash|flclash`） |
| GET | `/api/hosted/shadowrocket` | 获取单条已保留住宅 IP 的 `httpsProxyUrl` 与 Shadowrocket 分享链接 |
| GET | `/api/hosted/qr` | 生成单条已保留住宅 IP 的 Shadowrocket 二维码 PNG |
| POST | `/api/hosted/push-shadowrocket` | 推送单条已保留住宅 IP 至 Shadowrocket（macOS） |
| POST | `/api/hosted/push-clash` / `/api/hosted/push-flclash` | 推送单条已保留住宅 IP 订阅至 Clash Verge / FlClash |
| GET | `/sub/hosted/<token>.yaml` | 单条已保留住宅 IP 的 Clash / Mihomo 订阅（令牌鉴权，无需登录态） |
| GET | `/api/hosted/hunt` | 获取住宅出口半自动筛选脱敏状态、进度、倒计时与待审候选摘要 |
| POST | `/api/hosted/hunt/start` | 启动半自动筛选（`country`、`multiAccount`、`maxLatencyMs`、`minDownloadBytes`、`maxCandidates`） |
| POST | `/api/hosted/hunt/stop` | 停止半自动筛选（未终审时自动清理本轮临时代理；已入 `awaiting_review` 则保留） |
| GET | `/api/hosted/family` | 获取所有账号已生成的家庭 IP 汇总列表（`?reveal=1` 附带完整邮箱） |
| GET | `/api/hosted/family/export` | 导出家庭 IP 记录 JSON（支持 `?accountId=&clientId=` 过滤） |
| POST | `/api/hosted/family/import` | 导入并校验家庭 IP JSON（`mode`: `merge` 或 `skip_existing`） |
| GET | `/api/hosted/family/clash.yaml` | 下载汇总家庭 IP 的 Clash Verge / FlClash 配置（`client`、`scope=kept|all`、`q`、`accountId`、`includeLocal`、`host`） |
| POST | `/api/hosted/family/push-clash` / `/api/hosted/family/push-flclash` | 一键推送家庭 IP 汇总订阅至 Clash Verge / FlClash（含 `Proxy` / `自动测速` / `故障转移` 策略组） |
| GET | `/sub/hosted/family/<token>.yaml` | 家庭 IP 汇总 Clash / Mihomo 订阅（令牌鉴权，无需登录态） |
| GET | `/api/upgrade/status` | 获取当前版本、平台、升级策略、最新版本信息与升级进度 |
| POST | `/api/upgrade/check` | 立即检查 GitHub 最新 Release（可选 `{"mirrorUrl":"..."}`） |
| GET/PUT/POST | `/api/upgrade/policy` | 读取或更新并持久化在线升级策略（`autoCheck`、`checkIntervalHours`、`mirrorUrl`、`autoBackup`） |
| POST | `/api/upgrade/apply` | 触发下载、SHA-256 校验、替换与重启（进行中返回 `409`，支持 `{"force":true}`） |
| POST | `/api/shutdown` | 停服务并退出 |

## 配置与环境变量

配置文件：macOS `~/Library/Application Support/urnetd/urnetd.json`，
Linux `~/.config/urnetd/urnetd.json`（0600，含密码哈希）。

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `URNETD_LISTEN` | `127.0.0.1:8877` | 面板监听地址 |
| `URNET_PORT` | `9999` | 代理端口 |
| `URNET_BIN` | 包内 `Resources/socksproxy` | 桥接程序路径 |
| `URNET_AUTH_STATE` | 见平台默认 | 凭据文件路径 |
| `URNET_SOCKS_USER` / `URNET_SOCKS_PASS` | `urnet` / 首次运行随机生成 | SOCKS5 账号密码；改它等于换节点凭据，要重新扫码 |
| `URNET_PUBLIC_HOST` | 空 | 节点对外地址，`auto` 自动查公网 IP |
| `URNETD_PASSWORD` | 空 | 启动时直接写入面板密码（适合自动化部署） |
| `URNET_API_URL` | `https://api.bringyour.com` | 官方 API |
| `URNETD_UPDATE_REPO` | `jiema123/URnetworkProxy` | 覆盖在线升级检查的 GitHub 仓库（`owner/repo`） |
| `URNETD_UPDATE_API` | 空 | 覆盖 Release API 地址（便于测试或私有镜像） |
| `URNET_HELP_IMG` | 空 | 替换面板里那张授权码示意图 |

## 安全说明

- 面板默认**只监听 127.0.0.1**，局域网访问不到；改监听地址前请先设密码
- 面板密码不明文存储，只存盐和哈希；会话是无状态 HMAC，改密码立即失效
- **SOCKS5 的账号密码是明文协议**。代理端口默认监听 `0.0.0.0`（方便手机连），
  密码首次运行随机生成并存在本地配置里；但仍不要把这个端口直接暴露到公网，
  远程使用建议只开面板，或用 SSH 隧道 / WireGuard 转发 9999
- 凭据文件等价于账号权限，权限位 0600，别提交到仓库、别贴进聊天工具

## 已知限制

- JWT 约 30 天过期；服务会每 6 小时检查，并在剩余 5 天内按官方 `/auth/network-refresh` 或 `/auth/refresh` 接口自动续期，不要求保存账号密码。刷新失败且保存了账号密码时才回退到重新登录；官方拒绝续期时仍需重新授权。长期自动化凭据应使用官方 API Key（`urn_…`），它不是 JWT，且当前 socksproxy 的 `--auth-state` 接受范围尚未验证支持 API Key。
- 同一账号并发多个桥接实例时，平台可能限流（429），建议只跑一个
- 依赖官方未公开文档的接口，平台侧改动可能让某些功能失效
- Windows 版没有「导入 Shadowrocket」（苹果独占），也没有按进程组优雅退出；
  开机自启用的是注册表 Run 项，不是服务，注销后不运行

## 致谢

- [urnetwork/proxy](https://github.com/urnetwork/proxy) — SOCKS5 桥接实现
- [skip2/go-qrcode](https://github.com/skip2/go-qrcode) — 纯 Go 二维码

## 许可

MIT
