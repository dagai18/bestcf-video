# bestcf-video · 广东联通单节点版

旧名单有 14 条，用户报告 3 条可用，约 21%。旧代码可以在 TLS 全败时接受整批候选，而且测的是入口网站的 SNI。新版让 Windows 使用你自己的 Xray 和节点模板做验证。没有广东联通实播数据，暂时无法给出新可用率。

## 安装一次

1. 解压后把本目录内文件覆盖到 dagai18/bestcf-video 的 main 分支并提交，包含隐藏的 `.github/workflows/update.yml` 和整个 `scripts`。**保留原 ip/、domain/ 两个目录**。本包特意不提供伪造的首轮结果。工作流需要有向 main 提交的权限。首次运行可在 Actions 页面点 Run workflow，report 留空。
2. 现有 Cron Worker 可继续发空输入 dispatch。建议在原 Worker 编辑器替换为本包 `bestcf-cron-worker.js` 并部署，继续用原 GH_TOKEN Secret 和 `7,37 * * * *`。新版只响应定时调用，公开 URL 返回 404。仓库里的 JS 文件不会自动部署到 Cloudflare。
3. 在广东联通的 Windows 电脑双击 `setup-windows.cmd`。窗口自动查找正在运行的 Xray。复制 v2rayN 中一条**已经能用的自有 edgetunnel 节点**的完整分享链接，粘到「单条分享链接」。仅本机试跑不需要令牌。要自动发布，在窗口点「创建令牌」，只选本仓库，授予 Actions 读写，将单独的 fine-grained PAT 粘到窗口，点「保存并启用自动验证」。不要发给别人，也不用把节点放入 Actions Secrets。首次验证会立即启动。

使用本机已有的 Python 3.12 运行环境，找不到时尝试系统 Python。需要 Python 3.12 或更高版本，含 Tcl/Tk，无需 pip 安装依赖。验证器复制自身到 `%LOCALAPPDATA%\BestCFVideo`，把配置通过当前 Windows 用户的 DPAPI 加密保存，在 HKCU 的 Run 项注册登录启动。每次登录后自动运行，未登录和睡眠期间不运行。更新本机代码后重新打开新版本配置一次。Python 或 Xray 路径改变、令牌过期、节点密钥轮换、Worker 路径或域名变化时重新配置。关闭自动启动用「停用并删除凭据」，并在 GitHub 撤销本机令牌。停止后历史在有效期内仍会发布。

如果当前进程无法使用 DPAPI，程序拒绝保存明文。用普通登录用户启动，或选「仅本次窗口自动验证」让凭据只保留在内存中，窗口保持打开才会继续上报。此模式每次新开会话会重置排名历史。测试时保持家庭网络稳定，退出其他全局 VPN 和 TUN。检测到同目录 v2rayN 设置启用 TUN 时会暂停。别的 VPN、改过目录的核心、移动热点或公司网络无法可靠自动识别，测试结果会随实际接入线路而变。

## 日常只做一次播放测试

保留原自定义优选链接，使用一个固定 Worker Host，关闭随机地址生成，避免同一订阅里混入其他列表或转换器重排。不要加 `proxyip=true`。现有主链接如下。

```text
https://raw.githubusercontent.com/dagai18/bestcf-video/main/ip/fresh.txt
```

等 Actions 日志出现 `verified paths=9 nodes=N` 且 N 大于 0 后，更新订阅，按订阅原顺序单选第 1 名，在晚高峰播放一条常看的长视频 15 分钟。只需反馈设备、是否家中 Wi-Fi、画质、首帧约几秒、卡顿次数，如失败再给第 2 名的表现和节点备注。不要发订阅 URL、完整节点或令牌。手机走移动数据时要单独评价。

不启用自动切换或轮询。现用连接不主动重启。v2rayN 与 v2rayNG 的订阅刷新时间、排序和当前选中项由各自设置决定。刷新后不保证自动切到新榜首，也不能保证现有会话无感迁移。客户端按延迟排序时以 fresh.txt 的第一条为准。

## 怎样判定和排名

- Actions 定时拉取 WeTest 联通 IPv4、CFHub 已发布的联通 IPv4。按行或整池时间过滤，允许时钟快 3 分钟，最长 120 分钟。WeTest 的无时区时间按北京时间解释。只保留 Cloudflare 公开 IPv4 表和内置核准范围的交集。公网网段表拉取失败时退回固定表并告警。来源只提供地址，去重后没有票数、峰值或境外时延加分。
- 本机优先重测上次发布的最多 4 个地址，再从两份源、分享链接地址的本地 A 记录、Worker Host 的本地 A 记录交替补到最多 8 个。A 记录只在本轮收集。已通过的旧 IP 即使源滚动也可以再次实测。公开队列不可用时本机直接抓源。来源标记指首次入选时的发现途径。
- Windows 启动独立临时 Xray，只监听密码保护的本机回环端口。实际出站使用候选 IP 和 443，保留支持的协议、SNI、Host 或 authority、路径、TLS 验证、指纹等。只支持普通 TLS 的 VLESS/Trojan，网络为 WS、gRPC、受限的 XHTTP。复杂链式节点、ECH、特殊分片、跳过证书验证、SS 及自定义传输参数不保证兼容。仅用一个模板，无法代替真实客户端的全部 DNS、分流、浏览器和手机设置。
- 每个候选先用新 Xray 访问 www.youtube.com 的 generate_204，校验证书和 204，然后从 dl.google.com 的公开 Android 工具压缩包读取随机 512 KiB 字节段，校验 206、Content-Range 和长度，内容丢弃。第一轮完成后等待 4 秒，重新启动独立核心，再做 204、一个初始分段和 4 个间隔分段。会复用可用连接，遇服务端断开可能重连。每个候选最多 3 MiB，8 个最多 24 MiB/轮，全天满测约 1.125 GiB 净分段流量，另有少量协议开销。
- 两轮都要过。取最差 YouTube 请求总耗时 ≤ 3500 ms、完整分段 ≤ 2400 ms、响应头之后的最大读取停顿 ≤ 1200 ms、后续分段 ≤ 850 ms。读取停顿包含系统调度波动。这些是可以调整的初始筛选线，见 sources.json。最后一项约对应 4.9 Mbit/s 的单块平均有效吞吐，不能保证特定清晰度。端点故障或限速也会导致误杀。此方法覆盖隧道、两次重连及多次 HTTPS 分段，仍缺少实际 googlevideo CDN、播放器缓冲、QUIC、长期丢包和晚高峰体验。
- 分数从 100 扣除上述四项与上限的比值，依次乘 32、16、30、22。当前得分占 62%，历史占 38%，有效通过轮数最多加 4 分。挑战者需连续两份新报告领先至少 10 分。现任失败立即退榜，重复触发不累计。每个 /24 最多一个，第二名优先不同 /16 和来源。不同前缀仍可能汇入同一机房，共用 Worker 出口。只有一种来源合格时，保留合格者。入口全是 CF IPv4，不把未知中转或 Worker 出站 proxyIP 当作同类入口。
- 公开名单每条形如 `IPv4:443#CFv4-来源-本机双测-IPv4`，备注不含速度。只同步本次通过的最多 4 条到 fresh、panel、video、cf、proxy、all、unicom、proxy-stable 和 domain/all。旧路径仅作兼容，名称不代表内容类型。

## 数据流和故障时的行为

1. Windows 每 30 分钟向 GitHub 的 update.yml 发送一次 workflow_dispatch。节点地址、候选来源、测试值、随机配置编号、时间会传给 GitHub。公开仓库会留下候选、入选地址、来源和分数等历史，可能体现在线时段。模板链接、Worker 域名、密码、UUID、PAT 不写入报告。请只授予可信账号工作流写权限，判断依据是有权限者提交的报告，无法证明报告来自哪个省份。
2. Worker 计划在每小时 07 和 37 分触发，Actions 计划在 17 和 47 分补跑。本机提交也会触发。20 分钟内的成功候选快照可以复用，任何触发都会检查过期和新增报告。定时器可能延迟。工作流串行，按最新 main 检出，仅 `git add ip domain`。仅名单变化时尝试刷新九个 jsDelivr 路径，raw 和客户端仍有缓存。
3. 迁移时首次合格前为 WAITING_LOCAL，旧文件保持原样，绝不能把此状态当成新版通过。第一条合格后才切换。以后每次报告只发布当次通过者，掉线、截断、超时不保榜。电脑关机后最多沿用最后一份合格结果 12 小时，下一次任务检查时淘汰。若有新报告且全失败或最后一份过期，九份文件会变空，状态 NO_VALID_NODES。该选择优先避免把失效地址持续标为可用，可能使订阅暂时无节点，建议把原来可用的单条节点另外保留在非自动更新分组。本地和远端均停止运行时静态文件无法自行过期。
4. 旧历史 v1 不继承分数。ip/fresh-history.json 保存 v2 记录，ip/candidates.json 保存候选及源时间。原 auto-sources、panel-history、proxy-history、source-history 未使用，无需删除。不要手动编辑发布文件或把本机配置复制进仓库。

## 验证命令

在仓库根目录运行，Windows 也可将 python 换成 py -3.12。

```powershell
python scripts/aggregate.py --self-test
node scripts/test_worker.mjs
python scripts/aggregate.py --dry-run
python scripts/aggregate.py --verify
```

自检只用模拟数据和临时目录。Node 测试不会联系 GitHub。dry-run 只读取公开源，不覆盖现有名单。首次没有本机报告时应出现 WAITING_LOCAL。用配置窗口「仅本机试跑」做一次真实验证，无需令牌，现有代理和订阅不改变。「诊断旧 14 条」把原域名的 DNS 与实际 Worker 连接分开，最多检查每个域名系统与 Cloudflare DoH 各首个合规 IPv4，只报告尝试结果，不上榜。日志保存在本机 status.log。

Actions 首次运行先确认出现来源统计和候选文件。Windows 上报后检查 `report tested`、`qualified`、`publish` 和 `verified paths=9`，再看提交的 fresh.txt 与 panel.txt 一致。下一轮空输入任务不得增加存活次数，不得还原旧域名。若 GitHub 返回 403，检查本机 Actions 权限及仓库审批。422 常见于 main 上仍是旧工作流或输入字段不匹配。推送被拒时检查分支保护和 GITHUB_TOKEN 写入权限。Worker 只需看定时日志的 GitHub 状态码，2xx 表示接收请求，工作流本身可能仍失败。

源时间、旧代码复现、已运行结果及未验证项目见本包的《审查与验证.md》。
