# bestcf-video 亚洲反代优选

亚洲优化的 CDN 反代优选 IP 名单，供 edgetunnel 面板「自定义优选」使用：
`https://raw.githubusercontent.com/dagai18/bestcf-video/main/ip/panel.txt`
（九个旧路径同步同一份名单，链接不变，自动更新，无需电脑常开。）

2027-01-02 整套重做：旧源、旧配置、旧反馈与 CF 段条目全部清掉。新系统只收
公开反代列表中标注亚洲（港/台/日/韩/新/澳/马/菲/印尼/越/泰/印）或亚洲周边（俄远东/中亚/澳新，靠持续传输成绩进榜）的非 Cloudflare
官方段入口，自动发现新源、试用转正、失效冷却禁用、镜像去重。

验证：每个候选必须以 Cloudflare 托管公共域名（cdnjs）为 SNI 完成 TLS 并
重复下载大文件，证明它确实转发进 Cloudflare 且持续传输可用。排名以
低位持续速度为主、首字节与停顿为辅，地区先验 HK/TW/JP > KR/SG > 东南亚 > 周边，美国/欧洲等远地区不收，无具体地区证据不发布，
粘性排名防榜首跳变，每源限额防垄断。合格不足 4 条时保留旧名单不清空。

边界：云端验证测不了广东联通家宽、真实 Worker 与长时间播放，打开速度与
视频流畅度以实际使用反馈为准；反馈写 `ip/feedback.json`（good/slow/avoid
带过期时间），下一轮自动生效。

运行：GitHub Actions 每半小时（cron + Worker 触发）执行
`node --test tests/cloud.test.mjs` 与 `node cloud/run.mjs`，Node.js 24 内置模块。
