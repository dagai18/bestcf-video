# BestCF Video — 三网大带宽优选 IP / 域名

类似 `bestcf.pages.dev/domain/all.txt` 的格式（`host:port#备注`），排序目标只有一个：**看视频的实际带宽**，不是只看延迟。电信、联通、移动、多线全收，地区、端口、机房均不限制，哪个带宽大哪个靠前。

> 提醒：备注里的速度是该运营商线路的实测值。联通宽带连电信测出的高带宽 IP，未必同样快——所以另备 `ip/unicom.txt`（联通+多线），最终以 `scripts/local_speedtest.py` 在你家实测为准。

## 先说清一个事实

不存在"全网对所有人最快"的 IP。同一个 IP，电信/联通/移动、不同城市、不同时段，速度能差几十倍（见 `ip/all.txt` 里三网实测：电信最高约 73、联通约 27、移动只有约 8，单位为数据源标注的 mb/s）。
所以本仓库分两层：

1. **GitHub Actions 每 30 分钟自动聚合**国内三网实测的公开优选源，去重后按**数据源报告的下载速度降序、延迟升序**排序。Actions 的机器不在国内，它自己测速没有意义，所以它只聚合、不冒充实测。
2. **`scripts/local_speedtest.py` 在你自己的电脑上实测**（这才是决定你看 YouTube/Netflix 快不快的数字）：逐个 IP 串行下载测真实带宽，输出你这条宽带专属的排名。串行是因为并行测会互相抢带宽、结果失真。

## 文件

| 文件 | 用途 |
|---|---|
| `ip/video.txt` | 带宽优先 Top 30，直接填到订阅的优选 IP 处 |
| `ip/all.txt` | 全量 IP，按速度排序，带运营商/延迟/速度备注 |
| `domain/all.txt` | 优选域名版，格式同 BestCF |
| `sources.json` | 聚合的数据源，增删源改这里 |
| `scripts/aggregate.py` | 聚合脚本（纯标准库） |
| `scripts/local_speedtest.py` | 本地真实带宽测速（纯标准库） |

## 本地测速（Windows）

```powershell
python scripts\local_speedtest.py --input ip\all.txt --top 30 --out ip\video-local.txt
```

测完把 `ip\video-local.txt` 前几名填进订阅即可。晚高峰（20:00–23:00）测一次最有参考价值。

## 数据源与致谢

聚合自 BestCF（bestcf.pages.dev）转发的公开优选：麒麟优选（带三网测速）、WeTest 微测、VPS789、CMLiussss 等。IP/域名为公开 CDN 入口数据，版权归各自维护者；本仓库只做聚合排序，请勿商用倒卖。

## 说明

- 优选 IP 只是 Cloudflare CDN 入口，速度还取决于你的订阅节点回源质量；IP 再快、节点本身限速，视频一样卡。
- 列表会过期，靠 Actions 定时刷新；本地排名建议每周晚高峰重测一次。
