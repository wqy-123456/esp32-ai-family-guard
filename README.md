# ESP32-S3 AI 家庭防诈 · 电视去广告 DNS 守护盒

基于 **ESP32-S3 N16R8**（16 MB Flash + 8 MB OPI PSRAM）的双核 FreeRTOS 家庭网络 DNS 防护固件：部署在局域网路由器旁，无需在手机或智能电视上安装任何 App，即可实现微秒级本地反诈与开机广告拦截、Qwen4 未知钓鱼域名语义研判与永久自学习、高对比度适老化拦截警示页及子女端告警推送。

## 核心功能

- **L1 微秒级本地拦截（8 MB PSRAM）**：内置 84,867 条反诈、智能电视广告与 anti-AD 规则，64-bit FNV-1a 排序哈希表二分检索，平均查询耗时约 `115 μs`。
- **L2 Qwen4 语义反诈 + 永久自学习**：经多层漏斗预筛后，将高可疑未知域名通过 FreeRTOS 队列异步送至兼容 OpenAI 接口的大模型（如 Qwen4）研判；高危域名自动去 `www.` 泛化拦截全子域并持久化写入 SPIFFS，断电重启依然生效。
- **FreeRTOS 双核并发与 A/B 双缓冲热重载**：Core 1 负责高优先级非阻塞 UDP `:53` DNS 转发（32 槽位事务池 + Epoch-RCU 无锁读），Core 0 负责 Web 控制台、AI 研判与物理按键状态机；热重载期间业务不断网。
- **Host 感知双面 Web 与物理防误拦**：访问管理地址进入控制台，访问被拦截域名自动展示大字红牌警示页；支持 PushPlus / Server酱 / Bark / 钉钉 / 飞书 / 企业微信 Webhook 推送；短按板载 **BOOT 键**暂停拦截 10 分钟，长按 2 秒触发规则热重载。

## 硬件要求

- **开发板**：ESP32-S3 N16R8（16 MB QIO Flash + 8 MB OPI PSRAM）
- **连接方式**：Type-C 数据线连接原生 `USB` 口供电/烧录；日常仅需接入家庭 2.4 GHz Wi-Fi

## 快速开始

### 方式一：免编译一键烧录（`esp32-edition/`）

1. 将 ESP32-S3 N16R8 通过原生 `USB` 口连接到电脑。
2. 进入 `esp32-edition/`，双击运行 **`一键烧录_ESP32S3.bat`**（自动识别 COM 口并烧录合并固件 `ai-guard-esp32s3-full.bin`），或手动执行：
   ```bash
   python esp32-edition/flash_esp32s3.py --port COM5
   ```
3. 烧录重启后连接开发板热点 **`AI-Guard-XXXX`**（默认密码 `12345678`），浏览器访问 `http://192.168.4.1/` 配置家庭 2.4 GHz Wi-Fi、大模型 API Key 与告警 Webhook。

### 方式二：PlatformIO 源码编译烧录（`firmware/`）

```bash
cd firmware
# 如需在编译期预置默认配置，可创建 .local/secrets.json（已被 .gitignore 忽略）
pio run -t upload --upload-port COM5
```

### 路由器接入方式

在家庭路由器管理后台为开发板绑定固定局域网 IP（DHCP 静态分配），随后将路由器的 **LAN / DHCP 首选 DNS** 修改为该开发板 IP（备用 DNS 留空），局域网内的手机、平板和智能电视无需额外设置即可自动生效。

## 目录结构

```text
├── firmware/           # ESP32-S3 N16R8 完整 C++ / FreeRTOS 固件源码（PlatformIO）
│   ├── src/            # DNS 服务、PSRAM A/B 规则引擎、AI 研判、Web 控制台等核心代码
│   ├── web/            # 内嵌控制台与长辈红牌警示页前端源码（编译期 Gzip 打包）
│   ├── rules/          # 离线去广告与反诈基础域名规则库
│   ├── tools/          # 编译期资源打包脚本 embed_assets.py 与在线验收脚本 verify_device.py
│   ├── platformio.ini  # PlatformIO 构建配置（qio_opi / N16R8）
│   └── partitions.csv  # 16 MB Flash 自定义分区表
└── esp32-edition/      # ESP32-S3 免编译脱敏合并固件与自动串口一键烧录脚本
```
