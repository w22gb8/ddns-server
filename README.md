# ddns-server-go

一个使用 **Go** 编写的轻量级权威 **DDNS** 服务端，原生支持 **Master / Slave 主从加密同步**。基于纯文本记录文件驱动，同端口复用提供标准 UDP/TCP DNS 解析与 AES-256-GCM 加密的主从记录同步。

## ✨ 核心特性

* **轻量权威 DNS 解析**：同时监听 UDP 与 TCP 端口，支持 `A`、`AAAA`、`NS`、`SOA` 记录及同域名多记录返回；当仅存在互补地址记录（如查 `AAAA` 但只有 `A`）时返回规范的权威 NODATA + `SOA` 响应。
* **实时推送 + 周期同步**：
  * **Master**：基于 `fsnotify` 实时监控本地记录文件变化，计算 MD5 校验和去重后主动向 Slave 推送更新。
  * **Slave**：启动时与定时周期向 Master 拉取同步，并接收 Master 的实时推送；变更后以原子替换方式持久化到本地文件。
* **同端口加密通信**：Master 与 Slave 之间复用 DNS TCP 端口，根据对端 IP 自动识别同步流量，全程使用 **AES-256-GCM** 加密传输。
* **灵活的网络绑定**：支持显式指定监听 IP，或按网卡名称自动获取可用 IPv4 地址。

## 📄 记录文件格式

默认读取 `dns_records.txt`，每行一条记录，字段以空格或 Tab 分隔；空行与 `#` 开头为注释。支持同域名同类型配置多条记录：

```text
# 格式: <域名> <记录类型: A/AAAA/NS/SOA> <值> [可选时间戳]
home.example.com   A     203.0.113.10  2026-01-01T00:00:00Z
home.example.com   AAAA  2001:db8::10
example.com        NS    ns1.example.com
example.com        SOA   ns1.example.com
```

## 🚀 编译与运行

### 环境要求

* Go 1.21+

### 编译

```bash
go mod init ddns-server
go get github.com/fsnotify/fsnotify github.com/miekg/dns
go build -ldflags="-s -w" -o ddns-server ddns.go
```

### 生成同步密钥

主从节点必须使用相同的 32 字节（64 位十六进制）AES-256 密钥：

```bash
openssl rand -hex 32
```

### 启动示例

**Master 节点：**

```bash
sudo ./ddns-server \
  -mode master \
  -file /etc/ddns/dns_records.txt \
  -port 53 \
  -listen 0.0.0.0 \
  -slave 198.51.100.2 \
  -key <64位十六进制密钥>
```

**Slave 节点：**

```bash
sudo ./ddns-server \
  -mode slave \
  -file /etc/ddns/dns_records.txt \
  -port 53 \
  -listen-interface eth0 \
  -master 198.51.100.1 \
  -master-port 53 \
  -sync 60 \
  -key <64位十六进制密钥>
```

> **提示**：监听 `53` 端口需要 `root` 权限，或通过 `sudo setcap cap_net_bind_service=+ep ./ddns-server` 授权低端口绑定能力。

## ⚙️ 命令行参数

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `-mode` | `master` | 运行模式：`master` 或 `slave` |
| `-file` | `dns_records.txt` | DNS 记录文件路径 |
| `-port` | `53` | DNS 与同步服务监听端口（TCP/UDP） |
| `-listen` | `""` | 指定监听的 IP 地址（留空则自动获取 `-listen-interface` 网卡的 IPv4） |
| `-listen-interface` | `eth0` | 未指定 `-listen` 时用于自动获取监听 IPv4 的网卡名称 |
| `-slave` | `""` | `[Master]` Slave 节点的 IP 或域名（文件变更时主动推送） |
| `-master` | `""` | `[Slave]` Master 节点的 IP 或域名（用于拉取同步） |
| `-master-port` | `53` | `[Slave]` Master 节点的同步 TCP 端口 |
| `-sync` | `60` | `[Slave]` 周期性向 Master 同步记录的间隔时间（秒） |
| `-key` | *(必填)* | 主从同步 AES-256-GCM 密钥（64 位十六进制字符串） |
| `-ttl` | `10` | DNS 响应记录的 TTL 时间（秒） |
| `-size` | `512` | 允许接收的最大 DNS 请求报文长度（字节） |
| `-timeout` | `3s` | TCP/UDP 建连及读写超时时间 |

## 📝 注意事项

* **端口约定**：Master 主动推送给 Slave 时默认连接 Slave 的 `-port` 端口；请确保主从节点间对应 TCP 端口互通且对端 IP 与 `-master` / `-slave` 解析出的 IP 一致（无 NAT 改写源地址）。
* **未知域名处理**：对于数据库中不存在任何记录的域名，服务端默认静默丢弃请求（不返回 NXDOMAIN），可减少无效扫描流量。