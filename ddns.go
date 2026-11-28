package main

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/miekg/dns"
)

const (
	maxSyncPayloadSize = 128 * 1024 // 同步报文最大长度限制：128KB
	soaPrimaryNS       = "ns.ddns.fake.root."
	soaAdminMbox       = "admin.ddns.fake.root."
)

// ---------------- 配置结构 ----------------

type Config struct {
	Mode       string
	File       string
	Port       int
	ListenIP   string
	ListenIF   string
	SlaveIP    string
	MasterIP   string
	MasterPort int
	SyncInt    int
	HexKey     string
	TTL        int
	MsgSize    int
	Timeout    time.Duration
	Key        []byte
}

// ---------------- 数据结构 ----------------

type DNSRecord struct {
	Domain string `json:"domain"`
	Type   string `json:"type"`
	IP     string `json:"ip"`
	Time   string `json:"time"`
}

type Protocol struct {
	Action   string      `json:"action"`
	Version  int         `json:"version"`
	Checksum string      `json:"checksum"`
	Records  []DNSRecord `json:"records"`
}

// ---------------- 记录数据库 ----------------

type DNSDatabase struct {
	mu       sync.RWMutex
	records  map[string][]DNSRecord
	version  int
	checksum string
	filename string
}

func NewDNSDatabase(file string) *DNSDatabase {
	return &DNSDatabase{
		records:  make(map[string][]DNSRecord),
		filename: file,
	}
}

// LoadRecords 从文件加载记录；文件不存在时保留空数据库不报错
func (db *DNSDatabase) LoadRecords() error {
	db.mu.Lock()
	defer db.mu.Unlock()

	file, err := os.Open(db.filename)
	if err != nil {
		if os.IsNotExist(err) {
			log.Printf("[LoadRecords] 文件不存在: %s，使用空数据库", db.filename)
			db.records = make(map[string][]DNSRecord)
			db.updateChecksumLocked()
			return nil
		}
		return err
	}
	defer file.Close()

	newRecords := make(map[string][]DNSRecord)
	scanner := bufio.NewScanner(file)
	lineNum, total := 0, 0

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		parts := strings.Fields(line)
		if len(parts) < 3 {
			log.Printf("[LoadRecords] 第 %d 行格式错误: %s", lineNum, line)
			continue
		}

		domain := strings.ToLower(strings.TrimSuffix(parts[0], "."))
		rtype := strings.ToUpper(parts[1])
		ip := parts[2]
		var recTime string
		if len(parts) > 3 {
			recTime = parts[3]
		}

		key := domain + ":" + rtype
		newRecords[key] = append(newRecords[key], DNSRecord{
			Domain: domain,
			Type:   rtype,
			IP:     ip,
			Time:   recTime,
		})
		total++
	}

	if err := scanner.Err(); err != nil {
		return err
	}

	db.records = newRecords
	oldChecksum := db.checksum
	db.updateChecksumLocked()
	if oldChecksum != db.checksum {
		db.version++
	}

	log.Printf("[LoadRecords] 加载 %d 条记录（%d 组域名类型）, 版本 %d", total, len(db.records), db.version)
	return nil
}

// saveRecordsFromSnapshot 以原子替换的方式持久化记录（在锁外调用）
func (db *DNSDatabase) saveRecordsFromSnapshot(records []DNSRecord) error {
	absPath, err := filepath.Abs(db.filename)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o755); err != nil {
		return err
	}

	tmp := absPath + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}

	w := bufio.NewWriter(f)
	for _, r := range records {
		if r.Time != "" {
			_, err = fmt.Fprintf(w, "%s  %s  %s  %s\n", r.Domain, r.Type, r.IP, r.Time)
		} else {
			_, err = fmt.Fprintf(w, "%s  %s  %s\n", r.Domain, r.Type, r.IP)
		}
		if err != nil {
			f.Close()
			os.Remove(tmp)
			return err
		}
	}
	if _, err := fmt.Fprintf(w, "# Updated at: %s\n", time.Now().Format("2006-01-02 15:04:05.000")); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := w.Flush(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, absPath); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// UpdateRecords 更新内存记录并在锁外原子写入文件
func (db *DNSDatabase) UpdateRecords(records []DNSRecord, version int, checksum string) {
	db.mu.Lock()
	newMap := make(map[string][]DNSRecord)
	for _, r := range records {
		key := strings.ToLower(r.Domain) + ":" + strings.ToUpper(r.Type)
		newMap[key] = append(newMap[key], r)
	}
	db.records = newMap
	db.version = version
	db.checksum = checksum

	snapshot := make([]DNSRecord, len(records))
	copy(snapshot, records)
	db.mu.Unlock()

	log.Printf("[UpdateRecords] 内存更新 %d 条记录, 版本 %d", len(records), version)
	if err := db.saveRecordsFromSnapshot(snapshot); err != nil {
		log.Printf("[UpdateRecords] 保存文件失败: %v", err)
	} else {
		log.Printf("[UpdateRecords] 已保存到文件: %s", db.filename)
	}
}

func (db *DNSDatabase) Query(domain, rtype string) []DNSRecord {
	db.mu.RLock()
	defer db.mu.RUnlock()

	recs, ok := db.records[strings.ToLower(domain)+":"+strings.ToUpper(rtype)]
	if !ok {
		return nil
	}
	out := make([]DNSRecord, len(recs))
	copy(out, recs)
	return out
}

func (db *DNSDatabase) GetAllRecords() []DNSRecord {
	db.mu.RLock()
	defer db.mu.RUnlock()

	var res []DNSRecord
	for _, rs := range db.records {
		res = append(res, rs...)
	}
	return res
}

func (db *DNSDatabase) updateChecksumLocked() {
	keys := make([]string, 0, len(db.records))
	for k := range db.records {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var sb strings.Builder
	for _, k := range keys {
		for _, r := range db.records[k] {
			sb.WriteString(r.Domain)
			sb.WriteByte('|')
			sb.WriteString(r.Type)
			sb.WriteByte('|')
			sb.WriteString(r.IP)
			sb.WriteByte('\n')
		}
	}
	sum := md5.Sum([]byte(sb.String()))
	db.checksum = hex.EncodeToString(sum[:])
}

func (db *DNSDatabase) GetChecksum() string {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return db.checksum
}

func (db *DNSDatabase) GetVersion() int {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return db.version
}

// ---------------- DDNS 服务 ----------------

type DDNSServer struct {
	cfg      Config
	db       *DNSDatabase
	listenIP string
}

func NewDDNSServer(cfg Config) *DDNSServer {
	return &DDNSServer{
		cfg:      cfg,
		db:       NewDNSDatabase(cfg.File),
		listenIP: resolveListenIP(cfg.ListenIP, cfg.ListenIF),
	}
}

func (s *DDNSServer) Start() {
	if s.cfg.Mode == "master" {
		s.startMaster()
	} else {
		s.startSlave()
	}
}

// ---------------- Master 逻辑 ----------------

func (s *DDNSServer) startMaster() {
	log.Println("=== Master 启动 ===")
	if err := s.db.LoadRecords(); err != nil {
		log.Printf("[Master] LoadRecords 错误: %v", err)
	}
	go s.watchFile()
	go s.startTCPServer()
	go s.startUDPServer()
}

func (s *DDNSServer) watchFile() {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		log.Fatalf("[Master] 创建文件监控失败: %v", err)
	}
	defer watcher.Close()

	absPath, err := filepath.Abs(s.db.filename)
	if err != nil {
		log.Fatalf("[Master] 获取文件绝对路径失败: %v", err)
	}
	dir, fileName := filepath.Dir(absPath), filepath.Base(absPath)

	if err := watcher.Add(dir); err != nil {
		log.Fatalf("[Master] 无法监控目录 %s: %v", dir, err)
	}
	log.Printf("[Master] 开始监控文件: %s", absPath)

	for {
		select {
		case event, ok := <-watcher.Events:
			if !ok {
				return
			}
			isTarget := filepath.Base(event.Name) == fileName
			isModified := event.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename) != 0
			if !isTarget || !isModified {
				continue
			}

			log.Printf("[Master] 检测到文件变化: %s (%v)", fileName, event.Op)
			oldChecksum := s.db.GetChecksum()
			if err := s.db.LoadRecords(); err != nil {
				log.Printf("[Master] 重新加载失败: %v", err)
				continue
			}
			if oldChecksum != s.db.GetChecksum() {
				s.notifySlave()
			}

		case err, ok := <-watcher.Errors:
			if !ok {
				return
			}
			log.Printf("[Master] 文件监控错误: %v", err)
		}
	}
}

func (s *DDNSServer) notifySlave() {
	if s.cfg.SlaveIP == "" {
		return
	}
	addr := net.JoinHostPort(s.cfg.SlaveIP, fmt.Sprintf("%d", s.cfg.Port))
	conn, err := net.DialTimeout("tcp", addr, s.cfg.Timeout)
	if err != nil {
		log.Printf("[Master] 连接 Slave (%s) 失败: %v", addr, err)
		return
	}
	defer conn.Close()

	proto := Protocol{
		Action:   "response",
		Version:  s.db.GetVersion(),
		Checksum: s.db.GetChecksum(),
		Records:  s.db.GetAllRecords(),
	}
	if err := s.sendSyncFrame(conn, proto); err != nil {
		log.Printf("[Master] 推送记录给 Slave 失败: %v", err)
		return
	}
	log.Printf("[Master] 已推送 %d 条记录给 Slave (%s)", len(proto.Records), addr)
}

// ---------------- Slave 逻辑 ----------------

func (s *DDNSServer) startSlave() {
	log.Println("=== Slave 启动 ===")
	if err := s.db.LoadRecords(); err != nil {
		log.Printf("[Slave] LoadRecords 错误: %v", err)
	}
	go s.startPeriodicSync()
	go s.startTCPServer()
	go s.startUDPServer()
	go s.syncFromMaster()
}

func (s *DDNSServer) startPeriodicSync() {
	ticker := time.NewTicker(time.Duration(s.cfg.SyncInt) * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		s.syncFromMaster()
	}
}

func (s *DDNSServer) syncFromMaster() {
	addr := net.JoinHostPort(s.cfg.MasterIP, fmt.Sprintf("%d", s.cfg.MasterPort))
	conn, err := net.DialTimeout("tcp", addr, s.cfg.Timeout)
	if err != nil {
		log.Printf("[Slave] 连接 Master (%s) 失败: %v", addr, err)
		return
	}
	defer conn.Close()

	req := Protocol{
		Action:   "sync",
		Version:  s.db.GetVersion(),
		Checksum: s.db.GetChecksum(),
	}
	if err := s.sendSyncFrame(conn, req); err != nil {
		log.Printf("[Slave] 发送同步请求失败: %v", err)
		return
	}

	resp, err := s.recvSyncFrame(conn)
	if err != nil {
		log.Printf("[Slave] 接收同步响应失败: %v", err)
		return
	}

	if resp.Version > s.db.GetVersion() || resp.Checksum != s.db.GetChecksum() {
		s.db.UpdateRecords(resp.Records, resp.Version, resp.Checksum)
		log.Printf("[Slave] 周期同步完成: %d 条记录, 版本 %d", len(resp.Records), resp.Version)
	} else {
		log.Printf("[Slave] 周期同步无变更: 共 %d 条记录, 版本 %d", len(resp.Records), resp.Version)
	}
}

// ---------------- TCP / UDP 服务 ----------------

func (s *DDNSServer) startTCPServer() {
	addr := net.JoinHostPort(s.listenIP, fmt.Sprintf("%d", s.cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("[%s] TCP 监听 %s 失败: %v", s.cfg.Mode, addr, err)
	}
	defer ln.Close()
	log.Printf("[%s] TCP 监听 %s", s.cfg.Mode, addr)

	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Printf("[TCP] Accept 错误: %v", err)
			continue
		}
		go s.handleTCPConnection(conn)
	}
}

func (s *DDNSServer) startUDPServer() {
	addr := net.JoinHostPort(s.listenIP, fmt.Sprintf("%d", s.cfg.Port))
	conn, err := net.ListenPacket("udp", addr)
	if err != nil {
		log.Fatalf("[%s] UDP 监听 %s 失败: %v", s.cfg.Mode, addr, err)
	}
	defer conn.Close()
	log.Printf("[%s] UDP 监听 %s", s.cfg.Mode, addr)

	for {
		buf := make([]byte, s.cfg.MsgSize+1)
		n, clientAddr, err := conn.ReadFrom(buf)
		if err != nil {
			log.Printf("[UDP] 读取请求错误: %v", err)
			continue
		}
		if n < 12 || n > s.cfg.MsgSize {
			log.Printf("[UDP] 非法 DNS 报文长度: %d (范围: 12~%d)", n, s.cfg.MsgSize)
			continue
		}
		go s.handleUDPRequest(conn, clientAddr, buf[:n])
	}
}

func (s *DDNSServer) handleTCPConnection(conn net.Conn) {
	defer conn.Close()

	remoteIP, remotePort, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		log.Printf("[TCP] 解析客户端地址失败: %v", err)
		return
	}

	// 来自对端节点的连接走加密同步协议（4字节长度前缀 + AES-GCM 密文）
	if (s.cfg.Mode == "master" && remoteIP == s.cfg.SlaveIP) ||
		(s.cfg.Mode == "slave" && remoteIP == s.cfg.MasterIP) {
		s.handleSyncConnection(conn)
		return
	}

	// 其余连接按标准 TCP-DNS 协议处理（2字节长度前缀 + DNS 报文）
	lenBuf := make([]byte, 2)
	_ = conn.SetReadDeadline(time.Now().Add(s.cfg.Timeout))
	if _, err := io.ReadFull(conn, lenBuf); err != nil {
		log.Printf("[TCP] 读取 DNS 报文长度失败: %v", err)
		return
	}

	length := int(binary.BigEndian.Uint16(lenBuf))
	if length < 12 || length > s.cfg.MsgSize {
		log.Printf("[TCP] 非法 DNS 报文长度: %d (范围: 12~%d)", length, s.cfg.MsgSize)
		return
	}

	buf := make([]byte, length)
	_ = conn.SetReadDeadline(time.Now().Add(s.cfg.Timeout))
	if _, err := io.ReadFull(conn, buf); err != nil {
		log.Printf("[TCP] 读取 DNS 报文内容失败: %v", err)
		return
	}

	reqMsg := new(dns.Msg)
	if err := reqMsg.Unpack(buf); err != nil {
		log.Printf("[TCP] DNS 解包失败: %v", err)
		return
	}

	respMsg := s.buildDNSResponse(reqMsg)
	if respMsg == nil {
		return
	}

	out, err := respMsg.Pack()
	if err != nil {
		log.Printf("[TCP] DNS 打包失败: %v", err)
		return
	}

	packet := make([]byte, 2+len(out))
	binary.BigEndian.PutUint16(packet[:2], uint16(len(out)))
	copy(packet[2:], out)

	_ = conn.SetWriteDeadline(time.Now().Add(s.cfg.Timeout))
	if _, err := conn.Write(packet); err != nil {
		log.Printf("[TCP] 发送 DNS 响应失败: %v", err)
		return
	}

	q := reqMsg.Question[0]
	log.Printf("[TCP] 响应 %d 条记录给 %s:%s query: %s %s",
		len(respMsg.Answer), remoteIP, remotePort, q.Name, dns.TypeToString[q.Qtype])
}

func (s *DDNSServer) handleSyncConnection(conn net.Conn) {
	proto, err := s.recvSyncFrame(conn)
	if err != nil {
		log.Printf("[Sync] 读取同步帧失败: %v", err)
		return
	}

	switch {
	case proto.Action == "sync" && s.cfg.Mode == "master":
		resp := Protocol{
			Action:   "response",
			Version:  s.db.GetVersion(),
			Checksum: s.db.GetChecksum(),
			Records:  s.db.GetAllRecords(),
		}
		if err := s.sendSyncFrame(conn, resp); err != nil {
			log.Printf("[Master] 响应 Slave 同步失败: %v", err)
			return
		}
		log.Printf("[Master] 已响应 Slave 同步请求: %d 条记录", len(resp.Records))

	case proto.Action == "response" && s.cfg.Mode == "slave":
		if proto.Version > s.db.GetVersion() || proto.Checksum != s.db.GetChecksum() {
			s.db.UpdateRecords(proto.Records, proto.Version, proto.Checksum)
			log.Printf("[Slave] 收到 Master 推送并更新 %d 条记录, 版本 %d", len(proto.Records), proto.Version)
		} else {
			log.Printf("[Slave] 收到 Master 推送但本地已是最新 (v%d)", s.db.GetVersion())
		}
	}
}

func (s *DDNSServer) handleUDPRequest(conn net.PacketConn, clientAddr net.Addr, data []byte) {
	reqMsg := new(dns.Msg)
	if err := reqMsg.Unpack(data); err != nil {
		log.Printf("[UDP] DNS 解包失败: %v", err)
		return
	}

	respMsg := s.buildDNSResponse(reqMsg)
	if respMsg == nil {
		return
	}

	out, err := respMsg.Pack()
	if err != nil {
		log.Printf("[UDP] DNS 打包失败: %v", err)
		return
	}

	_ = conn.SetWriteDeadline(time.Now().Add(s.cfg.Timeout))
	if _, err := conn.WriteTo(out, clientAddr); err != nil {
		log.Printf("[UDP] 发送 DNS 响应失败: %v", err)
		return
	}

	q := reqMsg.Question[0]
	log.Printf("[UDP] 响应 %d 条记录给 %s query: %s %s",
		len(respMsg.Answer), clientAddr, q.Name, dns.TypeToString[q.Qtype])
}

// ---------------- DNS 响应构建 ----------------

func (s *DDNSServer) newSOARecord(name string) *dns.SOA {
	return &dns.SOA{
		Hdr: dns.RR_Header{
			Name:   name,
			Rrtype: dns.TypeSOA,
			Class:  dns.ClassINET,
			Ttl:    uint32(s.cfg.TTL),
		},
		Ns:      soaPrimaryNS,
		Mbox:    soaAdminMbox,
		Serial:  uint32(time.Now().Unix()),
		Refresh: 3600,
		Retry:   1800,
		Expire:  1209600,
		Minttl:  600,
	}
}

// buildDNSResponse 统一处理 UDP/TCP 的 DNS 查询逻辑；返回 nil 表示静默忽略
func (s *DDNSServer) buildDNSResponse(req *dns.Msg) *dns.Msg {
	if len(req.Question) != 1 {
		return nil
	}

	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Authoritative = true

	q := req.Question[0]
	var qtype string
	switch q.Qtype {
	case dns.TypeA:
		qtype = "A"
	case dns.TypeAAAA:
		qtype = "AAAA"
	case dns.TypeNS:
		qtype = "NS"
	case dns.TypeSOA:
		qtype = "SOA"
	}

	domain := strings.ToLower(strings.TrimSuffix(q.Name, "."))
	if qtype != "" {
		for _, rec := range s.db.Query(domain, qtype) {
			var rr dns.RR
			switch qtype {
			case "A":
				ip := net.ParseIP(rec.IP)
				if ip == nil || ip.To4() == nil {
					continue
				}
				rr = &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: uint32(s.cfg.TTL)},
					A:   ip.To4(),
				}
			case "AAAA":
				ip := net.ParseIP(rec.IP)
				if ip == nil || ip.To4() != nil {
					continue
				}
				rr = &dns.AAAA{
					Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: uint32(s.cfg.TTL)},
					AAAA: ip,
				}
			case "NS":
				nsName := rec.IP
				if !strings.HasSuffix(nsName, ".") {
					nsName += "."
				}
				rr = &dns.NS{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: uint32(s.cfg.TTL)},
					Ns:  nsName,
				}
			case "SOA":
				rr = s.newSOARecord(q.Name)
			}
			resp.Answer = append(resp.Answer, rr)
		}
	}

	if len(resp.Answer) == 0 {
		// 域名存在另一种地址记录（A/AAAA 互补）时返回权威 NODATA + SOA，否则静默丢弃
		var fallback []DNSRecord
		switch q.Qtype {
		case dns.TypeAAAA:
			fallback = s.db.Query(domain, "A")
		case dns.TypeA:
			fallback = s.db.Query(domain, "AAAA")
		}
		if len(fallback) == 0 {
			return nil
		}
		resp.Ns = []dns.RR{s.newSOARecord(q.Name)}
	}

	return resp
}

// ---------------- 加密与帧传输辅助 ----------------

func (s *DDNSServer) sendSyncFrame(conn net.Conn, proto Protocol) error {
	plain, err := json.Marshal(proto)
	if err != nil {
		return fmt.Errorf("JSON 序列化失败: %w", err)
	}
	encrypted, err := aesGCMEncrypt(s.cfg.Key, plain)
	if err != nil {
		return fmt.Errorf("AES 加密失败: %w", err)
	}

	frame := make([]byte, 4+len(encrypted))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(encrypted)))
	copy(frame[4:], encrypted)

	_ = conn.SetWriteDeadline(time.Now().Add(s.cfg.Timeout))
	if _, err := conn.Write(frame); err != nil {
		return fmt.Errorf("发送数据失败: %w", err)
	}
	return nil
}

func (s *DDNSServer) recvSyncFrame(conn net.Conn) (Protocol, error) {
	var proto Protocol
	lenBuf := make([]byte, 4)
	_ = conn.SetReadDeadline(time.Now().Add(s.cfg.Timeout))
	if _, err := io.ReadFull(conn, lenBuf); err != nil {
		return proto, fmt.Errorf("读取长度失败: %w", err)
	}

	length := binary.BigEndian.Uint32(lenBuf)
	if length == 0 || length > maxSyncPayloadSize {
		return proto, fmt.Errorf("非法同步帧长度: %d", length)
	}

	buf := make([]byte, length)
	_ = conn.SetReadDeadline(time.Now().Add(s.cfg.Timeout))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return proto, fmt.Errorf("读取数据失败: %w", err)
	}

	plain, err := aesGCMDecrypt(s.cfg.Key, buf)
	if err != nil {
		return proto, fmt.Errorf("AES 解密失败: %w", err)
	}
	if err := json.Unmarshal(plain, &proto); err != nil {
		return proto, fmt.Errorf("JSON 解析失败: %w", err)
	}
	return proto, nil
}

func aesGCMEncrypt(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func aesGCMDecrypt(key, data []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return nil, fmt.Errorf("密文长度不足")
	}
	return gcm.Open(nil, data[:nonceSize], data[nonceSize:], nil)
}

// ---------------- 网络工具 ----------------

func resolveListenIP(listenIP, listenIF string) string {
	if listenIP != "" {
		return listenIP
	}
	iface, err := net.InterfaceByName(listenIF)
	if err != nil {
		log.Fatalf("获取网卡 %q 失败: %v", listenIF, err)
	}
	addrs, err := iface.Addrs()
	if err != nil {
		log.Fatalf("获取网卡 %q 地址失败: %v", listenIF, err)
	}
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok || ipNet.IP.IsLoopback() {
			continue
		}
		if ip4 := ipNet.IP.To4(); ip4 != nil {
			return ip4.String()
		}
	}
	log.Fatalf("网卡 %q 没有可用的 IPv4 地址", listenIF)
	return ""
}

func resolveHostToIP(host string) (string, error) {
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("无法解析地址 %q: %v", host, err)
	}
	return ips[0].String(), nil
}

// ---------------- Main ----------------

func parseFlags() Config {
	var cfg Config
	flag.StringVar(&cfg.Mode, "mode", "master", "运行模式：master 或 slave")
	flag.StringVar(&cfg.File, "file", "dns_records.txt", "DNS 记录文件路径")
	flag.IntVar(&cfg.Port, "port", 53, "DNS 与同步服务监听端口（TCP/UDP）")
	flag.StringVar(&cfg.ListenIP, "listen", "", "监听的 IP 地址（留空则自动获取 -listen-interface 网卡的 IPv4）")
	flag.StringVar(&cfg.ListenIF, "listen-interface", "eth0", "未指定 -listen 时用于获取监听 IPv4 的网卡名称")
	flag.StringVar(&cfg.SlaveIP, "slave", "", "[Master] Slave 节点的 IP 或域名（用于文件变更时主动推送）")
	flag.StringVar(&cfg.MasterIP, "master", "", "[Slave] Master 节点的 IP 或域名（用于拉取同步）")
	flag.IntVar(&cfg.MasterPort, "master-port", 53, "[Slave] Master 节点的同步 TCP 端口")
	flag.IntVar(&cfg.SyncInt, "sync", 60, "[Slave] 周期性向 Master 同步记录的间隔时间（秒）")
	flag.StringVar(&cfg.HexKey, "key", "", "主从同步 AES-256-GCM 密钥（必填，64 位十六进制字符串）")
	flag.IntVar(&cfg.TTL, "ttl", 10, "DNS 响应记录的 TTL 时间（秒）")
	flag.IntVar(&cfg.MsgSize, "size", 512, "允许接收的最大 DNS 请求报文长度（字节）")
	flag.DurationVar(&cfg.Timeout, "timeout", 3*time.Second, "TCP/UDP 建连及读写超时时间")
	flag.Parse()
	return cfg
}

func main() {
	cfg := parseFlags()

	key, err := hex.DecodeString(cfg.HexKey)
	if err != nil {
		log.Fatalf("解析 -key 失败（需为十六进制字符串）: %v", err)
	}
	if len(key) != 32 {
		log.Fatalf("-key 长度必须为 32 字节（64 位十六进制字符），当前为 %d 字节", len(key))
	}
	cfg.Key = key

	switch cfg.Mode {
	case "master":
		if cfg.SlaveIP == "" {
			log.Fatal("Master 模式必须通过 -slave 指定 Slave IP 或域名")
		}
		cfg.SlaveIP, err = resolveHostToIP(cfg.SlaveIP)
		if err != nil {
			log.Fatalf("解析 Slave 地址失败: %v", err)
		}
	case "slave":
		if cfg.MasterIP == "" {
			log.Fatal("Slave 模式必须通过 -master 指定 Master IP 或域名")
		}
		cfg.MasterIP, err = resolveHostToIP(cfg.MasterIP)
		if err != nil {
			log.Fatalf("解析 Master 地址失败: %v", err)
		}
	default:
		log.Fatalf("不支持的运行模式 %q，仅支持 master 或 slave", cfg.Mode)
	}

	server := NewDDNSServer(cfg)
	server.Start()
	select {}
}