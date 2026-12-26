package main

// The scanner is passive: it only reads /proc (and optionally lists Docker
// containers). It never connects to, probes or signals any service.

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type Port struct {
	Proto       string    `json:"proto"`
	Port        int       `json:"port"`
	Addresses   []string  `json:"addresses"`
	Exposure    string    `json:"exposure"` // public, network, local
	Username    string    `json:"user"`
	PID         int       `json:"pid"`
	Process     string    `json:"process"`
	Service     string    `json:"service"`
	Command     string    `json:"command"`
	Source      string    `json:"source"` // process, docker, likely, port, unknown
	Connections int       `json:"connections"`
	FirstSeen   time.Time `json:"first_seen"`
}

type socket struct {
	proto string
	addr  netip.Addr
	port  int
	state string
	uid   int
	inode string
}

const (
	tcpEstablished = "01"
	tcpListen      = "0A"
	udpUnconnected = "07"
)

// parseAddr decodes "0100007F:1F90" as printed in /proc/net/*.
func parseAddr(s string) (netip.Addr, int, bool) {
	h, p, ok := strings.Cut(s, ":")
	if !ok {
		return netip.Addr{}, 0, false
	}
	raw, err := hex.DecodeString(h)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.Addr{}, 0, false
	}
	// the kernel prints each 32-bit word in host byte order
	for i := 0; i < len(raw); i += 4 {
		binary.NativeEndian.PutUint32(raw[i:], binary.BigEndian.Uint32(raw[i:]))
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	addr, _ := netip.AddrFromSlice(raw)
	return addr.Unmap(), int(port), true
}

func parseProcNet(data []byte, proto string) []socket {
	var out []socket
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 10 || f[0] == "sl" {
			continue
		}
		addr, port, ok := parseAddr(f[1])
		if !ok {
			continue
		}
		uid, _ := strconv.Atoi(f[7])
		out = append(out, socket{proto: proto, addr: addr, port: port, state: f[3], uid: uid, inode: f[9]})
	}
	return out
}

func readSockets() ([]socket, error) {
	var all []socket
	for _, t := range []struct {
		file, proto string
		required    bool
	}{{"tcp", "tcp", true}, {"tcp6", "tcp", false}, {"udp", "udp", true}, {"udp6", "udp", false}} {
		data, err := os.ReadFile("/proc/net/" + t.file)
		if err != nil {
			if t.required {
				return nil, err
			}
			continue
		}
		all = append(all, parseProcNet(data, t.proto)...)
	}
	return all, nil
}

type proc struct {
	pid                    int
	uid                    int
	comm, command, service string
}

var secretArg = regexp.MustCompile(`(?i)((?:pass(?:word|wd)?|secret|token|api[-_]?key|auth[-_]?key|credential)[\w-]*(?:=|\s+))("[^"]*"|'[^']*'|\S+)`)
var urlCreds = regexp.MustCompile(`(://[^/\s:@]*:)[^/\s@]+@`)

// redact hides values that look like credentials in command lines.
func redact(s string) string {
	s = urlCreds.ReplaceAllString(s, "${1}***@")
	return secretArg.ReplaceAllString(s, "${1}***")
}

// serviceFromCgroup returns the systemd unit (or container) a process is in.
func serviceFromCgroup(cg string) string {
	for _, line := range strings.Split(cg, "\n") {
		parts := strings.Split(line, "/")
		for i := len(parts) - 1; i >= 0; i-- {
			p := parts[i]
			switch {
			case strings.HasPrefix(p, "docker-") && strings.HasSuffix(p, ".scope"):
				return "container " + shortID(strings.TrimPrefix(p, "docker-"))
			case strings.HasSuffix(p, ".service") && !strings.HasPrefix(p, "user@"):
				return p
			case strings.HasPrefix(p, "snap.") && strings.HasSuffix(p, ".scope"):
				return p
			}
		}
	}
	return ""
}

func shortID(s string) string {
	s = strings.TrimSuffix(s, ".scope")
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func readProcs() (map[int]proc, map[string]int) {
	procs := map[int]proc{}
	inodes := map[string]int{}
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	for _, dir := range dirs {
		pid, err := strconv.Atoi(filepath.Base(dir))
		if err != nil {
			continue
		}
		comm, err := os.ReadFile(dir + "/comm")
		if err != nil {
			continue
		}
		p := proc{pid: pid, uid: -1, comm: strings.TrimSpace(string(comm))}
		if status, err := os.ReadFile(dir + "/status"); err == nil {
			if _, rest, ok := bytes.Cut(status, []byte("\nUid:")); ok {
				if f := strings.Fields(string(rest[:min(len(rest), 80)])); len(f) > 1 {
					p.uid, _ = strconv.Atoi(f[1]) // effective uid
				}
			}
		}
		if cmd, err := os.ReadFile(dir + "/cmdline"); err == nil {
			p.command = redact(strings.TrimSpace(strings.ReplaceAll(string(cmd), "\x00", " ")))
			if len(p.command) > 500 {
				p.command = strings.ToValidUTF8(p.command[:500], "") + "…"
			}
		}
		if cg, err := os.ReadFile(dir + "/cgroup"); err == nil {
			p.service = serviceFromCgroup(string(cg))
		}
		procs[pid] = p

		// fd links are only readable for our own processes unless run as root
		fds, err := os.ReadDir(dir + "/fd")
		if err != nil {
			continue
		}
		for _, fd := range fds {
			link, err := os.Readlink(dir + "/fd/" + fd.Name())
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			inode := link[len("socket:[") : len(link)-1]
			if cur, ok := inodes[inode]; !ok || pid < cur { // prefer the parent process
				inodes[inode] = pid
			}
		}
	}
	return procs, inodes
}

type knownPort struct {
	label string
	comms []string // process names (as in /proc/pid/comm) that usually own it
}

var knownPorts = map[int]knownPort{
	21: {"FTP", []string{"vsftpd", "proftpd", "pure-ftpd"}}, 22: {"SSH", []string{"sshd"}},
	25: {"SMTP", []string{"master", "exim4"}}, 53: {"DNS", []string{"systemd-resolve", "named", "dnsmasq", "unbound"}},
	67: {"DHCP server", []string{"dnsmasq", "dhcpd", "kea-dhcp4"}}, 68: {"DHCP client", []string{"systemd-network", "dhclient", "NetworkManager"}},
	80: {"HTTP", []string{"nginx", "apache2", "httpd", "caddy"}}, 110: {"POP3", []string{"dovecot"}},
	123: {"NTP", []string{"chronyd", "ntpd", "systemd-timesyn"}}, 139: {"Samba (NetBIOS)", []string{"smbd"}},
	143: {"IMAP", []string{"dovecot"}}, 443: {"HTTPS", []string{"nginx", "apache2", "httpd", "caddy"}},
	445: {"Samba (SMB)", []string{"smbd"}}, 631: {"CUPS printing", []string{"cupsd"}},
	902: {"VMware auth", []string{"vmware-authdla", "vmware-authd"}}, 1883: {"MQTT", []string{"mosquitto"}},
	3306: {"MySQL/MariaDB", []string{"mysqld", "mariadbd"}}, 3389: {"Remote desktop", []string{"xrdp", "gnome-remote-de"}},
	3478: {"STUN/TURN", []string{"turnserver"}}, 5353: {"mDNS", []string{"avahi-daemon"}},
	5432: {"PostgreSQL", []string{"postgres"}}, 5672: {"AMQP (RabbitMQ)", []string{"beam.smp"}},
	6379: {"Redis", []string{"redis-server", "valkey-server"}}, 8096: {"Jellyfin", []string{"jellyfin"}},
	9092: {"Kafka", []string{"java"}}, 11434: {"Ollama", []string{"ollama"}},
	27017: {"MongoDB", []string{"mongod"}},
}

// guess names a socket whose owning process we are not allowed to see, using
// the socket's user id (always visible) and the usual owner of the port.
func guess(port, uid, selfUID int, procs map[int]proc) (proc, string) {
	known := knownPorts[port]
	var match *proc
	comms := map[string]bool{}
	for _, p := range procs {
		if p.uid != uid {
			continue
		}
		comms[p.comm] = true
		if slices.Contains(known.comms, p.comm) && (match == nil || p.pid < match.pid) {
			match = &p
		}
	}
	if match != nil {
		return *match, "likely"
	}
	// a dedicated service account that runs exactly one program
	if uid != 0 && uid != selfUID && len(comms) == 1 {
		for _, p := range procs {
			if p.uid == uid && (match == nil || p.pid < match.pid) {
				match = &p
			}
		}
		return *match, "likely"
	}
	if known.label != "" {
		return proc{service: known.label}, "port"
	}
	return proc{}, "unknown"
}

type container struct{ name, image string }

// dockerPorts maps "tcp/8080" to the container publishing that host port.
func dockerPorts(ctx context.Context, sock string) map[string]container {
	if sock == "" {
		return nil
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
	}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/containers/json", nil)
	res, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer res.Body.Close()
	var list []struct {
		Names []string
		Image string
		Ports []struct {
			PublicPort int
			Type       string
		}
	}
	if res.StatusCode != http.StatusOK || json.NewDecoder(res.Body).Decode(&list) != nil {
		return nil
	}
	out := map[string]container{}
	for _, c := range list {
		if len(c.Names) == 0 {
			continue
		}
		for _, p := range c.Ports {
			if p.PublicPort > 0 {
				out[p.Type+"/"+strconv.Itoa(p.PublicPort)] = container{strings.TrimPrefix(c.Names[0], "/"), c.Image}
			}
		}
	}
	return out
}

func exposureOf(a netip.Addr) string {
	switch {
	case a.IsUnspecified():
		return "public"
	case a.IsLoopback():
		return "local"
	}
	return "network"
}

var exposureRank = map[string]int{"local": 0, "network": 1, "public": 2}

func buildPorts(socks []socket, procs map[int]proc, inodes map[string]int, docker map[string]container, selfUID int, username func(int) string) []Port {
	established := map[int]int{}
	for _, s := range socks {
		if s.proto == "tcp" && s.state == tcpEstablished {
			established[s.port]++
		}
	}
	byKey := map[string]*Port{}
	for _, s := range socks {
		if !(s.proto == "tcp" && s.state == tcpListen || s.proto == "udp" && s.state == udpUnconnected) || s.port == 0 {
			continue
		}
		p := Port{Proto: s.proto, Port: s.port, Username: username(s.uid)}
		if pr, ok := procs[inodes[s.inode]]; ok {
			p.PID, p.Process, p.Command, p.Service, p.Source = pr.pid, pr.comm, pr.command, pr.service, "process"
		}
		if c, ok := docker[s.proto+"/"+strconv.Itoa(s.port)]; ok {
			p.PID, p.Process, p.Service, p.Command, p.Source = 0, c.image, "container "+c.name, "", "docker"
		} else if p.Source == "" {
			pr, source := guess(s.port, s.uid, selfUID, procs)
			p.PID, p.Process, p.Command, p.Service, p.Source = pr.pid, pr.comm, pr.command, pr.service, source
		}
		if p.Service == "" {
			p.Service = knownPorts[s.port].label
		}
		// one row per port and owner; IPv4/IPv6 and multiple addresses merge
		key := strings.Join([]string{p.Proto, strconv.Itoa(p.Port), p.Process, p.Service, p.Username}, "|")
		row, ok := byKey[key]
		if !ok {
			p.Exposure = "local"
			if p.Proto == "tcp" {
				p.Connections = established[p.Port]
			}
			row = &p
			byKey[key] = row
		}
		if a := s.addr.String(); !slices.Contains(row.Addresses, a) {
			row.Addresses = append(row.Addresses, a)
		}
		if e := exposureOf(s.addr); exposureRank[e] > exposureRank[row.Exposure] {
			row.Exposure = e
		}
	}
	out := make([]Port, 0, len(byKey))
	for _, p := range byKey {
		slices.Sort(p.Addresses)
		out = append(out, *p)
	}
	slices.SortFunc(out, func(a, b Port) int {
		if a.Port != b.Port {
			return a.Port - b.Port
		}
		return strings.Compare(a.Proto+a.Process, b.Proto+b.Process)
	})
	return out
}

func lookupUser() func(int) string {
	cache := map[int]string{}
	return func(uid int) string {
		if n, ok := cache[uid]; ok {
			return n
		}
		n := strconv.Itoa(uid)
		if u, err := user.LookupId(n); err == nil {
			n = u.Username
		}
		cache[uid] = n
		return n
	}
}

func scanPorts(ctx context.Context, dockerSock string) ([]Port, error) {
	socks, err := readSockets()
	if err != nil {
		return nil, err
	}
	procs, inodes := readProcs()
	return buildPorts(socks, procs, inodes, dockerPorts(ctx, dockerSock), os.Geteuid(), lookupUser()), nil
}
