package main

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestParseAddr(t *testing.T) {
	for in, want := range map[string]string{
		"0100007F:1538":                         "127.0.0.1:5432",
		"00000000:0016":                         "0.0.0.0:22",
		"00000000000000000000000001000000:0277": "[::1]:631",
	} {
		a, p, ok := parseAddr(in) // fixtures are little-endian, like x86 and arm64
		if !ok || netip.AddrPortFrom(a, uint16(p)).String() != want {
			t.Errorf("%s = %v:%d, want %s", in, a, p, want)
		}
	}
}

func TestBuildPorts(t *testing.T) {
	any4, any6, lo := netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("::"), netip.MustParseAddr("127.0.0.1")
	socks := []socket{
		{"tcp", any4, 80, tcpListen, 0, "1"},
		{"tcp", any6, 80, tcpListen, 0, "2"},
		{"tcp", lo, 80, tcpEstablished, 0, "3"},
		{"tcp", lo, 5432, tcpListen, 120, "4"},
		{"tcp", lo, 4000, tcpListen, 1000, "5"},
	}
	procs := map[int]proc{
		10: {pid: 10, uid: 120, comm: "postgres"},
		20: {pid: 20, uid: 1000, comm: "node", command: "node x.js"},
	}
	got := buildPorts(socks, procs, map[string]int{"5": 20}, nil, 1000, func(int) string { return "u" })
	if len(got) != 3 {
		t.Fatalf("got %d rows: %+v", len(got), got)
	}
	if p := got[0]; p.Port != 80 || len(p.Addresses) != 2 || p.Exposure != "public" || p.Connections != 1 || p.Source != "port" {
		t.Errorf("port 80: %+v", p)
	}
	if p := got[1]; p.Process != "node" || p.Source != "process" || p.Exposure != "local" {
		t.Errorf("port 4000: %+v", p)
	}
	if p := got[2]; p.Process != "postgres" || p.Source != "likely" {
		t.Errorf("port 5432: %+v", p)
	}
}

func TestTOTP(t *testing.T) {
	secret := []byte("12345678901234567890") // RFC 6238 test vector
	if c := totpCode(secret, 59/30); c != "287082" {
		t.Fatalf("code = %s", c)
	}
	now := time.Unix(59, 0)
	step, ok := verifyTOTP(secret, "287082", 0, now)
	if !ok {
		t.Fatal("valid code rejected")
	}
	if _, ok := verifyTOTP(secret, "287082", step, now); ok {
		t.Fatal("replayed code accepted")
	}
}

func TestRedact(t *testing.T) {
	for _, in := range []string{"x --password=hunter2", "x --api-key hunter2", "x postgres://u:hunter2@h/db", "PGPASSWORD=hunter2 x"} {
		if out := redact(in); strings.Contains(out, "hunter2") {
			t.Errorf("not redacted: %s", out)
		}
	}
}
