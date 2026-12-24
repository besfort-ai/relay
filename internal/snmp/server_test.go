// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package snmp

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// TestRealServer asks the snmpd of Net-SNMP, if it is installed. The operating system says what
// the right answer is.
func TestRealServer(t *testing.T) {
	program, err := exec.LookPath("snmpd")
	if err != nil {
		t.Skip("snmpd is not installed")
	}
	free, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := free.LocalAddr().String()
	_ = free.Close()
	dir := t.TempDir()
	file := filepath.Join(dir, "test.conf")
	text := fmt.Sprintf("agentaddress udp:%s\nsysName real\nrocommunity readable 127.0.0.1\n", address)
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(program, "-f", "-Lo", "-C", "-c", file, "-I", "-smux,agentx")
	cmd.Env = append(os.Environ(), "SNMP_PERSISTENT_DIR="+dir, "MIBS=")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })

	links, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, l := range links {
		want = append(want, l.Name)
	}
	slices.Sort(want)
	c, err := NewClient(Config{Address: address, Community: "readable", Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	asksServer(t, c, want)
}

// asksServer reads the server's name, its interfaces and everything else it has.
func asksServer(t *testing.T, c *Client, interfaces []string) {
	t.Helper()
	s := open(t, c)
	var rows []Row
	var err error
	for range 20 { // until the server listens
		if rows, err = s.Get(MustOID("1.3.6.1.2.1.1.5.0")); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
		s = open(t, c)
	}
	if err != nil || string(rows[0].Value.Bytes) != "real" {
		t.Fatalf("the name is %v, %v", rows, err)
	}
	var got []string
	err = s.Walk(MustOID("1.3.6.1.2.1.31.1.1.1.1"), func(_ OID, v Value) error { got = append(got, string(v.Bytes)); return nil })
	slices.Sort(got)
	if err != nil || !slices.Equal(got, interfaces) {
		t.Errorf("the interfaces are %q, %v, want %q", got, err, interfaces)
	}
	all := 0
	if err := s.Walk(MustOID("1.3.6.1.2.1"), func(OID, Value) error { all++; return nil }); err != nil || all < 500 {
		t.Errorf("read %d values, %v", all, err)
	}
}
