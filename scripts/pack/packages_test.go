// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

var at = time.Unix(1766600000, 0).UTC()

// made gives the two packages of a small made-up release.
func made(t *testing.T, name string) (deb, rpm []byte) {
	t.Helper()
	folder := filepath.Join(t.TempDir(), name)
	service, err := os.ReadFile("../../service/besfort.service")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"besfort": "the program", "besfort.service": string(service),
		"LICENSE": "license", "NOTICE": "notice", "THIRD_PARTY_NOTICES": "others"} {
		if err := os.WriteFile(filepath.Join(folder, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := all(folder, at); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(folder + ".tar.gz"); err != nil {
		t.Error(err)
	}
	for end, b := range map[string]*[]byte{".deb": &deb, ".rpm": &rpm} {
		if *b, err = os.ReadFile(folder + end); err != nil {
			t.Fatal(err)
		}
	}
	return deb, rpm
}

const testFolder = "besfort-v1.2.3-linux-amd64"

// What the packages put on a computer, with the mode in octal.
var wanted = map[string]string{
	"./usr/bin/besfort":                                    "755 the program",
	"./usr/share/doc/besfort-relay/LICENSE":                "644 license",
	"./usr/share/doc/besfort-relay/NOTICE":                 "644 notice",
	"./usr/share/doc/besfort-relay/THIRD_PARTY_NOTICES":    "644 others",
	"./usr/lib/systemd/system/besfort.service (ExecStart)": "644 ExecStart=/usr/bin/besfort --config /etc/besfort/relay/config.json run",
}

// seen brings one file of a package into the form of wanted.
func seen(got map[string]string, name string, mode int64, data []byte) {
	text := string(data)
	if strings.HasSuffix(name, ".service") {
		name += " (ExecStart)"
		_, rest, _ := strings.Cut(text, "\nExecStart=")
		line, _, _ := strings.Cut(rest, "\n")
		text = "ExecStart=" + line
	}
	got[name] = strconv.FormatInt(mode, 8) + " " + text
}

func unzip(t *testing.T, b []byte) []byte {
	t.Helper()
	g, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(g)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestDeb(t *testing.T) {
	b, _ := made(t, testFolder)
	rest, ok := bytes.CutPrefix(b, []byte("!<arch>\n"))
	if !ok {
		t.Fatal("not an ar archive")
	}
	parts := map[string][]byte{}
	var order []string
	for len(rest) > 0 {
		head := string(rest[:60])
		size, err := strconv.Atoi(strings.TrimSpace(head[48:58]))
		if err != nil || head[58:] != "`\n" || strings.TrimSpace(head[16:28]) != "1766600000" {
			t.Fatalf("%q, %v", head, err)
		}
		name := strings.TrimSpace(head[:16])
		order, parts[name] = append(order, name), rest[60:60+size]
		rest = rest[60+size+size%2:]
	}
	if !slices.Equal(order, []string{"debian-binary", "control.tar.gz", "data.tar.gz"}) || string(parts["debian-binary"]) != "2.0\n" {
		t.Fatal(order)
	}

	read := func(b []byte) (files map[string]string, all []string) {
		files = map[string]string{}
		for r := tar.NewReader(bytes.NewReader(unzip(t, b))); ; {
			h, err := r.Next()
			if errors.Is(err, io.EOF) {
				return files, all
			}
			if err != nil {
				t.Fatal(err)
			}
			if h.Uname != "root" || h.Uid != 0 || h.Gid != 0 || !h.ModTime.Equal(at) {
				t.Errorf("%s: %s %d %d %s", h.Name, h.Uname, h.Uid, h.Gid, h.ModTime)
			}
			if h.Typeflag == tar.TypeDir && h.Mode != 0o755 {
				t.Errorf("the folder %s has the mode %o", h.Name, h.Mode)
			}
			all = append(all, h.Name)
			data, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			if h.Typeflag == tar.TypeReg {
				seen(files, h.Name, h.Mode, data)
			}
		}
	}
	files, all := read(parts["data.tar.gz"])
	if !maps.Equal(files, wanted) {
		t.Errorf("%q", files)
	}
	for i, name := range all { // each folder comes before what is in it
		up := strings.TrimSuffix(name, "/")
		if dir := up[:strings.LastIndex(up, "/")+1]; dir != "./" && !slices.Contains(all[:i], dir) {
			t.Errorf("%s comes before %s", name, dir)
		}
	}
	meta, _ := read(parts["control.tar.gz"])
	for _, line := range []string{"Package: besfort-relay\n", "\nVersion: 1.2.3\n", "\nArchitecture: amd64\n"} {
		if !strings.Contains(strings.TrimPrefix(meta["./control"], "644 "), line) {
			t.Errorf("no %q in %s", line, meta["./control"])
		}
	}
	for _, name := range []string{"./postinst", "./prerm", "./postrm"} {
		script, ok := strings.CutPrefix(meta[name], "755 ")
		if !ok || !strings.HasPrefix(script, "#!/bin/sh\n") {
			t.Errorf("%s: %.40q", name, meta[name])
		}
		parses(t, name, script)
	}
}

func TestMembersBeginAtEvenPlaces(t *testing.T) {
	var out bytes.Buffer
	member(&out, "a", []byte("abc"), at)
	member(&out, "b", []byte("abcd"), at)
	if out.Len() != 60+4+60+4 || !strings.HasPrefix(out.String()[64:], "b ") {
		t.Errorf("%q", out.String())
	}
}

// value is one tag of an rpm header.
type value struct {
	kind, count int
	data        []byte // from its place to the end of all values
}

func (v value) texts() []string { return strings.Split(string(v.data), "\x00")[:v.count] }

func (v value) ints() []int {
	out := make([]int, v.count)
	for i := range out {
		if v.kind == kindInt16 {
			out[i] = int(binary.BigEndian.Uint16(v.data[2*i:]))
		} else {
			out[i] = int(binary.BigEndian.Uint32(v.data[4*i:]))
		}
	}
	return out
}

func readHeader(t *testing.T, b []byte) (tags map[int]value, size int) {
	t.Helper()
	if !bytes.HasPrefix(b, []byte{0x8e, 0xad, 0xe8, 1, 0, 0, 0, 0}) {
		t.Fatalf("%x is no header", b[:8])
	}
	lines, room := int(binary.BigEndian.Uint32(b[8:])), int(binary.BigEndian.Uint32(b[12:]))
	store := b[16+16*lines:][:room]
	tags = map[int]value{}
	last := 0
	for i := range lines {
		f := value{count: 4, data: b[16+16*i:]}.ints()
		tags[f[0]] = value{f[1], f[3], store[f[2]:]}
		if align := map[int]int{kindInt16: 2, kindInt32: 4}[f[1]]; align > 0 && f[2]%align != 0 {
			t.Errorf("tag %d begins at %d", f[0], f[2])
		}
		if f[0] <= last && i > 0 {
			t.Errorf("tag %d comes after %d", f[0], last)
		}
		last = f[0]
		if i > 0 {
			continue
		}
		// The first line covers all of them: at the end of the values it says how many lines there are.
		end := value{count: 4, data: store[f[2]:]}.ints()
		if f[2] != room-16 || end[0] != f[0] || int32(end[2]) != int32(-16*lines) {
			t.Errorf("the line for all: %v, %v", f, end)
		}
	}
	return tags, 16 + 16*lines + room
}

func TestRPM(t *testing.T) {
	_, b := made(t, testFolder)
	if !bytes.HasPrefix(b, []byte{0xed, 0xab, 0xee, 0xdb, 3, 0, 0, 0, 0, 1}) {
		t.Fatalf("%x", b[:10])
	}
	b = b[96:]
	sums, size := readHeader(t, b)
	b = b[(size+7)/8*8:]
	if got := sums[1000].ints()[0]; got != len(b) {
		t.Errorf("it names %d bytes, there are %d", got, len(b))
	}
	h, size := readHeader(t, b)
	if got := sums[273].texts()[0]; got != hex.EncodeToString(hash(b[:size])) {
		t.Errorf("the sum of the header: %s", got)
	}
	payload := b[size:]
	if got := h[5092].texts()[0]; got != hex.EncodeToString(hash(payload)) {
		t.Errorf("the sum of the files: %s", got)
	}
	for number, want := range map[int]string{1000: "besfort-relay", 1001: "1.2.3", 1002: "1", 1022: "x86_64",
		1086: "/bin/sh", 1087: "/bin/sh", 1088: "/bin/sh"} {
		if got := h[number].texts()[0]; got != want {
			t.Errorf("%d: %q, want %q", number, got, want)
		}
	}
	if needs := h[1049].texts(); !slices.Contains(needs, "/usr/sbin/useradd") {
		t.Errorf("it needs only %q", needs)
	}
	for _, number := range []int{1039, 1040} { // user and group of each file
		if owners := slices.Compact(h[number].texts()); !slices.Equal(owners, []string{"root"}) {
			t.Errorf("%d: the files belong to %q", number, owners)
		}
	}
	for _, number := range []int{1024, 1025, 1026} {
		parses(t, strconv.Itoa(number), h[number].texts()[0])
	}

	// The header and the archive have to name the same files.
	cpio, got, i := unzip(t, payload), map[string]string{}, 0
	dirs, places, names := h[1118].texts(), h[1116].ints(), h[1117].texts()
	for j := 1; j < len(names); j++ {
		if a, b := dirs[places[j-1]]+names[j-1], dirs[places[j]]+names[j]; a >= b {
			t.Errorf("%s comes before %s", a, b) // then rpm doesn't find it
		}
	}
	modes, sizes, digests := h[1030].ints(), h[1028].ints(), h[1035].texts()
	field := func(n int) int {
		v, err := strconv.ParseUint(string(cpio[6+8*n:14+8*n]), 16, 32)
		if err != nil {
			t.Fatal(err)
		}
		return int(v)
	}
	if n := sums[1007].ints()[0]; n != len(cpio) {
		t.Errorf("it names %d unpacked bytes, there are %d", n, len(cpio))
	}
	for ; ; i++ {
		mode, size, start := field(1), field(6), (110+field(11)+3)/4*4
		name := string(cpio[110 : 110+field(11)-1])
		if name == "TRAILER!!!" {
			break
		}
		data := cpio[start:][:size]
		sum := hex.EncodeToString(hash(data))
		if mode&0o040000 != 0 {
			if mode&0o7777 != 0o755 {
				t.Errorf("the folder %s has the mode %o", name, mode&0o7777)
			}
			sum = ""
		} else {
			seen(got, name, int64(mode&0o7777), data)
		}
		if want := "." + dirs[places[i]] + names[i]; name != want || modes[i] != mode || sizes[i] != size || digests[i] != sum || field(5) != int(at.Unix()) {
			t.Errorf("%s in the archive, %s in the header, or not the same sizes", name, want)
		}
		cpio = cpio[(start+size+3)/4*4:]
	}
	if !maps.Equal(got, wanted) || i != len(names) {
		t.Errorf("%d files, %q", i, got)
	}
}

// parses checks that a shell can read a script.
func parses(t *testing.T, name, script string) {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no shell here")
	}
	cmd := exec.Command(sh, "-n")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("%s: %v: %s", name, err, out)
	}
}

func TestPackagesAreAlwaysTheSame(t *testing.T) {
	deb, rpm := made(t, testFolder)
	deb2, rpm2 := made(t, testFolder)
	if !bytes.Equal(deb, deb2) || !bytes.Equal(rpm, rpm2) {
		t.Error("two runs give two files")
	}
	deb, rpm = made(t, "besfort-v1.2.3-linux-arm64")
	_, size := readHeader(t, rpm[96:])
	if h, _ := readHeader(t, rpm[96+(size+7)/8*8:]); h[1022].texts()[0] != "aarch64" || rpm[9] != 19 {
		t.Error("the rpm for arm64 names another processor")
	}
	if bytes.Equal(deb, deb2) {
		t.Error("the deb for arm64 is the one for amd64")
	}
}

func TestNoPackages(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "besfort-1.2-linux-amd64")
	if err := packages(folder, at); err == nil || !strings.Contains(err.Error(), "want a folder like") {
		t.Error(err)
	}
	windows := filepath.Join(t.TempDir(), "besfort-v1.2.3-windows-amd64")
	if err := os.Mkdir(windows, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := all(windows, at); err != nil {
		t.Error(err)
	}
	if left, err := filepath.Glob(windows + ".*"); err != nil || !slices.Equal(left, []string{windows + ".zip"}) {
		t.Errorf("%q, %v", left, err)
	}
	folder = filepath.Join(t.TempDir(), testFolder)
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"besfort", "besfort.service"} {
		if err := os.WriteFile(filepath.Join(folder, name), []byte("ExecStart=/opt/besfort run\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := packages(folder, at); err == nil || !strings.Contains(err.Error(), "is not there once") {
		t.Error(err)
	}
}
