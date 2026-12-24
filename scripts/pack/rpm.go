// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"path"
	"slices"
	"strings"
)

// The kinds of values in a header, and the few flags that are used here.
// See https://rpm.org/docs/ > "RPM v4 file format".
const (
	kindInt16   = 3
	kindInt32   = 4
	kindString  = 6
	kindBinary  = 7
	kindStrings = 8
	kindI18N    = 9

	flagEqual     = 1 << 3
	flagLessEqual = 1<<1 | flagEqual
	flagRPM       = 1 << 24 // something that rpm itself has to know
)

type tag struct {
	number, kind, count int
	data                []byte
}

func ints[T int16 | int32](number int, v ...T) tag {
	kind := kindInt32
	if _, small := any(v).([]int16); small {
		kind = kindInt16
	}
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, v) // a Buffer takes everything
	return tag{number, kind, len(v), b.Bytes()}
}

func texts(number, kind int, v ...string) tag {
	return tag{number, kind, len(v), []byte(strings.Join(v, "\x00") + "\x00")}
}

func text(number int, v string) tag { return texts(number, kindString, v) }

// header writes tags in the form of rpm. region is the tag that covers all others.
func header(region int, tags []tag) []byte {
	slices.SortFunc(tags, func(a, b tag) int { return a.number - b.number })
	var index, store bytes.Buffer
	line := func(b *bytes.Buffer, v ...int) {
		for _, n := range v {
			_ = binary.Write(b, binary.BigEndian, int32(n)) //nolint:gosec // far below the limit
		}
	}
	for _, t := range tags {
		for align := map[int]int{kindInt16: 2, kindInt32: 4}[t.kind]; align > 0 && store.Len()%align != 0; {
			store.WriteByte(0)
		}
		line(&index, t.number, t.kind, store.Len(), t.count)
		store.Write(t.data)
	}
	lines := len(tags) + 1
	var out bytes.Buffer
	out.Write([]byte{0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0})
	line(&out, lines, store.Len()+16)
	line(&out, region, kindBinary, store.Len(), 16)
	out.Write(index.Bytes())
	line(&store, region, kindBinary, -16*lines, 16)
	out.Write(store.Bytes())
	return out.Bytes()
}

// rpm builds a package for Fedora, Red Hat and SUSE: a lead, checksums, the header and the files as cpio.
func rpm(p one) ([]byte, error) {
	arch, number := "x86_64", byte(1)
	if p.arch == "arm64" {
		arch, number = "aarch64", 19
	}

	var (
		payload                                     bytes.Buffer
		sizes, times, flags, verify, inodes, places []int32
		modes, devices                              []int16
		sums, links, root, names, dirs, none        []string
		devs                                        []int32
	)
	g := gzip.NewWriter(&payload)
	unpacked := 0
	put := func(name string, mode, inode, links int, data []byte) error {
		b := fmt.Appendf(nil, "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%s\x00",
			inode, mode, 0, 0, links, p.at.Unix(), len(data), 0, 0, 0, 0, len(name)+1, 0, name)
		b = append(b, make([]byte, -len(b)&3)...)
		b = append(b, data...)
		b = append(b, make([]byte, -len(b)&3)...)
		unpacked += len(b)
		_, err := g.Write(b)
		return err
	}
	at := int32(p.at.Unix()) //nolint:gosec // until 2038, as the format itself
	for i, e := range p.entries {
		mode, link, sum := 0o100000|int(e.mode), 1, hex.EncodeToString(hash(e.data))
		if e.folder {
			mode, link, sum = 0o040000|int(e.mode), 2, ""
		}
		if err := put("."+e.path, mode, i+1, link, e.data); err != nil {
			return nil, err
		}
		dir := path.Dir(e.path) + "/"
		if !slices.Contains(dirs, dir) {
			dirs = append(dirs, dir)
		}
		sizes = append(sizes, int32(len(e.data))) //nolint:gosec // a program of some megabytes
		times, flags, verify = append(times, at), append(flags, 0), append(verify, -1)
		inodes, devs = append(inodes, int32(i+1)), append(devs, 1)
		places = append(places, int32(slices.Index(dirs, dir)))                 //nolint:gosec // a handful
		modes, devices = append(modes, int16(uint16(mode))), append(devices, 0) //nolint:gosec // rpm keeps the bits of a mode in 16
		sums, links, none = append(sums, sum), append(links, ""), append(none, "")
		root, names = append(root, "root"), append(names, path.Base(e.path))
	}
	if err := put("TRAILER!!!", 0, 0, 1, nil); err != nil {
		return nil, err
	}
	if err := g.Close(); err != nil {
		return nil, err
	}

	head := "guide=" + guide + "\n"
	main := header(63, []tag{
		texts(100, kindStrings, "C"),
		text(1000, packageName), text(1001, p.version), text(1002, "1"),
		texts(1004, kindI18N, summary), texts(1005, kindI18N, description),
		ints(1006, at), text(1007, "localhost"), ints(1009, int32(p.size())), //nolint:gosec // some megabytes
		text(1014, "MIT AND Apache-2.0"), texts(1016, kindI18N, "Unspecified"),
		text(1020, homepage), text(1021, "linux"), text(1022, arch),
		text(1044, packageName+"-"+p.version+"-1.src.rpm"), // without it, rpm takes this for source code
		text(1064, "4.14.0"),

		// The scripts. $1 is how many of these packages are there afterwards.
		text(1024, head+"if [ \"$1\" = 1 ]; then first=yes; else first=no; fi\n"+afterInstall), text(1086, "/bin/sh"),
		text(1025, "[ \"$1\" = 0 ] || exit 0\n"+head+beforeRemove), text(1087, "/bin/sh"),
		text(1026, afterRemove), text(1088, "/bin/sh"),

		ints(1028, sizes...), ints(1030, modes...), ints(1033, devices...), ints(1034, times...),
		texts(1035, kindStrings, sums...), texts(1036, kindStrings, links...), ints(1037, flags...),
		texts(1039, kindStrings, root...), texts(1040, kindStrings, root...), ints(1045, verify...),
		ints(1095, devs...), ints(1096, inodes...), texts(1097, kindStrings, none...),
		ints(1116, places...), texts(1117, kindStrings, names...), texts(1118, kindStrings, dirs...),
		ints[int32](5011, 8), // the sums of the files are SHA-256

		texts(1047, kindStrings, packageName), ints[int32](1112, flagEqual), texts(1113, kindStrings, p.version+"-1"),
		texts(1049, kindStrings, "/bin/sh", "/usr/sbin/useradd",
			"rpmlib(CompressedFileNames)", "rpmlib(FileDigests)", "rpmlib(PayloadFilesHavePrefix)"),
		ints[int32](1048, 0, 0, flagRPM|flagLessEqual, flagRPM|flagLessEqual, flagRPM|flagLessEqual),
		texts(1050, kindStrings, "", "", "3.0.4-1", "4.6.0-1", "4.0-1"),

		text(1124, "cpio"), text(1125, "gzip"), text(1126, "6"),
		texts(5092, kindStrings, hex.EncodeToString(hash(payload.Bytes()))), ints[int32](5093, 8),
	})
	sums256 := header(62, []tag{
		text(273, hex.EncodeToString(hash(main))),
		ints(1000, int32(len(main)+payload.Len())), ints(1007, int32(unpacked)), //nolint:gosec // some megabytes
	})

	var out bytes.Buffer
	lead := make([]byte, 96)
	copy(lead, []byte{0xed, 0xab, 0xee, 0xdb, 3, 0, 0, 0, 0, number})
	copy(lead[10:75], packageName+"-"+p.version+"-1")
	lead[77], lead[79] = 1, 5 // Linux, and checksums in the form of a header
	out.Write(lead)
	out.Write(sums256)
	out.Write(make([]byte, -len(sums256)&7))
	out.Write(main)
	out.Write(payload.Bytes())
	return out.Bytes(), nil
}

func hash(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}
