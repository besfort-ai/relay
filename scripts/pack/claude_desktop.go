// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"archive/zip"
	"bytes"
	"debug/macho"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// claudeDesktop says what the extension is, what it asks a person for and how it starts.
// The form: https://github.com/modelcontextprotocol/mcpb/blob/main/MANIFEST.md
//
//go:embed claude-desktop.json
var claudeDesktop []byte

var extensionName = regexp.MustCompile(`^besfort-v(\d+\.\d+\.\d+)-claude-desktop$`)

// extension makes FOLDER.mcpb out of the programs for macOS and Windows. That is a .zip that Claude
// Desktop opens. It can tell systems apart but not processors, so the two for macOS become one. The
// one for Windows is for Intel, and Windows on ARM runs it too.
func extension(folder string, at time.Time) error {
	m := extensionName.FindStringSubmatch(filepath.Base(folder))
	if m == nil {
		return fmt.Errorf("%s: want a folder like besfort-v0.1.0-claude-desktop", filepath.Base(folder))
	}
	if bytes.Count(claudeDesktop, []byte(`"VERSION"`)) != 1 {
		return errors.New("claude-desktop.json: the place for the version is not there once")
	}
	root, err := os.OpenRoot(folder)
	if err != nil {
		return err
	}
	defer root.Close()
	files := map[string][]byte{}
	for _, name := range []string{"besfort-amd64", "besfort-arm64", "besfort.exe", "LICENSE", "NOTICE", "THIRD_PARTY_NOTICES"} {
		if files[name], err = root.ReadFile(name); err != nil {
			return err
		}
	}
	mac, err := bothProcessors(files["besfort-amd64"], files["besfort-arm64"])
	if err != nil {
		return err
	}
	var out bytes.Buffer
	z := zip.NewWriter(&out)
	for _, f := range []struct {
		name string
		mode os.FileMode
		data []byte
	}{
		{"manifest.json", 0o644, bytes.Replace(claudeDesktop, []byte("VERSION"), []byte(m[1]), 1)},
		{"LICENSE", 0o644, files["LICENSE"]},
		{"NOTICE", 0o644, files["NOTICE"]},
		{"THIRD_PARTY_NOTICES", 0o644, files["THIRD_PARTY_NOTICES"]},
		{"server/besfort", 0o755, mac},
		{"server/besfort.exe", 0o755, files["besfort.exe"]},
	} {
		h := &zip.FileHeader{Name: f.name, Method: zip.Deflate, Modified: at}
		h.SetMode(f.mode) // Claude Desktop takes from here whether macOS may start the program
		w, err := z.CreateHeader(h)
		if err != nil {
			return err
		}
		if _, err := w.Write(f.data); err != nil {
			return err
		}
	}
	if err := z.Close(); err != nil {
		return err
	}
	return os.WriteFile(folder+".mcpb", out.Bytes(), 0o644) //nolint:gosec // everybody may read a release
}

// bothProcessors puts two programs for macOS into one file, as lipo does on a Mac. macOS then
// starts the one that fits.
func bothProcessors(amd64, arm64 []byte) ([]byte, error) {
	const align = 14 // a program for Apple's chips begins at a multiple of 16 KB
	upTo := func(b []byte) []byte { return append(b, make([]byte, -len(b)&(1<<align-1))...) }
	programs := []struct {
		cpu  macho.Cpu
		data []byte
	}{{macho.CpuAmd64, amd64}, {macho.CpuArm64, arm64}}

	header := binary.BigEndian.AppendUint32(nil, macho.MagicFat)
	header = binary.BigEndian.AppendUint32(header, 2) // so many programs
	var both []byte
	for _, p := range programs {
		f, err := macho.NewFile(bytes.NewReader(p.data))
		if err != nil {
			return nil, fmt.Errorf("the program for macOS on %s: %w", p.cpu, err)
		}
		if f.Cpu != p.cpu {
			return nil, fmt.Errorf("the program for macOS on %s is for %s", p.cpu, f.Cpu)
		}
		both = upTo(both)
		place := 1<<align + len(both)                                                                    // the header comes before
		for _, v := range []uint32{uint32(p.cpu), f.SubCpu, uint32(place), uint32(len(p.data)), align} { //nolint:gosec // the programs are far below 4 GB
			header = binary.BigEndian.AppendUint32(header, v)
		}
		both = append(both, p.data...)
	}
	return append(upTo(header), both...), nil
}
