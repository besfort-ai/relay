// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"archive/zip"
	"bytes"
	"debug/macho"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// macProgram is the smallest thing that counts as a program for macOS, with a text behind it.
func macProgram(cpu macho.Cpu, sub uint32, text string) []byte {
	b := binary.LittleEndian.AppendUint32(nil, macho.Magic64)
	for _, v := range []uint32{uint32(cpu), sub, uint32(macho.TypeExec), 0, 0, 0, 0} {
		b = binary.LittleEndian.AppendUint32(b, v)
	}
	return append(b, text...)
}

func extensionParts() map[string][]byte {
	return map[string][]byte{
		"besfort-amd64": macProgram(macho.CpuAmd64, 3, strings.Repeat("intel", 5000)), // longer than 16 KB
		"besfort-arm64": macProgram(macho.CpuArm64, 0, "apple"),
		"besfort.exe":   []byte("windows"), "LICENSE": []byte("license"), "NOTICE": []byte("notice"), "THIRD_PARTY_NOTICES": []byte("others"),
	}
}

func makeExtension(t *testing.T, name string, parts map[string][]byte) ([]byte, error) {
	t.Helper()
	folder := filepath.Join(t.TempDir(), name)
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, data := range parts {
		if err := os.WriteFile(filepath.Join(folder, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := all(folder, at); err != nil {
		return nil, err
	}
	files, err := filepath.Glob(folder + ".*")
	if err != nil || len(files) != 1 {
		t.Fatalf("files: %v, %v", files, err)
	}
	return os.ReadFile(folder + ".mcpb")
}

func TestExtension(t *testing.T) {
	parts := extensionParts()
	b, err := makeExtension(t, "besfort-v1.2.3-claude-desktop", parts)
	if err != nil {
		t.Fatal(err)
	}
	again, err := makeExtension(t, "besfort-v1.2.3-claude-desktop", parts)
	if err != nil || !bytes.Equal(b, again) {
		t.Errorf("the same parts gave another file: %v", err)
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]byte{}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		if got[f.Name], err = io.ReadAll(r); err != nil {
			t.Fatal(err)
		}
		if !f.Modified.Equal(at) {
			t.Errorf("%s has the time %v, want that of the commit", f.Name, f.Modified)
		}
		// Claude Desktop looks into the upper half of this field.
		want := uint32(0o644)
		if strings.HasPrefix(f.Name, "server/") {
			want = 0o755
		}
		if mode := f.ExternalAttrs >> 16 & 0o777; mode != want {
			t.Errorf("%s has the mode %o, want %o", f.Name, mode, want)
		}
	}
	for name, want := range map[string]string{"server/besfort.exe": "windows", "LICENSE": "license", "NOTICE": "notice", "THIRD_PARTY_NOTICES": "others"} {
		if string(got[name]) != want {
			t.Errorf("%s: %q", name, got[name])
		}
	}
	if len(got) != 6 {
		t.Errorf("%d files, want 6", len(got))
	}

	fat, err := macho.NewFatFile(bytes.NewReader(got["server/besfort"]))
	if err != nil {
		t.Fatal(err)
	}
	if len(fat.Arches) != 2 {
		t.Fatalf("%d programs for macOS, want 2", len(fat.Arches))
	}
	for i, name := range []string{"besfort-amd64", "besfort-arm64"} {
		a := fat.Arches[i]
		if a.Offset%(1<<14) != 0 || a.Align != 14 || !bytes.Equal(got["server/besfort"][a.Offset:a.Offset+a.Size], parts[name]) {
			t.Errorf("%s is not whole at a multiple of 16 KB: %+v", name, a.FatArchHeader)
		}
	}

	var manifest struct {
		Version string `json:"version"`
		Server  struct {
			Entry string `json:"entry_point"`
			Start struct {
				Command   string `json:"command"`
				Overrides map[string]struct {
					Command string `json:"command"`
				} `json:"platform_overrides"`
			} `json:"mcp_config"`
		} `json:"server"`
	}
	if err := json.Unmarshal(got["manifest.json"], &manifest); err != nil || manifest.Version != "1.2.3" {
		t.Errorf("version %q, %v", manifest.Version, err)
	}
	for _, place := range []string{manifest.Server.Entry, manifest.Server.Start.Command, manifest.Server.Start.Overrides["win32"].Command} {
		if _, there := got[strings.TrimPrefix(place, "${__dirname}/")]; !there {
			t.Errorf("the manifest names %q, which is not in the file", place)
		}
	}
}

func TestNoExtension(t *testing.T) {
	if _, err := makeExtension(t, "besfort-dev-claude-desktop", extensionParts()); err == nil {
		t.Error("it made one without a version")
	}
	swapped := extensionParts()
	swapped["besfort-amd64"], swapped["besfort-arm64"] = swapped["besfort-arm64"], swapped["besfort-amd64"]
	if _, err := makeExtension(t, "besfort-v1.2.3-claude-desktop", swapped); err == nil {
		t.Error("it took a program for the wrong processor")
	}
	for name := range extensionParts() {
		parts := extensionParts()
		delete(parts, name)
		if _, err := makeExtension(t, "besfort-v1.2.3-claude-desktop", parts); err == nil {
			t.Errorf("it made one without %s", name)
		}
	}
}
