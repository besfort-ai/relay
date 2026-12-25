// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Command pack puts a folder into an archive next to it: .zip for Windows, .tar.gz for
// the others. From a folder for Linux it also makes a .deb and an .rpm package, and one for Claude
// Desktop becomes its extension, a .mcpb. The files have nothing of this computer in them, no owner
// and no other times.
//
//	go run ./scripts/pack FOLDER UNIXTIME
package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: pack FOLDER UNIXTIME")
	}
	seconds, err := strconv.ParseInt(os.Args[2], 10, 64)
	if err == nil {
		err = all(filepath.Clean(os.Args[1]), time.Unix(seconds, 0).UTC())
	}
	if err != nil {
		log.Fatal(err)
	}
}

func all(folder string, at time.Time) error {
	if strings.HasSuffix(folder, "-claude-desktop") {
		return extension(folder, at)
	}
	if err := pack(folder, at); err != nil || !strings.Contains(filepath.Base(folder), "-linux-") {
		return err
	}
	return packages(folder, at)
}

func pack(folder string, at time.Time) error {
	parent, err := os.OpenRoot(filepath.Dir(folder))
	if err != nil {
		return err
	}
	defer parent.Close()
	name := filepath.Base(folder)
	files, err := fs.ReadDir(parent.FS(), name) // sorted
	if err != nil {
		return err
	}
	end := ".tar.gz"
	if strings.Contains(name, "windows") {
		end = ".zip"
	}
	out, err := parent.Create(name + end)
	if err != nil {
		return err
	}
	// next starts a file in the archive.
	var next func(name string, mode, size int64) (io.Writer, error)
	var closers []io.Closer
	if end == ".zip" {
		z := zip.NewWriter(out)
		closers = []io.Closer{z, out}
		next = func(name string, _, _ int64) (io.Writer, error) {
			return z.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: at})
		}
	} else {
		g := gzip.NewWriter(out)
		t := tar.NewWriter(g)
		closers = []io.Closer{t, g, out}
		next = func(name string, mode, size int64) (io.Writer, error) {
			return t, t.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: size, ModTime: at, Format: tar.FormatPAX})
		}
	}
	for _, f := range files {
		b, err := parent.ReadFile(filepath.Join(name, f.Name()))
		if err != nil {
			return err
		}
		mode := int64(0o644)
		if f.Name() == "besfort" {
			mode = 0o755
		}
		w, err := next(name+"/"+f.Name(), mode, int64(len(b)))
		if err != nil {
			return err
		}
		if _, err := w.Write(b); err != nil {
			return fmt.Errorf("%s: %w", f.Name(), err)
		}
	}
	for _, c := range closers {
		if err := c.Close(); err != nil {
			return err
		}
	}
	return nil
}
