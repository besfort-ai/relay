// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"path"
	"strings"
	"time"
)

const guide = homepage + "/blob/main/docs/linux-packages.md"

// deb builds a package for Debian and Ubuntu: an ar archive with a version, the description
// with the scripts, and the files. See deb(5) and deb-control(5).
func deb(p one) ([]byte, error) {
	control := fmt.Sprintf(`Package: %s
Version: %s
Architecture: %s
Maintainer: The Besfort Relay Authors <hello@besfort.ai>
Installed-Size: %d
Depends: passwd
Recommends: systemd (>= 251)
Section: admin
Priority: optional
Homepage: %s
Description: %s
 %s
`, packageName, p.version, p.arch, (p.size()+1023)/1024, homepage, summary,
		strings.ReplaceAll(strings.ReplaceAll(description, "\n\n", "\n.\n"), "\n", "\n "))

	head := "#!/bin/sh\nset -e\nguide=" + guide + "\n"
	meta, err := tarball(p, []entry{
		{path: "/control", mode: 0o644, data: []byte(control)},
		{path: "/postinst", mode: 0o755, data: []byte(head + `[ "$1" = configure ] || exit 0
if [ -z "$2" ]; then first=yes; else first=no; fi
` + afterInstall)},
		{path: "/prerm", mode: 0o755, data: []byte(head + `[ "$1" = remove ] || exit 0
` + beforeRemove)},
		{path: "/postrm", mode: 0o755, data: []byte("#!/bin/sh\nset -e\n" + afterRemove)},
	})
	if err != nil {
		return nil, err
	}

	// dpkg wants every folder on the way to a file.
	var all []entry
	seen := map[string]bool{"/": true}
	var folders func(dir string)
	folders = func(dir string) {
		if !seen[dir] {
			seen[dir] = true
			folders(path.Dir(dir))
			all = append(all, entry{path: dir, folder: true, mode: 0o755})
		}
	}
	for _, e := range p.entries {
		folders(path.Dir(e.path))
		seen[e.path] = true
		all = append(all, e)
	}
	files, err := tarball(p, all)
	if err != nil {
		return nil, err
	}

	var out bytes.Buffer
	out.WriteString("!<arch>\n")
	for _, m := range []struct {
		name string
		data []byte
	}{{"debian-binary", []byte("2.0\n")}, {"control.tar.gz", meta}, {"data.tar.gz", files}} {
		member(&out, m.name, m.data, p.at)
	}
	return out.Bytes(), nil
}

// member adds a file to an ar archive, where each one begins at an even place.
func member(out *bytes.Buffer, name string, data []byte, at time.Time) {
	fmt.Fprintf(out, "%-16s%-12d%-6d%-6d%-8o%-10d`\n", name, at.Unix(), 0, 0, 0o100644, len(data))
	out.Write(data)
	if len(data)%2 == 1 {
		out.WriteByte('\n')
	}
}

// afterRemove makes systemd forget the service.
const afterRemove = `[ ! -d /run/systemd/system ] || systemctl daemon-reload || true
`

func tarball(p one, entries []entry) ([]byte, error) {
	var out bytes.Buffer
	g := gzip.NewWriter(&out)
	t := tar.NewWriter(g)
	for _, e := range entries {
		h := &tar.Header{Name: "." + e.path, Typeflag: tar.TypeReg, Mode: e.mode, Size: int64(len(e.data)),
			ModTime: p.at, Uname: "root", Gname: "root", Format: tar.FormatGNU}
		if e.folder {
			h.Name, h.Typeflag = h.Name+"/", tar.TypeDir
		}
		if err := t.WriteHeader(h); err != nil {
			return nil, err
		}
		if _, err := t.Write(e.data); err != nil {
			return nil, err
		}
	}
	if err := t.Close(); err != nil {
		return nil, err
	}
	err := g.Close()
	return out.Bytes(), err
}
