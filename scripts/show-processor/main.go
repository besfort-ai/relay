// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Command show-processor prints the system, the version of Go and what the processor can do. The full
// run calls it first: some errors come only with some processors, and GitHub gives a run any of them.
package main

import (
	"fmt"
	"runtime"

	"golang.org/x/sys/cpu"
)

func main() {
	fmt.Printf("%s %s, %s, %d processors, AMX: %t, AVX-512: %t\n",
		runtime.GOOS, runtime.GOARCH, runtime.Version(), runtime.NumCPU(), cpu.X86.HasAMXTile, cpu.X86.HasAVX512)
}
