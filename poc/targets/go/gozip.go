// Go "service" logic built as a C-shared library (libgozip.so) exporting
// ProcessPayload. The vulnerable work mirrors archive/zip CVE-2025-61728:
// super-linear cost when an archive declares a very large number of entries
// (present in Go <= 1.25.5; this image uses 1.25.3).
//
// We expose it over the cgo / C-ABI seam ON PURPOSE: that is the boundary
// Frida can safely intercept. Pure-Go internal calls (register ABI, moving
// goroutine stacks, GC stack scanning) are NOT a safe interception target --
// see scripts/go_purehook_note.md.
package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"time"
	"unsafe"
)

//export ProcessPayload
func ProcessPayload(buf *C.uchar, length C.uint) C.int {
	if buf == nil || length < 4 {
		return -2
	}
	b := C.GoBytes(unsafe.Pointer(buf), C.int(length))
	count := binary.LittleEndian.Uint32(b[:4])
	start := time.Now()
	n := buildAndIndex(count)
	dur := time.Since(start)
	fmt.Fprintf(os.Stderr, "[svc] ProcessPayload count=%d entries=%d took=%s\n", count, n, dur)
	return C.int(n)
}

func buildAndIndex(count uint32) int {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for i := uint32(0); i < count; i++ {
		f, err := w.Create(fmt.Sprintf("dir/sub/file-%d.txt", i))
		if err != nil {
			break
		}
		_, _ = f.Write([]byte("x"))
	}
	_ = w.Close()
	r, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		return -1
	}
	// First Open builds the name index (super-linear in vulnerable versions).
	if f, err := r.Open("dir/sub/file-0.txt"); err == nil {
		_ = f.Close()
	}
	return len(r.File)
}

func main() {}
