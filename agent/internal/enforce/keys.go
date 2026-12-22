// Keys and hashes shared by the kernel programs and user space. This file has
// no build tag, so it is unit-tested on any OS.
package enforce

import (
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"net/netip"
	"strconv"
	"strings"
)

// Modes, as stored in the kernel map.
const (
	ModeOff   uint32 = 0
	ModeLearn uint32 = 1
	ModeWatch uint32 = 2
	ModeBlock uint32 = 3
)

// ModeName maps a profile's spec.mode to the kernel value.
func ModeName(s string) uint32 {
	switch s {
	case "watch":
		return ModeWatch
	case "block":
		return ModeBlock
	case "learn":
		return ModeLearn
	}
	return ModeOff
}

// AllowKey is one allowed item of one profile.
type AllowKey struct {
	ProfileID uint32
	Hash      uint64
}

// HashBytes is the user-space twin of fnv1a() in enforce.bpf.c.
func HashBytes(b []byte) uint64 {
	h := fnv.New64a()
	h.Write(b)
	return h.Sum64()
}

// HashPath hashes a program path as executed.
func HashPath(p string) uint64 { return HashBytes([]byte(p)) }

const execFileSep = " -> "

// ExecFile renders a program name and the file it led to.
func ExecFile(name, file string) string { return name + execFileSep + file }

// AddExecFile allows a "name -> file" pair. The extra key for "name -> "
// tells the kernel that name is bound to its files.
func AddExecFile(m map[AllowKey]bool, profile uint32, pair string) {
	name, file, ok := strings.Cut(pair, execFileSep)
	if !ok || name == "" || file == "" {
		return
	}
	m[AllowKey{ProfileID: profile, Hash: HashPath(ExecFile(name, ""))}] = true
	m[AllowKey{ProfileID: profile, Hash: HashPath(pair)}] = true
}

// HashDir hashes a directory for write rules; it must end in "/".
func HashDir(dir string) uint64 {
	if !strings.HasSuffix(dir, "/") {
		dir += "/"
	}
	return HashBytes([]byte(dir))
}

const (
	afInet  = 2
	afInet6 = 10
)

// HashAddr hashes "ip:port" (IPv6 in brackets) as the kernel does: the
// 20-byte key {family u16, port u16 (host order), addr [16]}, little-endian.
func HashAddr(s string) (uint64, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return 0, err
	}
	var key [20]byte
	a := ap.Addr()
	if a.Is4() {
		binary.LittleEndian.PutUint16(key[0:], afInet)
		b := a.As4()
		copy(key[4:], b[:])
	} else {
		binary.LittleEndian.PutUint16(key[0:], afInet6)
		b := a.As16()
		copy(key[4:], b[:])
	}
	binary.LittleEndian.PutUint16(key[2:], ap.Port())
	return HashBytes(key[:]), nil
}

// FormatAddr renders a kernel address as "ip:port".
func FormatAddr(family, port uint16, addr [16]uint8) string {
	if family == afInet {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(addr[:4])), port).String()
	}
	if family == afInet6 {
		return netip.AddrPortFrom(netip.AddrFrom16(addr), port).String()
	}
	return fmt.Sprintf("family%d:%s", family, strconv.Itoa(int(port)))
}
