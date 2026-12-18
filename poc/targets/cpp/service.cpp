// Minimal long-running "service" that simulates a K8s workload which
// decompresses attacker-controlled gzip input. It uses inflateGetHeader(),
// which is the precondition for zlib CVE-2022-37434 (heap over-read on a
// crafted gzip EXTRA field, zlib <= 1.2.12).
//
// The hook point is process_payload(): an exported, non-inlined C symbol so
// Frida can resolve and replace it by name. The service reads newline-delimited
// hex payloads from a FIFO in a loop, so we can attach Frida mid-run and feed
// more input WITHOUT restarting the process.
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <string>
#include <vector>
#include <unistd.h>
#include <zlib.h>

// Exported, non-inlined: this is what Frida intercepts.
extern "C" __attribute__((noinline, visibility("default")))
int process_payload(const unsigned char* buf, unsigned int len) {
    z_stream strm;
    memset(&strm, 0, sizeof(strm));
    strm.next_in = const_cast<Bytef*>(buf);
    strm.avail_in = len;
    // 15 + 16 => gzip decoding
    if (inflateInit2(&strm, 15 + 16) != Z_OK) return -2;

    gz_header head;
    memset(&head, 0, sizeof(head));
    unsigned char extra[64];
    unsigned char name[64];
    head.extra = extra;          // non-NULL extra buffer == vulnerable precondition
    head.extra_max = sizeof(extra);
    head.name = name;
    head.name_max = sizeof(name);
    inflateGetHeader(&strm, &head);

    // Stream the input one byte at a time. This makes the gzip EXTRA field span
    // multiple inflate() calls, which is the condition under which the
    // CVE-2022-37434 over-read/over-write in the EXTRA state actually fires.
    unsigned char out[256];
    unsigned int pos = 0;
    int r = Z_OK;
    strm.next_in = const_cast<Bytef*>(buf);
    strm.avail_in = 0;
    do {
        if (strm.avail_in == 0 && pos < len) {
            strm.next_in = const_cast<Bytef*>(buf) + pos;
            strm.avail_in = 1;
            pos++;
        }
        strm.next_out = out;
        strm.avail_out = sizeof(out);
        r = inflate(&strm, Z_NO_FLUSH);
    } while (r == Z_OK && (pos < len || strm.avail_in > 0));
    inflateEnd(&strm);

    fprintf(stderr, "[svc] process_payload len=%u inflate=%d extra_len=%u done=%d\n",
            len, r, head.extra_len, head.done);
    fflush(stderr);
    return r;
}

static std::vector<unsigned char> from_hex(const char* s) {
    std::vector<unsigned char> b;
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; s[i] && s[i + 1]; ) {
        if (s[i] == '\n' || s[i] == '\r' || s[i] == ' ') { i++; continue; }
        int hi = nib(s[i]), lo = nib(s[i + 1]);
        if (hi < 0 || lo < 0) break;
        b.push_back((unsigned char)((hi << 4) | lo));
        i += 2;
    }
    return b;
}

int main() {
    const char* fifo = "/tmp/cpp_in";
    fprintf(stderr, "[svc] pid=%d waiting for hex payloads on %s\n", getpid(), fifo);
    fflush(stderr);
    static char line[200000];
    for (;;) {
        FILE* f = fopen(fifo, "r");
        if (!f) { sleep(1); continue; }
        while (fgets(line, sizeof(line), f)) {
            auto b = from_hex(line);
            if (!b.empty()) process_payload(b.data(), (unsigned int)b.size());
        }
        fclose(f);
    }
    return 0;
}
