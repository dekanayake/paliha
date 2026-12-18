// C harness that hosts libgozip.so and drives it like a long-running service.
// Frida attaches to THIS process and replaces ProcessPayload (exported by the
// Go c-shared library) with no restart.
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include "libgozip.h"

static int hexdec(const char* s, unsigned char* out, int max) {
    int n = 0;
    int hi = -1;
    for (int i = 0; s[i]; i++) {
        char c = s[i];
        int v;
        if (c >= '0' && c <= '9') v = c - '0';
        else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
        else continue;
        if (hi < 0) { hi = v; }
        else { if (n >= max) break; out[n++] = (unsigned char)((hi << 4) | v); hi = -1; }
    }
    return n;
}

int main(void) {
    const char* fifo = "/tmp/go_in";
    fprintf(stderr, "[svc] pid=%d waiting for hex payloads on %s\n", getpid(), fifo);
    fflush(stderr);
    static char line[8192];
    for (;;) {
        FILE* f = fopen(fifo, "r");
        if (!f) { sleep(1); continue; }
        while (fgets(line, sizeof(line), f)) {
            unsigned char b[4096];
            int n = hexdec(line, b, sizeof(b));
            if (n > 0) ProcessPayload(b, (unsigned int)n);
        }
        fclose(f);
    }
    return 0;
}
