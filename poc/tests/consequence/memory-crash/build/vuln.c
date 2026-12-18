#include <string.h>
/* Models the mechanism of a memory-corruption CVE: an attacker-controlled length
   is copied into a fixed buffer. len > 64 overruns the stack -> real corruption
   -> SIGSEGV. This is the CONSEQUENCE (crash) that such CVEs cause. */
void vuln(const char *in, unsigned int len) {
    char buf[64];
    memcpy(buf, in, len);          /* out-of-bounds write when len > 64 */
    volatile char c = buf[0]; (void)c;
}
