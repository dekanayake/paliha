/* CVE-2022-37434: zlib <= 1.2.11 heap over-read/write in inflate() when a gzip
   header carries an EXTRA field and inflateGetHeader() is used with a small
   extra buffer. Trigger DERIVED FROM THE PUBLIC FIX (which added a
   `state->head->extra != Z_NULL && len <= state->head->extra_max` guard):
   a gzip stream with FLG.FEXTRA set and XLEN larger than extra_max, streamed so
   the copy offset passes extra_max. */
#include <zlib.h>
#include <string.h>
int process(const unsigned char *data, unsigned int len) {
    z_stream strm; memset(&strm, 0, sizeof(strm));
    if (inflateInit2(&strm, 15 + 16) != Z_OK) return -1;       /* gzip */
    gz_header head; memset(&head, 0, sizeof(head));
    unsigned char extra[64];
    head.extra = extra; head.extra_max = sizeof(extra);        /* small buffer */
    head.name = Z_NULL; head.comment = Z_NULL;
    if (inflateGetHeader(&strm, &head) != Z_OK) { inflateEnd(&strm); return -2; }
    unsigned char out[1024]; int ret = Z_OK;
    for (unsigned int i = 0; i < len; i++) {                   /* feed 1 byte at a time */
        strm.next_in = (unsigned char *)&data[i]; strm.avail_in = 1;
        do {
            strm.next_out = out; strm.avail_out = sizeof(out);
            ret = inflate(&strm, Z_NO_FLUSH);
            if (ret == Z_STREAM_END || ret == Z_DATA_ERROR || ret == Z_MEM_ERROR) break;
        } while (strm.avail_out == 0);
        if (ret == Z_STREAM_END) break;
    }
    inflateEnd(&strm);
    return ret;
}
