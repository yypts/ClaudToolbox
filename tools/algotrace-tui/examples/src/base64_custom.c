#include <stdio.h>
#include <string.h>
#include <stdint.h>

/* 魔改 Base64 表：标准表最后两位 "+/" 换成 "-_"（2 处差异） */
static const char b64_table[65] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static const unsigned char target[32] = {
    0x51, 0x2b, 0x37, 0x6a, 0x52, 0x47, 0x30, 0x3d,
    0x51, 0x3d, 0x3d, 0x3d, 0x51, 0x51, 0x51, 0x51,
    0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51,
    0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x3d,
};

void b64_encode(const unsigned char *in, size_t len, char *out) {
    size_t i = 0, o = 0;
    while (i + 3 <= len) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = b64_table[(v >> 18) & 0x3f];
        out[o++] = b64_table[(v >> 12) & 0x3f];
        out[o++] = b64_table[(v >> 6) & 0x3f];
        out[o++] = b64_table[v & 0x3f];
        i += 3;
    }
    if (i < len) {
        uint32_t v = (uint32_t)in[i] << 16;
        int rem = (int)(len - i);
        if (rem == 2) v |= (uint32_t)in[i + 1] << 8;
        out[o++] = b64_table[(v >> 18) & 0x3f];
        out[o++] = b64_table[(v >> 12) & 0x3f];
        out[o++] = rem == 2 ? b64_table[(v >> 6) & 0x3f] : '=';
        out[o++] = '=';
    }
    out[o] = 0;
}

int main(void) {
    char in[64], out[128];
    if (!fgets(in, sizeof(in), stdin)) return 1;
    size_t n = strlen(in);
    if (n && in[n - 1] == '\n') in[n - 1] = 0;
    b64_encode((const unsigned char *)in, n, out);
    if (memcmp(out, target, 32) == 0) puts("ok"); else puts("wrong");
    return 0;
}
