#include <stdio.h>
#include <string.h>
#include <stdint.h>

typedef void (*xform_fn)(uint8_t *, size_t);

static void xor_impl(uint8_t *buf, size_t n) {
    for (size_t i = 0; i < n; i++) buf[i] ^= 0x33;
}

static xform_fn volatile xform = xor_impl;

static const uint8_t target[32] = {
    0x50,0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x48,0x49,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f,
    0x40,0x51,0x52,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x5b,0x5c,0x5d,0x5e,0x5f
};

int main(void) {
    uint8_t buf[64];
    if (!fgets((char *)buf, sizeof(buf), stdin)) return 1;
    xform(buf, 32);
    if (memcmp(buf, target, 32) == 0) puts("ok"); else puts("wrong");
    return 0;
}
