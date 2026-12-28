#include <stdio.h>
#include <string.h>
#include <stdint.h>

static const uint8_t key[16] = {
    0x13,0x37,0xca,0xfe,0xba,0xbe,0xde,0xad,0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77
};
static const uint8_t target[32] = {
    0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,
    0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x80,0x90,0xa0,0xb0,0xc0,0xd0,0xe0,0xf0,0x01
};

void rc4_crypt(const uint8_t *key, size_t keylen, const uint8_t *in, uint8_t *out, size_t len) {
    uint8_t S[256];
    for (int i = 0; i < 256; i++) S[i] = (uint8_t)i;
    uint8_t j = 0;
    for (int i = 0; i < 256; i++) {
        j = (uint8_t)(j + S[i] + key[i % keylen]);
        uint8_t t = S[i]; S[i] = S[j]; S[j] = t;
    }
    uint8_t i = 0;
    j = 0;
    for (size_t k = 0; k < len; k++) {
        i = (uint8_t)(i + 1);
        j = (uint8_t)(j + S[i]);
        uint8_t t = S[i]; S[i] = S[j]; S[j] = t;
        out[k] = in[k] ^ S[(S[i] + S[j]) & 0xff];
    }
}

int main(void) {
    uint8_t in[32], out[32];
    if (!fgets((char *)in, sizeof(in), stdin)) return 1;
    rc4_crypt(key, sizeof(key), in, out, 32);
    if (memcmp(out, target, 32) == 0) puts("ok"); else puts("wrong");
    return 0;
}
