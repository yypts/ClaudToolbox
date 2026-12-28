#include <stdio.h>
#include <string.h>
#include <stdint.h>

static const uint32_t rk[16] = {
    0x11111111u,0x22222222u,0x33333333u,0x44444444u,
    0x55555555u,0x66666666u,0x77777777u,0x88888888u,
    0x99999999u,0xaaaaaaaaau,0xbbbbbbbbu,0xccccccccu,
    0xddddddddu,0xeeeeeeeeu,0xffffffffu,0x01020304u
};
static const uint8_t target[8] = {0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x80};

static uint32_t F(uint32_t r, uint32_t k) {
    return (r ^ (r << 3) ^ (r >> 5)) + k;
}

void feistel_encrypt(uint32_t v[2], const uint32_t *round_keys) {
    uint32_t L = v[0], R = v[1];
    for (int i = 0; i < 16; i++) {
        uint32_t next_l = R;
        uint32_t next_r = L ^ F(R, round_keys[i]);
        L = next_l;
        R = next_r;
    }
    v[0] = L;
    v[1] = R;
}

int main(void) {
    uint8_t buf[16];
    if (!fgets((char *)buf, sizeof(buf), stdin)) return 1;
    uint32_t v[2];
    memcpy(v, buf, 8);
    feistel_encrypt(v, rk);
    if (memcmp(v, target, 8) == 0) puts("ok"); else puts("wrong");
    return 0;
}
