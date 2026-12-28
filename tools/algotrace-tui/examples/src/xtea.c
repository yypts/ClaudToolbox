#include <stdio.h>
#include <string.h>
#include <stdint.h>

static const uint32_t key[4] = {
    0x01234567u, 0x89abcdefu, 0xfedcba98u, 0x76543210u
};

static const uint8_t target[8] = {0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04};

void xtea_encrypt(uint32_t v[2], const uint32_t k[4]) {
    uint32_t v0 = v[0], v1 = v[1];
    uint32_t sum = 0, delta = 0x9E3779B9u;
    for (int i = 0; i < 32; i++) {
        v0 += (((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum + k[sum & 3]);
        sum += delta;
        v1 += (((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum + k[(sum >> 11) & 3]);
    }
    v[0] = v0;
    v[1] = v1;
}

int main(void) {
    char buf[64];
    if (!fgets(buf, sizeof(buf), stdin)) return 1;
    uint32_t v[2];
    memcpy(v, buf, 8);
    xtea_encrypt(v, key);
    if (memcmp(v, target, 8) == 0) puts("ok"); else puts("wrong");
    return 0;
}
