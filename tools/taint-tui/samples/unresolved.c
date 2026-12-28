#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(void) {
    char buf[0x40];
    read(0, buf, 0x20);
    size_t n = strlen(buf);
    printf("%zu\n", n);
    return 0;
}
