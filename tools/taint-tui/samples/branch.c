#include <stdlib.h>
#include <unistd.h>
int main(void) {
    char buf[0x40];
    read(0, buf, 0x40);
    if (buf[0] == 'A')
        system(buf);
    else
        __asm__ volatile("nop");
    return 0;
}
