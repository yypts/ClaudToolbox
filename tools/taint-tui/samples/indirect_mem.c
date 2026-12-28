#include <unistd.h>
int main(void) {
    void (*fp)(void) = 0;
    read(0, &fp, 8);
    __asm__ volatile("call *%0" :: "m"(fp) : "memory");
    return 0;
}
