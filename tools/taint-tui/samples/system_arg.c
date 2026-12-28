#include <stdlib.h>
#include <unistd.h>
int main(void) {
    char buf[0x40];
    read(0, buf, 0x100);
    system(buf);
    return 0;
}
