#include <stdlib.h>
#include <unistd.h>
int main(void) {
    char buf[0x40];
    read(0, buf, 0x40);
    char *p = *(char **)buf;
    system(p);
    return 0;
}
