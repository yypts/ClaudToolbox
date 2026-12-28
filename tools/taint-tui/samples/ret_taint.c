#include <stdlib.h>
#include <unistd.h>
__attribute__((noinline)) char *echo(char *p) { return p; }
int main(void) {
    char buf[0x40];
    read(0, buf, 0x40);
    char *q = echo(buf);
    system(q);
    return 0;
}
