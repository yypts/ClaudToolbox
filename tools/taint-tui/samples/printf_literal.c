#include <stdio.h>
#include <unistd.h>
int main(void) {
    char buf[0x40];
    read(0, buf, 0x40);
    printf("%s", buf);
    return 0;
}
