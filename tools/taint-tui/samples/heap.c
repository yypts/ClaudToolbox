#include <stdlib.h>
#include <unistd.h>
int main(void) {
    char *buf = malloc(0x100);
    read(0, buf, 0x100);
    return 0;
}
