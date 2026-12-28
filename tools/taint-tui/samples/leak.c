#include <unistd.h>
int main(void) {
    char buf[0x40];
    read(0, buf, 0x40);
    write(1, buf, 0x40);
    return 0;
}
