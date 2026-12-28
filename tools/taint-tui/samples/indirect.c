#include <unistd.h>
int main(void) {
    unsigned long target = 0;
    read(0, &target, 8);
    ((void (*)(void))target)();
    return 0;
}
