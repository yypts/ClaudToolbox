#include <stdlib.h>
#include <unistd.h>
__attribute__((noinline)) void helper(char *input) {
    system(input);
}
int main(void) {
    char buf[0x40];
    read(0, buf, 0x100);
    helper(buf);
    return 0;
}
