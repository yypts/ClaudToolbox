#include <stdio.h>
extern char *gets(char *);
int main(void) {
    char buf[0x40];
    gets(buf);
    return 0;
}
