int main(void) {
    char buf[0x40];
    register long rax __asm__("rax") = 0;
    register long rdi __asm__("rdi") = 0;
    register void *rsi __asm__("rsi") = buf;
    register long rdx __asm__("rdx") = 0x100;
    __asm__ volatile("syscall" : "+r"(rax) : "r"(rdi), "r"(rsi), "r"(rdx) : "rcx", "r11", "memory");
    return 0;
}
