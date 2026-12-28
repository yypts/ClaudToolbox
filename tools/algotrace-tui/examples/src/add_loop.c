#include <stdio.h>
#include <string.h>
#include <stdint.h>
static const uint8_t target[32]={1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32};
int main(void){uint8_t buf[64]; if(!fgets((char*)buf,sizeof(buf),stdin))return 1; for(int i=0;i<32;i++)buf[i]=(uint8_t)(buf[i]+3); if(memcmp(buf,target,32)==0)puts("ok"); else puts("no"); return 0;}
