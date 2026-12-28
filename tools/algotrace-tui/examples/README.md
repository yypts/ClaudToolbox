# 示例与测试二进制

`src/` 是用于验证 algotrace-tui 分析路径的最小 C 样例，`bin/` 是对应的 x86-64 ELF（GCC，`-O0 -fno-omit-frame-pointer`，另有 O1/O2 对照）。这些样例不是题目、不包含 flag，仅用于说明工具能识别哪些结构，以及哪些情况下会诚实降级。

| 二进制 | 源码 | 分析预期 |
| --- | --- | --- |
| `xor_loop_O0` | `xor_loop.c` | fgets 输入，32 次单字节 XOR 0x5a，memcmp 32 字节；三类骨架 |
| `xor_loop_O1` | 同上 | 优化为指针差循环，静态求得 32 次 |
| `xor_loop_O2` | 同上 | 循环向量化/内联比较，工具报告未识别比较点/循环（展示优化限制） |
| `add_loop_O0` | `add_loop.c` | 32 次字节加 3（LEA 强度削减），逆运算与简单解法骨架 |
| `perm_loop_O0` | `perm_loop.c` | 32 字节单轮置换表，逆置换与简单解法骨架 |
| `xtea_O0` | `xtea.c` | XTEA 32 轮，4×u32 小端密钥，正/逆骨架 |
| `base64_custom_O0` | `base64_custom.c` | 与标准表 2 处差异的字母表，`modified_table` |
| `aes_cbc_O0` | `aes_cbc.c` | 合法 AES S-box 常量 + 提取的 key/IV，`AES_CBC` 骨架 |
| `rc4_O0` | `rc4.c` | KSA + PRGA 循环，RC4 对称骨架 |
| `hash_crc_O0` | `hash_crc.c` | CRC32 表，不可逆，无 inverse/solve |
| `hash_md5_O0` | `hash_md5.c` | MD5 T/IV 常量，不可逆，无 inverse/solve |
| `sbox_modified_O0` | `sbox_modified.c` | AES S-box 8 处差异，diff 列出前 5 处，medium |
| `multi_stage_O0` | `multi_stage.c` | XOR → S-Box → 置换 三步链，正序/逆序组合 |
| `feistel_O0` | `feistel.c` | 16 轮 Feistel + F 调用，结构骨架 |
| `unresolved_O0` | `unresolved.c` | 函数指针间接调用，unknown 步骤与 TODO |
| `runtime_loop_O0` | `runtime_loop.c` | strlen 决定循环次数，`iterations=None` / low |
| `argv_xor_O0` | `argv_xor.c` | 无显式输入调用，argv[1] 输入路径 |

注意：`aes_cbc.c`/`feistel.c`/`hash_md5.c` 等样例是为触发**结构指纹**而构造的最小夹具，不是完整正确的密码实现；它们不用于求解或验证密码学输出。
