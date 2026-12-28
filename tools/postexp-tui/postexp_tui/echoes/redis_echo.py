"""Redis-context echo helpers (not part of the automatic echo layer)."""
from ..factories import echo
from ..models import EchoPreset


def get_echoes() -> list[EchoPreset]:
    return [
        echo(
            "echo-redis-lua", "Lua 回显占位", "direct", "return {LUA_EXPR}",
            category="回显骨架 · Redis Lua 上下文",
            description="Redis Lua 脚本上下文的 return 骨架；{LUA_EXPR} 由用户替换，不提供表达式。",
            injection_use="在已获授权的 Redis Lua 场景中手工替换表达式。",
            prerequisites=["处于 Lua 脚本上下文", "Lua 沙箱允许所需能力"],
            version_notes="EVAL 2.6+；具体能力受版本与打包环境限制。",
            risk_note="仅骨架；不提供 Lua 表达式。",
            placeholder_names=["LUA_EXPR"],
            include_in_layer=False,
            priority=0.4,
        ),
        echo(
            "echo-redis-keys", "写 key 回显", "write_file", 'SET {KEY} "{RESULT}"',
            category="回显骨架 · Redis key",
            description="把结果写入 Redis 键，再由授权用户通过 key 读取；{KEY}、{RESULT} 由用户替换。",
            injection_use="Lua 或命令输出落到键值时使用。",
            prerequisites=["处于可写 Redis 的上下文", "ACL 允许 SET"],
            version_notes="SET 长期存在；仅骨架。",
            risk_note="仅骨架；不提供键名或结果。",
            placeholder_names=["KEY", "RESULT"],
            include_in_layer=False,
            priority=0.4,
        ),
        echo(
            "echo-redis-list", "写 list 回显", "write_file", 'LPUSH {KEY} "{RESULT}"',
            category="回显骨架 · Redis list",
            description="把结果压入 Redis list，再由授权用户读取；{KEY}、{RESULT} 由用户替换。",
            injection_use="需要保留多条结果时使用 list 骨架。",
            prerequisites=["处于可写 Redis 的上下文", "ACL 允许 LPUSH"],
            version_notes="LPUSH 长期存在；仅骨架。",
            risk_note="仅骨架；不提供键名或结果。",
            placeholder_names=["KEY", "RESULT"],
            include_in_layer=False,
            priority=0.3,
        ),
    ]
