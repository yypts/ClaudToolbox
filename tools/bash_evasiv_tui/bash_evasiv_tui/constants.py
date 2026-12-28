"""Static vocabulary shared by the registry, UI, and extension loader."""

from __future__ import annotations

from pathlib import Path
import os

APP_NAME = "bash-evasiv-tui"
APP_TITLE = "bash-evasiv-tui"
APP_SUBTITLE = "Bash 命令混淆与防火墙检测绕过 · 离线手动变形辅助"

DEFAULT_COMMAND = "cat /etc/passwd"
DEFAULT_SHELL = "bash"
SHELLS = ["bash", "sh", "dash", "zsh"]
DEFAULT_LENGTH_LIMIT = 160
RECOMMENDATION_SLOTS = 8

# Display order of the left technique panel. A-I are the Bash technique table
# from the specification; J is the PHP payload generator added on request.
PHP_INCREMENT_CATEGORY = "PHP 自增马类"
CATEGORIES = [
    ("A", "编码类", "整条/逐词编码，隐藏明文签名"),
    ("B", "引号类", "引号拆分与命令替换"),
    ("C", "通配符类", "路径名展开与 brace expansion"),
    ("D", "空格绕过类", "用 IFS、重定向或 xargs 代替空格"),
    ("E", "变量与拆分类", "空变量、切片、数组和赋值拼接"),
    ("F", "反斜杠与换行类", "反斜杠消去与行继续"),
    ("G", "大小写与变换类", "运行时 tr/rev/sed/awk/cut/printf"),
    ("H", "路径与执行方式类", "相对路径、包装器与额外解析层"),
    ("I", "分隔符与连接类", "分号、换行、&&、||、管道与分组"),
    ("J", PHP_INCREMENT_CATEGORY, "PHP 调用片段 → 无字母数字自增 payload"),
]
CATEGORY_NAMES = [name for _, name, _ in CATEGORIES]
CATEGORY_BY_NAME = {name: (letter, hint) for letter, name, hint in CATEGORIES}


def user_config_dir() -> Path:
    return Path(os.environ.get("BASH_EVASIV_TUI_HOME", str(Path.home() / ".bash-evasiv-tui")))


def user_extension_path() -> Path:
    return user_config_dir() / "obfuscators.yaml"
