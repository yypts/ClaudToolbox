"""FastCGI vectors (5)."""
from __future__ import annotations

from ..factories import vector
from ..models import VectorPreset


def V(*args, **kwargs) -> VectorPreset:
    kwargs["service"] = "fastcgi"
    return vector(*args, **kwargs)


def get_vectors() -> list[VectorPreset]:
    return [
        V(
            "fcgi-php-value", "PHP_VALUE 参数骨架", "command", "PHP_VALUE: {INI_KEY}={INI_VALUE}",
            category="FastCGI · 参数注入骨架",
            description="FastCGI 参数 PHP_VALUE 的键值骨架；可用于设置允许的 PHP INI 项。",
            injection_use="在 FastCGI 参数可被外部影响的授权场景中作为参数骨架。",
            prerequisites=["FastCGI 参数可注入（需在授权环境确认）", "PHP-FPM pool 允许对应 INI 设置"],
            version_notes="PHP_VALUE 的支持项与 PHP-FPM 版本、pool 配置相关。",
            risk_note="仅参数骨架；不构造完整 gopher 利用链。",
            placeholder_names=["INI_KEY", "INI_VALUE"], priority=2.4,
        ),
        V(
            "fcgi-php-admin-value", "PHP_ADMIN_VALUE 参数骨架", "command", "PHP_ADMIN_VALUE: {INI_KEY}={INI_VALUE}",
            category="FastCGI · 参数注入骨架",
            description="FastCGI 参数 PHP_ADMIN_VALUE 的键值骨架；管理级 INI 覆盖是否生效取决于版本与池配置。",
            injection_use="在允许 PHP_ADMIN_VALUE 的授权场景中作为参数骨架。",
            prerequisites=["FastCGI 参数可注入", "PHP-FPM 版本/pool 允许 PHP_ADMIN_VALUE"],
            version_notes="PHP_ADMIN_VALUE 在部分版本/配置下可覆盖更多 INI 项，受 clear_env 等配置影响。",
            risk_note="仅参数骨架；不提供完整利用链。",
            placeholder_names=["INI_KEY", "INI_VALUE"], priority=2.0,
        ),
        V(
            "fcgi-auto-prepend", "auto_prepend_file 骨架", "command", "PHP_VALUE: auto_prepend_file={FILE_PATH}",
            category="FastCGI · 参数注入骨架",
            description="通过 PHP_VALUE 设置 auto_prepend_file 的参数骨架；{FILE_PATH} 由用户替换。",
            injection_use="PHP 文件包含场景下的参数骨架；不提供文件内容。",
            prerequisites=["PHP_VALUE 可注入", "auto_prepend_file 生效：远程 URL 需 allow_url_include=On（默认关闭），本地文件需存在且可读"],
            version_notes="allow_url_include 自 PHP 5.2 起默认关闭；PHP 7/8 仍默认关闭；本地路径条件取决于 open_basedir 等配置。",
            risk_note="仅参数骨架；不提供文件内容或完整利用链。",
            placeholder_names=["FILE_PATH"], priority=2.6,
        ),
        V(
            "fcgi-auto-append", "auto_append_file 骨架", "command", "PHP_VALUE: auto_append_file={FILE_PATH}",
            category="FastCGI · 参数注入骨架",
            description="通过 PHP_VALUE 设置 auto_append_file 的参数骨架；{FILE_PATH} 由用户替换。",
            injection_use="PHP 文件包含场景下的参数骨架。",
            prerequisites=["PHP_VALUE 可注入", "auto_append_file 生效：远程 URL 需 allow_url_include=On（默认关闭），本地文件需存在且可读"],
            version_notes="与 auto_prepend_file 相同的 allow_url_include / 路径条件。",
            risk_note="仅参数骨架；不提供文件内容或完整利用链。",
            placeholder_names=["FILE_PATH"], priority=1.8,
        ),
        V(
            "fcgi-gopher-note", "gopher 封装提示", "command", "",
            category="FastCGI · 限制提示",
            description="知识提示：FastCGI 通常需要经 gopher 等协议封装参数；本工具只生成参数骨架，不构造完整 gopher 利用链，不发送报文。",
            prerequisites=["传输层封装由用户自行在授权环境完成"],
            version_notes="不适用（传输层说明）。",
            risk_note="仅知识提示；不提供完整利用链。", tags=["knowledge"],
        ),
    ]


VECTORS = get_vectors()
