"""G · Race-condition operation-sequence skeletons (text only).

No concurrency script, timer, external process or request is generated or executed.
The output is a numbered human-verification sequence that must be performed
manually in an authorized environment.
"""

from __future__ import annotations

from dataclasses import replace

from ..core.model import UploadPayload, UploadTransform
from ..core.utils import append_notes
from .base import ALL_PARSERS, make_transform

CATEGORY = "race"
RACE_RISK = "竞争条件需人工在授权环境中验证；本工具不生成并发脚本、不自动执行。"


def _step(text: str):
    def apply(payload: UploadPayload) -> UploadPayload:
        return replace(
            payload,
            race_steps=list(payload.race_steps) + [text],
            notes=append_notes(payload.notes, "竞争条件操作序列骨架（仅人工验证）"),
        )

    return apply


TRANSFORMS: list[UploadTransform] = [
    make_transform(
        id="race_upload_temp",
        name="上传后临时文件竞争",
        category=CATEGORY,
        description="生成“上传 → 记录临时路径 → 清理前访问”的人工验证序列。",
        applicable_when=["race_possible"],
        parser_scope=ALL_PARSERS,
        fn=_step(
            "上传到 {UPLOAD_PATH}，记录响应中的临时路径 {TEMP_PATH}；"
            "在临时文件被清理前访问 {REQUEST_URL} 并人工记录响应"
        ),
        example="上传 → {TEMP_PATH} → 清理前访问 {REQUEST_URL}",
        risk_note=RACE_RISK,
    ),
    make_transform(
        id="race_upload_tmp_dir",
        name="upload_tmp_dir 可预测路径竞争",
        category=CATEGORY,
        description="围绕可预测的 upload_tmp_dir 临时文件名生成人工复查序列。",
        applicable_when=["race_possible", "php_fpm_strict"],
        parser_scope=["php", "php_fpm", "apache", "generic"],
        fn=_step(
            "确认 upload_tmp_dir 是否可预测为 {TMP_DIR}/{UPLOAD_NAME}；"
            "上传后在其被清理前访问 {REQUEST_URL} 并人工比对响应"
        ),
        example="上传 → {TMP_DIR}/{UPLOAD_NAME} → {REQUEST_URL}",
        risk_note=RACE_RISK,
    ),
    make_transform(
        id="race_htaccess_swap",
        name=".htaccess 替换竞争",
        category=CATEGORY,
        description="生成配置替换窗口的人工操作序列；不生成并发脚本。",
        applicable_when=["race_possible", "htaccess_allowed", "apache_only"],
        parser_scope=["apache", "php", "generic"],
        fn=_step(
            "上传 .htaccess 骨架到被允许的目录；上传目标图片名文件；"
            "在清理/替换窗口内访问 {REQUEST_URL} 并人工确认处理器变化"
        ),
        example=".htaccess 上传 → shell.jpg 上传 → {REQUEST_URL}",
        risk_note=RACE_RISK,
    ),
    make_transform(
        id="race_upload_concurrent",
        name="上传与访问并发序列",
        category=CATEGORY,
        description="给出“上传 A / 访问 B”的人工并发验证顺序；不提供并发工具。",
        applicable_when=["race_possible"],
        parser_scope=ALL_PARSERS,
        fn=_step(
            "由人工同时安排两个授权操作：上传 A → {UPLOAD_PATH}，访问 B → {REQUEST_URL}；"
            "记录时间窗口与响应差异（工具不构造并发请求）"
        ),
        example="上传 A 与访问 B 的人工时间窗口",
        risk_note=RACE_RISK,
    ),
    make_transform(
        id="race_before_delete",
        name="删除前访问序列",
        category=CATEGORY,
        description="生成“上传 → 取得引用 → 删除前访问”的验证骨架。",
        applicable_when=["race_possible"],
        parser_scope=ALL_PARSERS,
        fn=_step(
            "上传到 {UPLOAD_PATH} 并取得临时引用 {TEMP_PATH}；"
            "在其被删除前访问 {REQUEST_URL}；人工确认响应是否来自临时文件"
        ),
        example="上传 → {TEMP_PATH} → 删除前访问 {REQUEST_URL}",
        risk_note=RACE_RISK,
    ),
]
