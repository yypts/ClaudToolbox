"""Curated combination strategies (>= 15 presets)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class StrategyPreset:
    id: str
    name: str
    description: str
    chain_label: str
    technique_ids: tuple[str, ...]
    applicable_when: tuple[str, ...] = ()
    note: str = ""
    concept_only: bool = False

    def searchable_text(self) -> str:
        return " ".join(
            (
                self.id,
                self.name,
                self.description,
                self.chain_label,
                " ".join(self.technique_ids),
                " ".join(self.applicable_when),
                self.note,
            )
        )


def load_strategies() -> list[StrategyPreset]:
    return [
        StrategyPreset(
            "basic_probe",
            "基础探测",
            "先确认输出点与上下文：使用上下文探测骨架与建议的闭合方式，不叠加变形。",
            "上下文探测骨架 → 上下文包装",
            (),
            ("dom_sink_whitelist",),
            "探测阶段不自动替换；模板面板中的探测骨架由用户手动插入。",
            True,
        ),
        StrategyPreset(
            "no_quote_no_space",
            "无引号无空格",
            "引号与空格都被过滤时：自闭合标签 → / 分隔 → 无引号属性。",
            "自闭合标签 → / 分隔 → 无引号属性",
            ("tag_self_closing", "enc_space_slash", "tag_attr_unquoted"),
            ("filter_quotes", "filter_space"),
            "无引号属性值不能含空白/引号/=/</>；含空格的 JS 代码会被截断。",
        ),
        StrategyPreset(
            "no_script_keyword",
            "无 script 关键字",
            "script 被过滤时：改用非 script 标签、事件处理器与编码。",
            "非 script 标签 → 事件处理器 → 编码",
            ("tag_non_script_img", "enc_mixed_case_event", "enc_html_decimal"),
            ("filter_script_keyword",),
            "事件载体仍受 CSP/事件属性白名单影响；编码后的标签是否被解析取决于所在上下文。",
        ),
        StrategyPreset(
            "no_parens",
            "无 ()",
            "圆括号被过滤时：模板字面量/反引号调用以及 eval 占位骨架。",
            "模板字面量 → 反引号 → eval 占位",
            ("enc_paren_template", "enc_backtick_call", "enc_eval_comma"),
            ("filter_parens",),
            "标签模板调用语义与普通调用不同；eval 是否可用取决于 CSP unsafe-eval 与运行时。",
        ),
        StrategyPreset(
            "no_on_keyword",
            "无 on 关键字",
            "on 关键字被过滤时：标签变体 → SVG 命名空间 → 事件名编码。",
            "标签变体 → SVG 命名空间 → 编码事件名",
            ("tag_svg_namespace", "enc_mixed_case_event", "enc_html_hex"),
            ("filter_on_keyword",),
            "大小写/实体对 HTML 属性名白名单无效时需回到解析器差异与 sink 分析。",
        ),
        StrategyPreset(
            "short_length",
            "短长度优先",
            "长度受限时优先最短 SVG/事件载体、压缩空白与短 JS 调用。",
            "最短标签/事件 → 压缩空白 → 最短 JS 占位",
            ("tag_minimal_svg", "enc_space_slash", "enc_backtick_call"),
            ("filter_length_limit",),
            "请以实际长度上限为准；最短形态省略引号/空格，可能被空白或特殊字符截断。",
        ),
        StrategyPreset(
            "double_url",
            "双重 URL 编码",
            "参数存在双重解码时：单次 URL 编码 → 双重编码。",
            "URL 编码 → 双重编码",
            ("enc_url_single", "enc_url_double"),
            ("filter_url_encoding",),
            "链路只解码一次时双重编码会变成字面百分号；先确认解码次数。",
        ),
        StrategyPreset(
            "html_entity_all",
            "HTML 实体全编码",
            "实体绕过：十进制实体 → 补零 → 无分号。",
            "十进制实体 → 补零 → 无分号",
            ("enc_html_decimal", "enc_html_entity_pad", "enc_html_nosemi"),
            ("filter_entity_encoding", "filter_close_tag"),
            "属性值中无分号数字实体后跟字母/数字/= 时可能不还原。",
        ),
        StrategyPreset(
            "protocol_bypass",
            "协议绕过",
            "javascript: 被过滤时：data: 变体 → Base64 → 协议相对解析差异。",
            "data: 变体 → Base64 → 协议相对",
            ("proto_data_html_prefix", "enc_data_html_base64", "proto_scheme_relative_js"),
            ("filter_javascript_scheme", "filter_data_scheme"),
            "data: 顶层导航受限；协议相对组合在现代 URL 解析器中通常不成立，仅作对照。",
        ),
        StrategyPreset(
            "svg_carrier",
            "SVG 载体链",
            "图片/上传场景：SVG 命名空间 → onload 事件 → 编码。",
            "SVG 命名空间 → onload → 编码",
            ("tag_svg_onload", "enc_mixed_case_event", "enc_html_hex"),
            ("tag_blacklist", "filter_on_keyword"),
            "SVG 的脚本能力取决于嵌入上下文（img 通常不执行）、CSP 与清洗器。",
        ),
        StrategyPreset(
            "iframe_srcdoc_chain",
            "iframe srcdoc 链",
            "嵌套上下文：srcdoc → 嵌套 HTML → 编码。",
            "srcdoc → 嵌套 HTML → 编码",
            ("tag_iframe_srcdoc", "enc_mixed_case_tag", "enc_html_decimal"),
            ("filter_event_handlers", "dom_sink_whitelist"),
            "srcdoc 继承父 CSP；sandbox 未给 allow-scripts 时不执行；编码后嵌套解析需验证。",
        ),
        StrategyPreset(
            "mxss_parse_chain",
            "mXSS 解析链",
            "解析差异：命名空间切换 → noscript/style 差异结构。",
            "命名空间切换 → noscript/style 差异",
            ("tag_mathml_namespace", "mxss_noscript_breakout", "mxss_style_breakout"),
            ("dom_sink_whitelist", "filter_waf_regex"),
            "mXSS 可达性依赖解析器与清洗器版本；需进入 innerHTML/序列化-再解析链路。",
        ),
        StrategyPreset(
            "dom_sink_chain",
            "DOM sink 链",
            "DOM 注入场景：sink 占位 → 编码 → 标签变体。",
            "sink 占位 → 编码 → 标签变体",
            ("tag_non_script_img", "enc_html_decimal", "enc_space_slash"),
            ("dom_sink_whitelist", "framework_autoescape"),
            "innerHTML 中的 <script> 不执行；编码后的标签能否被再次解析取决于 sink 与框架。",
        ),
        StrategyPreset(
            "framework_autoescape_chain",
            "框架自动转义链",
            "框架场景：先识别 raw sink，再用双层编码/JS 转义骨架对照。",
            "sink 占位 → 双层编码 → JS 转义",
            ("enc_html_entity_pad", "enc_url_double", "enc_js_unicode"),
            ("framework_autoescape", "filter_attr_encoding"),
            "React/Vue/Angular 默认转义；只有明确 raw sink 才可能进入解析路径，本工具不提供自动绕过。",
        ),
        StrategyPreset(
            "csp_hint_chain",
            "CSP 提示链",
            "CSP 场景：非内联向量 → 外部资源占位 → nonce 提示（仅知识索引）。",
            "非内联向量 → 外部资源占位 → nonce 提示",
            (),
            ("csp_restrictions",),
            "不生成外部资源或 nonce 绕过链；请核对 script-src/nonce/strict-dynamic/object-src/base-uri 等指令。",
            True,
        ),
        StrategyPreset(
            "multi_browser_probe_chain",
            "多浏览器探测链",
            "浏览器未知时依次置换 HTML/SVG/MathML/属性边界/mXSS 差异骨架。",
            "HTML 文本 → SVG → MathML → 属性边界 → mXSS 差异骨架",
            (),
            ("filter_waf_regex",),
            "只生成对照顺序提示，不自动执行；请在每个浏览器中手动确认解析结果。",
            True,
        ),
    ]


__all__ = ["StrategyPreset", "load_strategies"]
