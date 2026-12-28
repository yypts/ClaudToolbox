"""Cross-server, Tomcat and content-handling notes."""

from __future__ import annotations

from .base import ParserNote, ParserProfile

PROFILE = ParserProfile(
    id="generic",
    label="通用 / 跨解析器",
    summary="与具体 HTTP 服务器解耦的解析差异：内容嗅探、二次渲染与 Tomcat JSP 映射。",
)

NOTES = [
    ParserNote(
        id="image_rerender",
        title="图片二次渲染（GD / ImageMagick）",
        parser_scope=["generic", "php", "apache", "nginx"],
        related_assumptions=["image_rerender"],
        summary="上传组件若用 GD/ImageMagick 重新编码图片，会重写文件结构；附加在图片尾部的字节与多数元数据通常被丢弃。",
        mechanism="重新编码只保留解码后的像素（或在配置下部分元数据），不保留任意尾部数据。GIF 注释、JPEG EXIF、PNG tEXt 与 LSB 的保留程度各不相同。",
        verification="在授权环境用与目标相同的库/版本重编码一个仅含占位标记的文件，再比对重编码前后的字节与元数据。",
        limitation="本工具不生成真实图片、不执行渲染；是否保留只能由目标实际处理链验证。",
        skeleton="[SECOND_RENDER_KEEP]{PAYLOAD}[/SECOND_RENDER_KEEP]\n# 记录重编码前后标记是否仍存在",
    ),
    ParserNote(
        id="content_sniffing_nosniff",
        title="内容嗅探与 X-Content-Type-Options: nosniff",
        parser_scope=["generic"],
        related_assumptions=["nosniff_enabled"],
        summary="浏览器可能按内容嗅探响应，但 X-Content-Type-Options: nosniff 会禁止把声明为非脚本/非 HTML 的响应按这些类型执行。",
        mechanism="该响应头只影响浏览器侧的 MIME 嗅探，不会改变服务器端解析器（PHP/IIS 等）的处理方式；服务端可能独立输出 Content-Disposition/Content-Type。",
        verification="在授权浏览器环境查看响应头与 devtools 中实际使用的 MIME/执行上下文；区分客户端与服务端解析。",
        limitation="启用 nosniff 时图片头 + HTML/SVG 的浏览器侧利用通常失效；本工具不探测响应头。",
        skeleton="X-Content-Type-Options: nosniff\nContent-Disposition: attachment",
    ),
    ParserNote(
        id="tomcat_jspx",
        title="Tomcat *.jspx 映射",
        parser_scope=["generic", "apache"],
        related_assumptions=["filename_regex_block"],
        summary="Tomcat 的 Jasper 默认映射 *.jsp 与 *.jspx；*.jspx 是 XML 语法的 JSP 文档，其他 JSP 片段扩展名通常不由容器直接执行。",
        mechanism="是否处理 *.jspx 取决于 conf/web.xml 的 JspServlet 映射与 webapp 配置。Apache httpd 本身不解析 JSP，只有转发到 Tomcat 等容器才会执行。",
        verification="在授权环境核对 Tomcat 版本、web.xml/应用配置中的 jsp servlet mapping，以及前端服务器是否把请求转给 Tomcat。",
        limitation="本工具不判定目标是否部署 Tomcat，也不对 Apache/Nginx 单独假定 JSP 解析。",
        skeleton="<url-pattern>*.jspx</url-pattern>\n<!-- XML 语法 JSP 骨架，不含完整可执行内容 -->",
    ),
]
