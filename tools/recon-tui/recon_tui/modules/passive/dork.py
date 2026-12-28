"""搜索引擎 dork 骨架：仅展示与复制，不自动调用任何搜索引擎。"""
from __future__ import annotations


def dork_skeletons(domain: str) -> list[str]:
    domain = (domain or "example.com").strip()
    base = '"{}"'.format(domain)
    return [
        f'site:{domain}',
        f'site:{domain} inurl:admin',
        f'site:{domain} inurl:login',
        f'site:{domain} intitle:"index of"',
        f'site:{domain} ext:pdf OR ext:doc OR ext:xlsx',
        f'site:{domain} inurl:api OR inurl:swagger OR inurl:graphql',
        f'site:{domain} "password" OR "api_key" OR "token"',
        f'"{domain}" -site:{domain}',
        f'site:{domain} inurl:backup OR inurl:.git OR inurl:.env',
        f'site:{domain} intitle:"dashboard" OR intitle:"console"',
        f'"{base}" filetype:env OR filetype:sql',
        f'site:github.com "{domain}" "password"',
    ]
