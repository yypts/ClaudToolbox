# bundle/dirsearch

源码仓库不提交二进制。`scripts/build.sh` 会先使用 `requirements-build.txt` 中的
`dirsearch==0.4.3.post1` 构建单文件可执行程序，再通过 PyInstaller 的 `DIRSEARCH_HELPER`
将其嵌入 `recon_tui/bundle/dirsearch/`。冻结运行时，`recon_tui/adapters/base.py`
会优先在该目录查找 `dirsearch`（Windows 为 `dirsearch.exe`）。

未嵌入或嵌入失败时，界面会显式显示“dirsearch 不可用”，等待用户确认后才允许切换到
内置降级模式，不会静默降级。
