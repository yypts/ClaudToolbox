"""PyInstaller 辅助入口：将 dirsearch 打包为单文件可执行程序，供主程序嵌入。"""
from dirsearch.dirsearch import main

if __name__ == "__main__":
    main()
