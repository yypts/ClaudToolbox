#!/usr/bin/env bash
# Build and install ClaudToolbox as a Flatpak for the current user.
#
# Usage:
#   ./packaging/build-flatpak.sh            # build + install into --user
#   ./packaging/build-flatpak.sh --bundle   # additionally export a .flatpak bundle
set -euo pipefail

APP_ID="org.claudtool.ClaudToolbox"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANIFEST="$ROOT/packaging/$APP_ID.yaml"
BUILD_ROOT="$ROOT/build/flatpak"
REPO="$BUILD_ROOT/repo"
STATE="$BUILD_ROOT/state"
BUILD_DIR="$BUILD_ROOT/build"

if ! command -v flatpak >/dev/null 2>&1; then
  echo "错误：未找到 flatpak，请先安装 flatpak（以及 flatpak-builder）。" >&2
  exit 1
fi
if ! command -v flatpak-builder >/dev/null 2>&1; then
  echo "错误：未找到 flatpak-builder，请先安装 flatpak-builder。" >&2
  exit 1
fi

if ! flatpak remotes --show-disabled 2>/dev/null | awk '{print $1}' | grep -qx flathub; then
  echo "==> 添加 flathub 远程仓库（--user）"
  flatpak remote-add --if-not-exists --user flathub \
    https://flathub.org/repo/flathub.flatpakrepo
fi

echo "==> 安装 org.freedesktop.{Platform,Sdk} 24.08（如尚未安装）"
flatpak install --user --noninteractive -y flathub \
  org.freedesktop.Platform//24.08 org.freedesktop.Sdk//24.08

echo "==> flatpak-builder 构建并安装 $APP_ID"
mkdir -p "$BUILD_ROOT"
flatpak-builder --user --install --force-clean \
  --repo="$REPO" --state-dir="$STATE" \
  "$BUILD_DIR" "$MANIFEST"

if [[ "${1:-}" == "--bundle" ]]; then
  BUNDLE="$ROOT/$APP_ID.flatpak"
  echo "==> 导出单文件 bundle：$BUNDLE"
  flatpak build-bundle "$REPO" "$BUNDLE" "$APP_ID"
fi

echo "==> 完成。启动方式："
echo "    flatpak run $APP_ID"
echo "    或在桌面应用菜单中搜索 ClaudToolbox"
