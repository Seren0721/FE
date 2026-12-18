#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

COPY_MODE=false
TARGET_DIR="${HOME}/.local/bin"

for arg in "$@"; do
  case "$arg" in
    --copy)
      COPY_MODE=true
      ;;
    -h|--help)
      cat <<'USAGE'
用法: ./scripts/install-cli.sh [目标目录] [--copy]

构建 release 版 FE CLI (target/release/fe) 并安装到全局命令目录：
  - 默认目标目录: ~/.local/bin (默认软链接，重新编译后自动生效)
  - 指定其他目录: ./scripts/install-cli.sh /usr/local/bin
  - 复制二进制而非软链接: ./scripts/install-cli.sh --copy
USAGE
      exit 0
      ;;
    *)
      TARGET_DIR="$arg"
      ;;
  esac
done

echo "[1/2] 构建 FE CLI release 二进制 (cargo build --release --offline --bin fe)..."
cargo build --release --offline --bin fe

BIN_SRC="$ROOT/target/release/fe"
if [[ ! -x "$BIN_SRC" ]]; then
  echo "错误: 未找到构建产物 $BIN_SRC" >&2
  exit 1
fi

mkdir -p "$TARGET_DIR"
DEST="$TARGET_DIR/fe"

if [[ "$COPY_MODE" == "true" ]]; then
  cp -f "$BIN_SRC" "$DEST"
  chmod +x "$DEST"
  echo "[2/2] 已复制安装: $DEST"
else
  ln -sf "$BIN_SRC" "$DEST"
  echo "[2/2] 已创建软链接: $DEST -> $BIN_SRC"
fi

echo "验证版本: $("$DEST" --version)"

case ":${PATH}:" in
  *":${TARGET_DIR}:"*)
    echo "就绪！现在可在任意目录直接运行: fe --help"
    ;;
  *)
    echo ""
    echo "提示: ${TARGET_DIR} 尚未加入当前 PATH，可执行以下命令启用全局 fe 命令:"
    echo "  echo 'export PATH=\"${TARGET_DIR}:\$PATH\"' >> ~/.zshrc && source ~/.zshrc"
    ;;
esac
