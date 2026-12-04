#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${SCRIPT_DIR}/out"
mkdir -p "${OUT_DIR}"

echo "[kernel-build] Сборка кэшируемого .deb ядра Linux 6.12 с CONFIG_TCP_AO=y (Debian trixie)..."
if [[ ! -f /usr/src/linux-source-6.12.tar.xz ]]; then
    echo "Требуется архив /usr/src/linux-source-6.12.tar.xz (пакет linux-source-6.12) для полной офлайн пересборки ядра." >&2
    exit 1
fi

WORK_DIR="${OUT_DIR}/build"
rm -rf "${WORK_DIR}"
mkdir -p "${WORK_DIR}"
tar -xf /usr/src/linux-source-6.12.tar.xz -C "${WORK_DIR}"
cd "${WORK_DIR}/linux-source-6.12"
cp /boot/config-"$(uname -r)" .config
./scripts/kconfig/merge_config.sh -m .config "${SCRIPT_DIR}/tcp_ao.config"
make olddefconfig
make -j"$(nproc)" bindeb-pkg LOCALVERSION=-fw-p0
mv ../*.deb "${OUT_DIR}/"
echo "[kernel-build] Готово: пакеты сохранены в ${OUT_DIR}"
