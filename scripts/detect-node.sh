#!/bin/bash
# ============================================================================
#  detect-node.sh —— 选择一个可用的 Node.js 运行时
# ============================================================================
#  DSH 0.3.0-rc.4 的 engines.node 为 `^24.22.3 || >=26.13.1`：
#    - 24.x 必须 >= 24.22.3；
#    - 25.x 不受支持（^24.22.3 只覆盖 24.x，>=26.13.1 不包含 25.x）；
#    - 26.x 必须 >= 26.13.1；27+ 接受。
#  另外 DSH 0.2.1-rc.2 起依赖 `import.meta.main`（Node 24.2.0+ 才有），
#  低于该特性时 dsh 的 CLI 入口与沙箱 runner 会静默不执行，表现为「启动了
#  但什么也没发生」。所以这里既做版本号筛选，也做 import.meta.main 特性探测。
#
#  探测顺序：
#    1. 应用内置运行时（若本包带了 runtime/node）
#    2. fnOS 应用中心安装的 nodejs 应用（路径因版本/安装位置而异，用 glob + find）
#    3. 系统 PATH 与常见位置
#
#  输出：可用 Node 的绝对路径；找不到时输出空并返回 1。
#
#  注意：本脚本可能被手动执行，那时 TRIM_APPDEST 不存在。
#  set -u 下直接引用会崩，所以先用默认值兜底。
# ============================================================================

set -u

APP_DEST="${TRIM_APPDEST:-}"
if [ -z "${APP_DEST}" ]; then
    SELF_DIR=$(cd "$(dirname "$0")" 2>/dev/null && pwd)
    if [ -n "${SELF_DIR}" ] && [ -d "${SELF_DIR}/.." ]; then
        APP_DEST=$(cd "${SELF_DIR}/.." && pwd)
    else
        APP_DEST=/var/apps/DeepSeekHarness
    fi
fi

FEATURE_PROBE='process.stdout.write(typeof import.meta.main === "boolean" ? "yes" : "no")'

# 判断一个 node 可执行文件是否满足要求。
# 先看版本号（快速排除 22/20 这类明显不够的），再做 import.meta.main 特性探测。
is_usable() {
    local bin="$1"
    [ -n "${bin}" ] || return 1
    [ -x "${bin}" ] || return 1

    # 版本号筛选：与 DSH 0.3 的 engines.node（^24.22.3 || >=26.13.1）保持一致。
    # v24.x：次版本 >22，或次版本 ==22 且补丁 >=3；
    # v25.x：拒绝；v26.x：次版本 >13，或次版本 ==13 且补丁 >=1；v27+：接受。
    local version
    version=$("${bin}" --version 2>/dev/null) || return 1
    case "${version}" in
        v24.*|v25.*|v26.*|v27.*|v28.*|v29.*|v3[0-9].*) ;;
        *) return 1 ;;
    esac
    local major minor patch
    local rest=${version#v}
    major=${rest%%.*}
    rest=${rest#*.}
    minor=${rest%%.*}
    patch=${rest#*.}
    patch=${patch%%[!0-9]*}
    case "${major}" in ''|*[!0-9]*) return 1 ;; esac
    case "${minor}" in ''|*[!0-9]*) minor=0 ;; esac
    case "${patch}" in ''|*[!0-9]*) patch=0 ;; esac
    if [ "${major}" -eq 24 ]; then
        if [ "${minor}" -lt 22 ]; then return 1; fi
        if [ "${minor}" -eq 22 ] && [ "${patch}" -lt 3 ]; then return 1; fi
    elif [ "${major}" -eq 25 ]; then
        return 1
    elif [ "${major}" -eq 26 ]; then
        if [ "${minor}" -lt 13 ]; then return 1; fi
        if [ "${minor}" -eq 13 ] && [ "${patch}" -lt 1 ]; then return 1; fi
    elif [ "${major}" -lt 27 ]; then
        return 1
    fi

    # 特性探测：用 --input-type=module 从 stdin 执行，不落盘。
    local result
    result=$(printf '%s' "${FEATURE_PROBE}" | "${bin}" --input-type=module - 2>/dev/null)
    [ "${result}" = "yes" ]
}

# ── 候选列表 ────────────────────────────────────────────────────────────────
# fnOS 的 nodejs 应用可能装在任意存储空间（/vol1 /vol2 ...），
# 也可能用不同的 appname（nodejs_v24 / nodejs / nodejs24）。
# 硬编码单一路径不可靠，这里用 glob 展开 + find 兜底。

candidates=""

# 1) 应用内置运行时
candidates="${candidates} ${APP_DEST}/runtime/node/bin/node"

# 2) fnOS nodejs 应用：/var/apps/nodejs*/target/bin/node
for f in /var/apps/nodejs*/target/bin/node /var/apps/nodejs*/bin/node; do
    [ -e "$f" ] && candidates="${candidates} ${f}"
done

# 3) 直接扫描各存储空间的 @appcenter（fnOS 应用实际落盘位置）
for f in /vol*/@appcenter/nodejs*/target/bin/node; do
    [ -e "$f" ] && candidates="${candidates} ${f}"
done

# 4) PATH 与常见系统位置
path_node=$(command -v node 2>/dev/null || true)
[ -n "${path_node}" ] && candidates="${candidates} ${path_node}"
candidates="${candidates} /usr/local/bin/node /usr/bin/node /opt/node/bin/node"

# 5) 最后兜底：find 一次（限定深度，避免在 NAS 上扫全盘）
#    不写死 /vol1 /vol2 —— 用 /vol* 展开覆盖任意卷号（/vol1、/vol5、/vol10…）。
#    之前写死 /vol1 和 /vol2 时，装在 /vol5 的 nodejs 应用探测不到，
#    表现就是「明明装了 Node.js v24，应用仍报找不到运行时」。
vol_roots=$(for v in /vol*/@appcenter; do [ -d "${v}" ] && printf '%s ' "${v}"; done)
found=$(find /var/apps ${vol_roots} /usr/local /opt \
    -maxdepth 4 -type f -name node -perm -u+x 2>/dev/null | head -20)
for f in ${found}; do
    candidates="${candidates} ${f}"
done

# ── 逐个验证 ────────────────────────────────────────────────────────────────
for candidate in ${candidates}; do
    [ -n "${candidate}" ] || continue
    if is_usable "${candidate}"; then
        echo "${candidate}"
        exit 0
    fi
done

exit 1
