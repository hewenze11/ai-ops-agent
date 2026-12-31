#!/usr/bin/env bash
# AI Ops 执行 Agent · 一条命令部署脚本
#
# 用法：
#   curl -fsSL https://github.com/hewenze11/ai-ops-agent/releases/latest/download/install.sh | bash
#
# 部署后请编辑配置文件：$AI_OPS_AGENT_DIR/agent.json
# 需要填入主服务注册资产时返回的 asset_id 与一次性 Token。
#
# 参数：-y/--yes 不交互；--no-hardening 不写资源保护；-d=/路径 安装目录

set -euo pipefail

# Release CI replaces this with the tag of the assets served alongside the script.
RELEASE_TAG=""
IMAGE_REPO="ghcr.io/hewenze11/ai-ops-agent"
DEFAULT_IMAGE="$IMAGE_REPO:${RELEASE_TAG:-latest}"
IMAGE="${AI_OPS_AGENT_IMAGE:-$DEFAULT_IMAGE}"
if [ -n "$RELEASE_TAG" ]; then
  RELEASE_URL="https://github.com/hewenze11/ai-ops-agent/releases/download/$RELEASE_TAG"
else
  RELEASE_URL="https://github.com/hewenze11/ai-ops-agent/releases/latest/download"
fi
RELEASE_BASE="${AI_OPS_AGENT_RELEASE_BASE:-$RELEASE_URL}"
INSTALL_DIR="${AI_OPS_AGENT_DIR:-/opt/ai-ops-agent}"
ASSUME_YES=0
HARDENING=1

for arg in "$@"; do
  case "$arg" in
    -y|--yes) ASSUME_YES=1 ;;
    --no-hardening) HARDENING=0 ;;
    -d=*|--dir=*) INSTALL_DIR="${arg#*=}" ;;
    -h|--help) sed -n '2,/^set -euo/p' "$0" | sed -e 's/^# \{0,1\}//' -e '/^set -euo/d'; exit 0 ;;
  esac
done

c_reset=$'\033[0m'; c_ok=$'\033[32m'; c_warn=$'\033[33m'; c_err=$'\033[31m'; c_info=$'\033[36m'
say(){ printf '%s\n' "$*"; }
ok(){ printf '%s✓%s %s\n' "$c_ok" "$c_reset" "$*"; }
warn(){ printf '%s!%s %s\n' "$c_warn" "$c_reset" "$*"; }
err(){ printf '%s✗%s %s\n' "$c_err" "$c_reset" "$*" >&2; }
step(){ printf '\n%s==> %s%s\n' "$c_info" "$*" "$c_reset"; }

ask_yes_no() {
  if [ "$ASSUME_YES" -eq 1 ]; then return 0; fi
  local reply tty_fd
  if ! { exec {tty_fd}</dev/tty; } 2>/dev/null; then
    warn "非交互环境，默认不安装：$1"; return 1
  fi
  printf '%s [y/N] ' "$1" >&2
  read -r reply <&"$tty_fd" || true
  exec {tty_fd}<&-
  case "$reply" in [yY]|[yY][eE][sS]) return 0 ;; *) return 1 ;; esac
}
require_sudo() {
  if [ "$(id -u)" -eq 0 ]; then SUDO=""; return; fi
  if command -v sudo >/dev/null 2>&1; then SUDO="sudo"; return; fi
  err "需要 root 权限创建 $INSTALL_DIR，且系统没有 sudo。"; exit 1
}

step "检查运行环境"
missing=()
command -v docker >/dev/null 2>&1 && ok "docker 已安装" || { warn "缺少 docker"; missing+=("docker"); }
if command -v docker >/dev/null 2>&1; then
  docker compose version >/dev/null 2>&1 && ok "docker compose v2 已安装" || { warn "缺少 compose v2"; missing+=("compose"); }
fi
if printf '%s\n' "${missing[@]:-}" | grep -q docker; then
  warn "自动安装 Docker 会修改系统软件源并需要 root。"
  if ask_yes_no "是否现在自动安装 Docker（官方 get.docker.com 脚本）？"; then
    require_sudo; curl -fsSL https://get.docker.com | $SUDO sh; $SUDO systemctl enable --now docker || true
  else
    err "请先手动安装 Docker Engine + Compose v2。"; exit 1
  fi
fi
require_sudo
$SUDO docker compose version >/dev/null 2>&1 || { err "缺少 Docker Compose v2，请先安装后重跑。"; exit 1; }
$SUDO docker info >/dev/null 2>&1 || { err "Docker 守护进程不可用，请启动后重跑。"; exit 1; }

step "准备镜像 $IMAGE"
[[ "$IMAGE" =~ ^[a-zA-Z0-9./:@_-]+$ ]] || { err "镜像引用格式无效。"; exit 1; }
if $SUDO docker image inspect "$IMAGE" >/dev/null 2>&1; then
  ok "本机已有该镜像"
elif timeout 900 $SUDO docker pull "$IMAGE"; then
  ok "镜像拉取完成"
elif [ "$IMAGE" = "$DEFAULT_IMAGE" ]; then
  step "镜像仓库拉取失败，改用发布包"
  FALLBACK_DIR="$(mktemp -d)"
  trap 'rm -rf -- "$FALLBACK_DIR"' EXIT
  asset=ai-ops-agent-image.tar.gz
  if ! curl -fL --retry 3 --retry-delay 2 -# -o "$FALLBACK_DIR/$asset" "$RELEASE_BASE/$asset" ||
     ! curl -fsSL --retry 3 -o "$FALLBACK_DIR/$asset.sha256" "$RELEASE_BASE/$asset.sha256"; then
    err "镜像文件或校验文件下载失败。"; exit 1
  fi
  if ! read -r expected _ < "$FALLBACK_DIR/$asset.sha256" || ! [[ "$expected" =~ ^[0-9a-fA-F]{64}$ ]]; then
    err "发布包校验文件无效。"; exit 1
  fi
  if ! (cd "$FALLBACK_DIR" && printf '%s  %s\n' "$expected" "$asset" | sha256sum --check --status); then
    err "发布包镜像 SHA-256 校验失败。"; exit 1
  fi
  load_out="$($SUDO docker load -i "$FALLBACK_DIR/$asset")" || { err "镜像导入失败。"; exit 1; }
  loaded="$(printf '%s\n' "$load_out" | awk '/^Loaded image: /{print $3}')"
  if [ -n "$RELEASE_TAG" ]; then
    [ "$loaded" = "$IMAGE" ] || { err "发布包内镜像不匹配：应为 $IMAGE"; exit 1; }
  else
    [[ "$loaded" == "$IMAGE_REPO":v* && "$loaded" =~ ^[a-zA-Z0-9./:_-]+$ ]] || { err "发布包内镜像不是 Agent 的版本标签。"; exit 1; }
    IMAGE="$loaded"
  fi
  $SUDO docker image inspect "$IMAGE" >/dev/null 2>&1 || { err "导入后找不到镜像 $IMAGE"; exit 1; }
  ok "镜像已导入（$IMAGE）"
else
  err "指定镜像拉取失败：$IMAGE"; exit 1
fi

step "准备专属目录 $INSTALL_DIR"
if [ ! -e "$INSTALL_DIR" ]; then
  $SUDO install -d -m 700 -o 10001 -g 10001 "$INSTALL_DIR"
fi
for folder in journal work logs; do
  if [ ! -d "$INSTALL_DIR/$folder" ]; then
    $SUDO install -d -m 700 -o 10001 -g 10001 "$INSTALL_DIR/$folder"
  fi
done
ok "journal / work / logs 已就绪"

cfg="$INSTALL_DIR/agent.json"
if [ -f "$cfg" ]; then
  ok "配置文件已存在，保留不覆盖：$cfg"
else
  $SUDO tee "$cfg" >/dev/null <<'EOF'
{
  "_说明": "AI Ops 执行 Agent 配置。删掉本行注释字段不影响运行。",
  "asset_id": "在此填入主服务注册资产后返回的资产ID",
  "controllers": [
    {
      "name": "main",
      "url": "http://127.0.0.1:8765",
      "token": "在此填入该资产的一次性Agent Token",
      "enabled": true
    }
  ],
  "allowed_users": ["aiops"],
  "journal_dir": "/var/lib/ai-ops-agent",
  "allow_loopback_http": true
}
EOF
  $SUDO chown 10001:10001 "$cfg"; $SUDO chmod 600 "$cfg"
  ok "已生成配置文件：$cfg（含示例与提示）"
fi

step "写入 Compose 文件"
sed "s|__AI_OPS_AGENT_IMAGE__|$IMAGE|" <<'EOF' | $SUDO tee "$INSTALL_DIR/docker-compose.yml" >/dev/null
services:
  agent:
    image: ${AI_OPS_AGENT_IMAGE:-__AI_OPS_AGENT_IMAGE__}
    restart: unless-stopped
    init: true
    network_mode: host
    volumes:
      - ./agent.json:/etc/ai-ops-agent/config.json:ro
      - ./journal:/var/lib/ai-ops-agent
      - ./work:/home/aiops
      - ./logs:/var/log/ai-ops
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    logging:
      driver: json-file
      options: { max-size: "10m", max-file: "3" }
EOF
ok "已写入 docker-compose.yml"

# Same reasoning as the control plane: weights, not quotas, and an override file
# so nobody has to remember an extra -f later. The agent is the thing that
# reports pressure, so it has to outlive the pressure it reports.
OVERRIDE="$INSTALL_DIR/docker-compose.override.yml"
if [ "$HARDENING" -eq 1 ]; then
  $SUDO tee "$OVERRIDE" >/dev/null <<'EOF'
services:
  agent:
    oom_score_adj: -900
    mem_reservation: 64m
    # Docker converts shares to cgroup v2 cpu.weight non-linearly
    # (1024 -> 100, 2048 -> 174); 2432 is what actually lands on 2x.
    cpu_shares: 2432
    blkio_config:
      weight: 30        # -> io.weight ~203 on cgroup v2
EOF
  if $SUDO docker compose --project-directory "$INSTALL_DIR" -f "$INSTALL_DIR/docker-compose.yml" -f "$OVERRIDE" config -q >/dev/null 2>&1; then
    ok "已启用资源保护：OOM 优先级 -900、CPU/IO 权重 2 倍、内存软下限 64M"
  else
    $SUDO mv "$OVERRIDE" "$OVERRIDE.unsupported"
    warn "当前 Docker/Compose 不支持这些参数，已跳过资源保护（不影响使用）"
  fi
else
  $SUDO rm -f "$OVERRIDE"
  ok "已按 --no-hardening 跳过资源保护"
fi

step "下一步"
warn "请先编辑 $cfg 填入 asset_id 与 Token，然后执行："
say "  同机部署使用 http://127.0.0.1:8765（按主服务实际端口修改）；远程主服务必须使用 HTTPS。"
say "  容器版默认只访问容器内的文件与账号，不代表宿主机权限。"
printf '  sudo docker compose --project-directory %q up -d --pull never\n' "$INSTALL_DIR"
say ""
printf '  查看日志：sudo docker compose --project-directory %q logs -f agent\n' "$INSTALL_DIR"
say "  配置文件：$cfg"
