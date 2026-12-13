#!/usr/bin/env bash
#
# Bestin Cloud - Home Assistant 커스텀 컴포넌트 설치 스크립트
#
# 기본적으로 sudo 권한으로 실행되며, 대상 경로를 생략하면 인터랙티브 CLI로 입력받습니다.
#
# 사용법:
#   ./install.sh                                  인터랙티브 모드로 설치
#   ./install.sh <HA_CONFIG_DIR>                  호스트 HA config 디렉터리에 설치
#   ./install.sh --container <NAME>               실행 중인 Docker 컨테이너에 설치
#   HA_CONFIG=/path ./install.sh                  환경변수로 config 경로 지정
#
# 옵션:
#   --container <NAME>   실행 중인 HA Docker 컨테이너에 docker cp로 설치
#   --restart <NAME>     설치 후 'docker restart <NAME>' 실행
#   --restart compose    설치 후 'docker compose restart' 실행
#   --no-backup          기존 bestin_cloud 백업 생략 (기본은 .bestin_cloud_backups/에 백업)
#   --no-sudo            sudo 자동 승격 비활성화 (현재 사용자 권한으로 실행)
#   -h, --help           도움말 출력
#
# 예:
#   ./install.sh
#   ./install.sh /opt/homeassistant/config --restart compose
#   ./install.sh --container homeassistant --restart homeassistant
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$SCRIPT_DIR/custom_components/bestin_cloud"
DOMAIN="bestin_cloud"

info() { printf '\033[32m[설치]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[주의]\033[0m %s\n' "$*"; }
die()  { printf '\033[31m[오류]\033[0m %s\n' "$*" >&2; exit 1; }

usage() { sed -n '2,/^set -euo/p' "$0" | sed 's/^#\{0,1\} \{0,1\}//; /^set -euo/d'; }

# 사전 옵션 확인: --help 는 sudo 없이 출력, --no-sudo 여부 판단
USE_SUDO=1
for arg in "$@"; do
  case "$arg" in
    -h|--help) usage; exit 0 ;;
    --no-sudo) USE_SUDO=0 ;;
  esac
done

# 기본 sudo 승격 (root가 아니고 --no-sudo가 지정되지 않은 경우)
if [ "$USE_SUDO" = "1" ] && [ "${EUID:-$(id -u)}" -ne 0 ]; then
  command -v sudo >/dev/null 2>&1 \
    || die "sudo 명령을 찾을 수 없습니다. root로 실행하거나 --no-sudo 옵션을 사용하세요."
  info "설치를 위해 sudo 권한을 요청합니다..."
  exec sudo -- "$0" "$@"
fi

MODE="dir"
TARGET="${HA_CONFIG:-}"
RESTART=""
BACKUP=1
INTERACTIVE=0

while [ $# -gt 0 ]; do
  case "$1" in
    --container) MODE="container"; TARGET="${2:-}"; shift 2 || die "--container 뒤에 컨테이너 이름이 필요합니다" ;;
    --restart)   RESTART="${2:-}"; shift 2 || die "--restart 뒤에 컨테이너 이름 또는 compose가 필요합니다" ;;
    --no-backup) BACKUP=0; shift ;;
    --no-sudo)   USE_SUDO=0; shift ;;
    -h|--help)   usage; exit 0 ;;
    -*)          die "알 수 없는 옵션: $1" ;;
    *)           TARGET="$1"; shift ;;
  esac
done

[ -f "$SRC/manifest.json" ] || die "컴포넌트 소스를 찾을 수 없습니다: $SRC"

expand_tilde() {
  local raw="$1"
  if [[ "$raw" == "~" || "$raw" == "~/"* ]]; then
    local user_home="$HOME"
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
      local sudo_home=""
      if command -v getent >/dev/null 2>&1; then
        sudo_home="$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6 || true)"
      elif [ -d "/Users/$SUDO_USER" ]; then
        sudo_home="/Users/$SUDO_USER"
      elif [ -d "/home/$SUDO_USER" ]; then
        sudo_home="/home/$SUDO_USER"
      fi
      [ -n "$sudo_home" ] && user_home="$sudo_home"
    fi
    printf '%s\n' "${user_home}${raw#\~}"
  else
    printf '%s\n' "$raw"
  fi
}

# 대상이 비어 있으면 인터랙티브 CLI로 입력받음
if [ -z "$TARGET" ]; then
  INTERACTIVE=1
  printf '\n=== Bestin Cloud (Home Assistant) 설치 마법사 ===\n\n'
  printf '설치 방식을 선택하세요:\n'
  printf '  [1] 호스트 Home Assistant config 디렉터리 경로 (기본값)\n'
  printf '  [2] 실행 중인 Docker 컨테이너에 직접 설치 (docker cp)\n'
  read -r -p '선택 [1/2] (기본 1): ' mode_choice || die "입력이 취소되었습니다"
  case "${mode_choice:-1}" in
    1)
      MODE="dir"
      read -r -p 'Home Assistant config 디렉터리 경로 (예: /opt/homeassistant/config): ' raw_target \
        || die "입력이 취소되었습니다"
      TARGET="$(expand_tilde "$raw_target")"
      ;;
    2)
      MODE="container"
      if command -v docker >/dev/null 2>&1; then
        printf '\n실행 중인 Docker 컨테이너:\n'
        docker ps --format '  - {{.Names}} ({{.Image}})' 2>/dev/null || true
        printf '\n'
      fi
      read -r -p 'Home Assistant Docker 컨테이너 이름 (예: homeassistant): ' TARGET \
        || die "입력이 취소되었습니다"
      ;;
    *)
      die "잘못된 선택입니다: $mode_choice"
      ;;
  esac

  if [ -z "$RESTART" ]; then
    printf '\n설치 후 Home Assistant 재시작 방식:\n'
    printf '  [1] 재시작 안 함 (직접 재시작, 기본값)\n'
    printf '  [2] docker compose restart\n'
    printf '  [3] docker restart <컨테이너명>\n'
    read -r -p '선택 [1/2/3] (기본 1): ' restart_choice || die "입력이 취소되었습니다"
    case "${restart_choice:-1}" in
      1) RESTART="" ;;
      2) RESTART="compose" ;;
      3)
        default_ctr=""
        [ "$MODE" = "container" ] && default_ctr="$TARGET"
        if [ -n "$default_ctr" ]; then
          read -r -p "재시작할 컨테이너 이름 [기본 $default_ctr]: " RESTART || die "입력이 취소되었습니다"
          RESTART="${RESTART:-$default_ctr}"
        else
          read -r -p '재시작할 컨테이너 이름: ' RESTART || die "입력이 취소되었습니다"
        fi
        ;;
      *) die "잘못된 선택입니다: $restart_choice" ;;
    esac
  fi
fi

[ -n "$TARGET" ] || die "설치 대상이 비어 있습니다. 도움말: $0 --help"
case "$TARGET" in
  -*) die "유효하지 않은 대상 이름입니다: $TARGET" ;;
esac
case "$RESTART" in
  -*) die "유효하지 않은 --restart 값입니다: $RESTART" ;;
esac

if [ "$MODE" = "dir" ]; then
  TARGET="$(expand_tilde "$TARGET")"
  [ -d "$TARGET" ] || die "config 디렉터리가 존재하지 않습니다: $TARGET"
  CONFIG_DIR="$(cd "$TARGET" && pwd)"
  case "$CONFIG_DIR" in
    /|/etc|/usr|/bin|/sbin|/lib|/var|/System|/Library)
      die "안전상 시스템 디렉터리에는 설치할 수 없습니다: $CONFIG_DIR"
      ;;
  esac
fi

if [ "$INTERACTIVE" = "1" ]; then
  printf '\n--- 설치 요약 ---\n'
  printf '  소스  : %s\n' "$SRC"
  printf '  방식  : %s\n' "$MODE"
  if [ "$MODE" = "dir" ]; then
    printf '  대상  : %s/custom_components/%s\n' "$CONFIG_DIR" "$DOMAIN"
  else
    printf '  대상  : %s:/config/custom_components/%s\n' "$TARGET" "$DOMAIN"
  fi
  printf '  백업  : %s\n' "$([ "$BACKUP" = "1" ] && echo "예 (.bestin_cloud_backups/)" || echo "아니오")"
  printf '  재시작: %s\n' "${RESTART:-안 함}"
  printf '\n'
  read -r -p '이 설정으로 설치할까요? [Y/n]: ' confirm || die "입력이 취소되었습니다"
  case "${confirm:-Y}" in
    Y|y|yes|YES) ;;
    *) info "설치를 취소했습니다."; exit 0 ;;
  esac
fi

do_restart() {
  [ -n "$RESTART" ] || return 0
  command -v docker >/dev/null 2>&1 || die "docker 명령을 찾을 수 없습니다"
  if [ "$RESTART" = "compose" ]; then
    info "docker compose restart 실행 중..."
    docker compose restart || warn "compose 재시작 실패 - 수동으로 재시작하세요"
  else
    info "docker restart $RESTART 실행 중..."
    docker restart "$RESTART" || warn "컨테이너 재시작 실패 - 수동으로 재시작하세요"
  fi
}

if [ "$MODE" = "container" ]; then
  command -v docker >/dev/null 2>&1 || die "docker 명령을 찾을 수 없습니다"
  docker inspect "$TARGET" >/dev/null 2>&1 || die "컨테이너를 찾을 수 없습니다: $TARGET"
  info "컨테이너 $TARGET 의 /config/custom_components 에 설치합니다"
  docker exec "$TARGET" mkdir -p -- /config/custom_components \
    || die "컨테이너 안 /config/custom_components 생성 실패 (config 마운트 경로 확인)"
  if [ "$BACKUP" = "1" ] && docker exec "$TARGET" test -d "/config/custom_components/$DOMAIN" 2>/dev/null; then
    TS="$(date +%Y%m%d%H%M%S)"
    BACKUP_DIR="/config/.${DOMAIN}_backups"
    info "기존 설치 백업: $BACKUP_DIR/$DOMAIN.$TS"
    docker exec "$TARGET" mkdir -p -- "$BACKUP_DIR" \
      || die "컨테이너 백업 디렉터리 생성 실패: $BACKUP_DIR"
    docker exec "$TARGET" mv -- "/config/custom_components/$DOMAIN" "$BACKUP_DIR/$DOMAIN.$TS" \
      || die "기존 설치 백업 실패 - 기존 설치를 보호하기 위해 중단합니다"
  fi
  docker exec "$TARGET" rm -rf -- "/config/custom_components/$DOMAIN"
  docker cp "$SRC" "$TARGET:/config/custom_components/$DOMAIN" \
    || die "docker cp 실패"
  docker exec "$TARGET" rm -rf -- "/config/custom_components/$DOMAIN/__pycache__" 2>/dev/null || true
  info "복사 완료"
  do_restart
else
  if [ ! -f "$CONFIG_DIR/configuration.yaml" ]; then
    warn "$CONFIG_DIR 에 configuration.yaml 이 없습니다 - HA config 루트가 맞는지 확인하세요"
    if [ "$INTERACTIVE" = "1" ]; then
      read -r -p '그래도 계속 설치할까요? [y/N]: ' force_no_cfg || die "입력이 취소되었습니다"
      case "${force_no_cfg:-N}" in
        Y|y|yes|YES) ;;
        *) info "설치를 취소했습니다."; exit 0 ;;
      esac
    fi
  fi
  DEST="$CONFIG_DIR/custom_components"
  mkdir -p -- "$DEST"
  if [ -d "$DEST/$DOMAIN" ]; then
    if [ "$BACKUP" = "1" ]; then
      TS="$(date +%Y%m%d%H%M%S)"
      BACKUP_DIR="$CONFIG_DIR/.${DOMAIN}_backups"
      info "기존 설치 백업: $BACKUP_DIR/$DOMAIN.$TS"
      mkdir -p -- "$BACKUP_DIR"
      mv -- "$DEST/$DOMAIN" "$BACKUP_DIR/$DOMAIN.$TS" \
        || die "기존 설치 백업 실패 - 기존 설치를 보호하기 위해 중단합니다"
    else
      rm -rf -- "$DEST/$DOMAIN"
    fi
  fi
  cp -R -- "$SRC" "$DEST/$DOMAIN"
  rm -rf -- "$DEST/$DOMAIN/__pycache__"
  chmod -R a+rX "$DEST/$DOMAIN"
  if [ "${EUID:-$(id -u)}" -eq 0 ]; then
    OWNER="$(stat -c '%u:%g' "$CONFIG_DIR" 2>/dev/null || stat -f '%u:%g' "$CONFIG_DIR" 2>/dev/null || true)"
    if [ -n "$OWNER" ]; then
      chown -R "$OWNER" "$DEST/$DOMAIN" 2>/dev/null || true
    fi
  fi
  info "설치 완료: $DEST/$DOMAIN"
  do_restart
fi

VERSION="$(sed -n 's/.*"version"[^"]*"\([^"]*\)".*/\1/p' "$SRC/manifest.json" | head -1)"
info "버전 $VERSION 설치됨"
cat <<'NEXT'

다음 단계:
  1) (재시작 안 했다면) Home Assistant를 재시작하세요.
  2) 설정 → 기기 및 서비스 → 통합 구성요소 추가 → "Bestin Cloud" 선택.
  3) 로그인 아이디 + 비밀번호 입력 (앱 AES 키/IV 기본 내장, 필요 시 선택 재정의 가능).
  4) 엘리베이터 호출은 단일 선택(select: 대기/상행/하행) 엔티티로 제공됩니다.
  5) 이번 달 에너지 사용량 센서는 세션의 지원 항목(3/5/6종)에 따라 자동 등록됩니다(30분 주기).
NEXT
