#!/usr/bin/env bash
# One-command install of open-shield on a Linux host you own.
#
#   curl -fsSL https://raw.githubusercontent.com/MJoDev/open-shield/main/scripts/install.sh \
#     | sudo bash -s -- --backend-url http://10.0.0.5:8000 --domain example.com
#
# or, from a checkout:   sudo ./scripts/install.sh --backend-url ...
#
# It installs what is missing (git, make, curl, openssl, Docker), clones the
# repository, writes deploy/.env with fresh secrets, hashes the administrator
# password with the dashboard's own binary, and starts the stack. It is the
# step *before* `make up-prod` that the operations manual leaves to the
# operator (docs/platform-deployment-plan.md §4).
#
# Safe to run twice: an existing deploy/.env is never overwritten — the second
# run only brings the stack up again. Every option has an environment variable
# of the same meaning, so the script also works as cloud-init user data
# (deploy/cloud-init.yaml), where nobody is at a terminal to answer prompts.
#
#   --backend-url URL        OS_BACKEND_URL     the application to protect
#   --domain NAME            OS_SERVER_NAME     default '_' (any Host header)
#   --admin-user NAME        OS_ADMIN_USER      default 'admin'
#   --admin-password-file F  OS_ADMIN_PASSWORD_FILE
#   --dir DIR                OS_INSTALL_DIR     default /opt/open-shield
#   --ref REF                OS_INSTALL_REF     branch or tag, default main
#   --demo                   OS_INSTALL_DEMO=1  bundled demo app, no backend needed
#   --yes                    OS_INSTALL_YES=1   never prompt; install Docker if absent
#
# The password, in order: --admin-password-file, then OS_ADMIN_PASSWORD, then a
# prompt on the terminal, and with no terminal a random one written to
# /root/open-shield-admin-password (mode 600). It never appears on a command
# line, where any user of the host could read it with ps.
set -euo pipefail

REPO_URL="${OS_INSTALL_REPO:-https://github.com/MJoDev/open-shield.git}"
INSTALL_DIR="${OS_INSTALL_DIR:-/opt/open-shield}"
REF="${OS_INSTALL_REF:-main}"
BACKEND_URL="${OS_BACKEND_URL:-}"
SERVER_NAME="${OS_SERVER_NAME:-_}"
ADMIN_USER="${OS_ADMIN_USER:-admin}"
PASSWORD_FILE="${OS_ADMIN_PASSWORD_FILE:-}"
DEMO="${OS_INSTALL_DEMO:-0}"
YES="${OS_INSTALL_YES:-0}"
GENERATED_PASSWORD_FILE=/root/open-shield-admin-password

say()  { printf '\033[1m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[33m!!\033[0m  %s\n' "$*" >&2; }
die()  { printf '\033[31mxx\033[0m  %s\n' "$*" >&2; exit 1; }

usage() { sed -n '2,33p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

while [ $# -gt 0 ]; do
    case "$1" in
        --backend-url)         BACKEND_URL="${2:?--backend-url needs a value}"; shift 2 ;;
        --domain)              SERVER_NAME="${2:?--domain needs a value}"; shift 2 ;;
        --admin-user)          ADMIN_USER="${2:?--admin-user needs a value}"; shift 2 ;;
        --admin-password-file) PASSWORD_FILE="${2:?--admin-password-file needs a value}"; shift 2 ;;
        --dir)                 INSTALL_DIR="${2:?--dir needs a value}"; shift 2 ;;
        --ref)                 REF="${2:?--ref needs a value}"; shift 2 ;;
        --demo)                DEMO=1; shift ;;
        --yes|-y)              YES=1; shift ;;
        -h|--help)             usage 0 ;;
        *)                     warn "unknown option: $1"; usage 2 ;;
    esac
done

# A terminal to ask questions on. Under `curl | bash` stdin is the script
# itself, so prompts read from /dev/tty, and only if one is really attached.
has_tty() { [ "$YES" != 1 ] && { : </dev/tty; } 2>/dev/null; }

ask() { # ask <prompt> -> answer on stdout
    local answer
    printf '%s' "$1" >/dev/tty
    IFS= read -r answer </dev/tty
    printf '%s' "$answer"
}

confirm() { # confirm <question>; --yes or no terminal means yes
    has_tty || return 0
    case "$(ask "$1 [Y/n] ")" in [nN]*) return 1 ;; *) return 0 ;; esac
}

# --- 1. Privileges and packages ---------------------------------------------

[ "$(id -u)" -eq 0 ] || die "run as root (sudo): it installs packages and Docker"

install_packages() {
    if command -v apt-get >/dev/null; then
        DEBIAN_FRONTEND=noninteractive apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" >/dev/null
    elif command -v dnf >/dev/null; then dnf install -y -q "$@"
    elif command -v yum >/dev/null; then yum install -y -q "$@"
    elif command -v apk >/dev/null; then apk add --no-cache -q "$@"
    else die "no supported package manager; install manually: $*"
    fi
}

missing=()
for tool in git make curl openssl; do
    command -v "$tool" >/dev/null || missing+=("$tool")
done
if [ ${#missing[@]} -gt 0 ]; then
    say "installing ${missing[*]}"
    install_packages "${missing[@]}"
fi

if ! command -v docker >/dev/null; then
    confirm "Docker is not installed. Install it with the official script (get.docker.com)?" \
        || die "Docker is required"
    say "installing Docker"
    curl -fsSL https://get.docker.com | sh >/dev/null
    systemctl enable --now docker >/dev/null 2>&1 || true
fi
docker compose version >/dev/null 2>&1 \
    || die "the Docker Compose plugin is missing ('docker compose'); install docker-compose-plugin"

# --- 2. The repository ------------------------------------------------------

# Run from a checkout, use that checkout; piped from curl, clone one.
# shellcheck disable=SC2015 # 'true' is the fallback when there is no script file
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || true)"
if [ -n "$script_dir" ] && [ -f "$script_dir/../deploy/docker-compose.yml" ]; then
    INSTALL_DIR="$(cd "$script_dir/.." && pwd)"
    say "using the checkout at $INSTALL_DIR"
elif [ -d "$INSTALL_DIR/.git" ]; then
    say "using the existing clone at $INSTALL_DIR"
else
    say "cloning $REPO_URL ($REF) into $INSTALL_DIR"
    git clone --quiet --depth 1 --branch "$REF" "$REPO_URL" "$INSTALL_DIR"
fi
cd "$INSTALL_DIR"

COMPOSE=(docker compose -f deploy/docker-compose.yml)
[ "$DEMO" = 1 ] && COMPOSE+=(-f deploy/docker-compose.quickstart.yml)

# --- 3. deploy/.env, written once --------------------------------------------

# set_env KEY VALUE — replace the KEY= line of deploy/.env. awk reads the value
# from the environment, so '$', '/' and '&' in a hash or URL arrive intact,
# which sed would not guarantee.
set_env() {
    KEY="$1" VALUE="$2" awk '
        BEGIN { k = ENVIRON["KEY"]; v = ENVIRON["VALUE"]; done = 0 }
        index($0, k "=") == 1 { print k "=" v; done = 1; next }
        { print }
        END { if (!done) print k "=" v }
    ' deploy/.env > deploy/.env.tmp
    # deploy/.env holds every secret of the stack: root only, on every rewrite.
    chmod 600 deploy/.env.tmp
    mv deploy/.env.tmp deploy/.env
}

# set_env_literal KEY VALUE — for values the operator typed. Compose reads '$'
# in deploy/.env as a variable reference, so each one is doubled; a URL with a
# '$' in its query would otherwise reach the container silently altered.
set_env_literal() { set_env "$1" "${2//\$/\$\$}"; }

read_password() {
    if [ -n "$PASSWORD_FILE" ]; then
        [ -r "$PASSWORD_FILE" ] || die "cannot read $PASSWORD_FILE"
        head -n1 "$PASSWORD_FILE"
    elif [ -n "${OS_ADMIN_PASSWORD:-}" ]; then
        printf '%s' "$OS_ADMIN_PASSWORD"
    elif has_tty; then
        local first second
        printf 'Administrator password for the dashboard: ' >/dev/tty
        IFS= read -rs first </dev/tty; printf '\n' >/dev/tty
        printf 'Repeat it: ' >/dev/tty
        IFS= read -rs second </dev/tty; printf '\n' >/dev/tty
        [ -n "$first" ] || die "empty password"
        [ "$first" = "$second" ] || die "the passwords do not match"
        printf '%s' "$first"
    else
        # Nobody to ask (cloud-init): generate one and leave it where only root
        # can read it. 24 random bytes, base64 — well inside bcrypt's 72.
        local generated
        generated="$(openssl rand -base64 24)"
        (umask 077; printf '%s\n' "$generated" > "$GENERATED_PASSWORD_FILE")
        printf '%s' "$generated"
    fi
}

if [ -f deploy/.env ]; then
    say "deploy/.env exists — keeping it; only bringing the stack up"
else
    if [ "$DEMO" != 1 ] && [ -z "$BACKEND_URL" ]; then
        has_tty || die "--backend-url (or OS_BACKEND_URL) is required; use --demo to try it with the bundled app"
        BACKEND_URL="$(ask 'URL of the application to protect (e.g. http://10.0.0.5:8000): ')"
        [ -n "$BACKEND_URL" ] || die "a backend URL is required"
    fi

    # The proxy runs in a container: 'localhost' there is the proxy itself.
    # host.docker.internal reaches the host (extra_hosts in the compose file).
    case "$BACKEND_URL" in
        *://localhost[:/]*|*://localhost|*://127.0.0.1[:/]*|*://127.0.0.1)
            BACKEND_URL="$(printf '%s' "$BACKEND_URL" | sed -E 's#://(localhost|127\.0\.0\.1)#://host.docker.internal#')"
            warn "a backend on this host is reached as $BACKEND_URL; it must listen on the"
            warn "Docker bridge (0.0.0.0 or 172.17.0.1), not only on 127.0.0.1"
            ;;
    esac

    say "writing deploy/.env"
    (umask 077; cp deploy/.env.example deploy/.env)
    set_env POSTGRES_PASSWORD "$(openssl rand -hex 24)"
    set_env OS_SESSION_SECRET "$(openssl rand -hex 32)"
    set_env_literal OS_ADMIN_USER "$ADMIN_USER"
    set_env_literal OS_SERVER_NAME "$SERVER_NAME"
    [ "$DEMO" = 1 ] || set_env_literal OS_BACKEND_URL "$BACKEND_URL"

    password="$(read_password)"

    # The dashboard image is built anyway; hashing with its own binary avoids
    # a second toolchain and keeps the escaping logic in one place.
    say "building the images (a few minutes the first time)"
    "${COMPOSE[@]}" build --quiet

    say "hashing the administrator password"
    hash_line="$(printf '%s' "$password" \
        | "${COMPOSE[@]}" run --rm --no-deps -T \
              --entrypoint /usr/local/bin/dashboard-api dashboard-api -hash-password - \
        | grep '^OS_ADMIN_PASSWORD_HASH=')" || die "could not hash the password"
    unset password
    # The line already carries the '$$' escaping Compose needs.
    set_env OS_ADMIN_PASSWORD_HASH "${hash_line#OS_ADMIN_PASSWORD_HASH=}"
    # shellcheck disable=SC2016 # the '$$' is literal: it is what Compose needs
    grep -q '^OS_ADMIN_PASSWORD_HASH=\$\$2' deploy/.env || die "the password hash was not written correctly"
fi

# --- 4. Start and wait ------------------------------------------------------

say "starting the stack"
"${COMPOSE[@]}" up -d --build --quiet-pull

dashboard_port="$(grep -E '^OS_DASHBOARD_PORT=' deploy/.env | cut -d= -f2 || true)"
http_port="$(grep -E '^OS_HTTP_PORT=' deploy/.env | cut -d= -f2 || true)"
dashboard_port="${dashboard_port:-8081}"
http_port="${http_port:-80}"

say "waiting for the services to report healthy"
ready=0
for _ in $(seq 1 60); do
    if curl -fsS -o /dev/null "http://127.0.0.1:${dashboard_port}/healthz" \
        && curl -fsS -o /dev/null "http://127.0.0.1:${http_port}/__openshield/health"; then
        ready=1; break
    fi
    sleep 3
done
[ "$ready" = 1 ] || die "the stack did not become healthy in 3 minutes; see: ${COMPOSE[*]} logs"

host="$(hostname -I 2>/dev/null | awk '{print $1}')"
host="${host:-<this host>}"

cat <<EOF

open-shield is running.

  Protected site   http://${host}:${http_port}
  Dashboard        http://${host}:${dashboard_port}   (user: ${ADMIN_USER})
EOF
[ -f "$GENERATED_PASSWORD_FILE" ] && echo "  Password         in $GENERATED_PASSWORD_FILE (root only) — change it after signing in"
cat <<EOF

Before trusting it:
  1. Make the backend unreachable except through the proxy (firewall it, or
     bind it to a private address). Otherwise every rule can be bypassed.
  2. Restrict port ${dashboard_port} to your own address: the dashboard reads
     the whole audit log and is served over plain HTTP until TLS (RF-04).
  3. Verify:  cd ${INSTALL_DIR} && OS_ADMIN_PASSWORD='...' make smoke
EOF
