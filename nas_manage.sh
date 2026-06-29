#!/usr/bin/env bash
set -Eeuo pipefail

cd "$(dirname "$0")"

ENV_FILE="${FORENSIC_ENV_FILE:-.env}"

if [ ! -f "$ENV_FILE" ]; then
    echo "FEHLER: $ENV_FILE fehlt."
    echo
    echo "Beim ersten Einsatz:"
    echo "  cp .env.nas .env"
    echo "  chmod 600 .env"
    exit 1
fi

COMPOSE=(
    docker compose
    --env-file "$ENV_FILE"
    -f compose.nas.yml
)

read_env_value() {
    local name="$1"

    awk -F= -v wanted="$name" '
        $1 == wanted {
            sub(/^[^=]*=/, "")
            print
            exit
        }
    ' "$ENV_FILE"
}

case "${1:-help}" in
    build)
        "${COMPOSE[@]}" build --pull
        ;;

    start|up)
        mkdir -p \
            data/input \
            data/output/work \
            data/reports \
            data/logs \
            data/projects

        "${COMPOSE[@]}" up -d --build
        "${COMPOSE[@]}" ps
        ;;

    stop)
        "${COMPOSE[@]}" stop
        ;;

    restart)
        "${COMPOSE[@]}" restart
        ;;

    status)
        "${COMPOSE[@]}" ps
        ;;

    logs)
        "${COMPOSE[@]}" logs -f --tail=200
        ;;

    health)
        PORT="$(read_env_value FORENSIC_PORT)"
        BIND="$(read_env_value FORENSIC_BIND_IP)"

        if [ -z "$BIND" ] || [ "$BIND" = "0.0.0.0" ]; then
            BIND="127.0.0.1"
        fi

        curl -fsS "http://${BIND}:${PORT:-8765}/api/health"
        echo
        ;;

    token)
        TOKEN="$(read_env_value FORENSIC_API_TOKEN)"

        if [ -z "$TOKEN" ]; then
            echo "Kein API-Token gefunden."
            exit 1
        fi

        echo "$TOKEN"
        ;;

    update)
        "${COMPOSE[@]}" build --pull --no-cache
        "${COMPOSE[@]}" up -d
        "${COMPOSE[@]}" ps
        ;;

    down)
        "${COMPOSE[@]}" down
        ;;

    reset-container)
        "${COMPOSE[@]}" down
        "${COMPOSE[@]}" up -d --build
        ;;

    *)
        echo "Forensic Suite NAS-Verwaltung"
        echo
        echo "  ./nas_manage.sh build"
        echo "  ./nas_manage.sh start"
        echo "  ./nas_manage.sh stop"
        echo "  ./nas_manage.sh restart"
        echo "  ./nas_manage.sh status"
        echo "  ./nas_manage.sh logs"
        echo "  ./nas_manage.sh health"
        echo "  ./nas_manage.sh token"
        echo "  ./nas_manage.sh update"
        echo "  ./nas_manage.sh down"
        echo "  ./nas_manage.sh reset-container"
        ;;
esac
