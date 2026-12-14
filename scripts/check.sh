#!/usr/bin/env bash
#
# Проверки перед коммитом. Правила — AGENTS.md §6.
#
#   bash scripts/check.sh          # всё
#   bash scripts/check.sh --fast   # только проверки основной сборки
#
set -uo pipefail
cd -P "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

# На внешнем томе macOS медленно запускает каждый тестовый бинарник.
# Кэш проверок сохраняется между запусками отдельно для каждой копии проекта.
# CARGO_TARGET_DIR=target bash scripts/check.sh вернёт сборку в каталог проекта.
if [[ $OSTYPE == darwin* && $PWD == /Volumes/* && ${HOME:-} == /* &&
      -z ${CARGO_TARGET_DIR+x} && -z ${CARGO_BUILD_TARGET_DIR+x} ]]; then
    checkout=$(printf '%s' "$PWD" | shasum -a 256) || exit 1
    export CARGO_TARGET_DIR="$HOME/Library/Caches/Penguin/check/${checkout%% *}"
fi

FAST=0
[[ "${1:-}" == "--fast" ]] && FAST=1

FAILED=()
bold() { printf '\n\033[1m▶ %s\033[0m\n' "$1"; }
ok()   { printf '\033[32m  ✓ %s\033[0m\n' "$1"; }
bad()  { printf '\033[31m  ✗ %s\033[0m\n' "$1"; }

run() {
    local name="$1"; shift
    bold "$name"
    if "$@"; then ok "$name"; else bad "$name"; FAILED+=("$name"); fi
}

run "fmt"    cargo fmt --all -- --check
run "clippy" cargo clippy --locked --workspace --all-targets -- -D warnings
run "build"  cargo build --locked --workspace
run "test"   cargo test --locked --workspace

if [[ $FAST -eq 0 ]]; then
    # Фичи не должны быть обязательными: движок обязан собираться без единого
    # протокола, иначе «опционально» на деле не проверено.
    #
    # Здесь именно `test`, а не `build`, и это важно. Сборка проходила и
    # тогда, когда протоколы на самом деле оставались внутри: движок приходил
    # к демону и клиенту со своими умолчаниями, а в них все протоколы сразу.
    # Ловится это только тестом `every_registered_protocol_comes_from_an_enabled_feature`
    # — он сверяет реестр со списком включённых фич и в такой сборке обязан
    # увидеть оба пустыми.
    run "test --no-default-features" cargo test --locked -p penguin-engine --no-default-features

    # И демон — ровно затем его список фич и заведён. Собирается он отдельно:
    # у движка фичи включает ещё и `cli`, и объединение фич Cargo вернуло бы
    # протоколы обратно, а проверка бы этого не заметила.
    run "daemon --no-default-features" cargo build --locked -p penguin-daemon --no-default-features

    # Платформенный слой написан трижды, и код для чужой системы не проверяется
    # ничем, кроме такой сборки: иначе ошибка находится у того, кто первым
    # запустит сборку на той системе. Крейты перечислены поимённо, а не взят
    # весь workspace: `ring` собирает свою часть на C и требует компилятора для
    # чужой цели, которого на машине разработчика нет.
    for TARGET in x86_64-pc-windows-msvc x86_64-unknown-linux-gnu aarch64-apple-darwin; do
        run "check $TARGET" cargo check --locked --target "$TARGET" --all-targets \
            -p penguin-platform -p penguin-tun -p penguin-process -p penguin-ipc
    done

    run "doc" env RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps
fi

echo
if [[ ${#FAILED[@]} -gt 0 ]]; then
    printf '\033[31mПРОВАЛЕНО:\033[0m\n'
    printf '  · %s\n' "${FAILED[@]}"
    exit 1
fi
printf '\033[32mВсе проверки пройдены.\033[0m\n'
