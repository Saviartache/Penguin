#!/usr/bin/env bash
# Выпуск релиза: подтягивает vendor из GitHub, поднимает patch-версию
# и отправляет в main коммиты вместе с тегом vX.Y.Z, который запускает сборку.
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

readonly REMOTE=origin
readonly BRANCH=main
# Первый манифест задаёт текущую версию, остальные повторяют её.
readonly MANIFESTS=(Cargo.toml servers/pingwin/docker/workspace.toml)
readonly LOCK_MANIFESTS=(Cargo.toml)

LOCK_FILES=()
for manifest in "${LOCK_MANIFESTS[@]}"; do
    LOCK_FILES+=("$(dirname -- "$manifest")/Cargo.lock")
done
readonly LOCK_FILES

fail() {
    printf 'release: %s\n' "$*" >&2
    exit 1
}

require_clean_main() {
    [[ "$(git branch --show-current)" == "$BRANCH" ]] || fail "нужна ветка $BRANCH"
    [[ -z "$(git status --porcelain)" ]] || fail 'есть незакоммиченные изменения'
    git fetch --quiet --tags "$REMOTE" "$BRANCH"
    # Локальные коммиты прошлого запуска допустимы, отставание — нет.
    git merge-base --is-ancestor "$REMOTE/$BRANCH" HEAD ||
        fail "$BRANCH отстаёт от $REMOTE/$BRANCH или расходится с ним, синхронизируйте ветку"
}

submodule_paths() {
    git config --file .gitmodules --get-regexp '\.path$' | cut -d ' ' -f 2
}

# Переводит подмодуль на свежий main, не теряя локальных коммитов.
sync_submodule() {
    local path=$1
    git submodule update --init --quiet -- "$path"
    git -C "$path" fetch --quiet "$REMOTE" "$BRANCH"
    local upstream="$REMOTE/$BRANCH"
    git -C "$path" merge-base --is-ancestor HEAD "$upstream" ||
        fail "$path: есть коммиты не на $upstream, отправьте их: git -C $path push $REMOTE $BRANCH"
    if git -C "$path" show-ref --verify --quiet "refs/heads/$BRANCH"; then
        git -C "$path" merge-base --is-ancestor "$BRANCH" "$upstream" ||
            fail "$path: локальный $BRANCH расходится с $upstream"
    fi
    git -C "$path" checkout --quiet -B "$BRANCH" "$upstream"
    git -C "$path" submodule update --init --recursive --quiet
}

refresh_locks() {
    local manifest
    for manifest in "${LOCK_MANIFESTS[@]}"; do
        cargo metadata --quiet --format-version 1 --manifest-path "$manifest" >/dev/null
        cargo metadata --quiet --locked --format-version 1 --manifest-path "$manifest" >/dev/null
    done
}

update_vendor() {
    local paths=() path
    while IFS= read -r path; do
        paths+=("$path")
    done < <(submodule_paths)
    ((${#paths[@]})) || return 0
    for path in "${paths[@]}"; do
        sync_submodule "$path"
    done
    git diff --quiet -- "${paths[@]}" && return 0
    refresh_locks
    bash vendor/rust-ui-kit/scripts/check-consumer.sh
    git add -- "${paths[@]}" "${LOCK_FILES[@]}"
    git commit --quiet -m 'chore(deps): update vendor to latest main'
    printf 'vendor обновлён: %s\n' "$(git log -1 --format=%h)"
}

current_version() {
    sed -n 's/^version = "\([0-9]*\.[0-9]*\.[0-9]*\)"$/\1/p' "${MANIFESTS[0]}"
}

next_patch() {
    local major minor patch
    IFS=. read -r major minor patch <<<"$1"
    printf '%s.%s.%s' "$major" "$minor" "$((patch + 1))"
}

set_version() {
    local old=$1 new=$2 manifest
    for manifest in "${MANIFESTS[@]}"; do
        [[ "$(grep -c -x "version = \"$old\"" "$manifest")" == 1 ]] ||
            fail "$manifest: ожидалась одна строка version = \"$old\""
    done
    for manifest in "${MANIFESTS[@]}"; do
        sed -i.bak "s/^version = \"$old\"$/version = \"$new\"/" "$manifest"
        rm -- "$manifest.bak"
    done
}

release() {
    local old new tag
    old="$(current_version)"
    [[ -n "$old" ]] || fail "${MANIFESTS[0]}: версия X.Y.Z не найдена"
    new="$(next_patch "$old")"
    tag="v$new"
    git rev-parse --quiet --verify "refs/tags/$tag" >/dev/null && fail "тег $tag уже есть"
    if git ls-remote --exit-code --tags "$REMOTE" "refs/tags/$tag" >/dev/null; then
        fail "тег $tag уже есть в $REMOTE"
    fi
    # До коммита любой сбой возвращает манифесты и lock-файлы к HEAD.
    trap 'git checkout --quiet HEAD -- "${MANIFESTS[@]}" "${LOCK_FILES[@]}"' EXIT
    set_version "$old" "$new"
    refresh_locks
    git add -- "${MANIFESTS[@]}" "${LOCK_FILES[@]}"
    git commit --quiet -m "chore(release): версия $new"
    trap - EXIT
    git tag --annotate "$tag" --message "$tag"
    git push --atomic "$REMOTE" "$BRANCH" "$tag" ||
        fail "отправка не удалась, коммит и тег $tag сохранены: git push --atomic $REMOTE $BRANCH $tag"
    printf 'отправлен %s (%s → %s)\n' "$tag" "$old" "$new"
}

require_clean_main
update_vendor
release
