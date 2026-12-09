#!/usr/bin/env bash
#
# Скачивает `wintun.dll` — драйвер, без которого не поднимается тоннель.
#
# В git библиотека не лежит намеренно: это чужой подписанный бинарник, и его
# место — рядом с исполняемым файлом, а не в истории нашего репозитория.
# Отсюда и скрипт: сборка должна собираться на чистой машине без ручных шагов.
#
#   ./scripts/fetch-wintun.sh
#
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

VERSION="0.14.1"
URL="https://www.wintun.net/builds/wintun-${VERSION}.zip"

ARCHIVE_SHA256="07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
DLL_SHA256="$(<crates/core/assets/wintun-amd64.sha256)"
DLL_SHA256="${DLL_SHA256%$'\r'}"
DEST="assets/wintun/wintun.dll"
MEMBER="wintun/bin/amd64/wintun.dll"

# Поставку для Windows собирают и с macOS, значит и качать драйвер приходится
# оттуда. `sha256sum` есть в Linux и в Git Bash, в macOS вместо неё `shasum`.
sha256() {
    if command -v sha256sum > /dev/null; then
        sha256sum "$1" | cut -d' ' -f1
    else
        shasum -a 256 "$1" | cut -d' ' -f1
    fi
}

verify() {
    local actual
    actual="$(sha256 "$1")" || return 1
    if [[ "$actual" != "$2" ]]; then
        echo "неверный SHA-256 для ${1##*/}, ожидался $2, получен $actual" >&2
        return 1
    fi
}

if [[ ! "$DLL_SHA256" =~ ^[0-9a-f]{64}$ ]]; then
    echo "неверный эталон SHA-256 Wintun" >&2
    exit 1
fi

if [[ -L "$DEST" || ( -e "$DEST" && ! -f "$DEST" ) ]]; then
    echo "нужен обычный файл $DEST" >&2
    exit 1
fi

if [[ -f "$DEST" ]]; then
    if verify "$DEST" "$DLL_SHA256"; then
        echo "проверен SHA-256 сохранённой библиотеки $DEST"
        exit 0
    fi
    echo "загружаю проверенную копию заново" >&2
fi

mkdir -p "${DEST%/*}"
TEMP="$(mktemp -d "${DEST%/*}/.wintun.XXXXXXXX")"
trap 'rm -rf "$TEMP"' EXIT

echo "качаю $URL"
curl -fsSL --retry 3 --connect-timeout 10 --max-time 120 -o "$TEMP/wintun.zip" "$URL"
verify "$TEMP/wintun.zip" "$ARCHIVE_SHA256"

unzip -q "$TEMP/wintun.zip" "$MEMBER" -d "$TEMP"
verify "$TEMP/$MEMBER" "$DLL_SHA256"
mv -f "$TEMP/$MEMBER" "$DEST"

echo "готово: $DEST"
echo
echo "Библиотека подписана WireGuard LLC. Проверить подпись:"
echo "  powershell -c \"Get-AuthenticodeSignature '$DEST' | Format-List Status, SignerCertificate\""
