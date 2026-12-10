#!/usr/bin/env bash
# vault.sh - encrypt the long-lived secrets that must not sit in plaintext on
# the VPS. The master passphrase is never stored here; without it the vault is
# opaque, so a stolen disk / snapshot / root shell on a locked box gets nothing.
#
#   vault.sh init     encrypt campaign.conf secrets into config/secrets.env.enc
#                     (round-trip verified before the plaintext is removed)
#   vault.sh unlock   decrypt into /run/rbh/secrets.env (tmpfs, 600)
#   vault.sh lock     shred the decrypted copy
#   vault.sh status   what exists, which keys are unlocked (values never printed)
#
# Passphrase comes from RBH_VAULT_PASS or an interactive prompt.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VAULT="$ROOT/config/secrets.env.enc"
CONF="$ROOT/config/campaign.conf"
RUNTIME_DIR="/run/rbh"
RUNTIME="$RUNTIME_DIR/secrets.env"
SECRET_KEYS=(GITHUB_PAT GOFILE_TOKEN FIREBASE_SA PANEL_PASSWORD)
CIPHER=(-aes-256-cbc -pbkdf2 -iter 200000 -salt)

pass() {
    if [[ -n "${RBH_VAULT_PASS:-}" ]]; then
        printf '%s' "$RBH_VAULT_PASS"
        return
    fi
    local p
    read -r -s -p "vault passphrase: " p
    echo >&2
    printf '%s' "$p"
}

encrypt() { openssl enc "${CIPHER[@]}" -pass pass:"$(pass)" -in "$1" -out "$2"; }
decrypt() { openssl enc -d "${CIPHER[@]}" -pass pass:"$(pass)" -in "$1" -out "$2"; }

case "${1:-}" in
    init)
        tmp="$(mktemp)"; trap 'rm -f "$tmp"' EXIT
        : > "$tmp"
        for k in "${SECRET_KEYS[@]}"; do
            v="$(grep -E "^$k=" "$CONF" | head -1 | cut -d= -f2- || true)"
            [[ -n "$v" ]] && printf '%s=%s\n' "$k" "$v" >> "$tmp"
        done
        [[ -s "$tmp" ]] || { echo "[!] no secret values in $CONF"; exit 1; }
        encrypt "$tmp" "$VAULT.tmp"
        decrypt "$VAULT.tmp" "$tmp.back"   # must round-trip before anything moves
        cmp -s "$tmp" "$tmp.back" || { rm -f "$VAULT.tmp" "$tmp.back"; echo "[!] round-trip failed - nothing changed"; exit 1; }
        rm -f "$tmp.back"
        mv "$VAULT.tmp" "$VAULT"
        chmod 600 "$VAULT"
        # Only now drop the plaintext from campaign.conf, keeping the keys as
        # empty placeholders so every existing parser still sees them.
        cp -a "$CONF" "$CONF.bak.$(date -u +%Y%m%d-%H%M%S)"
        for k in "${SECRET_KEYS[@]}"; do
            sed -i "s|^$k=.*|$k=|" "$CONF"
        done
        echo "[+] vault written: $VAULT ($(grep -c . "$VAULT" >/dev/null; stat -c %s "$VAULT") bytes)"
        echo "[+] campaign.conf secrets cleared (backup kept next to it)"
        ;;
    unlock)
        [[ -f "$VAULT" ]] || { echo "[!] no vault: $VAULT"; exit 1; }
        install -d -m 700 "$RUNTIME_DIR"
        decrypt "$VAULT" "$RUNTIME.tmp"
        mv "$RUNTIME.tmp" "$RUNTIME"
        chmod 600 "$RUNTIME"
        echo "[+] unlocked: $RUNTIME ($(grep -c '=' "$RUNTIME") keys)"
        ;;
    rekey)
        # New passphrase, same secrets. RBH_VAULT_NEW_PASS or prompt.
        [[ -f "$VAULT" ]] || { echo "[!] no vault: $VAULT"; exit 1; }
        new="${RBH_VAULT_NEW_PASS:-}"
        if [[ -z "$new" ]]; then
            read -r -s -p "new passphrase: " new
            echo
        fi
        [[ -n "$new" ]] || { echo "[!] empty passphrase"; exit 1; }
        tmp="$(mktemp)"; chk="$(mktemp)"
        trap 'rm -f "$tmp" "$chk" "$VAULT.new"' EXIT
        decrypt "$VAULT" "$tmp"
        openssl enc "${CIPHER[@]}" -pass pass:"$new" -in "$tmp" -out "$VAULT.new"
        openssl enc -d "${CIPHER[@]}" -pass pass:"$new" -in "$VAULT.new" -out "$chk"
        cmp -s "$tmp" "$chk" || { echo "[!] rekey round-trip failed - vault untouched"; exit 1; }
        mv "$VAULT.new" "$VAULT"
        chmod 600 "$VAULT"
        echo "[+] rekeyed. Old passphrase no longer opens the vault."
        ;;
    lock)
        if [[ -f "$RUNTIME" ]]; then
            shred -u "$RUNTIME" 2>/dev/null || rm -f "$RUNTIME"
            echo "[+] locked"
        else
            echo "[+] already locked"
        fi
        ;;
    status)
        if [[ -f "$VAULT" ]]; then echo "vault   : present ($(stat -c %s "$VAULT") bytes)"; else echo "vault   : absent"; fi
        if [[ -f "$RUNTIME" ]]; then
            echo "runtime : unlocked ($(grep -oE '^[A-Z_]+' "$RUNTIME" | tr '\n' ' '))"
        else
            echo "runtime : locked"
        fi
        ;;
    *)
        echo "usage: $0 init|unlock|lock|status|rekey" >&2
        exit 2
        ;;
esac
