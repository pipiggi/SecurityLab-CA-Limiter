#!/bin/sh
# Run as root in a disposable Linux mount namespace. All policy/state writes
# occur in private tmpfs filesystems that vanish when the test exits.
set -eu
if [ "$#" = 0 ]; then
    exec unshare --mount --propagation private -- sh "$0" isolated
fi
[ "$1" = isolated ] && [ "$(readlink /proc/self/ns/mnt)" != "$(readlink /proc/1/ns/mnt)" ] || exit 2
mount -t tmpfs -o mode=755 tmpfs /etc/opt
mount -t tmpfs -o mode=755 tmpfs /var/lib
fail_if_success() { if "$@"; then echo "Unexpected success: $*" >&2; exit 1; fi; }
for browser in chrome brave; do
    case "$browser" in
      chrome) directory=/etc/opt/chrome/policies ;;
      brave)  directory=/etc/brave/policies ;;
    esac
    # Mask Brave's /etc tree too, without creating anything in the host rootfs.
    if [ "$browser" = brave ]; then
        mount -t tmpfs -o mode=755 tmpfs /etc
        mkdir -p /etc/opt
    fi
    mkdir -p "$directory/managed"
    file="$directory/managed/securitylab-ca-limiter.json"
    other="$directory/managed/existing.json"
    echo '{"CAPlatformIntegrationEnabled": true}' > "$other"
    fail_if_success python3 -I ca_limiter.py install --browser "$browser" --yes
    test ! -e "$file"
    echo '{"HomepageLocation":"https://example.test/"}' > "$other"
    python3 -I ca_limiter.py install --browser "$browser" --domain example.test --yes
    fail_if_success python3 -I ca_limiter.py install --browser "$browser" --yes
    cp "$file" "$file.saved"
    echo '{}' > "$file"
    fail_if_success python3 -I ca_limiter.py undo --browser "$browser" --yes
    test "$(cat "$file")" = '{}'
    cp "$file.saved" "$file"
    python3 -I ca_limiter.py undo --browser "$browser" --yes
    test ! -e "$file" && test -f "$other"
    echo "PASS Linux $browser install / conflict / rollback"
done
