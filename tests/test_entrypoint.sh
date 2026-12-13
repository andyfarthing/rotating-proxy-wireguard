#!/bin/sh
# Run inside the built runtime image: see README.md.
set -eu

test_dir="$(mktemp -d)"
export TEST_DIR="$test_dir"
mkdir -p "$test_dir/configs" "$test_dir/bin" "$test_dir/run" /dev/net
[ -c /dev/net/tun ] || mknod /dev/net/tun c 10 200
export CONFIG_DIR="$test_dir/configs"
export MANIFEST_PATH="$test_dir/run/manifest.json"
export PATH="$test_dir/bin:$PATH"

cat > "$test_dir/bin/ip" <<'EOF'
#!/bin/sh
exit 0
EOF
cat > "$test_dir/bin/openvpn" <<'EOF'
#!/bin/sh
args="$TEST_DIR/args-$$"
printf '%s\n' "$@" > "$args"
while [ "$#" -gt 0 ]; do
    if [ "$1" = "--dev" ]; then
        mv "$args" "$TEST_DIR/$2.args"
        exec sleep 30
    fi
    shift
done
exit 1
EOF
cat > /app/proxy <<'EOF'
#!/bin/sh
for attempt in $(seq 1 50); do
    if [ -f "$TEST_DIR/tun0.args" ] && [ -f "$TEST_DIR/tun1.args" ] && [ -f "$TEST_DIR/tun2.args" ]; then
        exit 0
    fi
    sleep 0.1
done
exit 1
EOF
chmod +x "$test_dir/bin/ip" "$test_dir/bin/openvpn" /app/proxy

touch "$CONFIG_DIR/Alpha.ovpn" "$CONFIG_DIR/London 1984.ovpn" "$CONFIG_DIR/Zulu.ovpn"
printf 'user\npassword\n' > "$CONFIG_DIR/Alpha.auth"
printf 'other\npassword\n' > "$CONFIG_DIR/London 1984.auth"

/app/entrypoint.sh

assert_auth() {
    awk -v expected="$2" '
        $0 == "--auth-user-pass" && getline && $0 == expected { found = 1 }
        END { exit !found }
    ' "$1"
}

grep -Fx -- "$CONFIG_DIR/Alpha.ovpn" "$test_dir/tun0.args" >/dev/null
assert_auth "$test_dir/tun0.args" "$CONFIG_DIR/Alpha.auth"
grep -Fx -- "$CONFIG_DIR/London 1984.ovpn" "$test_dir/tun1.args" >/dev/null
assert_auth "$test_dir/tun1.args" "$CONFIG_DIR/London 1984.auth"
grep -Fx -- "$CONFIG_DIR/Zulu.ovpn" "$test_dir/tun2.args" >/dev/null
if grep -Fx -- "--auth-user-pass" "$test_dir/tun2.args" >/dev/null; then
    echo "Unexpected credentials override for profile without a matching file" >&2
    exit 1
fi

mkdir "$CONFIG_DIR/Zulu.auth"
if /app/entrypoint.sh > "$test_dir/error.log" 2>&1; then
    echo "Expected an invalid credentials file to fail startup" >&2
    exit 1
fi
grep -F "Credentials file" "$test_dir/error.log" >/dev/null
echo "Entrypoint credential pairing tests passed"
