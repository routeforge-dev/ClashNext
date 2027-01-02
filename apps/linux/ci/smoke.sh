#!/usr/bin/env bash
# Run from apps/linux in an Ubuntu CI session with a user systemd manager.
set -euo pipefail
binary=$(realpath "$1")
out=$(realpath -m "$2")
mkdir -p "$out"
host_memory() {
  awk -v host="$1" -v phase="$2" '
    /^VmRSS:/ { rss=$2*1024 }
    /^VmHWM:/ { peak=$2*1024 }
    END {
      if (rss <= 0 || peak < rss) exit 1
      printf "HOST_MEMORY %s phase=%s rss_bytes=%.0f peak_rss_bytes=%.0f\n", host, phase, rss, peak
    }' "/proc/$pid/status"
}
install -Dm755 "$binary" "$HOME/.local/bin/clashnext-linux"
install -Dm644 clashnext.service "$HOME/.config/systemd/user/clashnext.service"
install -Dm600 default.yaml "$HOME/.config/clashnext/profile.yaml"
systemd-analyze --user verify "$HOME/.config/systemd/user/clashnext.service"
systemctl --user daemon-reload
trap 'systemctl --user stop clashnext.service' EXIT
systemctl --user start clashnext.service
# Exercise a SOCKS5 exchange over the service's documented port. The default
# profile rejects the request before any outbound socket is opened.
python3 - <<'PY'
import socket, time
for attempt in range(100):
    try:
        client = socket.create_connection(('127.0.0.1', 7890), timeout=2)
        break
    except ConnectionRefusedError:
        time.sleep(.1)
else:
    raise RuntimeError('Service listener unavailable')
with client, client.makefile('rb') as reader:
    client.sendall(b'\x05\x01\x00')
    assert reader.read(2) == b'\x05\x00'
    client.sendall(bytes.fromhex('05 01 00 01 7f 00 00 01 00 50'))
    assert reader.read(2) == bytes.fromhex('05 02')
PY
systemctl --user is-active --quiet clashnext.service
pid=$(systemctl --user show -p MainPID --value clashnext.service)
host_memory linux-service after-reject
sudo journalctl -b "_UID=$(id -u)" "_PID=$pid" -o cat --no-pager | jq -se 'map(select(.origin == "live_runtime" and .takeover.listen_addr == "127.0.0.1:7890" and .mode == "rule")) | length == 1'
systemctl --user stop clashnext.service
test "$(systemctl --user show -p ActiveState --value clashnext.service)" = inactive
trap - EXIT

# The same bytes have independent file and managed identities. An invalid saved
# choice must stop the process before it emits readiness or accepts any traffic.
python3 - "$binary" <<'PY'
import hashlib, json, os, pathlib, select, socket, subprocess, sys, tempfile

with tempfile.TemporaryDirectory() as tmp, socket.socket() as target:
    root = pathlib.Path(tmp).resolve()
    source = root / 'profile.yaml'
    profile = pathlib.Path('default.yaml').read_bytes().replace(b'REJECT, DIRECT', b'DIRECT, REJECT')
    source.write_bytes(profile)
    config = root / 'clashnext'
    config.mkdir(mode=0o700)
    key = hashlib.sha256(b'file\0' + os.fsencode(source)).hexdigest()
    pins = config / f'selection-{key}.json'
    pins.write_bytes(b'{"Local policy":"REJECT"}')
    target.bind(('127.0.0.1', 0))
    target.listen()
    args = [sys.argv[1], '--headless', '--listen', '127.0.0.1:0']
    state_root = root / 'private-state'
    env = dict(os.environ, XDG_CONFIG_HOME=tmp, XDG_STATE_HOME=str(state_root))
    file = ['--profile', str(source)]
    managed = ['--managed-dir', tmp, '--managed-revision', hashlib.sha256(profile).hexdigest()]
    history = state_root / 'clashnext-traffic'
    for launch, code, private in [(file, 2, True), (managed, 0, True), (file, 2, False)]:
        if not private:
            history.chmod(0o755)
        with subprocess.Popen(args + launch, env=env, stdout=subprocess.PIPE) as proc:
            try:
                assert select.select([proc.stdout], [], [], 10)[0], 'no startup snapshot'
                line = proc.stdout.readline()
                assert b'Local policy' not in line and os.fsencode(source) not in line
                startup = json.loads(line)
                assert startup['traffic_history_persisted'] is private and 'traffic' not in startup
                assert history.stat().st_mode & 0o777 == (0o700 if private else 0o755)
                port = int(startup['takeover']['listen_addr'].split(':')[-1])
                with socket.create_connection(('127.0.0.1', port), timeout=3) as client, client.makefile('rb') as stream:
                    client.sendall(b'\x05\x01\x00')
                    assert stream.read(2) == b'\x05\x00'
                    client.sendall(bytes.fromhex('05 01 00 01 7f 00 00 01') + target.getsockname()[1].to_bytes(2, 'big'))
                    assert stream.read(2) == bytes([5, code])
                    assert bool(select.select([target], [], [], .2)[0]) == (code == 0)
                    if code == 0:
                        target.accept()[0].close()
            finally:
                proc.terminate()
                proc.wait(timeout=5)
        assert source.read_bytes() == profile
    history.chmod(0o700)
    source.write_bytes(profile.replace(b'DIRECT, REJECT', b'DIRECT'))
    blocked = subprocess.run(args + file, env=env, capture_output=True, timeout=5)
    assert blocked.returncode != 0 and not blocked.stdout and '手选'.encode() in blocked.stderr
    assert b'Local policy' not in blocked.stderr and pins.read_bytes() == b'{"Local policy":"REJECT"}'

    settings = config / 'dns-overrides.json'
    (config / 'takeover-preference').write_bytes(b'system-proxy')
    with socket.socket() as held:
        held.bind(('127.0.0.1', 0))
        held.listen()
        port = held.getsockname()[1]
        settings.write_text(json.dumps({'mixed-port': port, 'sniffer.enable': True,
                                        'sniffer.skip-domain': ['private.test'], 'log-level': 'silent'}))
        blocked = subprocess.run(args[:2], env=env, capture_output=True, timeout=5)
        assert blocked.returncode != 0 and not blocked.stdout and b'private.test' not in blocked.stderr
        with subprocess.Popen(args, env=env, stdout=subprocess.PIPE) as proc:
            try:
                assert select.select([proc.stdout], [], [], 10)[0]
                actual = json.loads(proc.stdout.readline())['takeover']['listen_addr']
                assert actual.startswith('127.0.0.1:') and int(actual.split(':')[1]) not in (0, port)
            finally:
                proc.terminate()
                proc.wait(timeout=5)
    for _ in range(2):
        with subprocess.Popen(args[:2], env=env, stdout=subprocess.PIPE) as proc:
            try:
                assert select.select([proc.stdout], [], [], 10)[0]
                line = proc.stdout.readline()
                assert b'private.test' not in line
                state = json.loads(line)['takeover']
                assert state['listen_addr'] == f'127.0.0.1:{port}' and state['sniff_enabled']
                assert not state['tun_active'] and state['mode'] == 'local_port'
                with socket.create_connection(('127.0.0.1', port), timeout=3) as client:
                    client.sendall(b'\x05\x01\x00')
                    assert client.makefile('rb').read(2) == b'\x05\x00'
            finally:
                proc.terminate()
                proc.wait(timeout=5)
    print('Restart preserved loopback binding and sniffer; explicit address won, busy port failed, no takeover.')

    # Keep the original subscription intact. Only a boolean false can narrow it.
    lan = root / 'lan.yaml'
    original = b"allow-lan: true\nrules: ['MATCH,REJECT']\n"
    lan.write_bytes(original)
    launch = args + ['--profile', str(lan)]
    settings.write_bytes(b'{"allow-lan":false,"dns.ipv6":false}')
    with subprocess.Popen(launch, env=env, stdout=subprocess.PIPE) as proc:
        try:
            assert select.select([proc.stdout], [], [], 10)[0]
            address = json.loads(proc.stdout.readline())['takeover']['listen_addr']
            host, port = address.rsplit(':', 1)
            assert host == '127.0.0.1' and int(port) > 0
            with socket.create_connection((host, int(port)), timeout=3) as client:
                client.sendall(b'\x05\x01\x00')
                assert client.makefile('rb').read(2) == b'\x05\x00'
        finally:
            proc.terminate()
            proc.wait(timeout=5)
    assert lan.read_bytes() == original
    blocked = subprocess.run(args[:2] + ['--listen', '0.0.0.0:0', '--profile', str(lan)],
                             env=env, capture_output=True, timeout=5)
    assert blocked.returncode != 0 and not blocked.stdout
    for values in [{'dns.ipv6': False}, {'allow-lan': True}, {'allow-lan': 'false'}, {'allow-lan': 0}]:
        raw = json.dumps(values).encode()
        settings.write_bytes(raw)
        # Invalid preferences must also block the otherwise valid built-in profile.
        blocked = subprocess.run(args if 'allow-lan' in values else launch, env=env, capture_output=True, timeout=5)
        assert blocked.returncode != 0 and not blocked.stdout
        if 'allow-lan' not in values:
            assert '局域网访问，无法启动'.encode() in blocked.stderr
        assert settings.read_bytes() == raw and lan.read_bytes() == original
    print('Headless LAN: loopback only, inherited LAN rejected, invalid overrides refused, source unchanged.')

    # A pending override cannot be composed losslessly on this sing-box source.
    # Both launch modes must surface the specific reason before announcing readiness.
    lossy = root / 'private-source.json'
    original = b'''{"outbounds":[{"type":"vless","tag":"edge","server":"127.0.0.1","server_port":443,
        "uuid":"a2597bca-ffff-4aab-ae86-2a0b93d50caf","tls":{"enabled":true},
        "transport":{"type":"http","method":"POST","headers":{"x-one":"one","x-many":["one","two"]}}}],
        "route":{"final":"edge"}}'''
    lossy.write_bytes(original)
    settings.write_bytes(b'{"dns.ipv6":true}')
    for launch in [args, [sys.argv[1]]]:
        blocked = subprocess.run(launch + ['--profile', str(lossy)], env=env, capture_output=True, timeout=5)
        assert blocked.returncode != 0 and not blocked.stdout
        assert '无法无损套用本机设置'.encode() in blocked.stderr and b'Clash YAML' in blocked.stderr
        assert os.fsencode(lossy) not in blocked.stderr and b'a2597bca' not in blocked.stderr
        assert lossy.read_bytes() == original and settings.read_bytes() == b'{"dns.ipv6":true}'
    print('Lossy pending overrides: GUI and headless startup preserved the reason, source and settings.')
PY

# No supplied profile or persisted state: exercise the real built-in policy,
# not the service YAML installed for the headless checks above.
for theme in light dark; do
  args=()
  [[ $theme == light ]] || args+=(--dark)
  home=$(mktemp -d)
  XDG_CONFIG_HOME="$home/config" XDG_STATE_HOME="$home/state" "$binary" "${args[@]}" &
  pid=$!
  trap 'kill "$pid" 2>/dev/null || true; rm -rf "$home"' EXIT
  # X11 may destroy a transient window during enumeration or before import.
  # Always locate the current mapped window of this process, not a stale XID.
  deadline=$((SECONDS + 40))
  while :; do
    if window=$(timeout 5 xdotool search --all --onlyvisible --limit 1 --pid "$pid" --name 'ClashNext') &&
       [[ $window =~ ^[0-9]+$ ]] &&
       timeout 5 import -window "$window" "$out/$theme.png" &&
       /usr/bin/python3 - "$out/$theme.png" "$theme" <<'PY'
from collections import Counter
from PIL import Image
from math import cos, pi, sin
import sys
im = Image.open(sys.argv[1]).convert('RGB')
a, b, signal = ('f6f5f0', 'ffffff', 'e5df19') if sys.argv[2] == 'light' else ('15161c', '1d1f27', 'd6d119')
colors = Counter(im.getdata())
assert im.width >= 900 and im.height >= 600 and len(colors) > 40
assert all(colors[tuple(bytes.fromhex(x))] > 5000 for x in (a, b))
assert colors[tuple(bytes.fromhex(signal))] > 1000
# A solid selected block can pass the palette check even if every label is missing.
selected = im.crop((35, 84, 94, 116)).convert('L')
other = im.crop((35, 122, 104, 594)).convert('L')
assert sum(selected.histogram()[:90]) > 45, 'selected navigation label missing'
light = sys.argv[2] == 'light'
def ink(image):
    histogram = image.convert('L').histogram()
    return sum(histogram[:145] if light else histogram[160:])
assert ink(other) > 300, 'inactive navigation labels missing'
assert ink(im.crop((12, 44, 104, 70))) > 75, 'ClashNext wordmark missing'
assert sum(im.crop((42, 8, 73, 29)).convert('L').histogram()[:100]) > 28, 'CN seal lettering missing'
# The native overview must keep the empty dial, its label and the switch.
# A generic page using the same palette must not pass the screenshot gate.
main = im.width - 116
assert main >= 900, 'expected the wide dashboard in Xvfb'
cx = 116 + main // 2
compact = main <= 1100
diameter = 368 if compact else min((main - 72) * .40, 480)
top = 50 if compact else 70
cy = round(top + diameter / 2)
assert ink(im.crop((cx-82, cy-62, cx+82, cy+62))) > 300, 'exit readout missing'
# The four solid major ticks run from 88 to 96 on a 200-unit dial.
# Sample their middles, not the antialiased half-unit edge of the 88 orbit.
r = round(diameter * .46)
for x,y in [(cx-r,cy), (cx+r,cy), (cx,cy-r), (cx,cy+r)]:
    pixels = ink(im.crop((x-12,y-12,x+12,y+12)))
    assert pixels > 12, f'dial orbit missing at {x},{y}: {pixels} ink pixels; window {im.size}'
# Also require a circular *empty* track, not just four unrelated marks.
# Its dashes repeat every six degrees at radius 76, independently of theme.
track = tuple(bytes.fromhex('cfccc0' if light else '3a3e4c'))
for k in range(12):
    angle = (k * 30 + 1.125) * pi / 180
    x = round(cx + diameter * .38 * sin(angle))
    y = round(cy - diameter * .38 * cos(angle))
    pixels = Counter(im.crop((x-9,y-9,x+9,y+9)).getdata())[track]
    assert pixels > 24, f'empty dial track missing at {x},{y}: {pixels} track pixels; window {im.size}'
sy = round(top + diameter + 6)
assert ink(im.crop((cx-120, sy, cx+120, sy+52))) > 300, 'connection switch missing'
assert colors[tuple(bytes.fromhex('33353d' if light else '2c2f3b'))] > 12000, 'command dock missing'
PY
    then break; fi
    if (( SECONDS >= deadline )); then
      echo "No verified $theme window before the capture deadline" >&2
      exit 1
    fi
    sleep .25
  done
  host_memory "linux-gui-$theme" empty
  /usr/bin/python3 ci/overview.py "$window" "$out" "$theme" "$home/state"
  host_memory "linux-gui-$theme" after-overview
  kill "$pid"
  wait "$pid" || [[ $? == 143 ]]
  trap - EXIT
  rm -rf "$home"
done

# Keep the empty-state gates above. Independently exercise both palettes with
# closed sessions routed by the actual listener, not a rendered test fixture.
/usr/bin/python3 ci/distribution.py "$binary" "$out"
