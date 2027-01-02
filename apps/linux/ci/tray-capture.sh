#!/usr/bin/env bash
# Exercise the production binary with LXQt's StatusNotifier plugin on a fresh session bus.
set -euo pipefail
binary=$(realpath "$1")
out=$(realpath "$2")
work=$(mktemp -d)
mkdir -p "$HOME/.config/lxqt"
cat > "$HOME/.config/lxqt/panel.conf" <<'EOF'
[General]
panels=panel1

[panel1]
plugins=statusnotifier, worldclock
position=Top
panelSize=36
alignment=Left
width=100
width-percent=true

[statusnotifier]
type=statusnotifier

[worldclock]
type=worldclock
EOF
openbox &
wm=$!
trap 'kill "$wm" 2>/dev/null || true' EXIT
# Wait for the window manager before creating the panel and dashboard.
timeout 15 bash -c 'until xprop -root _NET_SUPPORTING_WM_CHECK | grep -Eq "window id # 0x[1-9a-fA-F]"; do sleep .1; done'
lxqt-panel &
panel=$!
trap 'kill "$panel" "$wm" 2>/dev/null || true' EXIT
watcher=org.kde.StatusNotifierWatcher
gdbus wait --session --timeout 30 "$watcher"
settings="$work/config/clashnext/dns-overrides.json"
mkdir -p "$(dirname "$settings")"
printf '%s\n' '{"ipv6":false}' > "$settings"
# Keep the real GNOME proxy backend in a private keyfile, never the runner's
# desktop. The panel itself remains LXQt and exports the native D-Bus menu.
proxy_env=(env XDG_CONFIG_HOME="$work/config" XDG_STATE_HOME="$work/state"
  XDG_CURRENT_DESKTOP=GNOME GSETTINGS_BACKEND=keyfile)
proxy_journal="$work/state/clashnext/system-proxy.json"
proxy_mode() { "${proxy_env[@]}" gsettings get org.gnome.system.proxy mode; }
"${proxy_env[@]}" gsettings set org.gnome.system.proxy mode "'none'"
"${proxy_env[@]}" "$binary" &
app=$!
trap 'kill "$app" "$panel" "$wm" 2>/dev/null || true' EXIT
# Iced may replace the first mapped XID before drawing. Do not pin OCR or
# keyboard actions to a blank startup surface, including after an exec.
activate_window() {
  local name=$1 candidate deadline=$((SECONDS + 30)) frame="$work/mapped-$app-$SECONDS.png"
  while (( SECONDS < deadline )); do
    while read -r candidate; do
      [[ $candidate =~ ^[0-9]+$ ]] || continue
      if timeout 4 import -window "$candidate" "$frame" &&
         [[ $(identify -format '%k' "$frame") -gt 16 ]] &&
         timeout 4 xdotool windowactivate --sync "$candidate"; then
        window=$candidate
        echo "Activated painted window $window for $name"
        return
      fi
    done < <(timeout 4 xdotool search --all --onlyvisible --pid "$app" --name "$name")
    sleep .2
  done
  echo "No painted ClashNext window for $name" >&2
  xprop -root _NET_CLIENT_LIST _NET_ACTIVE_WINDOW >&2
  while read -r candidate; do
    [[ $candidate =~ ^[0-9]+$ ]] || continue
    xprop -id "$candidate" _NET_WM_PID WM_STATE _NET_WM_STATE >&2 || true
    xwininfo -id "$candidate" -stats | grep -E 'Width:|Height:|Map State:' >&2 || true
  done < <(timeout 4 xdotool search --pid "$app")
  [[ ! -f $frame ]] || identify -format 'Last capture: %wx%h, %k colors\n' "$frame" >&2
  ps -p "$app" -o pid,stat,comm >&2 || true
  [[ ! -f $frame ]] || cp "$frame" "$out/missing-window.png"
  exit 1
}
activate_window '^ClashNext$'
find_tray() {
  for attempt in {1..60}; do
    items=$(gdbus call --session --dest "$watcher" --object-path /StatusNotifierWatcher \
      --method org.freedesktop.DBus.Properties.Get "$watcher" RegisteredStatusNotifierItems)
    tray_id=$(tr ',' '\n' <<< "$items" | sed -n "s|.*'\\([^']*/[^']*clashnext\\)'.*|\\1|p" |
      awk -v old="${1:-}" '$0 != old && !found {print; found=1}')
    if [[ -n $tray_id && $tray_id != "${1:-}" ]]; then
      tray_bus=${tray_id%%/*}
      tray_path=/${tray_id#*/}
      menu_path=$(gdbus call --session --dest "$tray_bus" --object-path "$tray_path" \
        --method org.freedesktop.DBus.Properties.Get org.kde.StatusNotifierItem Menu | cut -d "'" -f2)
      return
    fi
    sleep .25
  done
  echo "Missing StatusNotifierItem: $items" >&2
  exit 1
}
find_tray
# Click the desktop Settings rail entry and verify its distinctive content in pixels.
# Default profile: 15 destinations, no active rewrite or MITM session.
# Brand, 14 preceding entries in five sections, then the Settings centre.
rail=15
height=$(xdotool getwindowgeometry --shell "$window" | sed -n 's/^HEIGHT=//p')
y=$((75 + (rail-1)*40 + 5*9 + 5 + 20))
text=''
for attempt in {1..12}; do
  xdotool mousemove --window "$window" 58 "$y" click 1
  sleep .35
  import -window "$window" "$work/settings.png"
  # The Latin DNS caption can disappear under the Chinese-only OCR model.
  text=$(convert "$work/settings.png" -crop "2000x$((height-60))+116+0" +repage -resize 200% png:- | \
    tesseract stdin stdout -l chi_sim+eng --psm 11 2>/dev/null | tr -d '[:space:]')
  echo "rail y=$y: $text"
  [[ $text == *SETTINGS* && $text == *接管方式* && $text == *DNS* ]] && break
done
echo "$text"
cp "$work/settings.png" "$out/settings.png"
[[ $text == *SETTINGS* && $text == *接管方式* && $text == *DNS* ]]
xdotool windowminimize "$window"
# Right-click the first panel plugin. OCR the root capture to prove its menu is open.
xdotool mousemove 16 18 click 3
for attempt in {1..10}; do
  import -window root "$work/tray.png"
  text=$(convert "$work/tray.png" -crop 500x550+0+0 -resize 200% png:- | \
    tesseract stdin stdout -l chi_sim+eng --psm 11 2>/dev/null | tr -d '[:space:]')
  [[ $text == *模式* && $text == *ClashNext* ]] && break
  sleep .3
done
echo "$text"
[[ $text == *模式* && $text == *ClashNext* ]]
cp "$work/tray.png" "$out/tray-menu.png"
# Match the visible label, including when OCR splits it into single characters.
# The insensitive status row above it makes keyboard-only Home ambiguous on LXQt.
convert "$work/tray.png" -crop 500x550+0+0 +repage -resize 200% png:- | \
  tesseract stdin stdout -l chi_sim+eng --psm 11 tsv 2>/dev/null > "$work/menu.tsv"
read -r x y < <(awk -F '\t' '
  $1 == 5 {
    key = $2 ":" $3 ":" $4 ":" $5
    if (key != last) { label = ""; left = $7; last = key }
    label = label $12
    if (label ~ /快捷控制/) { print int((left + $7 + $9) / 4), int(($8 + $10 / 2) / 2); exit }
  }' "$work/menu.tsv")
echo "Clicking quick controls at $x,$y"
xdotool mousemove --sync "$x" "$y" click 1
quick=$(timeout 25 xdotool search --sync --onlyvisible --name '^ClashNext / ' | head -1)
[[ $(xdotool getwindowname "$quick") == 'ClashNext / 快捷控制' ]]
xdotool windowactivate --sync "$quick"
for attempt in {1..15}; do
  import -window "$quick" "$work/quick.png"
  text=$(tesseract "$work/quick.png" stdout -l eng --psm 11 2>/dev/null | tr -d '[:space:]')
  [[ $text == *ROUTING* && $text == *TAKEOVER* ]] && break
  sleep .4
done
[[ $text == *ROUTING* && $text == *TAKEOVER* ]]
cp "$work/quick.png" "$out/tray-quick.png"
# Confirm actual panel pixels, not CSS source or the system-drawn Qt menu.
check_panel() {
  /usr/bin/python3 - "$1" "$2" <<'PY'
from PIL import Image
import sys
panel = Image.open(sys.argv[1]).convert('RGB')
colors = set(panel.getdata())
expected = {'light': ['f6f5f0', '33353d', 'e5df19', '3e7bfa', '1a9a9f'],
            'dark': ['15161c', '2c2f3b', 'd6d119', '5a8cff', '2ec4c9']}
for color in expected[sys.argv[2]]:
    assert tuple(bytes.fromhex(color)) in colors, f'Missing {color} in {sys.argv[1]}'
# The two slashes and ROUTING use the same policy ink. A split title
# produces two separated bands instead of a single baseline.
ink = tuple(bytes.fromhex('2256ae' if sys.argv[2] == 'light' else '90b5ff'))
rows = [y for y in range(160, panel.height) if any(panel.getpixel((x, y)) == ink for x in range(14, 95))]
assert rows, 'No routing heading'
first = [y for y in rows if y < rows[0] + 42]
assert first[-1] - first[0] < 20, 'Routing heading wraps within the quick panel'
for index, ink in enumerate(('ffaa65', '56d5d8')):
    x = panel.width // 2
    capsule = panel.crop((index*x, 60, (index+1)*x, 150))
    assert tuple(bytes.fromhex(ink)) in set(capsule.getdata()), f'Missing {ink} rate in {sys.argv[1]}'
PY
}
check_panel "$work/quick.png" light
# The panel focuses its last button (open window). Wrap to rule, then global.
xdotool key --delay 160 Tab Tab space
for attempt in {1..32}; do
  jq -e '. == {"ipv6":false,"mode":"global"}' "$settings" >/dev/null && break
  sleep .25
done
jq -e '. == {"ipv6":false,"mode":"global"}' "$settings" >/dev/null
xdotool key Escape
sleep .4
if xdotool search --onlyvisible --name '^ClashNext / ' >/dev/null; then exit 1; fi

# Observe the menu exported by the running tray, not a separate test model.
menu_click() {
  /usr/bin/python3 - "$tray_bus" "$menu_path" "$1" <<'PY'
from gi.repository import Gio, GLib
import sys
bus, path, label = sys.argv[1:]
connection = Gio.bus_get_sync(Gio.BusType.SESSION)
def call(method, args):
    return connection.call_sync(bus, path, 'com.canonical.dbusmenu', method, args,
                                None, Gio.DBusCallFlags.NONE, 3000, None).unpack()
def walk(node):
    index, props, children = node
    if props.get('label') == label and props.get('enabled', True) and props.get('visible', True):
        yield index
    for child in children:
        yield from walk(child)
_, root = call('GetLayout', GLib.Variant('(iias)', (0, -1, ['label', 'enabled', 'visible'])))
index, = walk(root)
call('Event', GLib.Variant('(isvu)', (index, 'clicked', GLib.Variant('i', 0), 0)))
PY
}
recovery_frame() {
  local path="$out/proxy-unconfirmed-$1.png"
  import -window "$window" "$path" || return 1
  /usr/bin/python3 - "$path" "$1" <<'PY'
from PIL import Image
import sys
sys.path.insert(0, 'ci')
from overview import proxy_recovery
with Image.open(sys.argv[1]) as shot:
    button = proxy_recovery(shot.convert('RGB'), sys.argv[2] == 'light')
    if button is not None:
        print(*button)
PY
}
expect_menu() {
  local layout attempt
  for attempt in {1..48}; do
    layout=$(gdbus call --session --dest "$tray_bus" --object-path "$menu_path" \
      --method com.canonical.dbusmenu.GetLayout -- 0 -1 "['label']")
    [[ $layout != *'Local policy'* ]] || { echo 'Private policy leaked into the system menu' >&2; exit 1; }
    if [[ $layout == *"$1"* && $layout == *"$2"* ]]; then
      if [[ $# == 2 ]]; then return; fi
      # Share the existing menu deadline with the window. Never click to refresh it.
      recovery_point=$(recovery_frame "$3")
      if [[ -n $recovery_point ]]; then return; fi
    fi
    sleep .25
  done
  echo "Missing tray state or visible recovery control: $1 / $2 ${3:-}" >&2
  exit 1
}
focus_action() {
  local -a keys=()
  local i
  for ((i=0; i<$1; i++)); do keys+=(Tab); done
  echo "Keyboard action: $1 tabs"
  xdotool key --delay 100 "${keys[@]}" space
  sleep .4
}
after_rail() { focus_action "$((rail + $1))"; }
# Wide overview: four west and four east metrics precede the one switch.
# The full-width confirmation band starts with Cancel, then Disconnect.
disconnect() {
  after_rail 9
  focus_action 2
}
request_proxy() {
  # Use the same visible menu row. From 打开主窗口, traverse backwards via
  # 断开 to 系统代理. The isolated desktop has no privileged TUN socket.
  xdotool mousemove 16 18 click 3
  sleep .4
  xdotool mousemove --sync "$x" "$y" click 1
  xdotool windowactivate --sync "$(timeout 15 xdotool search --sync --onlyvisible --name '^ClashNext / 快捷控制$' | head -1)"
  xdotool key --delay 150 shift+Tab shift+Tab space
  expect_menu '系统代理待确认' '已连接 / 仅本地端口 / 全局'
  [[ $(proxy_mode) == "'none'" && ! -e $proxy_journal ]]
  xdotool windowmap --sync "$window" windowactivate --sync "$window"
}
expect_menu '已保存 / 全局' '已连接 / 仅本地端口 / 全局'
expect_menu '故障阻断关闭' '已连接 / 仅本地端口 / 全局'
# A page beyond the six legacy slots must restore the window to that page.
menu_click 流量
for attempt in {1..24}; do
  if xdotool search --all --onlyvisible --pid "$app" --name '^ClashNext$' >/dev/null &&
     import -window "$window" "$work/from-tray.png" &&
     tesseract "$work/from-tray.png" stdout -l eng --psm 11 2>/dev/null | tr -d '[:space:]' | grep -qi TRAFFIC; then
    break
  fi
  sleep .25
done
tesseract "$work/from-tray.png" stdout -l eng --psm 11 2>/dev/null | tr -d '[:space:]' | grep -qi TRAFFIC
xdotool windowminimize "$window"
request_proxy
xdotool key Escape
expect_menu '已取消系统代理请求' '已连接 / 仅本地端口 / 全局'
[[ $(proxy_mode) == "'none'" && ! -e $proxy_journal ]]
request_proxy
# The pending takeover is pinned before the instruments. No write before Space.
after_rail 1
expect_menu '已连接 / 系统代理 / 全局' '已把系统代理指向'
[[ $(proxy_mode) == "'manual'" ]]
jq -e '.active == true and .backend == "gnome"' "$proxy_journal" >/dev/null
[[ $("${proxy_env[@]}" gsettings get org.gnome.system.proxy.http host) == "'127.0.0.1'" ]]
# A second real window must not mistake the live owner's journal for a crash.
# Even its explicit recovery button must leave the first window untouched.
cp "$proxy_journal" "$work/live-owner.json"
(
  previous_tray=$tray_id
  "${proxy_env[@]}" "$binary" --listen 127.0.0.1:0 &
  app=$!
  trap 'kill "$app" 2>/dev/null || true; wait "$app" || [[ $? == 143 ]]' EXIT
  activate_window '^ClashNext$'
  find_tray "$previous_tray"
  expect_menu '未连接 / 系统代理未确认 / 全局' '无法锁定接管记录' light
  read -r retry_x retry_y <<< "$recovery_point"
  xdotool mousemove --window "$window" "$retry_x" "$retry_y" click 1
  # The rejected retry keeps the button in place. Compare its resting fill,
  # not the darker hover fill under the pointer left by the click.
  xdotool mousemove --window "$window" 125 50
  expect_menu '未连接 / 系统代理未确认 / 全局' '恢复系统代理失败' light
  cp "$out/proxy-unconfirmed-light.png" "$out/proxy-other-owner-light.png"
  cmp "$proxy_journal" "$work/live-owner.json"
  [[ $(proxy_mode) == "'manual'" ]]
)
xdotool windowactivate --sync "$window"
expect_menu '已连接 / 系统代理 / 全局' '已把系统代理指向'
echo 'LXQt live owner: second window and explicit retry preserved the active GNOME proxy and journal.'
# A tray disconnect opens the same decision as the overview. Escape must
# leave the listener, desktop proxy and recovery journal untouched.
menu_click '启停窗口本地核心 / 断开连接'
expect_menu '断开连接待确认' '已连接 / 系统代理 / 全局'
[[ $(proxy_mode) == "'manual'" && -e $proxy_journal ]]
xdotool windowactivate --sync "$window" key Escape
expect_menu '已连接 / 系统代理 / 全局' '已把系统代理指向'
[[ $(proxy_mode) == "'manual'" && -e $proxy_journal ]]
# Click the switch below the 368 px dial in the default 1160 x 760 window.
# Cancel via Escape before committing by keyboard; the proxy must stay live.
xdotool key alt+1
sleep .4
xdotool mousemove --window "$window" 638 450 click 1
sleep .4
import -window "$window" "$out/disconnect-confirm.png"
/usr/bin/python3 - "$out/disconnect-confirm.png" <<'PY'
from PIL import Image
import sys
with Image.open(sys.argv[1]) as image:
    x, y = image.width // 2, image.height // 2
    title = image.crop((x-90, y-60, x+90, y-30)).convert('L')
    assert sum(title.histogram()[:100]) > 100, 'disconnect title must use dark ink on the light confirmation band'
PY
convert "$out/disconnect-confirm.png" -resize 200% png:- | \
  tesseract stdin stdout -l chi_sim --psm 11 2>/dev/null | tr -d '[:space:]' > "$work/disconnect.txt"
grep -q '是否断开连接' "$work/disconnect.txt"
xdotool key Escape
sleep .4
expect_menu '已连接 / 系统代理 / 全局' '已把系统代理指向'
[[ $(proxy_mode) == "'manual'" ]]
# A partial external change must neither orphan the HTTPS/SOCKS redirects
# nor authorize writing over the new HTTP setting. Use the real tray entry.
"${proxy_env[@]}" gsettings set org.gnome.system.proxy.http host "'external.invalid'"
menu_click '仅本地端口'
expect_menu '已连接 / 系统代理未确认 / 全局' '部分协议仍指向本地端口' light
[[ $(proxy_mode) == "'manual'" && -f $proxy_journal ]]
[[ $("${proxy_env[@]}" gsettings get org.gnome.system.proxy.http host) == "'external.invalid'" ]]
[[ $("${proxy_env[@]}" gsettings get org.gnome.system.proxy.https host) == "'127.0.0.1'" ]]
cp "$proxy_journal" "$work/active-lease.json"
"${proxy_env[@]}" gsettings set org.gnome.system.proxy.http host "'127.0.0.1'"
disconnect
expect_menu '未连接 / 未接管 / 全局' '已恢复原来的系统代理设置'
expect_menu '内核未连接' '未连接 / 未接管 / 全局'
echo 'LXQt guard: verified live guard off and cleared the old reading after disconnect.'
[[ $(proxy_mode) == "'none'" && ! -e $proxy_journal ]]
echo 'LXQt proxy handoff: partial external change kept the listener and recovery journal until explicit disconnect.'
echo 'LXQt tray request, keyboard cancel, GNOME readback and dashboard disconnect passed.'
xdotool key alt+6
sleep .4
xdotool mousemove --window "$window" 470 350 click --repeat 3 5
# Navigation and theme choices precede the overrides tab, reload and Edit Hosts.
# The editor takes focus when opened; closing it removes the focused input.
open_hosts() { after_rail 6; }
expect_hosts() {
  local hosts=$1
  for attempt in {1..24}; do
    if jq -e --argjson hosts "$hosts" '. == ({"ipv6":false,"mode":"global"} + $hosts)' "$settings" >/dev/null; then
      sleep .4
      return
    fi
    sleep .25
  done
  echo 'Unexpected DNS readback' >&2
  exit 1
}
open_hosts
xdotool type --delay 30 '{"one.test":"192.0.2.1"}'
xdotool key Return
expect_hosts '{"hosts":{"one.test":"192.0.2.1"}}'
open_hosts
xdotool key --delay 100 End BackSpace
xdotool type --delay 30 ',"two.test":"192.0.2.2"}'
xdotool key Return
expect_hosts '{"hosts":{"one.test":"192.0.2.1","two.test":"192.0.2.2"}}'
# The next keyboard action after Edit Hosts removes just this override.
after_rail 7
expect_hosts '{}'

# Routing: navigation, mode and preference actions (6), reload choices,
# GLOBAL save/expand (2), then Local policy save/expand. Global mode enables undo.
xdotool key alt+2
sleep .4
pins="$(dirname "$settings")/selection-$(printf 'builtin\0' | sha256sum | cut -d' ' -f1).json"
after_rail 11
# Select DIRECT temporarily. Collapsing the list removes the focused member.
focus_action 2
test ! -e "$pins"
after_rail 10
test ! -e "$pins"
# While the decision is open only the rail, Cancel and Confirm precede the list.
after_rail 2
for attempt in {1..24}; do
  [[ -f $pins ]] && jq -e '. == {"Local policy":"DIRECT"}' "$pins" >/dev/null && break
  sleep .25
done
jq -e '. == {"Local policy":"DIRECT"}' "$pins" >/dev/null
[[ $(stat -c %a "$pins") == 600 ]]
sleep .4
# The offline Clear button is now enabled directly after Reload.
after_rail 8
test -f "$pins"
after_rail 2
for attempt in {1..24}; do
  [[ ! -e $pins ]] && break
  sleep .25
done
test ! -e "$pins"
expect_hosts '{}'

# Runtime overrides: preview is non-writing; Return again commits. Switch tabs
# through the visible native control, then use keyboard navigation as for Hosts.
xdotool key alt+6
sleep .5
after_rail 4
after_rail 6
xdotool type --delay 50 '18173'
xdotool key Return
sleep 1
expect_hosts '{}'
xdotool key Return
expect_hosts '{"mixed-port":18173}'
# Follow the subscription. While reviewing only navigation, appearance and the
# decision buttons are enabled before the rest of the page.
after_rail 7
expect_hosts '{"mixed-port":18173}'
after_rail 4
expect_hosts '{}'
# Only the alternative LAN policy is focusable, directly after the port editor.
# Selecting it previews the change; the next decision commits just that key.
after_rail 7
expect_hosts '{}'
after_rail 4
expect_hosts '{"allow-lan":false}'
after_rail 7
expect_hosts '{"allow-lan":false}'
after_rail 4
expect_hosts '{}'
echo 'LXQt LAN: local-only preview, save and return to subscription passed.'
# The 10 runtime editors follow reload. Save a choice, not a system lease.
after_rail 16
preference="$(dirname "$settings")/takeover-preference"
[[ $(<"$preference") == system-proxy && $(stat -c %a "$preference") == 600 ]]
expect_hosts '{}'
echo 'LXQt runtime preview, port save, inheritance and independent system-proxy preference passed.'
xdotool mousemove --window "$window" 470 350 click --repeat 5 --delay 100 5
sleep .4
import -window "$window" "$out/runtime-overrides.png"

# Restart with the same settings and a real bind conflict. The saved system
# proxy preference must not acquire a lease, even after a successful retry.
kill "$app"
wait "$app" || [[ $? == 143 ]]
previous_tray=$tray_id
coproc HOLD_PORT { exec /usr/bin/python3 -u -c '
import socket, sys
with socket.socket() as held:
    held.bind(("127.0.0.1", 0))
    held.listen()
    print(held.getsockname()[1])
    sys.stdin.readline()
'; }
held_pid=$HOLD_PORT_PID
read -r port <&"${HOLD_PORT[0]}"
"${proxy_env[@]}" "$binary" --dark --listen "127.0.0.1:$port" &
app=$!
find_tray "$previous_tray"
expect_menu '连接失败 / 未接管 / 全局' '重试连接'
menu_click 快捷控制
quick=$(timeout 15 xdotool search --sync --onlyvisible --name '^ClashNext / 快捷控制$' | head -1)
xdotool windowactivate --sync "$quick"
for attempt in {1..15}; do
  import -window "$quick" "$work/dark.png"
  text=$(tesseract "$work/dark.png" stdout -l eng --psm 11 2>/dev/null | tr -d '[:space:]')
  [[ $text == *ROUTING* && $text == *TAKEOVER* ]] && break
  sleep .3
done
[[ $text == *ROUTING* && $text == *TAKEOVER* ]]
check_panel "$work/dark.png" dark
cp "$work/dark.png" "$out/tray-quick-dark-error.png"
printf '\n' >&"${HOLD_PORT[1]}"
wait "$held_pid"
xdotool key --delay 150 shift+Tab space
expect_menu '已连接 / 仅本地端口 / 全局' '断开连接'
[[ $(proxy_mode) == "'none'" && ! -e $proxy_journal ]]
/usr/bin/python3 - "$port" <<'PY'
import socket, sys
with socket.create_connection(('127.0.0.1', int(sys.argv[1])), timeout=3) as client:
    client.sendall(b'\x05\x01\x00')
    assert client.makefile('rb').read(2) == b'\x05\x00'
PY
xdotool key Escape
# A stale tray edit cannot overwrite an external writer or claim a new live
# mode. Reload is explicit and obtains the external choice from the runtime.
printf '%s\n' '{"ipv6":false,"mode":"rule"}' > "$settings"
menu_click 保存直连
expect_menu '设置版本冲突' '已连接 / 仅本地端口 / 全局'
jq -e '. == {"ipv6":false,"mode":"rule"}' "$settings" >/dev/null
menu_click 重新读取
expect_menu '已保存 / 规则' '已连接 / 仅本地端口 / 规则'
# Exercise the third display name too, without changing the persisted vocabulary.
menu_click 保存直连
expect_menu '已保存 / 直连' '已连接 / 仅本地端口 / 直连'
jq -e '. == {"ipv6":false,"mode":"direct"}' "$settings" >/dev/null
menu_click 保存规则
expect_menu '已保存 / 规则' '已连接 / 仅本地端口 / 规则'
jq -e '. == {"ipv6":false,"mode":"rule"}' "$settings" >/dev/null
echo 'Tray route, disconnect cancellation, dark restart, listener retry and mode conflict recovery passed.'

# Reopen a real, previously active journal after a partial external change.
# No client may inherit the old listener until the user has resolved it.
kill "$app"
wait "$app" || [[ $? == 143 ]]
previous_tray=$tray_id
cp "$work/active-lease.json" "$proxy_journal"
old_port=$(jq -er '.installed[1]' "$proxy_journal")
"${proxy_env[@]}" gsettings set org.gnome.system.proxy.https host "'127.0.0.1'"
"${proxy_env[@]}" gsettings set org.gnome.system.proxy.https port "$old_port"
"${proxy_env[@]}" gsettings set org.gnome.system.proxy.http host "'external.invalid'"
"${proxy_env[@]}" gsettings set org.gnome.system.proxy mode "'manual'"
"${proxy_env[@]}" "$binary" --dark --listen "127.0.0.1:$old_port" &
app=$!
activate_window '^ClashNext$'
find_tray "$previous_tray"
expect_menu '未连接 / 系统代理未确认 / 规则' '部分协议仍指向本地端口' dark
assert_no_listener() {
  /usr/bin/python3 - "$old_port" <<'PY'
import errno, socket, sys
with socket.socket() as sock:
    assert sock.connect_ex(('127.0.0.1', int(sys.argv[1]))) == errno.ECONNREFUSED, 'stale proxy reached a new session'
PY
}
assert_no_listener
read -r retry_x retry_y <<< "$recovery_point"
"${proxy_env[@]}" gsettings set org.gnome.system.proxy mode "'none'"
xdotool mousemove --window "$window" "$retry_x" "$retry_y" click 1
expect_menu '未连接 / 未接管 / 规则' '已保留当前设置'
[[ $(proxy_mode) == "'none'" && ! -e $proxy_journal ]]
[[ $("${proxy_env[@]}" gsettings get org.gnome.system.proxy.http host) == "'external.invalid'" ]]
assert_no_listener
echo 'LXQt recovery: startup blocked before bind, visible retry preserved external settings without connecting.'

# Managed profile: both editor entries must show a file replaced outside the
# window, and a draft opened before a second replacement must not be saved.
kill "$app"
wait "$app" || [[ $? == 143 ]]
managed="$work/managed"
mkdir -p "$managed"
cp default.yaml "$managed/profile.yaml"
replace_managed() {
  printf '%s\n' "$@" > "$managed/replacement.yaml"
  mv -f "$managed/replacement.yaml" "$managed/profile.yaml"
}
ocr_window() {
  import -window "$window" "$work/page.png"
  convert "$work/page.png" -resize 200% png:- | \
    tesseract stdin stdout -l chi_sim+eng --psm 11 "$@" 2>/dev/null
}
expect_text() {
  local want missing
  for attempt in {1..20}; do
    text=$(ocr_window | tr -d '[:space:]')
    if (( attempt % 2 == 0 )); then
      text+=$(ocr_controls | tr -d '[:space:]')
    fi
    missing=''
    for want in "$@"; do [[ $text == *"$want"* ]] || missing=$want; done
    if [[ -z $missing ]]; then
      echo "Found $*"
      return
    fi
    sleep .4
  done
  cp "$work/page.png" "$out/missing-action.png"
  echo "Missing $missing" >&2
  exit 1
}
# Preserve screen coordinates but isolate the work area from the navigation
# rail and use Chinese-only OCR when the mixed model reads pills as Latin.
ocr_controls() {
  convert "$work/page.png" -fill white -draw 'rectangle 0,0 115,699' -resize 200% png:- | \
    tesseract stdin stdout -l chi_sim --psm 11 "$@" 2>/dev/null
}
# Click the visible label, including when OCR joins it with its neighbours.
click_label() {
  local x y
  for attempt in {1..10}; do
    if (( attempt % 2 )); then
      ocr_window tsv > "$work/page.tsv"
    else
      ocr_controls tsv > "$work/page.tsv"
    fi
    if read -r x y < <(awk -F '\t' -v want="$1" '
      $1 == 5 {
        key = $2 ":" $3 ":" $4 ":" $5
        if (key != last) { label = ""; n = 0; last = key }
        at[++n] = length(label); left[n] = $7
        label = label $12
        i = index(label, want)
        if (i) {
          while (at[n] >= i) n--
          print int((left[n] + $7 + $9) / 4), int(($8 + $10 / 2) / 2); exit
        }
      }' "$work/page.tsv"); then
      y=$((y + ${2:-0}))
      x=$((x + ${3:-0}))
      echo "Clicking ${4:-$1} at $x,$y"
      xdotool mousemove --window "$window" "$x" "$y" click 1
      sleep .4
      return
    fi
    sleep .4
  done
  cp "$work/page.png" "$out/missing-action.png"
  echo "Label $1 not found" >&2
  exit 1
}
# Tesseract can lose the entire light-on-dark label. Anchor the primary
# button to its adjacent panel button; the file and UI checks verify the action.
save_reviewed() {
  click_label 放弃编辑 0 240 保存并应用
}
# Locate the enabled primary action independently of text segmentation. A
# review row has one framed signal pill and a secondary action 8 px to its left.
# Measure both labels inside the frames, excluding their circular end marks.
review_action() {
  local choice=$1 x y
  xdotool mousemove --window "$window" 125 50
  import -window "$window" "$work/decision.png"
  read -r x y < <(/usr/bin/python3 - "$work/decision.png" "$choice" <<'PY'
from PIL import Image, ImageChops
import sys
image = Image.open(sys.argv[1]).convert('RGB')
body = image.crop((116, 0, image.width, image.height - 60))
mask = ImageChops.subtract(body.getchannel('G'), body.getchannel('B')).point(lambda d: 255 if d > 150 else 0)
x0, y0, x1, y1 = mask.getbbox()
assert 95 <= x1-x0 <= 145 and 36 <= y1-y0 <= 44, 'expected one enabled decision'
y = (y0 + y1) // 2
cancel = x0 - 8 - 51
for left, right in [(cancel-37, cancel+21), (x0+12, x1-25)]:
    text = body.crop((left, y-10, right, y+10)).convert('L')
    assert sum(text.histogram()[:150]) > 55, 'missing decision label'
print(116 + (cancel if sys.argv[2] == 'cancel' else (x0+x1)//2), y)
PY
  ) || { cp "$work/decision.png" "$out/missing-decision.png"; exit 1; }
  echo "Clicking $choice at $x,$y"
  xdotool mousemove --window "$window" "$x" "$y" click 1
  sleep .4
}
expect_review() {
  expect_text MODULES SHA256 审阅
}
XDG_CONFIG_HOME="$work/managed-config" "$binary" --managed-dir "$managed" \
  --managed-revision "$(sha256sum default.yaml | cut -d' ' -f1)" &
app=$!
activate_window '^ClashNext$'
# Startup checkpoints the reviewed bytes. Editing requires a closed listener.
cmp "$managed/last-applied.yaml" default.yaml
xdotool key alt+1
sleep .4
disconnect
sleep 1
xdotool key alt+4
sleep .4
# Put allow-lan first so the field editor presents just one 开启 button.
# The kernel refuses LAN access; retry must preserve the startup checkpoint.
replace_managed "$(sed '/^mode:/d' default.yaml)"
click_label 选择配置字段
expect_text FIELDS 局域网
click_label 开启
click_label 放弃编辑 0 116 校验并比较
expect_text CNRB
save_reviewed
expect_text 配置已保存 未生效 恢复上次生效版
grep -qx 'allow-lan: true' "$managed/profile.yaml"
cmp "$managed/last-applied.yaml" default.yaml
# The full-page OCR mixes the capsule outline into the Chinese letters. Locate
# the enabled yellow primary control, read only its text and click that control.
cp "$work/page.png" "$out/managed-retry.png"
read -r retry_x retry_y < <(/usr/bin/python3 - "$work/page.png" "$out/retry-label.png" <<'PY'
from PIL import Image
import sys
image = Image.open(sys.argv[1]).convert('RGB')
left = 116
body = image.crop((left, 0, image.width, image.height - 60))
from PIL import ImageChops
mask = ImageChops.subtract(body.getchannel('G'), body.getchannel('B')).point(lambda delta: 255 if delta > 150 else 0)
x0, y0, x1, y1 = mask.getbbox()
assert 90 <= x1 - x0 <= 110 and 36 <= y1 - y0 <= 44, 'expected one enabled retry pill'
x, y = (x0 + x1) // 2, (y0 + y1) // 2
# Pressable lays out panel captions 16 px from the left, reserving 30 px
# on the right for the circle. Keep a margin outside both text edges.
label = body.crop((x0+9, y-14, x1-24, y+14)).convert('L')
label.resize((label.width*4, label.height*4)).save(sys.argv[2])
print(left+x, y)
PY
)
tesseract "$out/retry-label.png" stdout -l chi_sim --psm 7 2>/dev/null | tr -d '[:space:]' | grep -q '重试应用'
xdotool mousemove --window "$window" "$retry_x" "$retry_y" click 1
expect_text 恢复上次生效版 未生效
grep -qx 'allow-lan: true' "$managed/profile.yaml"
cmp "$managed/last-applied.yaml" default.yaml
cp "$work/page.png" "$out/managed-pending.png"
click_label 恢复上次生效版
expect_text 编辑托管配置
cmp "$managed/profile.yaml" default.yaml
cmp "$managed/last-applied.yaml" default.yaml
echo 'Managed retry kept the checkpoint; restore returned both files to the original bytes.'
replace_managed '# REPLACED' "$(<default.yaml)"
click_label 编辑托管配置
expect_text SOURCE REPLACED
cp "$work/page.png" "$out/managed-source.png"
# Replace the buffer, review, then restore in place. Neither a stale primary
# click nor the restored draft may save over the managed file or checkpoint.
cp "$managed/profile.yaml" "$work/before-source.yaml"
click_label REPLACED
xdotool key ctrl+a
xdotool type --delay 30 'mode: direct'
click_label 放弃编辑 0 116 校验并比较
expect_text CNRB
[[ $text != *REPLACED* ]]
cp "$work/page.png" "$out/managed-source-review.png"
# Anchor the restore button to the enabled primary, checking its actual label.
read -r restore_x restore_y < <(/usr/bin/python3 - "$work/page.png" <<'PY'
from PIL import Image, ImageChops
from ci.overview import verify_caption
import sys
frame = Image.open(sys.argv[1]).convert('RGB')
body = frame.crop((116, 0, frame.width, frame.height-60))
mask = ImageChops.subtract(body.getchannel('G'), body.getchannel('B')).point(lambda d: 255 if d > 150 else 0)
x0, y0, x1, y1 = mask.getbbox()
assert 110 <= x1-x0 <= 118 and 36 <= y1-y0 <= 44, 'missing save action'
x, y = x1+8, (y0+y1)//2
verify_caption(body.crop((x+14, y-11, x+74, y+11)), 'eceae2', '恢复原文', 14)
print(116+x+42, y)
PY
)
xdotool mousemove --window "$window" "$restore_x" "$restore_y" click 1
expect_text SOURCE REPLACED
[[ $text != *CNRB* ]]
save_reviewed
expect_text SOURCE REPLACED
cmp "$managed/profile.yaml" "$work/before-source.yaml"
cmp "$managed/last-applied.yaml" default.yaml
cp "$work/page.png" "$out/managed-source-restored.png"
echo 'LXQt source review: full replacement restored in draft; stale save disabled, both files unchanged.'
# Type inside the original comment, then replace the file under the open draft.
click_label REPLACED
xdotool type --delay 30 draft
replace_managed 'mixed-port: 7911' "$(tail -n +3 default.yaml)"
cp "$managed/profile.yaml" "$work/second.yaml"
# Source editor: discard, compare and apply are adjacent, with 8 px gaps.
click_label 放弃编辑 0 116 校验并比较
expect_text CNRB
save_reviewed
# Read the warning as one Chinese line, separate from the YAML above it.
for attempt in {1..12}; do
  import -window "$window" "$work/page.png"
  warning=$(convert "$work/page.png" -crop 996x38+140+530 +repage -resize 300% png:- | \
    tesseract stdin stdout -l chi_sim --psm 7 2>/dev/null | tr -d '[:space:]')
  [[ $warning == *草稿未保存*重新打开* ]] && break
  sleep .4
done
echo "Source conflict: $warning"
cp "$work/page.png" "$out/managed-conflict.png"
[[ $warning == *草稿未保存*重新打开* ]]
cmp "$managed/profile.yaml" "$work/second.yaml"
cmp "$managed/last-applied.yaml" default.yaml
click_label 放弃编辑
# Only the second replacement starts with a port field, which shows the port prompt.
# The original document starts with the mode choices instead.
click_label 选择配置字段
expect_text FIELDS 65535
cp "$work/page.png" "$out/managed-fields.png"
# A save over the current file is checkpointed only after the kernel accepts it.
click_label 65535
xdotool type --delay 30 7913
click_label 放弃编辑 0 116 校验并比较
expect_text CNRB
click_label 放弃编辑 0 352 撤销输入
expect_text FIELDS 65535
[[ $text != *CNRB* ]]
cmp "$managed/profile.yaml" "$work/second.yaml"
cmp "$managed/last-applied.yaml" default.yaml
echo 'LXQt field review: undo cleared the candidate and left both files unchanged.'
click_label 65535
xdotool type --delay 30 7912
click_label 放弃编辑 0 116 校验并比较
expect_text CNRB
save_reviewed
for attempt in {1..24}; do
  cmp -s "$managed/profile.yaml" "$managed/last-applied.yaml" && break
  sleep .25
done
cmp "$managed/profile.yaml" "$managed/last-applied.yaml"
grep -qx 'mixed-port: 7912' "$managed/profile.yaml"
# The report is below the fold on the profile page.
for attempt in {1..12}; do
  text=$(ocr_window | tr -d '[:space:]')
  [[ $text == *回读确认* ]] && break
  xdotool mousemove --window "$window" 470 350 click 5
  sleep .3
done
echo "$text"
[[ $text == *回读确认* ]]

# Delete the last item, add to the empty list, then undo twice. Only a reviewed
# replacement after that sequence may reach the managed document.
xdotool mousemove --window "$window" 470 350 click --repeat 12 4
sleep .4
click_label 编辑规则列表
expect_text RULES MATCH
click_label 删除规则
expect_text 空列表
click_label 新规则
xdotool type --delay 35 'MATCH,DIRECT'
click_label 末尾追加
expect_text DIRECT
click_label 撤销修改
expect_text 空列表
click_label 撤销修改
expect_text MATCH
click_label 新规则
xdotool type --delay 35 'MATCH,REJECT'
# The leading glyph is unstable under Tesseract. The suffix uniquely identifies this action.
click_label 换规则
expect_text REJECT
click_label 放弃编辑 0 116 校验并比较
expect_text CNRB
grep -qx '  - MATCH,Local policy' "$managed/profile.yaml"
save_reviewed
for attempt in {1..24}; do
  grep -qx '  - MATCH,REJECT' "$managed/profile.yaml" && cmp -s "$managed/profile.yaml" "$managed/last-applied.yaml" && break
  sleep .25
done
grep -qx '  - MATCH,REJECT' "$managed/profile.yaml"
cmp "$managed/profile.yaml" "$managed/last-applied.yaml"
echo 'LXQt rule list: delete to empty, append, undo, replace and reviewed checkpoint passed.'

# Module operations confirm only the private library. Rendering and comparing
# are distinct explicit steps; abandoning the candidate must leave both files.
cp "$managed/profile.yaml" "$work/before-modules.yaml"
scope=$(printf 'managed\0%s' "$(realpath "$managed/profile.yaml")" | sha256sum | cut -d' ' -f1)
library="$work/managed-config/clashnext/selection-$scope.modules/modules.json"
click_label 本地模块
expect_text MODULES 导入模块 关闭模块库
test ! -e "$library"
# Anchor the empty editor to its action, across the 50px parameter row.
click_label 导入模块 -110
xdotool type --delay 35 '[Rule]'
xdotool key Return
xdotool type --delay 35 'DOMAIN,offline.test,DIRECT'
click_label 导入模块
expect_review
test ! -e "$library"
review_action 确认保存模块
expect_text 启用
jq -e '.entries[0].enabled == false' "$library" >/dev/null
click_label 启用
# The same toggle changes to inverse text after enabling. Test the action itself.
read -r toggle_x toggle_y < <(xdotool getmouselocation --shell | awk -F= '$1=="X" {x=$2} $1=="Y" {print x, $2}')
expect_review
jq -e '.entries[0].enabled == false' "$library" >/dev/null
review_action 确认保存模块
expect_text MODULES 上移 移除
jq -e '.entries[0].enabled == true' "$library" >/dev/null
cp "$library" "$work/enabled-modules.json"
xdotool mousemove "$toggle_x" "$toggle_y" click 1
expect_review
review_action cancel
expect_text MODULES 移除
cmp "$library" "$work/enabled-modules.json"
jq -e '.entries[0].enabled == true' "$library" >/dev/null
# At 14 px OCR confuses 离 and 高. Check the rendered label against the
# bundled face, then require the candidate editor rather than a rollback.
cp "$work/page.png" "$out/module-actions.png"
/usr/bin/python3 - "$work/page.png" <<'PY'
from PIL import Image
import sys
from ci.overview import verify_caption
with Image.open(sys.argv[1]) as page:
    verify_caption(page.convert('RGB').crop((489, 491, 581, 517)), 'eceae2', '生成离线候选', 14)
PY
xdotool mousemove --window "$window" 535 504 click 1
expect_review
cmp "$library" "$work/enabled-modules.json"
review_action 确认生成候选
expect_text MODULES 放弃编辑
cmp "$library" "$work/enabled-modules.json"
click_label 放弃编辑 0 116 校验并比较
expect_text CNRB
click_label 放弃编辑
cmp "$managed/profile.yaml" "$work/before-modules.yaml"
cmp "$managed/last-applied.yaml" "$work/before-modules.yaml"
echo 'LXQt module library: disabled import, reviewed enable, render and discard left both files unchanged.'

# Re-entering an address must work offline. Seed its private history without
# making any network request or enabling automatic refresh.
feeds="$work/managed-config/clashnext/subscriptions"
mkdir -m 700 -p "$feeds"
address='https://offline.test/p'
cache="$feeds/$(printf %s "$address" | sha256sum | cut -d' ' -f1).json"
jq -n --rawfile yaml default.yaml --arg hash "$(sha256sum default.yaml | cut -d' ' -f1)" \
  '[[$hash,$yaml],null]' > "$cache"
chmod 600 "$cache"
click_label 管理订阅
expect_text SUBSCRIPTIONS 添加订阅
click_label 添加订阅 0 -150 地址
xdotool type --delay 35 "$address"
xdotool key Return
expect_text 刷新订阅 审阅已确认版
[[ $text != *offline.test* ]]
click_label 审阅已确认版
expect_text SHA256 保留当前配置 CNRB
cp "$cache" "$work/before-feed-cancel.json"
click_label 保留当前配置
expect_text 审阅已确认版
cmp "$cache" "$work/before-feed-cancel.json"
cmp "$managed/profile.yaml" "$managed/last-applied.yaml"
click_label 审阅已确认版
expect_text SHA256 保留当前配置 CNRB
echo 'LXQt subscription review: cancelled without publishing, then reopened the confirmed version.'
click_label 保留当前配置 0 138 确认切换
expect_text 当前配置 已确认切换
click_label 移除订阅
# OCR can read 私 as 秘. Verify the complete question and both actions on
# the real decision row, using the shipped face instead of fuzzy text.
expect_text 移除此订阅
/usr/bin/python3 - "$work/page.png" <<'PY'
from PIL import Image, ImageChops
from ci.overview import verify_caption
import sys
with Image.open(sys.argv[1]) as shot:
    page = shot.convert('RGB')
    body = page.crop((116, 0, page.width, page.height - 60))
    mask = ImageChops.subtract(body.getchannel('G'), body.getchannel('B')).point(lambda d: 255 if d > 150 else 0)
    left, top, right, bottom = mask.getbbox()
    assert 95 <= right - left <= 104 and 36 <= bottom - top <= 44
    y = (top + bottom) // 2
    start = left - 110
    verify_caption(body.crop((start-1, y-47, start+131, y-25)), 'ffffff', '移除此订阅和私有副本', 13)
    verify_caption(body.crop((start+14, y-11, start+73, y+11)), 'eceae2', '取消移除', 14)
    verify_caption(body.crop((left+14, y-11, left+73, y+11)), 'e5df19', '确认移除', 14)
PY
review_action 确认移除
# The mixed OCR model also confuses 会话 at this caption size. Check every
# glyph of the actual receipt, then the row and both persisted checkpoints.
for attempt in {1..20}; do
  import -window "$window" "$work/page.png"
  if /usr/bin/python3 - "$work/page.png" <<'PY'
from PIL import Image
from ci.overview import verify_caption
import sys
with Image.open(sys.argv[1]) as shot:
    page = shot.convert('RGB')
    # Locate the bottom of the subscription panel using its empty right
    # margin. Wrapping the preceding text must not move the test off the row.
    x = page.width - 32
    bottom = next((y for y in range(100, page.height - 60)
                   if page.getpixel((x, y)) != (255, 255, 255)), None)
    if bottom is None:
        sys.exit(1)
    receipt = page.crop((153, bottom - 32, 381, bottom - 9))
    try:
        verify_caption(receipt, 'ffffff', '已移除订阅及其副本，当前会话未变。', 13)
    except AssertionError:
        sys.exit(1)
PY
  then break; fi
  if (( attempt == 20 )); then
    cp "$work/page.png" "$out/missing-action.png"
    echo 'Missing complete subscription removal receipt' >&2
    exit 1
  fi
  sleep .4
done
text=$(ocr_window | tr -d '[:space:]')
text+=$(ocr_controls | tr -d '[:space:]')
[[ $text != *刷新订阅* && $text != *审阅已确认版* ]]
test ! -e "$cache"
cmp "$managed/profile.yaml" "$work/before-modules.yaml"
cmp "$managed/last-applied.yaml" "$work/before-modules.yaml"
echo 'Linux subscription UI: offline restore, disconnected switch and removal preserved the managed checkpoint.'

# An inherited LAN request must open settings, not a substitute listener. The
# same process reopens the original profile only after the second decision.
kill "$app"
wait "$app" || [[ $? == 143 ]]
sed 's/^allow-lan: false$/allow-lan: true/' default.yaml > "$work/lan.yaml"
cp "$work/lan.yaml" "$work/original.yaml"
settings="$work/lan-config/clashnext/dns-overrides.json"
port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
check_lan_blocked() {
  test ! -e "$settings"
  cmp "$work/lan.yaml" "$work/original.yaml"
  python3 - "$port" <<'PY'
import socket, sys
with socket.socket() as probe:
    probe.bind(('127.0.0.1', int(sys.argv[1])))
PY
}
restore_lan_window() {
  local state=$1 before="$work/before-restore.png"
  shift
  cp "$work/page.png" "$before"
  timeout 5 xdotool windowminimize --sync "$window"
  timeout 5 xdotool windowmap --sync "$window" windowactivate --sync "$window"
  [[ $(xdotool getwindowpid "$window") == "$app" ]]
  expect_text "$@"
  cp "$work/page.png" "$out/lan-restored-$state.png"
  # Keep the original OCR checks and compare the entire content above the
  # buttons. Keyboard focus may move, but the reviewed text must not change.
  /usr/bin/python3 - "$before" "$work/page.png" <<'PY'
from PIL import Image, ImageChops
import sys
with Image.open(sys.argv[1]) as before, Image.open(sys.argv[2]) as restored:
    assert before.size == restored.size == (600, 340)
    diff = ImageChops.difference(before.convert('RGB'), restored.convert('RGB'))
    assert diff.crop((0, 0, 600, 184)).getbbox() is None, 'LAN review changed across restore'
PY
  check_lan_blocked
  echo "LXQt LAN restored: $state, same window $window, no listener or saved override."
}
open_lan_window() {
  local capture=$1
  shift
  XDG_CONFIG_HOME="$work/lan-config" "$binary" "$@" --profile "$work/lan.yaml" --listen "127.0.0.1:$port" &
  app=$!
  # search uses legacy WM_NAME. Verify the full UTF-8 _NET_WM_NAME separately.
  activate_window '^ClashNext / '
  [[ $(xdotool getwindowname "$window") == 'ClashNext / 运行覆写' ]]
  expect_text 局域网 无法启动
  cp "$work/page.png" "$out/$capture.png"
}
# With no system-theme query or runtime telemetry, even the static warning must
# repaint after the window manager has discarded its original backing store.
open_lan_window lan-blocked-dark --dark
restore_lan_window dark 局域网 无法启动
focus_action 2
timeout 8 tail --pid="$app" -f /dev/null
wait "$app"
check_lan_blocked
open_lan_window lan-blocked
restore_lan_window blocked 局域网 无法启动
focus_action 1
# Read the decision itself, not the same phrase in the warning above it.
expect_text 保存后适用于所有订阅 不修改订阅原文
cp "$work/page.png" "$out/lan-recovery.png"
preview=$(convert "$out/lan-recovery.png" -crop 544x24+28+156 +repage -resize 400% png:- | \
  tesseract stdin stdout -l chi_sim --psm 7 2>/dev/null | tr -d '[:space:]')
echo "LAN override: $preview"
[[ $preview == *预览*仅本机*保存后* ]]
check_lan_blocked
restore_lan_window preview 保存后适用于所有订阅 不修改订阅原文
# Restore again without a state change, user input, or a telemetry tick.
restore_lan_window preview-again 保存后适用于所有订阅 不修改订阅原文
# Validation disables the action and clears focus. Tab back to Save and restart.
focus_action 1
activate_window '^ClashNext$'
jq -e '. == {"allow-lan":false}' "$settings" >/dev/null
python3 - "$port" <<'PY'
import socket, sys
with socket.create_connection(('127.0.0.1', int(sys.argv[1])), timeout=3) as client:
    client.sendall(b'\x05\x01\x00')
    assert client.makefile('rb').read(2) == b'\x05\x00'
PY
# Disconnect and try to remove the only restriction on this subscription.
xdotool key alt+1
sleep .4
disconnect
sleep 1
xdotool key alt+6
sleep .5
after_rail 4
after_rail 7
xdotool mousemove --window "$window" 470 350
for attempt in {1..12}; do
  text=$(ocr_window | tr -d '[:space:]')
  [[ $text == *设置未变* ]] && break
  xdotool click 5
  sleep .3
done
echo "$text"
[[ $text == *设置未变* ]]
jq -e '. == {"allow-lan":false}' "$settings" >/dev/null
cmp "$work/lan.yaml" "$work/original.yaml"
echo 'LXQt LAN recovery: no listener until confirmation, SOCKS on restart, unsafe inheritance kept local-only.'

# Both X11 sessions use local profiles and separate config roots. Neither
# profile nor the backup password is shared through provider metadata.
mkdir -m 700 "$work/portable"
# Restore AAB -> BAB. The two matched occurrences move past one another,
# and the unmatched occurrence changes without changing the total count.
with_rules() {
  awk -v order="$1" '{ print } /^rules:$/ {
    for (i=1; i<=length(order); i++) {
      if (substr(order,i,1) == "A") print "  - DOMAIN,first.test,DIRECT"
      else print "  - DOMAIN,second.test,REJECT"
    }
  }' default.yaml
}
with_rules BAB > "$work/portable/from.yaml"
with_rules AAB | sed -e 's/^mode: rule$/mode: global/' -e 's/MATCH,Local policy$/MATCH,REJECT/' > "$work/portable/to.yaml"
( cd "$work/portable" && sha256sum from.yaml to.yaml ) > "$work/sources.sha256"
for mode in prefs-save prefs-restore; do mkdir -m 700 -p "$work/portable/$mode/clashnext"; done
printf '%s\n' '{"mode":"global","ipv6":false,"mixed-port":9134}' > "$work/portable/prefs-save/clashnext/dns-overrides.json"
printf '%s\n' '{"mode":"rule","ipv6":true,"mixed-port":7201}' > "$work/portable/prefs-restore/clashnext/dns-overrides.json"
phrase=$(openssl rand -hex 12)
for mode in save restore prefs-save prefs-restore; do
  kill "$app"
  wait "$app" || [[ $? == 143 ]]
  opts=(--profile "$work/portable/from.yaml")
  if [[ $mode == *restore ]]; then opts=(--dark --profile "$work/portable/to.yaml"); fi
  XDG_CONFIG_HOME="$work/portable/$mode" "$binary" "${opts[@]}" --listen 127.0.0.1:0 &
  app=$!
  activate_window '^ClashNext$'
  xdotool key alt+1
  sleep .4
  disconnect
  sleep 1
  printf '%s' "$phrase" | /usr/bin/python3 ci/backup.py "$window" "$mode" "$work/portable" "$out"
done
unset phrase
( cd "$work/portable" && sha256sum -c "$work/sources.sha256" )
grep -qx 'mode: global' "$work/portable/to.yaml"
grep -qx '  - MATCH,REJECT' "$work/portable/to.yaml"
