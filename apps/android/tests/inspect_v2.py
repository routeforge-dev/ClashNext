"""Run from the repository root with the debug APKs and a disposable API 35 emulator."""
import ast
import hashlib
import io
import json
import re
import select
import socket
import subprocess
import sys
import time
from pathlib import Path
from zipfile import ZipFile

from PIL import Image, ImageChops, ImageDraw, ImageFont

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / '.github/scripts'))
import android_inspect as fixture


SYSTEM_CONTROLS = Path('system-controls')
HOME_TILES = ('策略组', '活动请求', '规则', '今日 DNS', '节点', '订阅')


def check_home_ink(frame, nodes, name, dark, density):
    inks = ('90B5FF', '56D5D8', 'FFAA65', 'FF85B7', '78DEAD', 'BEA3FF') if dark else (
        '2256AE', '006C71', '954409', '9E2058', '176843', '633DA9')

    def bounds(node):
        return tuple(map(int, re.findall(r'\d+', node.get('bounds'))))

    def pixels(box, color):
        crop = frame.crop(box)
        rgb = tuple(bytes.fromhex(color))
        return next((n for n, pixel in crop.getcolors(crop.width * crop.height) if pixel == rgb), 0)

    def expect(box, color, subject):
        if pixels(box, color) < 12:
            raise RuntimeError(f'Missing {color} foreground on {subject} in {name}: {box}')

    mark = next(n for n in nodes if fixture.label(n) == '便携终端')
    check_wordmark(frame, bounds(mark), name, dark)

    for tile, color in zip(HOME_TILES, inks):
        node = next(n for n in nodes if fixture.label(n).startswith(tile + ' / '))
        left, top, right, bottom = bounds(node)
        # Split the icon, Latin caption, Chinese title and reading. A colored icon alone,
        # or a matching series stripe at the bottom, must not satisfy a text assertion.
        x = left + round(28 * density)
        y = (top + bottom) // 2 - round(3 * density)
        end = bottom - round(4 * density)
        expect((left, top, x, end), color, tile + ' icon')
        expect((x, top, right, y), color, tile + ' caption')
        expect((x, y, right, end), color, tile + ' title')
        if pixels((right - round(20 * density), top, right, end), color):
            raise RuntimeError(f'Category color leaked into {tile} reading in {name}')

    for tab, color in [('首页', '161616'), ('策略', inks[0]), ('请求', inks[1]), ('配置', inks[5])]:
        node = next(n for n in nodes if fixture.label(n) == tab)
        left, top, right, bottom = bounds(node)
        inset = round(5 * density)
        middle = (top + bottom) // 2
        expect((left + inset, top + inset, right - inset, middle), color, tab + ' navigation icon')
        expect((left + inset, middle, right - inset, bottom - inset), color, tab + ' navigation title')
        if tab == '首页':
            expect((left, top, right, bottom), 'D6D119' if dark else 'E5DF19', 'selected tab')

    eyebrow = next(n for n in nodes if fixture.label(n).startswith('// PORTABLE TERMINAL'))
    expect(bounds(eyebrow), inks[1], 'terminal caption')
    legend = next(n for n in nodes if fixture.label(n).startswith('今日策略流量'))
    expect(bounds(legend), inks[0], 'daily policy legend')
    if name.startswith('home-empty-'):
        notice = next(n for n in nodes if fixture.label(n) == '还没有配置，先导入一个才能连接。')
        action = next(n for n in nodes if fixture.label(n) == '导入配置')
        left, top, right, bottom = bounds(notice)
        x, y, end, base = bounds(action)
        if (right > x or not top < (y + base) // 2 < bottom or base - y < round(48 * density)
                or action.get('clickable') != 'true' or action.get('enabled') != 'true'):
            raise RuntimeError(f'Import hint and action must share one accessible row in {name}')
        expect(bounds(notice), inks[5], 'profile hint')
        expect((x, y, end, base), '42454D', 'import pill')
        expect((x, y, end, base), 'FFFFFF', 'import foreground')
        edge = bounds(legend)[0]
        expect((edge, top, left, bottom), 'D6D119' if dark else 'E5DF19', 'import flag')
    else:
        rate = next(n for n in nodes if fixture.label(n).startswith('↑ ') and 'B/s' in fixture.label(n))
        expect(bounds(rate), inks[2], 'upload')
        expect(bounds(rate), inks[1], 'download')
        address = next(n for n in nodes if fixture.label(n).startswith('TUN · '))
        expect(bounds(address), 'E0BE82' if dark else '795818', 'interface addresses')


def check_wordmark(frame, box, name, dark):
    x0, y0, x1, y1 = box
    if abs((x1 - x0) - (y1 - y0)) > 1 or min(x0, y0) < 0 or x1 > frame.width or y1 > frame.height:
        raise RuntimeError(f'Clipped portable heading in {name}: {box}')
    em = (x1 - x0) // 2
    face = ImageFont.truetype('apps/shared/fonts/ClashNextDisplay.ttf', em)
    for i, glyph in enumerate('便携终端'):
        x, y = x0 + i % 2 * em, y0 + i // 2 * em
        cell = frame.crop((x, y, x + em, y + em)).convert('L')
        ink = cell.point(lambda v: 255 if (v > 128) == dark else 0)
        # A small contact can escape a whole-glyph similarity check. Inspect
        # the gap between radicals in 终 and the final return in 端 directly.
        if glyph in '终端':
            gap = (.370, .25, .380, .37) if glyph == '终' else (.765, .80, .780, .93)
            if ink.crop(tuple(round(frac * em) for frac in gap)).getbbox():
                raise RuntimeError(f'Joined strokes in {glyph} in {name}')
        reference = Image.new('L', (em, em))
        ImageDraw.Draw(reference).text((0, 0), glyph, font=face, fill=255, anchor='la')
        def normalize(mask):
            box = mask.getbbox()
            if not box or min(box[:2]) < 1 or max(box[2:]) >= em:
                raise RuntimeError(f'Missing or touching glyph {glyph} in {name}')
            return mask.crop(box).resize((64, 64), Image.Resampling.BILINEAR)
        actual, expected = normalize(ink), normalize(reference)
        overlap = sum(ImageChops.darker(actual, expected).getdata()) / sum(ImageChops.lighter(actual, expected).getdata())
        if overlap < .65:
            raise RuntimeError(f'Wrong or double-stroked glyph {glyph} in {name}: {overlap:.2f}')


def capture_heading(name, expected, dark):
    def ready(node):
        if node.get('package') != fixture.PACKAGE or fixture.label(node) != '便携终端':
            return False
        x, _, right, _ = map(int, re.findall(r'\d+', node.get('bounds')))
        return abs(right - x - expected) <= 1

    mark = fixture.wait(ready, f'{name} heading at {expected} px')
    box = tuple(map(int, re.findall(r'\d+', mark.get('bounds'))))
    dial = fixture.wait(lambda n: n.get('package') == fixture.PACKAGE and fixture.label(n).startswith('流量 / '), 'traffic dial')
    if box[2] >= int(re.findall(r'\d+', dial.get('bounds'))[0]):
        raise RuntimeError(f'Heading touches dial in {name}')
    png = subprocess.check_output(['adb', '-e', 'exec-out', 'screencap', '-p'], timeout=30)
    with Image.open(io.BytesIO(png)) as frame:
        check_wordmark(frame, box, name, dark)
    (SYSTEM_CONTROLS / f'{name}.png').write_bytes(png)
    print(f'{name}: {expected} px wordmark, open counters and clear dial verified', flush=True)


def capture(name, dark, output=fixture.OUTPUT, density=2.25, *, regions=()):
    colors = [(21, 22, 28), (29, 31, 39)] if dark else [(246, 245, 240), (255, 255, 255)]
    if name.startswith('home-'):
        colors.append((214, 209, 25) if dark else (229, 223, 25))
    for _ in range(10):
        png = subprocess.check_output(['adb', '-e', 'exec-out', 'screencap', '-p'], timeout=30)
        with Image.open(io.BytesIO(png)) as image:
            frame = image.convert('RGB')
            histogram = {rgb: count for count, rgb in frame.getcolors(image.width * image.height)}
        if all(histogram.get(rgb, 0) > 10000 for rgb in colors):
            output.mkdir(exist_ok=True)
            (output / f'{name}.png').write_bytes(png)
            for box, color, minimum in regions:
                crop = frame.crop(box)
                rgb = tuple(bytes.fromhex(color))
                count = next((n for n, pixel in crop.getcolors(crop.width * crop.height) if pixel == rgb), 0)
                if count < minimum:
                    raise RuntimeError(f'Obscured region on {name}: {box} / {color}, pixels={count}')
            if name.startswith('home-'):
                # The command strip and each of the six data underlines must be on the first screen.
                series = ('5A8CFF', '2EC4C9', 'C9A86A', 'E64A8C', 'FF8A2A', '9B6BFF') if dark else (
                    '3E7BFA', '1A9A9F', 'A88540', 'D2367A', 'D9701A', '8457F0')
                missing = [color for color in ('FF00F0', '00FFA2', *series)
                           if histogram.get(tuple(bytes.fromhex(color)), 0) < 250]
                if missing:
                    raise RuntimeError(f'Missing command strip or shortcut series on {name}: {missing}')
                # A matching chart elsewhere must not mask swapped or missing tile underlines.
                nodes = [n for n in fixture.tree() if n.get('package') == fixture.PACKAGE]
                for tile, color in zip(HOME_TILES, series):
                    node = next(n for n in nodes if fixture.label(n).startswith(tile + ' / '))
                    left, top, right, bottom = map(int, re.findall(r'\d+', node.get('bounds')))
                    strip = frame.crop((left, max(top, bottom - 10), right, bottom))
                    pixels = {rgb: count for count, rgb in strip.getcolors(strip.width * strip.height)}
                    if pixels.get(tuple(bytes.fromhex(color)), 0) < (right - left) * 3:
                        raise RuntimeError(f'Missing {color} underline on {tile} in {name}')
                check_home_ink(frame, nodes, name, dark, density)
            return
        time.sleep(.5)
    counts = [histogram.get(rgb, 0) for rgb in colors]
    if regions:
        # Only called for the already-checked profile outcome. Never archive a
        # protected form, an outside window, keyboard candidates or a UI dump.
        focus = fixture.adb('shell', 'dumpsys', 'window', 'displays')
        ours = any('mCurrentFocus=' in line and fixture.PACKAGE in line and 'MainActivity' in line
                   for line in focus.splitlines())
        ime = re.search(r'\bmInputShown=(true|false)\b', fixture.adb('shell', 'dumpsys', 'input_method'))
        power = re.search(r'\bmWakefulness=(\w+)', fixture.adb('shell', 'dumpsys', 'power'))
        theme = re.search(r'Night mode: (\w+)', fixture.adb('shell', 'cmd', 'uimode', 'night'))
        common = sorted(histogram.items(), key=lambda item: item[1], reverse=True)[:4]
        print(f'Profile surface: foreground={ours}, ime={ime and ime[1]}, power={power and power[1]}, '
              f'night={theme and theme[1]}, colors={common}', flush=True)
        if ours and ime and ime[1] == 'false' and safe_preference_result(fixture.tree()):
            (output / f'{name}-failed.png').write_bytes(png)
    raise RuntimeError(f'Missing v4 surfaces for {name}: pixels={counts}, size={frame.size}')


def live_notice(node, mode):
    return (node.get('package') == 'com.android.systemui' and
            all(part in fixture.label(node) for part in ('系统 VPN', '已连接', mode)))


def check_vpn_notification(mode, *, open_home=False):
    # Inspect what SystemUI actually displays, not the submitted foreground service request.
    fixture.adb('shell', 'cmd', 'statusbar', 'expand-notifications')
    try:
        notice = fixture.wait(lambda n: live_notice(n, mode),
                              'VPN notification with live mode ' + mode)
        frame = SYSTEM_CONTROLS / f'notification-{mode.split()[-1]}.png'
        if not frame.exists():
            frame.write_bytes(subprocess.check_output(['adb', '-e', 'exec-out', 'screencap', '-p'], timeout=30))
        if open_home:
            fixture.tap(notice)
    finally:
        fixture.adb('shell', 'cmd', 'statusbar', 'collapse')
    if open_home:
        fixture.screen('便携终端', 'VPN 已连接')
    print('VPN notification: SystemUI read back ' + mode, flush=True)


def vpn_notice_active():
    # NotificationManager keys are user|package|id|tag|uid. The foreground
    # service owns untagged ID 1; offline feedback (ID 2) is independent.
    keys = fixture.adb('shell', 'cmd', 'notification', 'list').splitlines()
    return any(key.split('|')[1:4] == [fixture.PACKAGE, '1', 'null'] for key in keys)


def tap_vpn_action(action):
    def bounds(node):
        return tuple(map(int, re.findall(r'-?\d+', node.get('bounds'))))

    def operable(node):
        if (node.get('package') != 'com.android.systemui' or node.get('enabled') != 'true'
                or node.get('clickable') != 'true'):
            return False
        left, top, right, bottom = bounds(node)
        return 0 <= left < right and 0 <= top < bottom

    if not vpn_notice_active():
        raise RuntimeError('Missing active VPN foreground notification')
    fixture.adb('shell', 'cmd', 'statusbar', 'expand-notifications')
    try:
        expanded = False
        deadline = time.monotonic() + 35
        while time.monotonic() < deadline:
            nodes = fixture.tree()
            body = next((n for n in nodes if live_notice(n, '增强模式 · 规则')), None)
            if body is None:
                continue
            # Walk outwards only as far as this notification's own controls.
            # A different row (or a Quick Settings tile) may also say 断开.
            parents = {child: n for n in nodes for child in n}
            row = parents.get(body)
            while row is not None and not operable(row):
                row = parents.get(row)
            if row is None or not any(fixture.label(n) == 'ClashNext' for n in row.iter('node')):
                continue
            controls = [n for n in row.iter('node') if operable(n)]
            buttons = {fixture.label(n): n for n in controls if fixture.label(n) in ('路由模式', '断开')}
            if len(buttons) == 2:
                if action == '路由模式':
                    # Keep only this notification, not adjacent messages in the shade.
                    png = subprocess.check_output(['adb', '-e', 'exec-out', 'screencap', '-p'], timeout=30)
                    with Image.open(io.BytesIO(png)) as image:
                        image.crop(bounds(row)).save(SYSTEM_CONTROLS / 'notification-actions.png')
                fixture.tap(buttons[action])
                return
            if not expanded and not buttons:
                toggle = next((n for n in controls if n.get('resource-id', '').endswith(
                    ('/expand_button', '/expand_button_container'))), None)
                if toggle is not None:
                    fixture.tap(toggle)
                    expanded = True
        raise RuntimeError('Missing operable SystemUI VPN notification action: ' + action)
    finally:
        fixture.adb('shell', 'cmd', 'statusbar', 'collapse')


def check_live_rule_traffic():
    fixture.app('路由模式 / 规则', scroll=True)
    # The host also responds offline. Verify that the running VPN saw
    # the ephemeral destination, not just that the payload was echoed.
    fixture.click('请求')
    fixture.app('VPN / 请求摘要已关闭')
    fixture.roundtrip()
    fixture.click('首页')
    fixture.screen('便携终端', 'VPN 已连接', '断开 VPN')


def check_disconnect_ink(title, entry, dark, save_as=None):
    # Sample only the heading's own accessibility bounds: the caption and
    # primary button must not mask an unreadable title in a translucent host.
    box = tuple(map(int, re.findall(r'-?\d+', title.get('bounds'))))
    ink, paper = ('ECEDEF', '1D1F27') if dark else ('1E2027', 'FFFFFF')
    png = subprocess.check_output(['adb', '-e', 'exec-out', 'screencap', '-p'], timeout=30)
    if save_as:
        (SYSTEM_CONTROLS / save_as).write_bytes(png)
    with Image.open(io.BytesIO(png)) as image:
        x, y, right, bottom = box
        if not (0 <= x < right <= image.width and 0 <= y < bottom <= image.height):
            raise RuntimeError(f'Clipped disconnect heading on {entry}: {box}')
        crop = image.crop(box).convert('RGB')
        pixels = {rgb: n for n, rgb in crop.getcolors(crop.width * crop.height)}
        if any(pixels.get(tuple(bytes.fromhex(color)), 0) < 20 for color in (ink, paper)):
            raise RuntimeError(f'Unreadable disconnect heading on {entry}: expected {ink} on {paper} at {box}')
    print(f'Disconnect heading: {entry} {ink} on {paper} bounds={box}', flush=True)


def shortcut_disconnect(entry, choice):
    # The text is a child of a Compose button, not its touch target. Observe
    # both actual buttons in the same settled dialog, then tap exactly once.
    deadline = time.monotonic() + 35
    previous = None
    while time.monotonic() < deadline:
        nodes = [n for n in fixture.tree() if n.get('package') == fixture.PACKAGE]
        title = next((n for n in nodes if fixture.label(n) == '是否断开连接？'), None)
        if title is None:
            previous = None
            continue
        actions = {}
        for node in nodes:
            if node.get('clickable') != 'true' or node.get('enabled') != 'true':
                continue
            labels = {fixture.label(n) for n in node.iter('node')} & {'取消', '断开连接'}
            if len(labels) == 1:
                label = labels.pop()
                if label in actions:
                    raise RuntimeError(f'{entry}: ambiguous disconnect action')
                actions[label] = node
        if len(actions) != 2:
            previous = None
            continue
        pair = [tuple(map(int, re.findall(r'-?\d+', actions[k].get('bounds')))) for k in ('取消', '断开连接')]
        if pair != previous:
            previous = pair
            continue
        # Each shortcut is exercised at the restored 360 dpi (48 dp = 108 px).
        if any(x < 0 or y < 0 or min(r - x, b - y) < 108 for x, y, r, b in pair) or pair[0][2] > pair[1][0]:
            raise RuntimeError(f'{entry}: clipped or overlapping disconnect actions: {pair}')
        name = 'cancel' if choice == '取消' else 'confirm'
        check_disconnect_ink(title, entry, True, f'{entry}-dialog-{name}.png' if entry == 'widget' else None)
        fixture.tap(actions[choice])
        print(f'Shortcut dialog: {entry} / {choice}, one tap, bounds={pair}', flush=True)
        return
    raise RuntimeError(f'{entry}: missing stable disconnect actions')


def exercise_notification_actions():
    fixture.app('便携终端')
    tap_vpn_action('路由模式')
    fixture.screen('路由策略', '当前运行 / 规则 / 已生效', click='首页')
    fixture.app('VPN 已连接')
    tap_vpn_action('断开')
    shortcut_disconnect('notification', '取消')
    fixture.app('VPN 已连接')
    check_live_rule_traffic()
    print('VPN notification: applied rule in Policy, cancelled disconnect and traced packet echo verified', flush=True)

    tap_vpn_action('断开')
    shortcut_disconnect('notification', '断开连接')
    fixture.app('VPN 已停止 / 未连接 / 增强模式')
    fixture.app('路由模式 / 未运行', scroll=True)
    deadline = time.monotonic() + 15
    while vpn_notice_active():
        if time.monotonic() >= deadline:
            raise RuntimeError('Foreground VPN notification remained active after disconnect')
        time.sleep(.3)
    fixture.click('首页')
    fixture.click('连接 VPN')
    fixture.app('VPN 已连接')
    check_vpn_notification('增强模式 · 规则', open_home=True)
    check_live_rule_traffic()
    print('VPN notification: confirmed stop, foreground removal and authorized reconnect with traced echo verified', flush=True)


def exercise_live_tile():
    # Use the SystemUI host on the disposable emulator. API 35 persists tile
    # order through the host; writing the legacy secure setting can be ignored.
    adb = fixture.adb
    component = fixture.PACKAGE + '/' + fixture.NAMESPACE + '.ConnectionTileService'
    evidence = SYSTEM_CONTROLS
    evidence.mkdir(exist_ok=True)

    def open_tile(action, reading):
        adb('shell', 'cmd', 'statusbar', 'expand-settings')
        def matches(node):
            description = node.get('content-desc', '')
            return (node.get('package') == 'com.android.systemui' and 'ClashNext' in description
                    and reading in description and action in description)
        fixture.wait(lambda n: n.get('package') == 'com.android.systemui' and
                     (n.get('resource-id', '').endswith('/edit') or 'Bluetooth' in fixture.label(n)
                      or 'ClashNext' in n.get('content-desc', '')), 'expanded Quick Settings')
        for page in range(3):
            nodes = [n for n in fixture.tree() if n.get('package') == 'com.android.systemui']
            if any('ClashNext' in fixture.label(n) or 'ClashNext' in n.get('content-desc', '') for n in nodes):
                break
            if page < 2:
                adb('shell', 'input', 'swipe', '965', '940', '100', '940', '400')
        try:
            tile = fixture.wait(matches, 'SystemUI tile ' + reading + ' / ' + action)
            if reading not in tile.get('text', ''):
                raise RuntimeError('SystemUI visible subtitle does not match the spoken routing state')
        finally:
            (evidence / f'tile-{action}.png').write_bytes(
                subprocess.check_output(['adb', '-e', 'exec-out', 'screencap', '-p'], timeout=30))
            print('SystemUI:', [(n.get('class'), fixture.label(n), n.get('content-desc')) for n in fixture.tree()
                                 if 'ClashNext' in (fixture.label(n) + n.get('content-desc', ''))], flush=True)
        fixture.tap(tile)

    try:
        adb('shell', 'cmd', 'statusbar', 'add-tile', component)
        open_tile('断开', '增强模式 · 规则')
        shortcut_disconnect('tile', '取消')
        fixture.app('VPN 已连接')
        # SystemUI collapses asynchronously. Return through the notification and
        # wait for the connected home surface before expanding the next shade.
        check_vpn_notification('增强模式 · 规则', open_home=True)
        open_tile('断开', '增强模式 · 规则')
        shortcut_disconnect('tile', '断开连接')
        fixture.app('VPN 已停止')
        open_tile('连接', '未连接')
        fixture.app('VPN 已连接')
        check_vpn_notification('增强模式 · 规则', open_home=True)
        fixture.roundtrip(observe=False)
        print('SystemUI tile: live rule, cancel, disconnect, reconnect, notification and packet echo verified', flush=True)
    finally:
        adb('shell', 'cmd', 'statusbar', 'collapse')
        adb('shell', 'cmd', 'statusbar', 'remove-tile', component)


def launcher_widget(mode=None, *, from_app=True):
    # The private command activity finishes over Launcher3. HOME during its
    # preflight can interrupt the action; only send it when leaving the host.
    if from_app:
        fixture.adb('shell', 'input', 'keyevent', 'KEYCODE_HOME')

    def launcher(node):
        return 'launcher' in node.get('package', '').lower()

    state, action = ('已连接', '断开') if mode else ('未连接', '连接')
    policy = '增强模式 · ' + mode if mode else '路由模式 · 未采样'
    prefix = 'ClashNext，' + state + '，'
    # HOME can expose the launcher before its workspace or RemoteViews are
    # mounted. Don't spend page gestures on that transition or a stale reading.
    last_page = None
    forward = True
    scans = 0
    desktop = []
    status = 'workspace not visible'
    deadline = time.monotonic() + 35
    while time.monotonic() < deadline:
        nodes = fixture.tree()
        desktop = [n for n in nodes if launcher(n)]
        if not desktop:
            dialog = any(n.get('package') == fixture.PACKAGE and fixture.label(n) == '是否断开连接？' for n in nodes)
            status = 'disconnect dialog still visible' if dialog else 'workspace not visible'
            continue
        views = {n.get('content-desc'): n for n in nodes if n.get('content-desc') and
                 (launcher(n) or n.get('package') == fixture.PACKAGE)}
        if not any(desc.startswith('ClashNext，') or desc.endswith('，打开路由模式') for desc in views):
            workspace = next((n for n in desktop if n.get('resource-id', '').endswith('/workspace')), None)
            # Some Launcher3 trees flatten the page container. The dock is
            # mounted on the workspace too, but not on the all-apps sheet.
            if workspace is None and any(n.get('resource-id', '').endswith('/hotseat') for n in desktop):
                workspace = desktop[0]
            if workspace is None:
                status = 'launcher transition'
                continue
            left, top, right, bottom = map(int, re.findall(r'-?\d+', workspace.get('bounds')))
            if not (0 <= left < right and 0 <= top < bottom):
                continue
            # A swipe that did not change page is an edge, not another page.
            # Compare locally only; don't log app titles or the accessibility tree.
            page = tuple((n.get('bounds'), n.get('resource-id'), n.get('content-desc'))
                         for n in workspace.iter('node'))
            if page == last_page:
                forward = not forward
            last_page = page
            scans += 1
            status = 'workspace without widget'
            inset = (right - left) // 6
            start, end = (right - inset, left + inset) if forward else (left + inset, right - inset)
            y = str((top + bottom) // 2)
            fixture.adb('shell', 'input', 'swipe', str(start), y, str(end), y, '400')
            continue
        home = views.get(prefix + '打开首页')
        button = views.get(prefix + action)
        details = next((node for desc, node in views.items() if desc.startswith(policy + '，') and
                        desc.endswith('，打开路由模式')), None)
        status = f'widget home={home is not None}, action={button is not None}, policy={details is not None}'
        if home is not None and button is not None and details is not None:
            if (button.get('class') != 'android.widget.Button' or button.get('enabled') != 'true' or
                    button.get('clickable') != 'true'):
                raise RuntimeError('Launcher widget action not operable: ' + action)
            if not mode and '上传 未采样，下载 未采样' not in details.get('content-desc'):
                raise RuntimeError('Offline launcher widget retained live rates')
            print(f'Launcher3 workspace: {state} / {policy}, page gestures={scans}', flush=True)
            return {'home': home, 'button': button, 'details': details}
        time.sleep(.3)
    if desktop or status == 'disconnect dialog still visible':
        (SYSTEM_CONTROLS / 'widget-timeout.png').write_bytes(
            subprocess.check_output(['adb', '-e', 'exec-out', 'screencap', '-p'], timeout=30))
    raise RuntimeError(f'Missing Launcher3 widget: {state} / {action} / {policy}; {status}, page gestures={scans}')


def exercise_launcher_widget():
    # Use the launcher confirmation and real RemoteViews, not a view inflated in the test process.
    open_settings()
    fixture.click('系统偏好', scroll=True)
    fixture.click('添加到桌面', scroll=True)
    add = fixture.wait(lambda n: 'launcher' in n.get('package', '').lower() and
                       fixture.label(n).lower() in ('add', 'add to home screen', 'add automatically'),
                       'launcher pin confirmation')
    fixture.tap(add)
    evidence = SYSTEM_CONTROLS
    evidence.mkdir(exist_ok=True)
    try:
        home = launcher_widget()['home']
    finally:
        (evidence / 'widget-offline.png').write_bytes(
            subprocess.check_output(['adb', '-e', 'exec-out', 'screencap', '-p'], timeout=30))
    fixture.tap(home)
    fixture.screen('便携终端', 'VPN 已停止')
    print('Launcher widget: pin approved, offline readback and home navigation verified', flush=True)


def exercise_live_widget():
    def disconnect(choice):
        widget = launcher_widget('规则')
        if choice == '取消':
            (SYSTEM_CONTROLS / 'widget-rule-reconnected.png').write_bytes(
                subprocess.check_output(['adb', '-e', 'exec-out', 'screencap', '-p'], timeout=30))
        fixture.tap(widget['button'])
        shortcut_disconnect('widget', choice)

    def check_live():
        launcher_widget('规则', from_app=False)
        check_vpn_notification('增强模式 · 规则', open_home=True)
        check_live_rule_traffic()

    disconnect('取消')
    check_live()
    print('Launcher widget: disconnect cancelled, live rule and traced packet echo verified', flush=True)
    disconnect('断开连接')
    fixture.tap(launcher_widget(from_app=False)['home'])
    fixture.app('VPN 已停止 / 未连接 / 增强模式')
    fixture.app('路由模式 / 未运行', scroll=True)
    print('Launcher widget: disconnect confirmed, offline widget and home verified', flush=True)
    fixture.tap(launcher_widget()['button'])
    check_live()
    print('Launcher widget: authorized reconnect, notification, home rule and traced packet echo verified', flush=True)


def exercise_stale_widget():
    # API 35 force-stop cancels PendingIntents. Kill only the background
    # process, so the launcher retains a real command from the old session.
    fixture.click('首页')
    fixture.app('VPN 已停止')
    pid = fixture.adb('shell', 'pidof', fixture.PACKAGE).strip()
    launcher_widget()
    fixture.adb('shell', 'am', 'kill', '--user', 'current', fixture.PACKAGE)
    cached = launcher_widget(from_app=False)['button']
    if fixture.adb('shell', f'echo "$(pidof {fixture.PACKAGE})"').strip():
        raise RuntimeError('Expected a cold process for the cached launcher command')
    fixture.tap(cached)
    fixture.screen('便携终端', 'VPN 已停止 / 未连接 / 增强模式', '还没有配置，先导入一个才能连接。')
    if fixture.adb('shell', 'pidof', fixture.PACKAGE).strip() == pid:
        raise RuntimeError('Cached launcher command did not recreate the app process')
    fixture.tap(launcher_widget()['button'])
    fixture.screen('VPN 已停止 / 待确认 / 增强模式', '请在首页核对配置和接管方式后连接。')
    print('Launcher widget: cached command not replayed after process death, fresh command requires review', flush=True)


def check_kernel_guard(home, reading, image):
    # The real Home takeover selector opens a read-only status for this connection,
    # not the selected profile or the pending choice for the next launch.
    fixture.tap(fixture.app(home))
    expected = '内核故障阻断 / ' + reading
    fixture.app(expected)
    scope = '本应用不提供系统级断网保护。即使使用增强模式或严格路由，应用退出或隧道断开后，系统仍可能直连。'
    fixture.app(scope)
    nodes = [n for n in fixture.tree() if n.get('package') == fixture.PACKAGE]
    rows = [n for n in nodes if fixture.label(n).startswith('内核故障阻断 / ')]
    if len(rows) != 1 or fixture.label(rows[0]) != expected or rows[0].get('clickable') == 'true':
        raise RuntimeError('Expected a single read-only kernel guard reading: ' + reading)
    if any(n.get('password') == 'true' or n.get('class') == 'android.widget.EditText' for n in nodes):
        raise RuntimeError('Unexpected input on takeover surface')
    (SYSTEM_CONTROLS / f'{image}.png').write_bytes(
        subprocess.check_output(['adb', '-e', 'exec-out', 'screencap', '-p'], timeout=30))
    fixture.click('取消')
    fixture.app(home)
    print(f'Kernel guard UI: {image}, {reading}, scope and unchanged session verified', flush=True)


def open_settings():
    fixture.click('配置')
    fixture.click('设置')
    fixture.app('返回配置')


def private_file(path, content=None):
    """Read, or replace as another writer would, a file in the debug app's private storage."""
    if content is None:
        return fixture.adb('shell', 'run-as', fixture.PACKAGE, 'cat', path)
    subprocess.run(['adb', '-e', 'shell', '-T', 'run-as', fixture.PACKAGE, 'sh', '-c', f"'cat > {path}'"],
                   input=content.encode(), check=True, timeout=30)
    if private_file(path) != content:
        raise RuntimeError('Could not replace ' + path)


def page_feedback(text):
    """Profile feedback sits above the actions, which may have scrolled it out of view."""
    for _ in range(2):
        fixture.adb('shell', 'input', 'swipe', '540', '700', '540', '2000', '200')
    fixture.app(text)


def check_cron_grant(granted):
    # Showing the address can scroll the network switch above the viewport.
    # Sample the switch and its dependent controls together. Never tap to find it.
    deadline = time.monotonic() + 35
    while time.monotonic() < deadline:
        nodes = [n for n in fixture.tree() if n.get('package') == fixture.PACKAGE]
        # After revocation the endpoint disappears; the separate extensions
        # page can fit entirely and no longer advertises a scrollable parent.
        rows = {fixture.label(n): n for n in nodes}
        switch = rows.get('本次网络授权')
        address = any('完整 HTTPS 地址' in label for label in rows)
        if switch is not None:
            if switch.get('checkable') != 'true' or switch.get('checked') != ('true' if granted else 'false'):
                raise RuntimeError('Wrong foreground network grant state')
            if not granted and address:
                raise RuntimeError('Address remained visible after revocation')
            if (granted and address) or (not granted and '已停止' in rows):
                return
        pane = next((n for n in nodes if n.get('scrollable') == 'true'), None)
        if pane is None:
            time.sleep(.3)
            continue
        # The notification switch and stopped reading follow the network row.
        # Use short gestures in the same settings pane even after the IME resizes it.
        above = switch is None and (address or '本次通知授权' in rows or '已停止' in rows or '启动脚本' in rows)
        left, top, right, bottom = map(int, re.findall(r'\d+', pane.get('bounds')))
        x, mid = str((left + right) // 2), (top + bottom) // 2
        step = (bottom - top) // 6
        fixture.adb('shell', 'input', 'swipe', x, str(mid), x, str(mid + step if above else mid - step), '450')
    raise RuntimeError('Missing foreground network grant and its dependent state')


def exercise_certificate_review():
    # Only the disposable API 35 guest reaches this screen. The secure dialog is
    # read through accessibility; no fingerprint or window dump is logged.
    def visible_fingerprint():
        node = fixture.wait(lambda n: n.get('package') == fixture.PACKAGE and
                            re.fullmatch('[0-9a-f]{64}', fixture.label(n)), 'local certificate fingerprint')
        return fixture.label(node)

    fixture.click('本机证书', scroll=True)
    fixture.screen('刷新以查看本机证书状态。', click='刷新证书状态')
    fixture.screen('尚未创建本机证书。', click='创建本机证书')
    fixture.screen('不备份、不安装、不启用', '本次确认 60 秒内有效', click='取消')
    fixture.screen('尚未创建本机证书。', click='创建本机证书')
    fixture.click('确认创建')
    fixture.screen('私钥保护 / 已保护', '身份校验 / 通过')
    fingerprint = visible_fingerprint()
    fixture.click('撤销本机证书')
    fixture.app('请核对完整指纹')
    if visible_fingerprint() != fingerprint:
        raise RuntimeError('Certificate changed during revocation review')
    fixture.click('确认撤销')
    fixture.screen('证书已撤销。', click='刷新证书状态')
    fixture.app('上次撤销指纹')
    if visible_fingerprint() != fingerprint:
        raise RuntimeError('Revoked certificate changed on refresh')
    print('Certificate UI: cancelled creation, protected identity and matching revocation on refresh verified', flush=True)
    fixture.click('关闭')


def exercise_settings_replacement():
    settings = 'no_backup/runtime-settings.json'
    open_settings()
    fixture.click('网络增强', scroll=True)
    fixture.app('DNS 解析模式', scroll=True)
    fixture.wait(lambda n: n.get('package') == fixture.PACKAGE and fixture.label(n) == 'Fake-IP', 'Fake-IP option', scroll=True)
    fixture.wait(lambda n: n.get('package') == fixture.PACKAGE and fixture.label(n) == 'Redir-Host', 'Redir-Host option', scroll=True)
    (SYSTEM_CONTROLS / 'dns-mode.png').write_bytes(
        subprocess.check_output(['adb', '-e', 'exec-out', 'screencap', '-p'], timeout=30))
    fixture.app('DNS 监听地址 / 跟随订阅', scroll=True)
    private_file(settings, '{"dns.listen":"127.0.0.1:1055"}')
    # Opening the editor reads the replaced file instead of the value the panel loaded.
    fixture.click('DNS 监听地址 / 跟随订阅')
    fixture.app('127.0.0.1:1055')
    newer = '{"dns.listen":"127.0.0.1:1056"}'
    private_file(settings, newer)
    fixture.click('跟随订阅')
    fixture.screen('版本冲突，未保存', '127.0.0.1:1056')
    if private_file(settings) != newer:
        raise RuntimeError('Rejected settings save changed the replaced file')
    fixture.click('跟随订阅')
    fixture.screen('已保存到本机。', click='关闭')
    fixture.app('DNS 监听地址 / 跟随订阅', scroll=True)
    fixture.adb('shell', 'input', 'keyevent', 'KEYCODE_BACK')
    fixture.app('普通功能')
    fixture.adb('shell', 'input', 'keyevent', 'KEYCODE_BACK')
    fixture.app('本地配置')
    print('settings replacement: editor reread, stale save rejected, file unchanged', flush=True)


def exercise_preference_documents():
    adb, click, app = fixture.adb, fixture.click, fixture.app
    settings = 'no_backup/runtime-settings.json'
    before = json.loads(private_file(settings))
    if 'mode' in before or 'dns.ipv6' in before:
        raise RuntimeError('Preference UI requires inherited routing and DNS')

    def row(text, checked=False, enabled=True):
        def match(node):
            if (node.get('package') != fixture.PACKAGE or node.get('checkable') != 'true'
                    or node.get('checked') != str(checked).lower() or node.get('enabled') != str(enabled).lower()
                    or (enabled and node.get('clickable') != 'true')):
                return False
            if not any(fixture.label(child) == text for child in node.iter('node')):
                return False
            left, top, right, bottom = map(int, re.findall(r'\d+', node.get('bounds')))
            return min(right - left, bottom - top) >= 48 * 2.25
        return fixture.wait(match, 'accessible preference row ' + text)

    def masked(node):
        return (node.get('package') == fixture.PACKAGE and node.get('password') == 'true'
                and node.get('class') == 'android.widget.EditText')

    app('导入偏好文件', scroll=True)
    fixture.choose('导入偏好文件', 'prefs.cns')
    app('已选 0 项')
    if any(masked(n) or fixture.label(n) == '解密并审阅' for n in fixture.tree()):
        raise RuntimeError('Empty selection exposed a preference submission')
    row('DNS IPv6 / 跟随订阅')
    fixture.tap(row('路由模式 / 跟随订阅'))
    row('路由模式 / 跟随订阅', checked=True)
    fixture.tap(fixture.wait(masked, 'protected preference password', scroll=True))
    # Test-only passphrase via stdin: never echo it through a failing command line.
    subprocess.run(['adb', '-e', 'shell', '-T'], input=b'input text fixtureonly\n', check=True, timeout=30,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    click('解密并审阅', scroll=True)
    fixture.screen('审阅所选偏好', '当前：跟随订阅', '将写入：全局')
    if json.loads(private_file(settings)) != before or any(masked(n) for n in fixture.tree()):
        raise RuntimeError('Review saved preferences early or retained a credential field')
    click('确认导入偏好')
    app('已导入并回读所选偏好')
    if json.loads(private_file(settings)) != {**before, 'mode': 'global'}:
        raise RuntimeError('Mode-only UI import changed other overrides')
    # Secure dialogs are never captured. Both images show only the profile-page outcome.
    capture('preferences-imported', True, SYSTEM_CONTROLS)
    click('导出偏好文件', scroll=True)
    app('已选 0 项')
    row('DNS IPv6 / 跟随订阅', enabled=False)
    fixture.tap(row('路由模式 / 全局'))
    app('再次输入口令', scroll=True)
    if sum(masked(n) for n in fixture.tree()) != 2:
        raise RuntimeError('Preference export requires two protected fields')
    adb('shell', 'input', 'keyevent', 'KEYCODE_HOME')
    fixture.wait(lambda n: 'launcher' in n.get('package', '').lower(), 'launcher after leaving preference form')
    adb('shell', 'am', 'start', '-W', '--activity-single-top', '-n', fixture.PACKAGE + '/' + fixture.NAMESPACE + '.MainActivity')
    app('已取消偏好操作，本机设置未改变。')
    if any(masked(n) or fixture.label(n) == '取消偏好操作' for n in fixture.tree()):
        raise RuntimeError('Preference form remained authorized after losing foreground')
    click('撤销偏好导入', scroll=True)
    fixture.screen('当前：全局', '将写入：跟随订阅', click='确认撤销偏好')
    fixture.screen('已离线撤销偏好导入。', '节点 1 · 策略组 2 · 规则 3')
    if json.loads(private_file(settings)) != before:
        raise RuntimeError('Preference undo did not restore inheritance')
    capture('preferences-undone', True, SYSTEM_CONTROLS)
    print('preference documents UI: picker, empty selection, accessible rows, mode-only review, masked export, pause cancellation and offline undo verified', flush=True)


def safe_preference_result(nodes):
    labels = [fixture.label(n) for n in nodes if n.get('package') == fixture.PACKAGE]
    return (any(label.startswith('无法核对远端偏好') for label in labels)
            and '节点 1 · 策略组 2 · 规则 3' in labels
            and not any(n.get('password') == 'true' or n.get('class') == 'android.widget.EditText' or
                        any(text in fixture.label(n) for text in ('syntheticfixture', 'preferences.cns', '确认拉取偏好', '撤销偏好导入'))
                        for n in nodes))

def exercise_preference_cloud():
    adb, click, app = fixture.adb, fixture.click, fixture.app
    settings = 'no_backup/runtime-settings.json'
    before = private_file(settings)
    click('推送远端偏好', scroll=True)
    app('已选 0 项')
    fixture.wait(lambda n: n.get('package') == fixture.PACKAGE and n.get('checkable') == 'true'
                 and n.get('enabled') == 'false' and n.get('checked') == 'false'
                 and any(fixture.label(child) == '路由模式 / 跟随订阅' for child in n.iter('node')),
                 'inherited mode cannot be pushed')
    click('取消偏好操作', scroll=True)
    app('已取消偏好操作，本机设置未改变。')
    click('拉取远端偏好', scroll=True)
    app('已选 0 项')
    if any(n.get('password') == 'true' or fixture.label(n) == '读取并审阅偏好' for n in fixture.tree()):
        raise RuntimeError('Empty selection exposed cloud preference authorization')
    click('路由模式 / 跟随订阅', scroll=True)
    app('已选 1 项')
    click('S3', scroll=True)
    fixture.screen('对象键', '路径式寻址', click='取消偏好操作', scroll=True)
    app('已取消偏好操作，本机设置未改变。')

    # Submit through the ordinary secure dialog and a real JNI call. Plain HTTP is rejected
    # before any connection. Never capture the dialog or put synthetic passwords in adb argv.
    click('拉取远端偏好', scroll=True)
    click('路由模式 / 跟随订阅', scroll=True)
    click('HTTPS 文件地址', scroll=True)
    adb('shell', 'input', 'text', 'http://127.0.0.1:1/preferences.cns')
    for label in ('用户名', '服务密码', '同步加密口令'):
        click(label, scroll=True)
        fixture.wait(lambda n: n.get('package') == fixture.PACKAGE and n.get('class') == 'android.widget.EditText'
                     and n.get('password') == 'true' and n.get('focused') == 'true', 'protected ' + label)
        subprocess.run(['adb', '-e', 'shell', '-T'], input=b'input text syntheticfixture\n', check=True, timeout=30,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    click('读取并审阅偏好', scroll=True)
    fixture.screen('无法核对远端偏好', '节点 1 · 策略组 2 · 规则 3')
    nodes = fixture.tree()
    if private_file(settings) != before or not safe_preference_result(nodes):
        raise RuntimeError('Rejected remote preference request changed local state or leaked authorization')
    # Check one unobscured result, not labels from different windows or a stale profile screenshot.
    def region(label):
        # The bottom tab follows the page heading in accessibility traversal.
        node = next((n for n in reversed(nodes) if n.get('package') == fixture.PACKAGE and fixture.label(n).startswith(label)), None)
        if node is None:
            raise RuntimeError('Missing profile result region: ' + label)
        return tuple(map(int, re.findall(r'\d+', node.get('bounds'))))
    feedback = region('无法核对远端偏好')
    counts = region('节点 1 · 策略组 2 · 规则 3')
    tab = region('配置')
    if not (feedback[1] < feedback[3] <= counts[1] < counts[3] <= tab[1] < tab[3]):
        raise RuntimeError('Rejected review did not return to the profile above the navigation bar')
    capture('preferences-remote-rejected', True, SYSTEM_CONTROLS,
            regions=((feedback, 'ECEDEF', 12), (counts, 'A9ADB8', 12), (tab, 'D6D119', 1000)))
    print('preference result: rejection, original profile and active navigation visible together', flush=True)
    print('preference cloud UI: inherited push blocked, S3 object form, masked WebDAV, unsafe target rejected and settings read back', flush=True)


def exercise_overrides():
    adb, click, app = fixture.adb, fixture.click, fixture.app
    settings = 'no_backup/runtime-settings.json'
    open_settings()
    click('仅本地端口', scroll=True)
    fixture.screen('保存后下次连接生效', click='放弃更改', scroll=True)
    app('增强模式（系统 VPN）')
    click('仅本地端口', scroll=True)
    click('保存接管方式', scroll=True)
    fixture.screen('本地端口 / 仅前台', click='端口、局域网、日志、嗅探与 TUN', scroll=True)
    titles = ('本地混合端口', '局域网访问', '日志级别', '流量嗅探', '嗅探协议', '跳过嗅探的域名', 'TUN MTU',
              '自动路由', '自动检测接口', '严格路由')
    fixture.screen(*(title + ' / 跟随订阅' for title in titles), click='重新读取本机设置', scroll=True)
    click('关闭', scroll=True)
    click('端口、局域网、日志、嗅探与 TUN', scroll=True)
    click('日志级别 / 跟随订阅')
    click('警告')
    click('校验并预览')
    fixture.screen('合成候选 / 警告', click='取消')
    if 'log-level' in json.loads(private_file(settings)):
        raise RuntimeError('Cancelled preview was saved')
    click('校验并预览')
    app('合成候选 / 警告')
    # Preserve the AAAA policy required by the subsequent live DNS scenario.
    private_file(settings, '{"mode":"direct","dns.ipv6":true}')
    click('确认保存')
    fixture.screen('版本冲突，未保存', click='返回列表')
    click('嗅探协议 / 跟随订阅')
    click('TLS + HTTP')
    click('校验并预览')
    fixture.screen('合成候选 / TLS + HTTP', click='确认保存')
    fixture.screen('已保存 / TLS + HTTP', click='恢复继承')
    fixture.screen('TLS + HTTP → 跟随订阅', click='确认保存')
    fixture.screen('已保存 / 跟随订阅', click='返回列表')

    def number(title, value):
        click(title + ' / 跟随订阅', scroll=True)
        fixture.tap(fixture.wait(lambda n: n.get('package') == fixture.PACKAGE and
                                 n.get('class') == 'android.widget.EditText', title))
        adb('shell', 'input', 'text', value)
        app(value)
        click('校验并预览', scroll=True)
        app('合成候选 / ' + value)
        click('确认保存')
        app('已保存 / ' + value)
        click('返回列表')

    def restrict_lan():
        click('局域网访问 / 跟随订阅')
        click('仅本机')
        click('校验并预览')
        fixture.screen('合成候选 / 仅本机', click='确认保存')
        fixture.screen('已保存 / 仅本机', click='返回列表')

    restrict_lan()
    number('本地混合端口', '21879')
    number('TUN MTU', '1380')
    expected = {'mode': 'direct', 'dns.ipv6': True, 'mixed-port': 21879, 'tun.mtu': 1380}
    saved = json.loads(private_file(settings))
    if saved.pop('allow-lan', None) is not False or saved != expected:
        raise RuntimeError('Unexpected override types or lost unrelated settings')
    adb('shell', 'am', 'force-stop', fixture.PACKAGE)
    adb('shell', 'am', 'start', '-W', '-n', fixture.PACKAGE + '/' + fixture.NAMESPACE + '.MainActivity')
    fixture.screen('本地端口 已停止', '启动本地端口', click='配置')
    fixture.choose('导入文件', 'instrument-next.yaml')
    app('节点 1 · 策略组 2 · 规则 3')
    open_settings()
    click('端口、局域网、日志、嗅探与 TUN', scroll=True)
    fixture.screen('本地混合端口 / 21879', click='局域网访问 / 仅本机')
    click('跟随订阅')
    click('校验并预览')
    fixture.screen('仅本机 → 跟随订阅', '订阅要求开放局域网访问，无法启动', click='确认保存')
    fixture.screen('已保存 / 跟随订阅', '订阅要求开放局域网访问，无法启动')
    if json.loads(private_file(settings)) != expected:
        raise RuntimeError('Restoring LAN inheritance did not remove only allow-lan')
    click('返回列表')
    fixture.screen('TUN MTU / 1380', click='关闭', scroll=True)
    click('返回配置')
    click('首页')
    click('启动本地端口')
    app('连接失败：订阅要求开放局域网访问，无法启动')
    open_settings()
    click('端口、局域网、日志、嗅探与 TUN', scroll=True)
    restrict_lan()
    click('关闭', scroll=True)
    click('返回配置')
    click('首页')
    click('启动本地端口')
    fixture.screen('HTTP / SOCKS5 · 127.0.0.1:21879', click='停止本地端口')
    click('停止端口')
    app('本地端口 已停止')
    adb('shell', 'am', 'force-stop', fixture.PACKAGE)
    adb('shell', 'am', 'start', '-W', '-n', fixture.PACKAGE + '/' + fixture.NAMESPACE + '.MainActivity')
    fixture.screen('本地端口 已停止', click='配置')
    app('本地配置')
    print('LAN access UI: persisted false, refused inherited LAN and recovered on loopback', flush=True)
    print('override UI: preview cancellation, conflict, reset, restart and takeover preference without connection verified', flush=True)


def exercise_managed_replacement(profile):
    managed = 'no_backup/managed/profile.yaml'
    fixture.click('保存托管副本', scroll=True)
    fixture.click('确认保存')
    page_feedback('托管副本已保存，未启动连接。')
    first = profile.rstrip('\n') + '\n# external 1'
    private_file(managed, first)
    # The editor never opens on the stale copy. It reviews the file on disk first.
    fixture.click('编辑源文本', scroll=True)
    page_feedback('托管副本已被外部替换，请先确认差异再编辑。')
    fixture.screen('原文对照', '当前配置 → 托管副本', scroll=True)
    line = len(profile.splitlines()) + 1
    summary = fixture.label(fixture.app('原文有变更', scroll=True))
    if not all(label in summary for label in (f'首处差异 / 第 {line} 行', '原范围 / 0 行（插入）', f'新范围 / 第 {line} 行')):
        raise RuntimeError('Comment-only insertion was not located in the managed review')
    if any('external 1' in fixture.label(n) or 'v4.example' in fixture.label(n) for n in fixture.tree()):
        raise RuntimeError('Managed review exposed raw source text')
    fixture.screen('规则 3 → 3 · 未变', click='应用变更', scroll=True)
    page_feedback('已替换当前配置，未启动连接。')
    fixture.click('编辑源文本', scroll=True)
    fixture.app('# external 1')

    def focus_source():
        fixture.tap(fixture.wait(lambda n: n.get('package') == fixture.PACKAGE and
                                 n.get('class') == 'android.widget.EditText', 'source draft'))

    focus_source()
    fixture.adb('shell', 'input', 'text', 'x')
    fixture.click('撤销')
    fixture.screen('已撤销上次修改，原文件未改变。', click='校验并比较')
    fixture.app('配置未修改。')
    focus_source()
    fixture.adb('shell', 'input', 'text', 'unsaved-draft')
    fixture.app('unsaved-draft')
    second = profile.rstrip('\n') + '\n# external 2'
    private_file(managed, second)
    fixture.click('校验并比较')
    fixture.screen('托管副本已被外部替换，草稿未保存。请放弃编辑并重新打开托管副本。', click='放弃编辑')
    page_feedback('已放弃编辑。')
    fixture.click('保存托管副本', scroll=True)
    fixture.click('确认保存')
    page_feedback('托管副本已被外部替换，未覆盖')
    if private_file(managed) != second:
        raise RuntimeError('Rejected draft changed the replaced managed copy')
    fixture.click('打开托管副本', scroll=True)
    page_feedback('请确认托管副本的差异。')
    fixture.click('应用变更', scroll=True)
    page_feedback('已替换当前配置，未启动连接。')
    print('managed replacement: draft rejected, managed copy unchanged', flush=True)

    fixture.click('编辑源文本', scroll=True)
    fixture.click('规则列表')
    fixture.click('2 / DOMAIN,example.org,B')
    fixture.click('删除规则')
    fixture.click('确认从草稿删除')
    fixture.screen('规则总数 / 2', click='校验并比较')
    page_feedback('配置已校验，等待确认。')
    fixture.screen('当前配置 → 编辑草稿', '新范围 / 0 行（删除）', click='应用变更', scroll=True)
    page_feedback('已替换当前配置，未启动连接。')
    fixture.app('节点 1 · 策略组 2 · 规则 2')
    def undo_review():
        fixture.click('撤销上次编辑', scroll=True)
        page_feedback('请核对编辑前原文的差异。')
        fixture.screen('当前配置 → 编辑前原文', '原范围 / 0 行（插入）', '规则 2 → 3 · 内容改变', scroll=True)

    undo_review()
    fixture.click('保留当前配置', scroll=True)
    page_feedback('已保留当前配置。')
    fixture.app('节点 1 · 策略组 2 · 规则 2')
    if private_file(managed) != second:
        raise RuntimeError('Offline edit or cancelled undo changed the managed file')
    # Recreate the activity with the same offline document. No editor, IME or source capture.
    adb = fixture.adb
    previous = adb('shell', 'settings', 'get', 'system', 'font_scale').strip()
    try:
        adb('shell', 'cmd', 'uimode', 'night', 'no')
        adb('shell', 'wm', 'density', '480')
        adb('shell', 'settings', 'put', 'system', 'font_scale', '1.5')
        fixture.app('节点 1 · 策略组 2 · 规则 2')
        undo_review()
        # At 480 dpi the full 48 dp action must be visible, not only its text.
        def undo_action(node):
            if not conversion_button(node, '确认撤销编辑'):
                return False
            l, t, r, b = map(int, re.findall(r'\d+', node.get('bounds')))
            return min(r - l, b - t) >= 48 * 3
        fixture.tap(fixture.wait(undo_action, 'full-size offline undo', scroll=True))
        # The completion receipt must return to view without a compensating swipe.
        fixture.app('已撤销上次编辑，未改动原文件。下次连接时生效。')
        fixture.app('节点 1 · 策略组 2 · 规则 3')
        if private_file(managed) != second:
            raise RuntimeError('Offline undo changed the managed file')
    finally:
        if previous == 'null':
            adb('shell', 'settings', 'delete', 'system', 'font_scale')
        else:
            adb('shell', 'settings', 'put', 'system', 'font_scale', previous)
        adb('shell', 'wm', 'density', '360')
        adb('shell', 'cmd', 'uimode', 'night', 'yes')
    fixture.app('节点 1 · 策略组 2 · 规则 3')
    print('profile source UI: comment range, text undo, reviewed edit, cancellation and offline undo at 360 dp / 1.5x verified', flush=True)


def conversion_button(node, label, enabled=True):
    # Compose can expose the text as a child of the actual button.
    if node.get('package') != fixture.PACKAGE or node.get('enabled') != str(enabled).lower():
        return False
    if node.get('clickable') != 'true' and (enabled or node.get('class') != 'android.widget.Button'):
        return False
    if not any(fixture.label(child) == label for child in node.iter('node')):
        return False
    left, top, right, bottom = map(int, re.findall(r'\d+', node.get('bounds')))
    return min(right - left, bottom - top) >= 48 * 2.25


def conversion_selected(label):
    # Selected Compose radios may omit their click action. Check the full-size,
    # enabled selection itself rather than tapping the selected item again.
    def matches(n):
        if n.get('package') != fixture.PACKAGE or n.get('enabled') != 'true':
            return False
        if n.get('checked') != 'true' and n.get('selected') != 'true':
            return False
        if not any(fixture.label(child) == label for child in n.iter('node')):
            return False
        left, top, right, bottom = map(int, re.findall(r'\d+', n.get('bounds')))
        return min(right - left, bottom - top) >= 48 * 2.25
    fixture.wait(matches, 'reviewed document selection: ' + label, scroll=True)


def exercise_node_conversion(dark=False):
    button = conversion_button

    def empty_form():
        nodes = [n for n in fixture.tree() if n.get('package') == fixture.PACKAGE]
        if any(fixture.label(n) in ('清空列表', '转换预览', '确认导出明文') for n in nodes):
            raise RuntimeError('Empty node conversion exposed a list, review or export')
        return nodes

    # Capture the entry before any address is entered. The dialog itself is
    # FLAG_SECURE: inspect its controls without saving the window or its tree.
    entry = fixture.wait(lambda n: button(n, '节点转换'), 'node conversion entry', scroll=True)
    shot = 'node-conversion-entry-dark.png' if dark else 'node-conversion-entry.png'
    (SYSTEM_CONTROLS / shot).write_bytes(
        subprocess.check_output(['adb', '-e', 'exec-out', 'screencap', '-p'], timeout=30))
    fixture.tap(entry)
    fixture.app('来源格式')
    form = empty_form()
    sources = {'URI 列表（含 Base64）', 'Clash', 'Surge 列表', 'sing-box', '逐文件自动识别', 'Quantumult X', 'Loon'}
    if not sources <= {fixture.label(n) for n in form}:
        raise RuntimeError('Missing node conversion source formats')
    conversion_selected('URI 列表（含 Base64）')
    for source in ('Quantumult X', 'Loon', '逐文件自动识别'):
        fixture.tap(fixture.wait(lambda n: button(n, source), 'node source: ' + source))
        conversion_selected(source)
    fixture.app('添加列表文件', scroll=True)
    if not any(button(n, '添加列表文件') for n in empty_form()):
        raise RuntimeError('Missing enabled node list picker')
    fixture.app('目标格式', scroll=True)
    fixture.tap(fixture.wait(lambda n: button(n, 'URI 列表'), 'URI target', scroll=True))
    conversion_selected('URI 列表')

    def recipe_action(label):
        # Only tap a full-size visible action in the current secure page, never stale coordinates.
        fixture.tap(fixture.wait(lambda n: button(n, label), 'node recipe action ' + label, scroll=True))

    recipe_action('处理链')
    fixture.app('步骤 0 / 32')
    recipe_action('本机保存与载入')
    recipe_action('返回处理链')
    recipe_action('添加步骤')
    fixture.app('选择操作')
    menu = fixture.tree()
    for label in ('保留匹配节点', '移除匹配节点', '添加前缀', '添加后缀', '替换名称', '优先排列', '排序',
                  '设置 UDP / TFO', '地区旗帜', '按配置去重', '取消添加'):
        if not any(button(n, label) for n in menu):
            raise RuntimeError('Missing or clipped node recipe operation: ' + label)
    recipe_action('排序')
    fixture.click('降序')
    recipe_action('完成步骤')
    fixture.app('步骤 1 / 32')
    recipe_action('停用处理链')
    recipe_action('启用处理链')
    recipe_action('第 1 步 / 排序 / 编辑')
    conversion_selected('降序')
    recipe_action('放弃修改')
    for number, operation, initial, alternate in ((2, '地区旗帜', '添加旗帜', '移除旗帜'),
                                                (3, '按配置去重', '保留首个', '保留末个')):
        recipe_action('添加步骤')
        recipe_action(operation)
        conversion_selected(initial)
        recipe_action(alternate)
        conversion_selected(alternate)
        recipe_action('完成步骤')
        fixture.app(f'步骤 {number} / 32')
        recipe_action(f'第 {number} 步 / {operation} / 编辑')
        conversion_selected(alternate)
        recipe_action('放弃修改')
    recipe_action('添加步骤')
    recipe_action('保留匹配节点')
    fixture.app('不代表实测出口')
    conversion_selected('端点格式有效 / 不限')
    recipe_action('端点格式有效 / 否')
    conversion_selected('端点格式有效 / 否')
    fields = [n for n in fixture.tree() if n.get('package') == fixture.PACKAGE and
              n.get('class') == 'android.widget.EditText']
    if len(fields) < 2:
        raise RuntimeError('Region condition input missing')
    fixture.tap(fields[1])
    fixture.wait(lambda n: n.get('class') == 'android.widget.EditText' and n.get('package') == fixture.PACKAGE
                 and n.get('focused') == 'true', 'region input focus')
    fixture.adb('shell', 'input', 'text', 'hk,JP')
    fixture.app('hk,JP')
    fixture.adb('shell', 'input', 'keyevent', 'KEYCODE_ENTER')
    recipe_action('完成步骤')
    fixture.app('步骤 4 / 32')
    recipe_action('第 4 步 / 保留匹配节点 / 编辑')
    fixture.app('hk,JP')
    conversion_selected('端点格式有效 / 否')
    recipe_action('放弃修改')
    recipe_action('清空处理链')
    fixture.app('步骤 0 / 32')
    recipe_action('返回节点转换')
    fixture.app('来源格式')
    close = fixture.wait(lambda n: button(n, '关闭转换'), 'close node conversion', scroll=True)
    if not any(button(n, '预览转换', enabled=False) for n in empty_form()):
        raise RuntimeError('Empty node conversion must show a disabled preview button')
    fixture.tap(close)
    fixture.app('管理订阅')
    theme = 'dark 360dp' if dark else 'light'
    print(f'Node filters UI / {theme}: manual sources, automatic detection, ten actions and retained choices verified', flush=True)
    print('Node recipe UI: secure editor, library, step controls, disable, edit, clear and return verified', flush=True)
    print('Node conversion UI: source formats, enabled picker, target format, disabled empty preview, no export and close verified', flush=True)


def exercise_reviewed_documents():
    # Do not capture, save or print the private dialog, its tree, or picker contents.
    def action(label):
        return fixture.wait(lambda n: conversion_button(n, label), 'reviewed document action: ' + label, scroll=True)

    selected = conversion_selected

    def choose(label, sample):
        action(label)
        fixture.choose(label, sample)

    def inspect(expected=None, counts=None):
        nodes = [n for n in fixture.tree() if n.get('package') == fixture.PACKAGE]
        text = '\n'.join(fixture.label(n) for n in nodes)
        if re.search(r'review\.test|ReviewGroup|content://|/storage/|review\.json|whole\.txt|[0-9a-f]{64}|private-sentinel', text):
            raise RuntimeError('Private input leaked into the document dialog')
        if expected is None:
            if '确认并新建文件' in text or '导出预览' in text:
                raise RuntimeError('Unreviewed or cancelled input still authorizes an export')
        elif expected not in text or counts not in text or not re.search(r'输出 [1-9][0-9]* 字节', text):
            raise RuntimeError('Missing reviewed type, counts or size')

    fixture.tap(action('模板产物'))
    fixture.app('规则集 / rule-set')
    fixture.app('模块 / module', scroll=True)
    fixture.app('订阅配置 / subscription', scroll=True)
    inspect()
    choose('选择并预览模板', 'review.json')
    fixture.app('导出预览')
    inspect('规则集', '节点 0 / 规则 1')
    fixture.tap(action('确认并新建文件'))
    fixture.tap(fixture.wait(lambda n: 'documentsui' in n.get('package', '') and n.get('enabled') == 'true'
                             and fixture.label(n).lower() == 'save', 'new local document'))
    fixture.app('已新建并回读文件，未应用到当前配置。')
    inspect()
    fixture.tap(action('返回配置管理'))

    fixture.tap(action('完整配置转换'))
    fixture.tap(action('读取 Surge'))
    fixture.tap(action('读取 sing-box'))
    choose('选择并预览配置', 'review.json')
    fixture.app('配置无效')
    inspect()
    fixture.tap(action('读取 Clash'))
    selected('读取 Clash')
    selected('输出 sing-box')
    fixture.tap(action('输出 Clash'))
    selected('输出 Clash')
    choose('选择并预览配置', 'whole.txt')
    fixture.app('导出预览')
    inspect('Clash → Clash', '策略组 1 / 规则 1')
    fixture.tap(action('取消并返回修改'))
    fixture.tap(action('输出 sing-box'))
    selected('输出 sing-box')
    choose('选择并预览配置', 'whole.txt')
    fixture.app('导出预览')
    inspect('Clash → sing-box', '策略组 1 / 规则 1')
    fixture.tap(action('确认并新建文件'))
    fixture.wait(lambda n: 'documentsui' in n.get('package', ''), 'local profile destination')
    fixture.adb('shell', 'input', 'keyevent', 'KEYCODE_BACK')
    if any('documentsui' in n.get('package', '') for n in fixture.tree()):
        fixture.adb('shell', 'input', 'keyevent', 'KEYCODE_BACK')
    fixture.app('已取消导出，请重新预览。')
    inspect()
    fixture.adb('shell', 'input', 'keyevent', 'KEYCODE_BACK')
    fixture.app('管理订阅')
    print('Reviewed documents UI: local template save, format isolation, full profile reviews, cancellation and return verified', flush=True)


def exercise_subscriptions():
    adb, click, app = fixture.adb, fixture.click, fixture.app
    click('配置')
    exercise_node_conversion()
    exercise_reviewed_documents()
    click('管理订阅')
    fixture.screen('订阅 1 / 版本与恢复', click='开启自动更新')
    fixture.screen('关闭自动更新', click='关闭自动更新')
    click('审阅新版本', scroll=True)
    app('审阅订阅 1')
    app('没有当前配置，无法对照原文。', scroll=True)
    click('取消审阅订阅', scroll=True)
    click('订阅 2')
    click('审阅新版本', scroll=True)
    app('下次连接 / 全局')
    click('确认切换订阅', scroll=True)
    fixture.screen('已切换至订阅 2，尚未连接。', click='订阅 1')
    click('审阅新版本', scroll=True)
    fixture.screen('当前配置 → 订阅 1', '新范围 / 0 行（删除）', '模式 全局 → 规则', click='确认切换订阅', scroll=True)
    app('已切换至订阅 1，尚未连接。')
    click('移除订阅', scroll=True)
    click('确认移除', scroll=True)
    fixture.screen('已移除订阅 1', click='添加订阅')
    fixture.tap(fixture.wait(lambda n: n.get('package') == fixture.PACKAGE and
                             n.get('class') == 'android.widget.EditText', 'masked subscription address'))
    adb('shell', 'input', 'text', 'https://subscriptions.example/new')
    if any('subscriptions.example' in fixture.label(n) for n in fixture.tree()):
        raise RuntimeError('Subscription address rendered as cleartext')
    click('保存订阅', scroll=True)
    app('已添加订阅 3，请手动刷新。')
    if 'subscriptions.example' in private_file('no_backup/subscriptions/index.json'):
        raise RuntimeError('Unencrypted subscription address in index')
    click('移除订阅', scroll=True)
    click('确认移除', scroll=True)
    fixture.screen('已移除订阅 3', click='关闭订阅')
    click('首页')
    app('VPN 已停止')
    # Reopen the app with the normal empty offline profile; keep source 2 for the live guards.
    adb('shell', 'am', 'force-stop', fixture.PACKAGE)
    adb('shell', 'am', 'start', '-W', '-n', fixture.PACKAGE + '/' + fixture.NAMESPACE + '.MainActivity')
    app('订阅 / 1', scroll=True)
    print('subscription UI: masked add, toggle, decline, switch, remove and reopen verified', flush=True)


def exercise_subscription_guard(scope):
    fixture.click('配置')
    fixture.click('管理订阅')
    fixture.screen('连接中仅可管理和刷新', click='开启定期测速')
    fixture.screen('每 300 秒', '第三方和局域网', click='取消测速')
    fixture.click('开启定期测速')
    fixture.click('授权本次测速')
    fixture.app('未开启测速，请检查是否有可测速的自动组。')
    fixture.tap(fixture.app('切换到已确认版本', scroll=True))
    fixture.screen('连接中仅可管理和刷新', click='关闭订阅')
    fixture.click('首页')
    fixture.app(scope)
    print('subscription live guard: ' + scope, flush=True)

def check_policy_distribution(dark):
    # Crop to the actual dial: shortcut underlines and the command strip cannot satisfy this check.
    node = fixture.wait(lambda n: n.get('package') == fixture.PACKAGE and
                        re.fullmatch(r'流量 / [1-9][\d.]* [KMGTPE]?B / 今日，按字节', fixture.label(n)),
                        'non-empty daily policy dial')
    bounds = tuple(map(int, re.findall(r'\d+', node.get('bounds'))))
    png = subprocess.check_output(['adb', '-e', 'exec-out', 'screencap', '-p'], timeout=30)
    with Image.open(io.BytesIO(png)) as image:
        dial = image.crop(bounds).convert('RGB')
        pixels = {rgb: count for count, rgb in dial.getcolors(dial.width * dial.height)}
    # The same actual leaf (DIRECT) was reached both directly and via group A.
    # A node-based or up/down dial would not show these two policy series.
    sand, orange = ('C9A86A', 'FF8A2A') if dark else ('A88540', 'D9701A')
    for color in (sand, orange):
        if pixels.get(tuple(bytes.fromhex(color)), 0) < 100:
            raise RuntimeError(f'Missing policy arc {color} inside {bounds}')


def exercise_request_capture():
    fixture.click('请求')
    fixture.screen('本地端口 / 请求摘要已关闭', click='开启请求摘要')
    fixture.click('取消')
    fixture.screen('本地端口 / 请求摘要已关闭', click='开启请求摘要')
    fixture.click('仅本次开启')
    fixture.screen('本地端口 / 仅本次已开启', '等待本次连接的新请求。')
    summary = 'HTTP GET / HTTP 错误 400'

    def send_request():
        # The emulator maps 10.0.2.2 to the runner's loopback. Keep the app and its grant alive.
        with socket.socket() as origin:
            origin.bind(('127.0.0.1', 0))
            origin.listen(1)
            origin.settimeout(10)
            host = f'10.0.2.2:{origin.getsockname()[1]}'
            with subprocess.Popen(['adb', '-e', 'shell', '-T', 'run-as', fixture.PACKAGE,
                                   'toybox', 'nc', '127.0.0.1', '21879'],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE) as client:
                try:
                    client.stdin.write((f'GET http://{host}/private-sentinel?fixture HTTP/1.1\r\nHost: {host}\r\n'
                                        'User-Agent: private-sentinel\r\nConnection: close\r\n\r\n').encode())
                    client.stdin.flush()
                    peer, _ = origin.accept()
                    with peer, peer.makefile('rb') as reader:
                        peer.settimeout(10)
                        if reader.readline(512) != b'GET /private-sentinel?fixture HTTP/1.1\r\n':
                            raise RuntimeError('Unexpected loopback request')
                        for _ in range(32):
                            if reader.readline(1024) == b'\r\n':
                                break
                        else:
                            raise RuntimeError('Incomplete loopback headers')
                        peer.sendall(b'HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
                    if not select.select([client.stdout], [], [], 10)[0] or client.stdout.readline(128) != b'HTTP/1.1 400 Bad Request\r\n':
                        raise RuntimeError('Loopback response did not traverse the proxy')
                finally:
                    client.kill()
        fixture.app(summary)

    send_request()
    fixture.click('HTTPS')
    fixture.screen('没有符合筛选条件的请求。', click='HTTP')
    fixture.click('未观测')
    fixture.screen('没有符合筛选条件的请求。', click='HTTP 错误')
    fixture.tap(fixture.app(summary))
    fixture.screen('请求详情 / 连接 #', '原因 / 请求无效', '连接上传', '策略链（叶子在前） / DIRECT')
    if any('private-sentinel' in fixture.label(n) for n in fixture.tree()):
        raise RuntimeError('Private request fields visible in details')
    fixture.click('关闭详情')
    fixture.click('HTTPS')
    fixture.click('未观测')
    fixture.screen('没有符合筛选条件的请求。', click='停止并清空')
    fixture.screen('本地端口 / 请求摘要已关闭', click='开启请求摘要')
    fixture.click('仅本次开启')
    fixture.app('等待本次连接的新请求。')
    # Either stale filter would hide the next plaintext, completed response.
    send_request()
    fixture.click('首页')
    check_kernel_guard('本地端口 已连接 / 已连接 / 仅本地端口', '未开启', 'guard-loopback')
    fixture.click('规则', scroll=True)
    fixture.app('路由模式 / 规则', scroll=True)
    fixture.click('策略')
    # The active rule group opens directly, not the synthetic GLOBAL selector.
    fixture.screen('切换 A 的成员', click='DIRECT', scroll=True)
    fixture.screen('当前成员 DIRECT', click='请求')
    send_request()
    fixture.screen('IP-CIDR[0]', click='策略')
    fixture.click('显示规则')
    fixture.click('查看请求')
    fixture.screen('最近请求 / 1 条符合条件', 'IP-CIDR[0]', click='规则 No.1 / 移除规则筛选')
    fixture.screen('最近请求 / 2 条符合条件', click='停止并清空')
    fixture.app('本地端口 / 请求摘要已关闭')
    print('private requests UI: consent, cancellation, filters, details and clearing verified', flush=True)
    for theme, dark in [('浅色', False), ('深色', True)]:
        open_settings()
        fixture.click(theme)
        fixture.click('首页')
        check_policy_distribution(dark)
    fixture.tap(fixture.app('本次连接分布 / 已分类'))
    exercise_traffic_detail()
    fixture.tap(fixture.app('今日策略流量'))
    fixture.click('直连', scroll=True)
    fixture.app('路由模式 / 直连', scroll=True)
    print('daily traffic UI: two live policy arcs verified in both palettes after request history was cleared', flush=True)


def exercise_network_controls(scope):
    fixture.click('网络增强')
    fixture.screen('接管方式', '内核故障阻断 / 未开启', '嗅探与覆写', '当前嗅探 / 关闭', '当前 DNS / Fake-IP', '下次连接 / 开关 跟随订阅 │ 模式 跟随订阅', click='开启故障阻断')
    fixture.app('仅本次' + scope + '连接 / 开启故障阻断')
    fixture.click('取消')
    fixture.screen('内核故障阻断 / 未开启', click='开启故障阻断')
    fixture.click('确认开启故障阻断')
    fixture.screen('内核故障阻断 / 已开启，尚未阻断', click='关闭故障阻断')
    fixture.click('确认关闭故障阻断')
    fixture.app('内核故障阻断 / 未开启')
    if scope == '本地端口':
        fixture.click('Redir-Host', scroll=True)
        fixture.click('返回首页')
        fixture.click('网络增强')
        fixture.app('当前 DNS / Fake-IP')
        fixture.app('下次连接 / 开关 跟随订阅 │ 模式 Redir-Host')
        fixture.app('DNS 设置待重启连接。', scroll=True)
        # Restore inheritance through the same editor. Do not change any of the other switches.
        mode = fixture.wait(lambda n: n.get('package') == fixture.PACKAGE and fixture.label(n) == 'Redir-Host',
                            'saved mode', scroll=True)
        top = int(re.findall(r'\d+', mode.get('bounds'))[1])
        choice = fixture.wait(lambda n: n.get('package') == fixture.PACKAGE and fixture.label(n) == '跟随订阅'
                              and abs(int(re.findall(r'\d+', n.get('bounds'))[1]) - top) < 12, 'DNS mode inheritance')
        fixture.tap(choice)
        fixture.click('返回首页')
        fixture.click('网络增强')
        fixture.app('下次连接 / 开关 跟随订阅 │ 模式 跟随订阅')
        # Inspect through the following row; an off-screen notice is not proof
        # that restoring inheritance removed the pending state.
        fixture.app('IPv4 ', scroll=True)
        if any('DNS 设置待重启连接' in fixture.label(n) for n in fixture.tree()):
            raise RuntimeError('Restoring inheritance left a stale DNS restart notice')
    fixture.adb('shell', 'input', 'keyevent', 'KEYCODE_BACK')
    fixture.app('便携终端')
    print('Network controls UI: ' + scope + ' direct entry, DNS and sniff readback, cancel, arm and disarm verified', flush=True)


def exercise_dns(scope):
    fixture.click('首页')
    exercise_network_controls(scope)
    fixture.click('工具')
    fixture.click('抓包')
    fixture.app('当前 TUN 抓包')
    if scope == '本地端口':
        fixture.app('仅本地端口不接管系统流量')
        if any(fixture.label(n) == '打开当前抓包' for n in fixture.tree()):
            raise RuntimeError('Loopback session offered TUN controls')
    else:
        # Only read the authorized service's state. Never enter an endpoint through adb.
        fixture.click('打开当前抓包')
        fixture.screen('未抓包 / 仅限单个数值 IP', click='协议 / UDP')
        fixture.click('方向 / 入站')
        if any(fixture.label(n) in ('停止抓包', '另存 PCAP', '同意并开始抓包') for n in fixture.tree()):
            raise RuntimeError('Unexpected capture authorization on empty form')
        fixture.click('关闭抓包', scroll=True)
    fixture.click('返回工具')
    fixture.click('测试')
    fixture.app('离线路由模拟')
    # Read status on the actual service or Mixed listener; no endpoint is ever entered here.
    fixture.click('主动连通性', scroll=True)
    fixture.app(scope + ' / 主动测试')
    fixture.app('直连测试不经过代理节点。')
    fixture.click('关闭测试', scroll=True)
    print('Active measurement UI: ' + scope + ' session status verified before consent', flush=True)
    fixture.click('开启定期测速', scroll=True)
    fixture.app('仅为本次' + scope + '连接开启定期测速', scroll=True)
    fixture.click('取消测速', scroll=True)
    print('Tools UI: ' + scope + ' scope, private TUN gate and independent speed test cancellation verified', flush=True)
    open_settings()
    fixture.click('网络增强', scroll=True)
    fixture.click('DNS 查询与反查', scroll=True)
    fixture.app(scope + ' / 当前 DNS 策略')

    def enter(value):
        field = fixture.wait(lambda n: n.get('package') == fixture.PACKAGE and
                             n.get('class') == 'android.widget.EditText', 'DNS input')
        fixture.tap(field)
        fixture.adb('shell', 'input', 'text', value)
        fixture.app(value)

    enter('v4.example')
    fixture.click('查询')
    expected = '192.0.2.44' if scope == '本地端口' else '192.0.2.45'
    fixture.app('真实地址 / ' + expected)
    fixture.screen('来源 / 本地记录', click='AAAA')
    fixture.app('v4.example')
    if any(expected in fixture.label(n) for n in fixture.tree()):
        raise RuntimeError('Stale A answer after switching to AAAA')
    fixture.click('查询')
    fixture.screen('AAAA / 没有此类型的记录', click='反查')
    enter('192.0.2.45')
    fixture.click('查询')
    fixture.screen('Fake-IP 反查 / 未找到映射', '来源 / Fake-IP 地址池', click='关闭')

    # The next session is the VPN. Only it should load the new local hosts entry.
    override = scope == '本地端口'
    fixture.click('静态主机 / ' + ('跟随订阅' if override else '已覆盖 1 项'), scroll=True)
    fixture.app('网络与 DNS / 当前连接已加载')
    if override:
        enter('v4.example=192.0.2.45')
        fixture.click('保存此项', scroll=True)
    else:
        fixture.screen('v4.example = 192.0.2.45', click='跟随订阅')
    fixture.screen('网络与 DNS 设置已保存，待重连。', click='关闭')
    # Save feedback above the row can move it below the visible viewport.
    summary = '静态主机 / ' + ('已覆盖 1 项' if override else '跟随订阅')
    fixture.wait(lambda n: n.get('package') == fixture.PACKAGE and fixture.label(n) == summary,
                 summary, scroll=True)
    fixture.click('首页')
    dns = fixture.wait(lambda n: n.get('package') == fixture.PACKAGE and
                       re.fullmatch(r'今日 DNS / [1-9]\d*', fixture.label(n)), 'daily DNS count from ' + scope)
    fixture.tap(dns)
    fixture.app('缓存条目 / ')
    title = fixture.app('路由 × 结果')
    if scope == '本地端口':
        # The matrix is transposed on phones. Check route and result colours inside it,
        # including the two series not represented by home shortcuts (mint and slate).
        # Scroll a short distance at a time. A full swipe can fling the title
        # off the top; never combine bounds from different viewport positions.
        bounds = lambda node: tuple(map(int, re.findall(r'\d+', node.get('bounds'))))
        pane = next(n for n in fixture.tree() if n.get('package') == fixture.PACKAGE and
                    n.get('scrollable') == 'true' and bounds(n)[1] <= bounds(title)[1] < bounds(n)[3])
        left, top, right, end = bounds(pane)
        x = str((left + right) // 2)
        start = (top + end) // 2
        step = (end - top) // 8
        for _ in range(8):
            nodes = [n for n in fixture.tree() if n.get('package') == fixture.PACKAGE]
            title = next((n for n in nodes if '路由 × 结果' in fixture.label(n)), None)
            bottom = next((n for n in nodes if fixture.label(n).startswith('合计 / 代理 ')), None)
            if title is not None and bottom is not None:
                y0 = bounds(title)[3]
                y1 = bounds(bottom)[3]
                break
            direction = 1 if title is None else -1
            fixture.adb('shell', 'input', 'swipe', x, str(start), x, str(start + direction * step), '500')
        else:
            raise RuntimeError('DNS matrix title and total not visible together')
        png = subprocess.check_output(['adb', '-e', 'exec-out', 'screencap', '-p'], timeout=30)
        with Image.open(io.BytesIO(png)) as image:
            matrix = image.crop((0, y0, image.width, y1)).convert('RGB')
            pixels = {rgb: n for n, rgb in matrix.getcolors(matrix.width * matrix.height)}
            matrix.save(fixture.OUTPUT / 'dns-matrix-dark.png')
        for color in ('E64A8C', 'C9A86A', '5BD69A', '2EC4C9', '5A8CFF', '7D8A99', 'FF8A2A'):
            if pixels.get(tuple(bytes.fromhex(color)), 0) < 30:
                raise RuntimeError('Missing DNS route or result colour ' + color)
    fixture.wait(lambda n: n.get('package') == fixture.PACKAGE and
                 re.match(r'本地 / 代理 .* / 直连 [1-9]\d* / Tailnet .* / 合计 [1-9]\d*', fixture.label(n)),
                 'Hosts responses in the direct/local cell', scroll=True)
    fixture.screen('缓存命中率', '次查询', '每次查询只按最后结果计一次', scroll=True)


def exercise_node_search(dark, *, large=False):
    # Type into the same running VPN inventory used by the metrics checks.
    # The fixture has one HTTP proxy named edge and no measured exit.
    def enter(value):
        def field(n):
            return n.get('package') == fixture.PACKAGE and n.get('class') == 'android.widget.EditText'
        fixture.tap(fixture.wait(field, 'node search'))
        fixture.wait(lambda n: field(n) and n.get('focused') == 'true', 'node input focus')
        fixture.adb('shell', 'input', 'text', value.replace(' ', '%s'))
        fixture.wait(lambda n: field(n) and n.get('focused') == 'true' and n.get('text') == value,
                     'typed node query before Enter')
        fixture.adb('shell', 'input', 'keyevent', 'KEYCODE_ENTER')
        fixture.wait(lambda n: field(n) and n.get('focused') == 'true' and n.get('text') == value,
                     'search focus after Enter')

    density = 2 if large else 2.25

    def touch_bounds(node):
        left, top, right, bottom = map(int, re.findall(r'\d+', node.get('bounds')))
        if min(right - left, bottom - top) < 48 * density:
            raise RuntimeError(f'Node control smaller than 48 dp: {fixture.label(node)} {node.get("bounds")}')
        return left, top, right, bottom

    def clear():
        button = fixture.wait(lambda n: n.get('package') == fixture.PACKAGE and
                              n.get('content-desc') == '清空节点搜索', 'clear node search')
        touch_bounds(button)
        fixture.tap(button)

    def check_metric_rows(probe):
        labels = {f'{name} 未采样' for name in (probe, '握手 RTT', 'RTT EWMA', '最近 RTT', '成功率 EWMA', '掉线')}
        labels.update(('出口 IP / ASN · 未观测', '路径 / 未探测'))
        nodes = [n for n in fixture.tree() if n.get('package') == fixture.PACKAGE]
        if not any(fixture.label(n) == '未核验' for n in nodes):
            raise RuntimeError('Missing unverified exit tag')
        boxes = {fixture.label(n): tuple(map(int, re.findall(r'-?\d+', n.get('bounds')))) for n in nodes
                 if fixture.label(n) in labels}
        for label in labels:
            box = boxes.get(label)
            if not box:
                raise RuntimeError(f'Missing node metric and value: {label}')
            left, top, right, bottom = box
            if not (0 <= left < right <= 720 and 20 * density <= bottom - top <= 36 * density):
                raise RuntimeError(f'Large node metric wrapped or clipped: {label} {box}')

    theme = ('large-' if large else '') + ('dark' if dark else 'light')
    heading = fixture.app('路由策略')
    action = fixture.app('自动组测速')
    x0, y0, x1, y1 = map(int, re.findall(r'\d+', heading.get('bounds')))
    left, top, right, bottom = map(int, re.findall(r'\d+', action.get('bounds')))
    # Selected Compose radio buttons may omit the click action.
    def target(label, selected=False):
        def matches(node):
            if node.get('package') != fixture.PACKAGE or node.get('enabled') != 'true':
                return False
            if selected:
                if node.get('checked') != 'true' and node.get('selected') != 'true':
                    return False
            elif node.get('clickable') != 'true':
                return False
            return any(fixture.label(child) == label for child in node.iter('node'))
        return fixture.wait(matches, f'node control {label}, selected={selected}')

    if not dark and not large:
        # No layout choice has been made. Change the system font size in both
        # directions before testing the user's explicit, saved selection.
        target('格子', selected=True)
        previous = fixture.adb('shell', 'settings', 'get', 'system', 'font_scale').strip()
        try:
            fixture.adb('shell', 'settings', 'put', 'system', 'font_scale', '1.5')
            target('列表', selected=True)
            fixture.app('HTTP(S) 探测 未采样')
        finally:
            if previous == 'null':
                fixture.adb('shell', 'settings', 'delete', 'system', 'font_scale')
            else:
                fixture.adb('shell', 'settings', 'put', 'system', 'font_scale', previous)
        target('格子', selected=True)
        print('Node layout: default grid, enlarged list, restored grid before explicit selection', flush=True)
    if large:
        if not (y1 <= top and x0 <= left < right <= 720):
            raise RuntimeError(f'Large policy action must wrap below title: {heading.get("bounds")}, {action.get("bounds")}')
        action_box = touch_bounds(target('自动组测速'))
        target('列表', selected=True)
        grid_button = target('格子')
        grid = touch_bounds(grid_button)
        fixture.tap(grid_button)
        target('格子', selected=True)
        list_button = target('列表')
        rows = touch_bounds(list_button)
        if not (action_box[3] <= grid[1] and grid[2] <= rows[0] and rows[2] <= 720
                and grid[1] == rows[1] and grid[3] == rows[3]):
            raise RuntimeError(f'Large controls clipped or overlapping: {action_box}, {grid}, {rows}')
        fixture.tap(list_button)
        target('列表', selected=True)
        # Measure the text itself, not the equal-height radio button parents.
        labels = ('IP 已核验 0', '已过期 0', '核验失败 0', '未核验 1', '地区未确认 1', '暂无可比较地区',
                  '全部', '超时', '出口不符', '未确认')
        boxes = {fixture.label(n): tuple(map(int, re.findall(r'\d+', n.get('bounds')))) for n in fixture.tree()
                 if n.get('package') == fixture.PACKAGE and fixture.label(n) in labels}
        for label in labels:
            x, y, end, base = boxes[label]
            if not (0 <= x < end <= 720 and 0 < base - y <= 36 * density):
                raise RuntimeError(f'Large node label wrapped or clipped: {label} {boxes[label]}')
        for label in labels[-4:]:
            touch_bounds(target(label, selected=label == '全部'))
    elif not (x1 < left and left > 540 and min(y1, bottom) > max(y0, top)):
        raise RuntimeError(f'Policy toolbar overlaps or lost its trailing action: {heading.get("bounds")}, {action.get("bounds")}')
    fixture.app('暂无可比较地区')
    enter('jP')
    fixture.screen('匹配 0 / 1', '没有匹配的节点，请调整筛选或搜索词。')
    capture('node-empty-' + theme, dark, output=SYSTEM_CONTROLS)
    clear()
    fixture.app('节点观测 / 1')
    enter(' hTtP ')
    fixture.screen('匹配 1 / 1', click='格子')
    target('格子', selected=True)
    fixture.screen('edge', '可用性：未采样')
    if large:
        capture('node-grid-' + theme, dark, output=SYSTEM_CONTROLS)
        tile = target('edge')
        box = touch_bounds(tile)
        if box[0] != 16 * density or box[2] != 720 - 16 * density:
            raise RuntimeError(f'Large single result did not fill the reading column: {box}')
        for label in ['EWMA 未采样', '可用性：未采样', '端到端 RTT 未采样']:
            text = next(n for n in tile.iter('node') if fixture.label(n) == label)
            left, top, right, bottom = map(int, re.findall(r'\d+', text.get('bounds')))
            if not (box[0] <= left < right <= box[2] and box[1] <= top < bottom <= box[3]
                    and 16 * density <= bottom - top <= 40 * density):
                raise RuntimeError(f'Large tile reading clipped or wrapped: {label} {text.get("bounds")}')
        fixture.tap(tile)
        fixture.screen('出口 IP / ASN · 未观测', click='关闭')
        target('格子', selected=True)
        fixture.app('匹配 1 / 1')
        print(f'Large node grid: single tile {box}, labelled RTT, EWMA, availability and detail return verified', flush=True)
    fixture.click('列表')
    target('列表', selected=True)
    fixture.screen('匹配 1 / 1', 'HTTP(S) 探测 未采样')
    # The whole result must be reachable, including the two lines after the
    # wrapped readings. A clipped FlowRow can otherwise hide the last fields.
    if large:
        pane = next((n for n in fixture.tree() if n.get('package') == fixture.PACKAGE and n.get('scrollable') == 'true'
                     and any(fixture.label(child) == 'edge' for child in n.iter('node'))), None)
    if large and pane is not None:
        left, top, right, bottom = map(int, re.findall(r'\d+', pane.get('bounds')))
        x, middle = str((left + right) // 2), (top + bottom) // 2
        step = (bottom - top) // 3
        fixture.adb('shell', 'input', 'swipe', x, str(middle), x, str(middle - step), '450')
    fixture.app('路径 / 未探测')
    capture('node-search-' + theme, dark, output=SYSTEM_CONTROLS)
    if large:
        check_metric_rows('HTTP(S) 探测')
        fixture.click('edge')
        fixture.app('端到端 RTT 未采样')
        (SYSTEM_CONTROLS / f'node-detail-{theme}.png').write_bytes(subprocess.check_output(
            ['adb', '-e', 'exec-out', 'screencap', '-p'], timeout=30))
        check_metric_rows('端到端 RTT')
        fixture.click('关闭')
        fixture.app('匹配 1 / 1')
        if pane is not None:
            fixture.adb('shell', 'input', 'swipe', x, str(middle), x, str(middle + step), '450')
        fixture.app('清空节点搜索')
        print('Large node metrics: six complete readings in list and detail, filtered result restored', flush=True)
    with Image.open(SYSTEM_CONTROLS / f'node-search-{theme}.png') as shot:
        title = shot.convert('RGB').crop((x0, y0, x1, y1))
        expected = tuple(bytes.fromhex('90B5FF' if dark else '2256AE'))
        if not any(rgb == expected and amount >= 20 for amount, rgb in title.getcolors(title.width * title.height)):
            raise RuntimeError('The node section lost the Policies heading ink')
    fixture.click('超时')
    fixture.app('匹配 0 / 1')
    clear()
    fixture.screen('没有匹配的节点，请调整筛选或搜索词。', click='全部')
    fixture.screen('节点观测 / 1', 'edge')
    print(f'Node input / {theme}: JP miss, padded HTTP, layout switch, filter retained on clear and reset passed', flush=True)


def exercise_tun_capture():
    # Keep test-owned endpoints out of adb, UI dumps, screenshots and failure output.
    result = subprocess.check_output(['adb', '-e', 'shell', 'am', 'instrument', '-w', '-r', '-e', 'tunUi', '1',
                                      fixture.PACKAGE + '.test/' + fixture.NAMESPACE + '.FixtureInstrumentation'],
                                     text=True, timeout=75)
    if 'INSTRUMENTATION_RESULT: tun=headers' not in result or 'INSTRUMENTATION_CODE: -1' not in result:
        safe = re.search(r'fixture=([A-Za-z]+:TunCaptureInstrumentation.kt:\d+)', result)
        raise RuntimeError('Private TUN inspector failed: ' + (safe[1] if safe else 'no result'))
    print('TUN capture JNI/UI: review, cancellation, scoped RAW headers, stale revision, revoke and exclusive save passed', flush=True)


def exercise_measurements():
    # The protected window, private addresses and native replies stay in the test process.
    result = subprocess.check_output(['adb', '-e', 'shell', 'am', 'instrument', '-w', '-r', '-e', 'measurementUi', '1',
                                      fixture.PACKAGE + '.test/' + fixture.NAMESPACE + '.FixtureInstrumentation'],
                                     text=True, timeout=75)
    if 'INSTRUMENTATION_RESULT: measurements=verified' not in result or 'INSTRUMENTATION_CODE: -1' not in result:
        safe = re.search(r'fixture=([A-Za-z]+:MeasurementInstrumentation.kt:\d+)', result)
        raise RuntimeError('Private measurement inspector failed: ' + (safe[1] if safe else 'no result'))
    print('Measurements JNI/UI: Mixed and TUN review, live progress, in-flight cancellation, stale denial and redacted report verified', flush=True)


def exercise_daily_large_text():
    adb = fixture.adb
    previous = adb('shell', 'settings', 'get', 'system', 'font_scale').strip()
    try:
        # Use the same 360 dp viewport as the wordmark pass. A taller-than-panel
        # override can clip accessibility bounds to the emulator's physical screen.
        adb('shell', 'wm', 'size', '720x1920')
        adb('shell', 'wm', 'density', '320')
        adb('shell', 'settings', 'put', 'system', 'font_scale', '1.5')
        result = subprocess.check_output(['adb', '-e', 'shell', 'am', 'instrument', '-w', '-r', '-e', 'dailyUi', '1',
                                          fixture.PACKAGE + '.test/' + fixture.NAMESPACE + '.FixtureInstrumentation'],
                                         text=True, timeout=75)
        if 'INSTRUMENTATION_RESULT: daily=selected' not in result or 'INSTRUMENTATION_CODE: -1' not in result:
            raise RuntimeError('Large-text traffic inspector failed: ' + result)
        for name in ('traffic-hour-large.png', 'traffic-week-large.png'):
            png = subprocess.check_output(['adb', '-e', 'exec-out', 'run-as', fixture.PACKAGE,
                                           'cat', 'cache/' + name], timeout=30)
            (SYSTEM_CONTROLS / name).write_bytes(png)
            with Image.open(io.BytesIO(png)) as image:
                colors = image.convert('RGB').getcolors(image.width * image.height)
                counts = {rgb: count for count, rgb in colors}
                for color in ('3E7BFA', '1A9A9F', 'E5DF19'):
                    if counts.get(tuple(bytes.fromhex(color)), 0) < 100:
                        raise RuntimeError(f'Missing traffic chart color {color} in {name}')
                for ink in ('954409', '006C71'):
                    if counts.get(tuple(bytes.fromhex(ink)), 0) < 20:
                        raise RuntimeError(f'Missing directional ink {ink} in {name}')
        print('Daily traffic: selected an hour and a day at 360 dp, 1.5x text; verified byte readings, reset and both series', flush=True)
    finally:
        if previous == 'null':
            adb('shell', 'settings', 'delete', 'system', 'font_scale')
        else:
            adb('shell', 'settings', 'put', 'system', 'font_scale', previous)
        adb('shell', 'wm', 'size', '1080x2400')
        adb('shell', 'wm', 'density', '360')


def exercise_traffic_detail():
    fixture.wait(lambda n: n.get('package') == fixture.PACKAGE and
                 re.fullmatch(r'流量 / [1-9][\d.]* [KMGTPE]?B / 今日，按字节', fixture.label(n)),
                 'positive daily policy dial after real traffic')
    fixture.screen('按字节计，上传加下载', click='流量详情')
    fixture.screen('每小时 / 最高', click='近 7 天')
    fixture.screen('每天 / 合计', click='今日')
    fixture.app('每小时 / 最高')
    fixture.app('今日按策略', scroll=True)
    fixture.app('今日流量最多的', scroll=True)
    fixture.app('今日按出口', scroll=True)
    fixture.app('没有实测出口的流量计入', scroll=True)
    fixture.click('关闭流量详情')


def check_phone_home(connected):
    action = '断开 VPN' if connected else '连接 VPN'
    fixture.app(action)
    fixture.screen('便携终端', '订阅 / ')
    nodes = [n for n in fixture.tree() if n.get('package') == fixture.PACKAGE]
    labels = [fixture.label(n) for n in nodes]

    def box(prefix):
        n = next(n for n in nodes if fixture.label(n).startswith(prefix))
        return list(map(int, re.findall(r'\d+', n.get('bounds'))))

    mark, dial = box('便携终端'), box('流量 / ')
    switch = box(action)
    if not (labels.count(action) == 1 and mark[2] <= dial[0] and abs(mark[1] + mark[3] - dial[1] - dial[3]) <= 2
            and mark[0] == box('策略组 / ')[0] and dial[2] == box('活动请求 / ')[2]
            and 413 <= mark[2] - mark[0] <= 415 and 385 <= dial[2] - dial[0] <= 389
            and switch[0] == dial[0] and switch[2] == dial[2] and switch[1] >= dial[3] and box('设置')[3] < dial[1]):
        raise RuntimeError(f'Expected two large peer instruments and one connect pill: {mark}, {dial}, {switch}')
    if not connected and '流量 / 未采样 / 今日，按字节' not in labels:
        raise RuntimeError('Offline dial should stay present without implying a sample')
    if ('TUN · 192.0.2.2 / 2001:2:0:1::2' in labels) != connected:
        raise RuntimeError('Only the established VPN should display its interface addresses')
    if connected and not any(label.startswith('今日策略流量') and '↑' in label and '↓' in label for label in labels):
        raise RuntimeError('Connected home should report both directions from the daily snapshot')
    bottom = switch[3]
    for a, b in zip(HOME_TILES[::2], HOME_TILES[1::2]):
        left, right = box(a + ' / '), box(b + ' / ')
        if not (left[2] < right[0] and left[1] == right[1] and left[3] == right[3] and left[1] > bottom):
            raise RuntimeError(f'Incorrect shortcut pairing: {left}, {right}')
        bottom = max(left[3], right[3])
    tab_bounds = [list(map(int, re.findall(r'\d+', nodes[labels.index(tab)].get('bounds'))))
                  for tab in ('首页', '策略', '请求', '配置')]
    if not all(left[2] <= right[0] and left[1] == right[1] and left[1] > bottom
               for left, right in zip(tab_bounds, tab_bounds[1:])):
        raise RuntimeError(f'Incorrect bottom navigation: {tab_bounds}')
    if connected:
        member = box('策略组 A / 当前成员 DIRECT / A › DIRECT')
        if member[3] - member[1] < 40 or member[3] >= tab_bounds[0][1]:
            raise RuntimeError(f'Current policy is clipped by the tab bar: {member}, {tab_bounds}')
    if '增强' in labels:
        raise RuntimeError('Enhancement tab shown without a live capability')
    print('home: wordmark and byte dial, one switch, six paired shortcuts and gated tabs verified', flush=True)


def check_home_width(dp):
    fixture.adb('shell', 'wm', 'size', f'{dp * 2}x2400')
    deadline = time.monotonic() + 35
    while time.monotonic() < deadline:
        nodes = [n for n in fixture.tree() if n.get('package') == fixture.PACKAGE]
        labels = [fixture.label(n) for n in nodes]
        if labels.count('断开 VPN') != 1 or '策略组 / 3' not in labels or '便携终端' not in labels:
            continue
        bounds = {fixture.label(n): list(map(int, re.findall(r'\d+', n.get('bounds')))) for n in nodes}
        if dp < 900:
            if '隧道控制' not in labels and '本次连接分布 / 已分类' in ' '.join(labels):
                return
        elif '隧道控制' in labels and '实时流量' in labels:
            left, right = bounds['隧道控制'], bounds['实时流量']
            if (left[2] < dp <= right[0] and left[1] == right[1] and bounds['断开 VPN'][2] < dp
                    and any('B/s' in name and box[0] >= dp for name, box in bounds.items())):
                return
    raise RuntimeError(f'Unexpected live home layout at {dp}dp: {labels}')


def exercise_breakpoint():
    try:
        fixture.adb('shell', 'wm', 'density', '320')
        check_home_width(899)
        check_home_width(900)
        capture('home-wide-live-dark', True, density=2)
        fixture.click('策略组 / 3')
        fixture.screen('路由模式 · 规则', click='首页')
        check_home_width(899)
    finally:
        fixture.adb('shell', 'wm', 'size', '1080x2400')
        fixture.adb('shell', 'wm', 'density', '360')


def exercise_dns_lab():
    # Only the public entry is captured. The protected dialog is checked through
    # controls on the empty, offline installation. Do not retain its UI dump.
    fixture.click('网络增强')
    fixture.screen('内核故障阻断 / 未连接', '当前 DNS / 未确认', '当前嗅探 / 未确认')
    if any(fixture.label(n) in ('开启故障阻断', '授权本次测速', '开启定期测速') for n in fixture.tree()):
        raise RuntimeError('Session-only controls offered without a connection')
    fixture.click('返回首页')
    fixture.click('今日 DNS / 未采样')
    fixture.screen('DNS 与 Fake-IP', '启动本地端口或连接 VPN 后，可查询 DNS')
    if any(fixture.label(n) in ('测试与抓包', 'DNS 自测', '抓包') for n in fixture.tree()):
        raise RuntimeError('DNS still contains a test or capture entry')
    fixture.click('首页')
    fixture.click('工具')
    fixture.app('工具目录')
    menu = [node for node in fixture.tree() if node.get('package') == fixture.PACKAGE]
    for title in ('测试', '抓包', '诊断'):
        if not any(n.get('clickable') == 'true' and n.get('enabled') == 'true' and
                   any(fixture.label(c) == title for c in n.iter('node')) for n in menu):
            raise RuntimeError('Missing independent tool: ' + title)
    capture('tools-directory', False, SYSTEM_CONTROLS)
    fixture.click('测试')
    fixture.screen('离线路由模拟', '自动组测速', 'DNS 自测')
    capture('dns-lab-entry', False, SYSTEM_CONTROLS)
    fixture.click('DNS 自测')
    fixture.app('独立 TUN 引擎')

    def controls():
        return [n for n in fixture.tree() if n.get('package') == fixture.PACKAGE]

    def button(nodes, text, selected=False):
        for node in nodes:
            if node.get('enabled') != 'true' or not any(fixture.label(c) == text for c in node.iter('node')):
                continue
            if selected:
                if node.get('checked') != 'true' and node.get('selected') != 'true':
                    continue
            elif node.get('clickable') != 'true':
                continue
            left, top, right, bottom = map(int, re.findall(r'\d+', node.get('bounds')))
            if min(right - left, bottom - top) >= 48 * 2.25:
                return node
        raise RuntimeError('Missing accessible DNS lab control: ' + text)

    def empty(mode):
        nodes = controls()
        button(nodes, '自测模式 / ' + mode, selected=True)
        if any(fixture.label(n).startswith(('导出 PCAP', '自测成功', '解析地址', '耗时 /', '清除结果')) for n in nodes):
            raise RuntimeError('Stale DNS result or capture action')
        return nodes

    def result(mode, count):
        fixture.app('自测成功 / ' + mode)
        nodes = controls()
        labels = [fixture.label(n) for n in nodes]
        if not any(re.fullmatch(r'解析地址 / (?:[0-9]{1,3}\.){3}[0-9]{1,3}', s) for s in labels):
            raise RuntimeError('Missing local DNS answer')
        if not any(re.fullmatch(r'耗时 / [0-9]+ 微秒\s+抓包 / ' + str(count) + ' 个', s) for s in labels):
            raise RuntimeError('Missing DNS elapsed time or wrong packet count')
        if any(re.search(r'[0-9a-fA-F]{48}|pcap_hex', s) for s in labels) or ('导出 PCAP' in labels) != bool(count):
            raise RuntimeError('Unexpected DNS payload or capture authorization')
        return nodes

    if any(fixture.label(n) == '同意抓包并测试一次' for n in controls()):
        raise RuntimeError('Test tool must not offer capture')
    fixture.tap(button(empty('Redir-Host'), '开始测试（不抓包）'))
    fixture.tap(button(result('Redir-Host', 0), '自测模式 / Fake-IP'))
    fixture.tap(button(empty('Fake-IP'), '开始测试（不抓包）'))
    fixture.tap(button(result('Fake-IP', 0), '关闭自测'))
    fixture.click('返回工具')
    fixture.click('抓包')
    fixture.screen('当前 TUN 抓包', '当前没有已授权且可用的 TUN', '抓取隔离样例')
    capture('capture-offline', False, SYSTEM_CONTROLS)
    fixture.click('抓取隔离样例')
    fixture.app('隔离样例抓包')
    fixture.tap(button(empty('Redir-Host'), '自测模式 / Fake-IP'))
    fixture.tap(button(empty('Fake-IP'), '同意抓包并测试一次'))
    fixture.tap(button(result('Fake-IP', 2), '导出 PCAP'))
    fixture.wait(lambda n: 'documentsui' in n.get('package', ''), 'local PCAP document picker')
    fixture.adb('shell', 'input', 'keyevent', 'KEYCODE_BACK')
    # The first Back may only dismiss the new-document keyboard.
    if any('documentsui' in n.get('package', '') for n in fixture.tree()):
        fixture.adb('shell', 'input', 'keyevent', 'KEYCODE_BACK')
    fixture.screen('已取消导出。', click='清除结果')
    fixture.tap(button(empty('Fake-IP'), '关闭自测'))
    fixture.click('返回工具')
    fixture.click('诊断')
    fixture.screen('脱敏诊断', '分享诊断', click='返回首页')
    fixture.screen('今日 DNS / 未采样', '还没有配置，先导入一个才能连接。')
    print('DNS lab UI: offline Redir-Host without capture, Fake-IP pair, cancelled export and cleared result', flush=True)


def exercise_feature_groups(theme, dark):
    fixture.click('设置')
    fixture.screen('普通功能', '保存路由模式', '增强功能', '增强 DNS 可单独设置')
    capture('feature-groups-' + theme, dark, SYSTEM_CONTROLS)
    if not dark:
        fixture.click('直连')
        fixture.screen('跟随订阅 → 直连', click='取消')
        fixture.app('本机路由模式 / 跟随订阅')
        fixture.click('仅本地端口', scroll=True)
        fixture.click('放弃更改', scroll=True)
        fixture.app('增强模式（系统 VPN）')
        print('Feature groups UI: separate routing preview and takeover selection cancelled offline', flush=True)
    fixture.app('端口、局域网、日志、嗅探与 TUN', scroll=True)
    # The override action can be below the fold. Return through the same settings header.
    if not any(fixture.label(n) == '返回首页' for n in fixture.tree()):
        pane = next(n for n in fixture.tree() if n.get('package') == fixture.PACKAGE and n.get('scrollable') == 'true')
        left, top, right, bottom = map(int, re.findall(r'\d+', pane.get('bounds')))
        x = str((left + right) // 2)
        inset = (bottom - top) // 5
        fixture.adb('shell', 'input', 'swipe', x, str(top + inset), x, str(bottom - inset), '350')
    fixture.click('返回首页')
    fixture.app('便携终端')


def exercise_empty_home():
    # Before instrumentation creates the subscription library: no profile, traffic or sample routes.
    adb = fixture.adb
    adb('shell', 'am', 'start', '-W', '-n', fixture.PACKAGE + '/' + fixture.NAMESPACE + '.MainActivity')
    for theme, dark in [('dark', True), ('light', False)]:
        adb('shell', 'cmd', 'uimode', 'night', 'yes' if dark else 'no')
        fixture.screen('还没有配置，先导入一个才能连接。', '订阅 / 0')
        check_phone_home(False)
        nodes = [n for n in fixture.tree() if n.get('package') == fixture.PACKAGE]
        labels = {fixture.label(n) for n in nodes}
        if any(tile + ' / 未采样' not in labels for tile in HOME_TILES if tile != '订阅'):
            raise RuntimeError('Missing samples must not become zero counts on first launch')
        if next(n for n in nodes if fixture.label(n) == '连接 VPN').get('enabled') != 'false':
            raise RuntimeError('An empty profile must not enable the connection action')
        capture('home-empty-' + theme, dark, output=SYSTEM_CONTROLS)
        exercise_feature_groups(theme, dark)
        if dark:
            # Keep the 360 dpi touch-size checks and use a 360 dp wide viewport.
            try:
                adb('shell', 'wm', 'size', '810x2160')
                fixture.click('配置')
                exercise_node_conversion(dark=True)
                fixture.click('首页')
                fixture.app('便携终端')
            finally:
                adb('shell', 'wm', 'size', '1080x2400')
    exercise_dns_lab()
    try:
        adb('shell', 'wm', 'density', '320')
        for width, em in [(360, 76), (390, 84), (430, 92)]:
            adb('shell', 'wm', 'size', f'{width * 2}x1920')
            capture_heading(f'title-{width}-light', 4 * em, False)
    finally:
        adb('shell', 'wm', 'size', '1080x2400')
        adb('shell', 'wm', 'density', '360')
    fixture.click('节点 / 未采样')
    fixture.screen('启动本地端口或连接 VPN 后显示节点样本。', click='首页')
    fixture.tap(fixture.app('导入配置'))
    fixture.app('导入文件')
    adb('shell', 'am', 'force-stop', fixture.PACKAGE)
    print('empty home: both system themes, unmeasured shortcuts, node and import navigation verified', flush=True)


def main():
    adb, click, app = fixture.adb, fixture.click, fixture.app
    if adb('shell', 'getprop', 'ro.kernel.qemu').strip() != '1' or adb('shell', 'getprop', 'ro.build.version.sdk').strip() != '35':
        raise RuntimeError('Expected disposable API 35 emulator')
    adb('shell', 'wm', 'size', '1080x2400')
    adb('shell', 'wm', 'density', '360')
    with ZipFile(fixture.APK) as apk:
        if {'assets/desktop.json', 'assets/preferences.json'}.intersection(apk.namelist()):
            raise RuntimeError('Test-only backup fixture shipped in the application')
        for path, source in [('font/hytangmeiren55w.ttf', 'HYTangMeiRen55W.ttf'),
                             ('font/clashnext_display.ttf', 'ClashNextDisplay.ttf'),
                             ('raw/clashnext_display_ofl.txt', 'ClashNextDisplay-OFL.txt')]:
            with apk.open('res/' + path) as bundled, (Path('apps/shared/fonts') / source).open('rb') as original:
                if hashlib.file_digest(bundled, 'sha256').digest() != hashlib.file_digest(original, 'sha256').digest():
                    raise RuntimeError(f'APK does not match shared {source}')
    adb('install', '-r', fixture.APK)
    adb('install', '-r', '-t', 'apps/android/app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk')
    adb('shell', 'pm', 'grant', fixture.PACKAGE, 'android.permission.POST_NOTIFICATIONS')
    consumer = None
    if sys.argv[1:] == ['--build-consumer']:
        # Limit CPU use while the emulator is handling input. No Android or JNI
        # artifacts are touched by this host-only build.
        consumer = subprocess.Popen(['nice', '-n', '10', 'cargo', '+stable', 'build', '--locked',
                                     '--config', 'profile.dev.debug=0', '-j', '2', '-p', 'cn', '--bin', 'cn'])
    try:
        exercise_empty_home()
        exercise_tun_capture()
        exercise_measurements()
        exercise_daily_large_text()
        if consumer is not None:
            if consumer.wait() != 0:
                raise RuntimeError('Desktop consumer build failed before preference exchange')
            print('Desktop consumer ready for independent preference exchange', flush=True)
    finally:
        if consumer is not None and consumer.poll() is None:
            consumer.terminate()
            consumer.wait()
    base, rules = fixture.FIXTURE.split('\nrules: ', 1)
    profile = "hosts: {v4.example: '192.0.2.44'}\n" + base + '\nrules:\n' + ''.join(
        f"  - '{rule}'\n" for rule in ast.literal_eval(rules))
    fixture.publish(profile, 0)
    fixture.publish('mode: global\nallow-lan: true\n' + profile.replace('DOMAIN,example.org,B', 'DOMAIN,updated.test,B'), 1)
    notes = adb('logcat', '-d', '-s', 'ClashNextVPN:I').splitlines()
    from android_preference_return import receive
    receive(notes, fixture.PACKAGE)
    for phase in ('before-local', 'loopback', 'after-tun-close'):
        pattern = rf'HOST_MEMORY android-instrumentation phase={phase} rss_bytes=\d+ peak_rss_bytes=\d+$'
        sample = next((m for line in reversed(notes) if (m := re.search(pattern, line))), None)
        if not sample:
            raise RuntimeError(f'Missing Android host memory sample: {phase}')
        print(sample.group(), flush=True)
    for marker in ('node search:', 'node lists:', 'node recipes:', 'node filters JNI:', 'DNS lab JNI:',
                   'private requests:', 'request reasons:', 'subscription recovery:',
                   'profile source range:', 'profile edit undo:',
                   'profile sync review:', 'profile documents:', 'reviewed documents:', 'session probes:',
                   'network controls JNI:', 'automatic groups UI:',
                   'profile export:', 'desktop backup Windows:', 'desktop backup Linux:', 'preference documents:',
                   'desktop preferences Windows:', 'desktop preferences Linux:',
                   'preference JNI WebDAV:', 'preference JNI S3:', 'preference cloud WebDAV:', 'preference cloud S3:',
                   'preference projection WebDAV:', 'preference projection S3:',
                   'preference folder files:', 'preference folder WebDAV:', 'preference folder S3:',
                   'storage denial S3:', 'storage denial WebDAV:',
                   'kernel guard projection:', 'kernel guard readback:',
                   'mode rejection:', 'lossy conversion:', 'lossy startup:', 'runtime overrides:', 'LAN access:',
                   'VPN route requirements:', 'VPN preflight:', 'local certificate:',
                   'cron grants:', 'cron failures:', 'rule plans:', 'module library:', 'module remote:', 'module rewrite:', 'session rewrite:'):
        entry = next((line for line in reversed(notes) if marker in line), None)
        if not entry:
            raise RuntimeError(f'Missing fixture instrumentation result: {marker}')
        print(entry.split('ClashNextVPN: ')[-1], flush=True)
    adb('shell', 'am', 'start', '-W', '-n', fixture.PACKAGE + '/' + fixture.NAMESPACE + '.MainActivity')
    exercise_launcher_widget()
    exercise_subscriptions()
    open_settings()
    click('证书与扩展', scroll=True)
    exercise_certificate_review()
    fixture.screen('本地定时脚本', click='本次网络授权', scroll=True)
    check_cron_grant(True)
    adb('shell', 'input', 'keyevent', 'KEYCODE_HOME')
    # Do not race the launcher's transition: an immediate start may leave the
    # activity resumed throughout, never exercising the ON_PAUSE revocation.
    fixture.wait(lambda n: 'launcher' in n.get('package', '').lower(), 'emulator home screen')
    adb('shell', 'am', 'start', '-W', '--activity-single-top', '-n', fixture.PACKAGE + '/' + fixture.NAMESPACE + '.MainActivity')
    check_cron_grant(False)
    (SYSTEM_CONTROLS / 'cron-revoked.png').write_bytes(
        subprocess.check_output(['adb', '-e', 'exec-out', 'screencap', '-p'], timeout=30))
    print('cron foreground: unscheduled network grant cleared on pause', flush=True)
    adb('shell', 'input', 'keyevent', 'KEYCODE_BACK')
    app('普通功能')
    adb('shell', 'input', 'keyevent', 'KEYCODE_BACK')
    fixture.screen('本地配置', click='设置')
    click('跟随系统')
    click('返回配置')
    exercise_settings_replacement()
    click('从加密文件恢复', scroll=True)
    fixture.wait(lambda n: 'documentsui' in n.get('package', ''), 'encrypted backup system picker')
    adb('shell', 'input', 'keyevent', 'KEYCODE_BACK')
    fixture.wait(lambda n: n.get('package') == fixture.PACKAGE and fixture.label(n) == '从加密文件恢复',
                 'profile page after cancelling the system picker')
    if any(n.get('password') == 'true' or fixture.label(n) == '核对文件并恢复' for n in fixture.tree()):
        raise RuntimeError('Cancelled picker opened an authorization')
    click('从 WebDAV / S3 恢复', scroll=True)
    fixture.screen('HTTPS 文件地址', click='S3')
    def addressing(checked, scroll=False):
        def visible(n):
            # Compose exposes the 24 dp text as a child of the full checkable row.
            if (n.get('package') != fixture.PACKAGE or n.get('checkable') != 'true' or n.get('checked') != checked or
                    n.get('enabled') != 'true' or n.get('clickable') != 'true'):
                return False
            if not any(fixture.label(child) == '路径式寻址' for child in n.iter('node')):
                return False
            left, top, right, bottom = map(int, re.findall(r'\d+', n.attrib['bounds']))
            return min(right - left, bottom - top) >= 48 * 2.25
        return fixture.wait(visible, '48 dp S3 addressing row ' + checked, scroll=scroll)
    first_addressing = addressing('false', scroll=True)
    row_bottom = int(re.findall(r'\d+', first_addressing.get('bounds'))[-1])
    if any(n.get('password') == 'true' and int(re.findall(r'\d+', n.get('bounds'))[1]) < row_bottom
           for n in fixture.tree() if n.get('package') == fixture.PACKAGE):
        raise RuntimeError('S3 credentials must follow the entire destination')
    fixture.tap(first_addressing)
    fixture.tap(addressing('true'))
    addressing('false')
    print('S3 addressing: full 48 dp row toggled, accessible checked state read back twice', flush=True)
    click('关闭同步', scroll=True)
    fixture.choose('导入文件', 'inspector-smoke.yaml')
    page_feedback('配置已解析，未启动连接。')
    app('节点 1 · 策略组 2 · 规则 3')
    # Capture the ordinary profile page before a secure password dialog can
    # bring up the IME. Never capture while entering or reviewing credentials.
    for dark in (False, True):
        adb('shell', 'cmd', 'uimode', 'night', 'yes' if dark else 'no')
        app('本地配置')
        capture('profile-' + ('dark' if dark else 'light'), dark)
    click('加密同步', scroll=True)
    app('HTTPS 文件地址')
    fixture.tap(fixture.wait(lambda n: n.get('package') == fixture.PACKAGE and
                             n.get('class') == 'android.widget.EditText' and n.get('password') == 'true',
                             'masked sync account'))
    adb('shell', 'input', 'text', 'syncsentinel')
    if any('syncsentinel' in fixture.label(n) for n in fixture.tree()):
        raise RuntimeError('Sync credential rendered as cleartext')
    click('关闭同步', scroll=True)
    fixture.screen('已关闭同步，当前配置未改变。', '节点 1 · 策略组 2 · 规则 3')
    if any(fixture.label(n) == '关闭同步' or n.get('password') == 'true' for n in fixture.tree()):
        raise RuntimeError('Sync form still visible after cancellation')
    print('profile sync UI: empty restore, S3 addressing, masked WebDAV credentials and cancellation verified', flush=True)
    click('新建加密备份', scroll=True)
    app('再次输入口令')
    fields = [n for n in fixture.tree() if n.get('package') == fixture.PACKAGE and n.get('password') == 'true'
              and n.get('class') == 'android.widget.EditText']
    if len(fields) != 2:
        raise RuntimeError('Expected two protected backup password fields')
    click('取消文件操作', scroll=True)
    fixture.screen('已取消文件操作，当前配置未改变。', '节点 1 · 策略组 2 · 规则 3')
    print('profile documents UI: system picker cancellation and protected export form preserved the session', flush=True)
    exercise_preference_documents()
    exercise_preference_cloud()
    click('编辑源文本', scroll=True)
    click('规则列表')
    fixture.screen('规则总数 / 3', click='2 / DOMAIN,example.org,B')
    click('移动规则')

    def write_rule(text):
        fixture.tap(fixture.wait(lambda n: n.get('package') == fixture.PACKAGE and
                                 n.get('class') == 'android.widget.EditText', 'rule editor'))
        adb('shell', 'input', 'text', text)
        click('写入规则草稿', scroll=True)
        app('规则已写入草稿')

    write_rule('1')
    fixture.screen('1 / DOMAIN,example.org,B', click='撤销')
    click('重新读取规则')
    click('2 / DOMAIN,example.org,B')
    click('删除规则')
    click('确认从草稿删除')
    fixture.screen('规则总数 / 2', click='撤销')
    click('重新读取规则')
    click('3 / MATCH,REJECT')
    click('在前面插入')
    write_rule('DOMAIN,added.test,DIRECT')
    fixture.screen('3 / DOMAIN,added.test,DIRECT', click='撤销')
    click('校验并比较')
    app('配置未修改。')
    print('rule editor UI: reordered, deleted and inserted rules, undo restored the unchanged profile', flush=True)
    click('放弃编辑')
    app('已放弃编辑。')
    app('节点 1 · 策略组 2 · 规则 3')
    click('本地模块', scroll=True)
    fixture.screen('模块总数 / 0', click='HTTPS 添加')
    app('HTTPS 添加模块（默认停用）')
    app('下载并预览', scroll=True)
    click('取消编辑', scroll=True)
    click('导入模块')
    fixture.tap(fixture.wait(lambda n: n.get('package') == fixture.PACKAGE and
                             n.get('class') == 'android.widget.EditText', 'source for local module'))
    adb('shell', 'input', 'text', "'[Rule]'")
    adb('shell', 'input', 'keyevent', 'KEYCODE_ENTER')
    adb('shell', 'input', 'text', 'DOMAIN,added.test,REJECT')
    click('预览模块', scroll=True)
    app('1 / 已停用')
    click('确认保存模块库', scroll=True)
    app('模块库已保存，当前配置未改变。')
    click('启用 1', scroll=True)
    app('1 / 已启用')
    click('确认保存模块库', scroll=True)
    app('模块库已保存，当前配置未改变。')
    click('HTTPS 更新 1', scroll=True)
    app('HTTPS 更新模块 1（保留启用状态）')
    app('更新将替换全部参数', scroll=True)
    click('取消编辑', scroll=True)
    app('1 / 已启用', scroll=True)
    print('module remote UI: cancelled HTTPS add and update preserved the enabled module', flush=True)
    click('重写检查', scroll=True)
    app('离线未生效')
    app('已启用模块 1')
    app('本地映射 0 / 网址 0')
    app('头部 0 / 正文 0')
    app('试匹配', scroll=True)
    click('返回模块库', scroll=True)
    print('module rewrite UI: offline counts and return to module library verified', flush=True)
    click('生成离线候选')
    click('确认生成候选', scroll=True)
    click('保留当前配置', scroll=True)
    page_feedback('已保留当前配置。')
    app('节点 1 · 策略组 2 · 规则 3')
    print('module editor UI: import disabled, explicit enable, render and decline kept the base profile', flush=True)
    # Replace the enabled fixture while offline. Saving it must not authorize the later listener.
    click('本地模块', scroll=True)
    click('替换 1', scroll=True)
    fixture.tap(fixture.wait(lambda n: n.get('package') == fixture.PACKAGE and
                             n.get('class') == 'android.widget.EditText', 'inline mapping fixture'))
    adb('shell', 'input', 'text', "'[Map%sLocal]'")
    adb('shell', 'input', 'keyevent', 'KEYCODE_ENTER')
    adb('shell', 'input', 'text', '/session%sdata=fixture')
    click('预览模块', scroll=True)
    app('1 / 已启用')
    click('确认保存模块库', scroll=True)
    app('模块库已保存，当前配置未改变。')
    click('关闭模块库', scroll=True)
    exercise_managed_replacement(profile)
    fixture.choose('比较新配置', 'instrument-next.yaml')
    page_feedback('请先核对差异，再决定是否替换当前配置。')
    fixture.screen('当前配置 → 导入文件 / Clash YAML', '首处差异 / 第 1 行', '模式 规则 → 全局', '规则 3 → 3 · 内容改变', scroll=True)
    print('profile diff UI: same-count rule replacement visible before adoption', flush=True)
    click('保留当前配置', scroll=True)
    page_feedback('已保留当前配置。')
    app('节点 1 · 策略组 2 · 规则 3')
    print('profile review: parsed, replaced, compared and retained with localized feedback', flush=True)
    click('首页')
    app('本次连接分布 / 未采样')
    check_phone_home(False)
    app('策略组 / 2')
    app('节点 / 1', scroll=True)
    click('规则 / 3', scroll=True)
    fixture.screen('规则总数 / 3', click='本地配置')
    fixture.screen('本地配置', click='首页')
    click('今日 DNS / 未采样')
    fixture.screen('DNS 与 Fake-IP', click='首页')
    click('全局')
    fixture.screen('保存本机路由模式？', click='取消')
    fixture.screen('VPN 已停止', click='订阅 / 1')
    fixture.screen('配置订阅', click='关闭订阅')
    click('首页')
    click('活动请求 / 未采样', scroll=True)
    fixture.screen('连接 VPN 后可查看实时连接', click='首页')
    fixture.roundtrip(observe=False)
    click('连接 VPN')
    fixture.tap(fixture.consent_button('cancel'))
    app('已取消 VPN 授权，仍可离线检查配置。')
    fixture.wait(lambda n: n.get('package') == fixture.PACKAGE and fixture.label(n) == '连接 VPN',
                 'consent cancellation restores the normal connect action')
    # The tile preferences action only navigates, even after consent was declined.
    def routing_shortcut():
        adb('shell', 'am', 'start', '-W', '-a', 'android.service.quicksettings.action.QS_TILE_PREFERENCES',
            '-p', fixture.PACKAGE)
        app('路由策略')

    routing_shortcut()
    # Exported entry points only navigate. Extras cannot restart a declined connection or change mode.
    adb('shell', 'am', 'start', '-W', '-n', fixture.PACKAGE + '/' + fixture.NAMESPACE + '.MainActivity',
        '-a', fixture.NAMESPACE + '.OPEN_CONNECTION', '--ez', 'connect', 'true', '--es', 'mode', 'global')
    fixture.screen('便携终端', '已取消 VPN 授权')
    routing_shortcut()
    click('直连')
    fixture.screen('跟随订阅 → 直连', click='取消')
    fixture.screen('本机路由模式 / 跟随订阅', click='直连')
    click('确认保存')
    app('本机路由模式 / 直连')
    adb('shell', 'am', 'force-stop', fixture.PACKAGE)
    routing_shortcut()
    fixture.screen('本机路由模式 / 直连', click='全局')
    app('直连 → 全局')
    # A different editor removes the override while the confirmation is visible.
    adb('shell', 'run-as', fixture.PACKAGE, 'mv', 'no_backup/runtime-settings.json', 'cache/previous-settings.json')
    click('确认保存')
    fixture.screen('版本冲突，未保存', '本机路由模式 / 跟随订阅', click='直连')
    click('确认保存')
    app('本机路由模式 / 直连')
    exercise_overrides()
    fixture.choose('导入文件', 'inspector-smoke.yaml')
    fixture.screen('节点 1 · 策略组 2 · 规则 3', click='首页')
    fixture.screen('inspector-smoke.yaml', click='启动本地端口')
    app('HTTP / SOCKS5 · 127.0.0.1:21879')
    exercise_subscription_guard('HTTP / SOCKS5 · 127.0.0.1:21879')
    exercise_request_capture()
    click('配置')
    click('本次会话重写')
    fixture.screen('本次重写未启用', click='审阅重写计划')
    app('待加载 / 已启用模块 1')
    app('本地映射 1 / 网址 0')
    click('取消审阅', scroll=True)
    fixture.screen('本次重写未启用', click='审阅重写计划')
    click('确认本次启用', scroll=True)
    app('本次重写已启用')
    click('刷新实际命中', scroll=True)
    app('已读取本次会话的实际命中。')
    app('本地映射 0 / 网址 0')
    click('关闭', scroll=True)
    click('增强')
    click('本次会话重写')
    fixture.screen('本次重写已启用', click='审阅并重新加载')
    click('取消审阅', scroll=True)
    fixture.screen('本次重写已启用', click='撤销本次授权')
    fixture.screen('该功能在当前设备不可用', click='关闭')
    click('配置')
    click('本次会话重写')
    app('本次重写未启用')
    click('关闭', scroll=True)
    click('首页')
    app('HTTP / SOCKS5 · 127.0.0.1:21879')
    print('session rewrite UI: separate consent, refresh, reload cancellation and revoke verified', flush=True)
    exercise_dns('本地端口')
    click('策略')
    click('路由模式 · 直连')
    fixture.screen('当前运行 / 直连 / 已生效', click='规则')
    fixture.screen('当前运行 / 规则 / 待重连 / 直连', click='首页')
    click('停止本地端口')
    click('停止端口')
    fixture.tap(app('本地端口 已停止'))
    fixture.screen('内核故障阻断 / 未连接', click='增强模式')
    fixture.screen('内核故障阻断 / 未连接', click='保存接管方式')
    fixture.screen('VPN 已停止', click='连接 VPN')
    fixture.tap(fixture.consent_button('ok'))
    app('VPN 已连接')
    check_kernel_guard('VPN 已连接 / 已连接 / 增强模式', '未开启', 'guard-vpn')
    exercise_subscription_guard('VPN 已连接')
    # API 35 denies netlink dumps to adb shell. Read Android's VPN LinkProperties instead.
    links = adb('shell', 'dumpsys', 'connectivity')
    if not re.search(r'InterfaceName:\s*tun\d+\b[^}]*?\bMTU:\s*1380\b', links, re.I):
        raise RuntimeError('Android VPN interface did not take the reviewed MTU')
    print('override consumers: loopback port 21879, system consent and VPN interface MTU 1380 verified', flush=True)
    exercise_dns('VPN')
    details = launcher_widget('直连')['details']
    (SYSTEM_CONTROLS / 'widget-live.png').write_bytes(
        subprocess.check_output(['adb', '-e', 'exec-out', 'screencap', '-p'], timeout=30))
    fixture.tap(details)
    app('当前运行 / 直连 / 已生效')
    print('Launcher widget: live direct mode and routing detail readback verified', flush=True)
    click('首页')
    # The live runtime prepends GLOBAL to the two imported groups, A and B.
    click('策略组 / 3', scroll=True)
    click('路由模式 · 直连')
    click('恢复继承')
    fixture.screen('下次连接 / 规则', click='确认保存')
    app('当前运行 / 直连 / 待重连 / 规则')
    check_vpn_notification('增强模式 · 直连')
    click('保存当前模式')
    click('确认保存')
    fixture.screen('本机路由模式 / 直连', click='恢复继承')
    click('保存并应用')
    app('当前运行 / 规则 / 已生效')
    check_vpn_notification('增强模式 · 规则', open_home=True)
    routing_shortcut()
    app('当前运行 / 规则 / 已生效')
    print('apply readback: saved mode pending until the live VPN mode matched', flush=True)
    click('直连')
    fixture.screen('路由模式 · 直连', '本机路由模式 / 跟随订阅', click='规则')
    click('路由模式 · 规则')
    fixture.screen('切换 A 的成员', click='DIRECT', scroll=True)
    app('当前成员 DIRECT')
    click('保存 A 的当前成员', scroll=True)
    fixture.screen('跟随订阅 → DIRECT', click='取消')
    click('保存 A 的当前成员', scroll=True)
    click('确认保存')
    app('下次连接 / DIRECT', scroll=True)
    for name, dark in [('浅色', False), ('深色', True)]:
        open_settings()
        click(name)
        click('首页')
        check_phone_home(True)
        # Keep the extra live captures out of the exact release allowlist.
        capture('home-' + ('dark' if dark else 'light'), dark, output=SYSTEM_CONTROLS)
        click('断开 VPN')
        title = app('是否断开连接？')
        check_disconnect_ink(title, 'home', dark, 'home-disconnect-' + ('dark' if dark else 'light') + '.png')
        adb('shell', 'input', 'keyevent', 'KEYCODE_BACK')
        fixture.screen('VPN 已连接', click='节点 / 1')
        app('节点观测 / 1')
        exercise_node_search(dark)
        fixture.screen('HTTP(S) 探测 未采样', '成功率 EWMA 未采样', '掉线 未采样', '出口 IP / ASN · 未观测', scroll=True)
        capture('metrics-' + ('dark' if dark else 'light'), dark)
    click('首页')
    click('工具')
    click('诊断')
    app('group_selected', scroll=True)
    click('请求')
    fixture.screen('请求与实时连接', 'VPN / 请求摘要已关闭')
    fixture.roundtrip()
    # Repeat the very same endpoint via direct mode so the published VPN image
    # also contains two real policy shares, irrespective of prior session history.
    click('首页')
    click('直连', scroll=True)
    fixture.screen('路由模式 / 直连', '直连 › DIRECT', scroll=True)
    fixture.roundtrip(observe=False)
    click('请求')
    click('首页')
    click('规则', scroll=True)
    app('路由模式 / 规则', scroll=True)
    click('策略')
    click('显示规则')
    fixture.screen('命中最多 / No.', click='查看请求')
    fixture.screen('规则 No.1 / 移除规则筛选', 'VPN / 请求摘要已关闭', click='规则 No.1 / 移除规则筛选')
    app('VPN / 请求摘要已关闭')
    if any('移除规则筛选' in fixture.label(n) for n in fixture.tree()):
        raise RuntimeError('Rule scope survived removal')
    click('首页')
    app('本次连接分布 / 已分类')
    check_phone_home(True)
    check_policy_distribution(True)
    capture('home-live-dark', True)
    fixture.tap(app('本次连接分布 / 已分类'))
    exercise_traffic_detail()
    app('本次流量 / 分母', scroll=True)
    for direction in ('下载', '上传'):
        fixture.tap(fixture.wait(lambda n: n.get('package') == fixture.PACKAGE and
                                 fixture.label(n).startswith(direction + ' ') and '%' in fixture.label(n), direction, scroll=True))
        app(direction + ' / ', scroll=True)
    fixture.screen('直连 / ', '代理 / ', '拒绝 / ', scroll=True)
    page_feedback('今日策略流量')
    fixture.tap(app('今日策略流量'))
    fixture.screen('路由模式 / 规则', '策略组 A / 当前成员 DIRECT / A › DIRECT', '规则 │ 首个策略组，实际路径以请求为准', scroll=True)
    fixture.tap(app('当前策略'))
    app('路由模式 · 规则')
    app('保存 A 的当前成员', scroll=True)
    print('Home policy: rule group A expanded with the saved DIRECT member, not GLOBAL', flush=True)
    click('首页')
    click('全局', scroll=True)
    app('全局 › GLOBAL › A › DIRECT', scroll=True)
    click('请求')
    click('首页')
    click('规则', scroll=True)
    fixture.screen('路由模式 / 规则', click='追踪其他地址', scroll=True)
    fixture.screen('离线路由模拟', click='返回首页')
    previous_font = adb('shell', 'settings', 'get', 'system', 'font_scale').strip()
    try:
        adb('shell', 'wm', 'density', '480')  # 360dp phone
        adb('shell', 'settings', 'put', 'system', 'font_scale', '1.5')
        app('断开 VPN')
        capture_heading('title-360-large-dark', 456, True)
        check_kernel_guard('VPN 已连接 / 已连接 / 增强模式', '未开启', 'guard-vpn-large-dark')
        # Keep a 360 dp width but give the real IME room below the enlarged controls.
        adb('shell', 'wm', 'size', '720x1920')
        adb('shell', 'wm', 'density', '320')
        try:
            click('节点 / 1', scroll=True)
            app('节点观测 / 1')
            exercise_node_search(True, large=True)
            click('首页')
            app('断开 VPN')
        finally:
            adb('shell', 'wm', 'size', '1080x2400')
            adb('shell', 'wm', 'density', '480')
        fixture.screen('断开 VPN', click='设置')
        click('返回首页')
        app('VPN 已连接')
        app('订阅 / ', scroll=True)
        fixture.tap(app('当前策略', scroll=True))
        app('路由模式 · 规则', scroll=True)
        click('首页')
        # Both reselecting Home and a notification must restore the full
        # heading and switch, without the inspector scrolling them into view.
        for entry in ('tab', 'notification'):
            app('追踪其他地址', scroll=True)
            if any(n.get('package') == fixture.PACKAGE and fixture.label(n) == '便携终端' for n in fixture.tree()):
                raise RuntimeError('Expected the large-text heading to scroll off screen')
            if entry == 'tab':
                click('首页')
                app('VPN 已连接')
            else:
                check_vpn_notification('增强模式 · 规则', open_home=True)
            app('断开 VPN')
            capture_heading(f'title-360-{entry}-dark', 456, True)
        click('追踪其他地址', scroll=True)
        fixture.screen('路由追踪', '离线路由模拟', '域名或 IP', click='返回首页')
    finally:
        if previous_font == 'null':
            adb('shell', 'settings', 'delete', 'system', 'font_scale')
        else:
            adb('shell', 'settings', 'put', 'system', 'font_scale', previous_font)
        adb('shell', 'wm', 'density', '360')
    exercise_breakpoint()
    exercise_notification_actions()
    exercise_live_tile()
    exercise_live_widget()
    open_settings()
    click('系统偏好', scroll=True)
    click('管理 VPN 通知', scroll=True)
    for label in ('VPN 连接', 'ClashNext'):
        fixture.wait(lambda n: n.get('package') == 'com.android.settings' and fixture.label(n) == label,
                     'VPN channel and app name in Android Settings: ' + label)
    (SYSTEM_CONTROLS / 'notification-channel.png').write_bytes(
        subprocess.check_output(['adb', '-e', 'exec-out', 'screencap', '-p'], timeout=30))
    adb('shell', 'input', 'keyevent', 'KEYCODE_BACK')
    fixture.screen('已允许通知，可在通知中查看模式或断开 VPN。', click='首页')
    app('VPN 已连接')
    print('VPN channel: system settings name, permission and active session after return verified', flush=True)
    click('断开 VPN')
    app('是否断开连接？')
    adb('shell', 'input', 'keyevent', 'KEYCODE_BACK')
    fixture.screen('VPN 已连接', click='断开 VPN')
    click('断开连接')
    app('VPN 已停止')
    fixture.wait(lambda n: n.get('package') == fixture.PACKAGE and fixture.label(n) == '连接 VPN',
                 'normal connect action after disconnect')
    check_kernel_guard('VPN 已停止 / 未连接 / 增强模式', '未连接', 'guard-offline')
    click('策略')
    fixture.screen('A → DIRECT', click='清除本订阅的选择', scroll=True)
    click('确认清除')
    app('已清除本订阅的选择', scroll=True)
    click('配置')
    click('管理订阅')
    click('移除订阅', scroll=True)
    click('确认移除', scroll=True)
    fixture.screen('已移除订阅 2', click='关闭订阅')
    click('请求')
    app('连接 VPN 后可查看实时连接')
    exercise_stale_widget()


if __name__ == '__main__':
    try:
        main()
    except Exception:
        # Never emit form contents, addresses or identity readouts from the live UI tree.
        print([(node.get('class'), node.get('bounds'), node.get('enabled')) for node in fixture.tree()
               if node.get('package') == fixture.PACKAGE and node.get('clickable') == 'true'], file=sys.stderr)
        print(fixture.adb('logcat', '-d', '-s', 'ClashNextVPN'), file=sys.stderr)
        print(fixture.adb('logcat', '-d', '-b', 'crash', '-t', '80'), file=sys.stderr)
        raise
