"""Check real, no-user-profile X11 frames and the destinations reached from the two banks."""
import hashlib
import json
import select
import socket
from itertools import groupby
from pathlib import Path
from PIL import Image, ImageChops, ImageDraw, ImageFont
import struct
import subprocess
import sys
import tempfile
import time


# (route, rail centre, light ink, dark ink) in west then east reading order.
BANKS = [
    ('policies', 229, '2256ae', '90b5ff'), ('requests', 140, '006c71', '56d5d8'),
    ('rules', 269, '954409', 'ffaa65'), ('dns', 447, '9e2058', 'ff85b7'),
    ('nodes', 309, '176843', '78dead'), ('subscriptions', 398, '633da9', 'bea3ff'),
    ('trace', 616, '795818', 'e0be82'), ('diagnostics', 576, '445668', 'b0c0d0'),
]


# Page, name, selected rail centre, light and dark heading ink.
TOOLS = [
    ('trace', '追踪', 616, '795818', 'e0be82'), ('speed', '测速', 656, '176843', '78dead'),
    ('diagnostics', '诊断', 576, '445668', 'b0c0d0'), ('dns', 'DNS', 447, '9e2058', 'ff85b7'),
]
RATES = ('ffaa65', '56d5d8')


def pixels(image, box, ink, tolerance=16):
    area = image.crop(box)
    difference = ImageChops.difference(area, Image.new('RGB', area.size, '#' + ink))
    red, green, blue = difference.split()
    maximum = ImageChops.lighter(red, ImageChops.lighter(green, blue))
    return sum(maximum.histogram()[:tolerance + 1])


def verify_caption(title, paper, label, size):
    # Compare rendered strokes against the shipped face, independent of the
    # runner's font selection and OCR dictionary. Normalize origin and hinting.
    font = ImageFont.truetype('../shared/fonts/HYTangMeiRen55W.ttf', size)
    reference = Image.new('L', ((len(label) + 1) * size, 2 * size))
    ImageDraw.Draw(reference).text((0, 0), label, font=font, fill=255)
    observed = ImageChops.difference(title, Image.new('RGB', title.size, '#' + paper)).convert('L')

    def mask(image, threshold):
        strokes = image.point(lambda p: 255 if p > threshold else 0)
        bounds = strokes.getbbox()
        assert bounds, f'missing caption: {label}'
        advance = font.getlength(label) if label.isascii() else len(label) * size
        assert abs(bounds[2] - bounds[0] - advance) < size, f'clipped caption: {label}'
        # Downsample tiny captions before comparing: the two rasterizers
        # can snap the same stem to opposite sides of a pixel boundary.
        scale = size // 2 if size < 20 else 32
        return strokes.crop(bounds).resize((len(label) * scale, scale), Image.Resampling.BILINEAR)

    actual, expected = mask(observed, 60), mask(reference, 100)
    union = sum(ImageChops.lighter(actual, expected).getdata())
    overlap = sum(ImageChops.darker(actual, expected).getdata()) / union
    assert overlap > .50, f'{label} does not match bundled HYTangMeiRen: {overlap:.2f}'
    return overlap


def verify_guard(frame, light):
    # The real local listener is running without a guard. Locate the chip
    # below the tools and compare its entire label, not just the background.
    left = 116 + (24 if frame.width - 116 >= 900 else 16)
    chip = 'eceae2' if light else '262935'
    fill = tuple(bytes.fromhex(chip))
    for marked, group in groupby(range(70, 230), lambda y: frame.getpixel((left + 3, y)) == fill):
        if not marked:
            continue
        rows = list(group)
        if 14 <= len(rows) <= 21:
            verify_caption(frame.crop((left + 3, rows[0], left + 81, rows[-1] + 1)), chip, '故障阻断关闭', 12)
            return
    raise AssertionError(f'No runtime guard reading at {frame.size}')


def proxy_recovery(frame, light):
    # The recovery label must be complete and below the diagnostic, not behind
    # stale mode feedback or the fixed dock. Locate the real primary button.
    signal, ink = ('e5df19', '445668') if light else ('d6d119', 'b0c0d0')
    center = (116 + frame.width) // 2
    stripe = tuple(bytes.fromhex(signal))
    for marked, group in groupby(range(499, frame.height - 60), lambda y: frame.getpixel((center-39, y)) == stripe):
        if not marked:
            continue
        rows = list(group)
        if len(rows) < 24:
            continue
        y = (rows[0] + rows[-1] + 1) // 2
        verify_caption(frame.crop((center-37, y-11, center+23, y+11)), signal, '重试恢复', 14)
        assert pixels(frame, (160, y-62, frame.width-40, y-24), ink, 36) > 90, 'missing recovery diagnostic'
        return center, y
    # The D-Bus menu may already report the change while X11 still shows the old page.
    return None


def verify_wordmark(home, paper, ink, pad):
    # Compare each full cell, not only the outside box: an extra contour
    # inside a hollow stroke adds ink where the shared glyph has none.
    size = 44
    font = ImageFont.truetype('../shared/fonts/ClashNextDisplay.ttf', size)
    ascent, _ = font.getmetrics()
    contrast = abs(int(ink[:2], 16) - int(paper[:2], 16))
    for row, line in enumerate(('工业', '控制台')):
        top = pad + row * size
        for index, char in enumerate(line):
            left = 116 + pad + 3 + index * size
            cell = home.crop((left, top, left + size, top + size)).getchannel('R')
            actual = ImageChops.difference(cell, Image.new('L', cell.size, int(paper[:2], 16)))
            actual = actual.point(lambda p: min(255, p * 255 / contrast))
            expected = Image.new('L', cell.size)
            ImageDraw.Draw(expected).text((0, ascent), char, anchor='ls', font=font, fill=255)
            area = sum(expected.getdata())
            assert area > 0 and .80 < sum(actual.getdata()) / area < 1.20, f'{char}: incorrect ink coverage'
            # Allow only pixel rounding at the baseline and character origin.
            def overlap(dx, dy):
                aligned = expected.crop((dx, dy, size + dx, size + dy))
                return (sum(ImageChops.darker(actual, aligned).getdata()) /
                        sum(ImageChops.lighter(actual, aligned).getdata()))
            score = max(overlap(x, y) for x in range(-1, 2) for y in range(-2, 3))
            assert score > .70, f'{char}: not ClashNext Display at {home.size}: {score:.2f}'


def verify_banks(home, light, switch_y):
    main = home.width - 116
    compact = main <= 1100
    stacked = main <= 940
    pad = 20 if compact else 28
    icon = 24 if compact else 32
    panel = 'ffffff' if light else '1d1f27'
    if stacked:
        # Read the actual start of the plates below the two status lines.
        # Font metrics can shift the first row by a few pixels.
        start = next((y for y in range(switch_y + 94, switch_y + 114)
                      if pixels(home, (160, y, 220, y+1), panel, 3) > 55), None)
        assert start is not None, f'{home.size}: missing lower shortcut bank'
        first, step = start + 30, 68
        assert start + 4*60 + 3*8 <= home.height - 52, 'last row under command dock'
    else:
        step = 74 if compact else 84
        first = round((pad + 94 + switch_y - 6 - 3*step) / 2)
    for i, (route, rail, day, night) in enumerate(BANKS):
        color = day if light else night
        y = first + (i % 4) * step
        outer = i % 4 in (0, 3)
        if stacked:
            x = 116 + pad if i < 4 else 116 + main//2 + 6
        else:
            offset = 24 if compact else 40
            radius = (switch_y - 6 - (50 if compact else 70)) / 2
            x = 116 + pad if i < 4 else round(116 + main/2 + radius)
            if outer != (i >= 4):
                x += offset
        label = x + 19 + icon + (8 if compact else 14)
        for box, role in [((x+18, y-icon//2-1, x+20+icon, y+icon//2+1), 'icon'),
                          ((label-1, y-20, label+94, y+1), 'title'),
                          ((label-1, y+5, label+103, y+19), 'English key'),
                          ((8, rail-12, 32, rail+12), 'rail icon'),
                          ((36, rail-12, 105, rail+12), 'rail title')]:
            assert pixels(home, box, color, 36) >= 6, f'{route}: missing {color} {role}'
        # Independent from the colored label: a dimmed reading must not pass
        # merely because the destination icon rendered correctly.
        if not stacked and home.width == 1440:
            end = (home.width + 116)//2 - 240 if i < 4 else home.width - pad
            if outer == (i >= 4):
                end -= offset
            measured = route not in ('nodes', 'trace')
            ink = ('1e2027' if light else 'ecedef') if measured else ('5e5a60' if light else 'a9adb8')
            assert pixels(home, (end-80, y-20, end-12, y+20), ink, 42) >= 6, f'{route}: missing readout ink'


def sampled_rates(frame):
    # Only the readings, not their colored direction labels, prove that the
    # listener supplied a sample. A real zero is colored; 未采样 is neutral.
    main = frame.width - 116
    pad = 20 if main <= 1100 else 28
    y = pad + 47
    if main <= 940:
        width = 392
        start = frame.width - pad - width
    else:
        diameter = 368 if main <= 1100 else min((main - 72) * .4, 480)
        start = round(116 + (main + diameter) / 2)
        width = min(392, frame.width - pad - start)
    for i, ink in enumerate(RATES):
        left = start + i * (width + 8) // 2
        right = left + (width - 8) // 2
        if width < 352:
            label = (left+8, y-17, right-8, y-4)
            value = (left+8, y+3, right-8, y+18)
        else:
            label = (left+6, y-10, left+55, y+10)
            value = (left+60, y-10, right-6, y+10)
        if pixels(frame, label, ink, 45) < 8 or pixels(frame, value, ink, 45) < 12:
            return False
    return True


def verify_dock(frame):
    main = frame.width - 116
    compact, expanded = main <= 940, main > 1100
    pad = 8 if compact else 20
    y = frame.height - (26 if compact else 30)
    # Locate the four 24px outlined badges from their paired horizontal
    # edges, independently of button widths and the renderer's font metrics.
    strip = frame.crop((116, y-13, frame.width, y+13)).convert('L')
    def edge(x):
        return all(max(strip.getpixel((x, j)) for j in rows) > 125
                   for rows in (range(3), range(23, 26)))
    badges = []
    for bright, run in groupby(range(main), edge):
        if bright:
            xs = list(run)
            if 21 <= len(xs) <= 26:
                badges.append(116 + round((xs[0] + xs[-1] + 1) / 2))
    assert len(badges) == 4, f'{frame.size}: tool badge centers {badges}'
    def white(left, right):
        return pixels(frame, (left, y-10, right, y+10), 'ecedef', 55)
    for i, (x, (_, name, *_)) in enumerate(zip(badges, TOOLS)):
        assert white(x-9, x+9) > 4, f'{frame.size}: empty {name} badge'
        if compact:
            assert white(x+14, x+26) == 0, f'{frame.size}: clipped text after {name}'
            if i:
                assert abs(x - badges[i-1] - 40) <= 1, f'{frame.size}: non-square tool target'
        else:
            assert white(x+15, x+44) > 12, f'{frame.size}: absent {name} label'
    # Each segmented group keeps its own space, including the rightmost
    # four-character theme choice. The unused gaps must actually be blank.
    right = frame.width - pad
    for start, end in ((right-67, right-6), (right-111, right-79), (right-157, right-125)):
        ink = white(start, end)
        assert 12 < ink < (end-start)*20 - 12, f'{frame.size}: clipped theme segment'
    if expanded:
        for start, end in ((116+pad, 116+pad+56), (badges[0]-80, badges[0]-24), (right-228, right-172)):
            assert 12 < white(start, end) < 450, f'{frame.size}: missing dock heading'
    else:
        assert white(116+pad+150, badges[0]-22) == 0, f'{frame.size}: unexpected mode/tool heading'
        assert white(badges[-1]+55, right-175) == 0, f'{frame.size}: unexpected status or theme heading'
    for ink in RATES:
        count = pixels(frame, (116, y-18, frame.width, y+18), ink, 35)
        assert count > 15 if expanded else count == 0, f'{frame.size}: duplicate rate {ink}: {count}'
    return badges, y


def verify_dns_capture(path):
    assert path.stat().st_mode & 0o777 == 0o600, 'unexpected capture permissions'
    data = path.read_bytes()
    magic, major, minor, _, _, snaplen, link = struct.unpack_from('<IHHIIII', data)
    assert (magic, major, minor, link) == (0xa1b2c3d4, 2, 4, 101), 'not raw IP PCAP'
    offset = 24
    pair = []
    for response in (False, True):
        _, _, length, original = struct.unpack_from('<IIII', data, offset)
        offset += 16
        packet = data[offset:offset+length]
        offset += length
        assert 40 <= length == original == len(packet) <= snaplen
        assert packet[0] >> 4 == 4 and packet[9] == 17 and int.from_bytes(packet[2:4], 'big') == length
        header = (packet[0] & 15) * 4
        src, dst, udp_length = struct.unpack_from('!HHH', packet, header)
        assert udp_length == length - header and (src if response else dst) == 53
        transaction, flags, questions, answers = struct.unpack_from('!HHHH', packet, header + 8)
        assert bool(flags & 0x8000) == response and questions == 1 and bool(answers) == response
        pair.append(((packet[12:16], src), (packet[16:20], dst), transaction))
    assert offset == len(data) and pair[0] == (pair[1][1], pair[1][0], pair[1][2]), 'not one DNS exchange'


def exercise(window, directory, theme, state, *, probe_sink=None):
    light = theme == 'light'
    signal, paper, body = ('e5df19', 'f6f5f0', '1e2027') if light else ('d6d119', '15161c', 'ecedef')

    def mouse(x, y):
        subprocess.run(['xdotool', 'mousemove', '--window', window, str(x), str(y), 'click', '1',
                        'mousemove', '--window', window, '125', '50'], check=True, timeout=4)

    def capture(name, ready, *, private=False):
        path = directory / f'{name}-{theme}.png'
        deadline = time.monotonic() + 8
        while True:
            subprocess.run(['import', '-window', window, path], check=True, timeout=5)
            with Image.open(path) as shot:
                frame = shot.convert('RGB')
            if ready(frame):
                return frame
            if time.monotonic() >= deadline:
                failed = (path.parent if private else directory) / f'failed-{path.stem}-{frame.width}x{frame.height}.png'
                frame.save(failed)
                if private:
                    raise AssertionError('Expected private dashboard state not rendered')
                raise AssertionError(f'Expected dashboard state not rendered: {failed}')
            time.sleep(.15)

    def selected(frame, y):
        return pixels(frame, (4, y-15, 111, y+15), signal, 3) > 1000

    def tool_controls(page):
        dock = page.height - 60
        chip, panel, quiet = ('eceae2', 'ffffff', '5e5a60') if light else ('262935', '1d1f27', 'a9adb8')

        def bands(frame, x, color):
            fill = tuple(bytes.fromhex(color))
            for solid, run in groupby(range(80, dock), lambda y: frame.getpixel((x, y)) == fill):
                if solid:
                    rows = list(run)
                    if 23 <= len(rows) <= 44:
                        yield (rows[0] + rows[-1] + 1) // 2

        def caption(image, background, label, size):
            # The same face is painted with normal, muted or disabled ink.
            # Compare stroke coverage, not a fixed luminance difference from
            # the paper. Keep the same reference mask and overlap threshold.
            ink = ImageChops.difference(image, Image.new('RGB', image.size, '#' + background)).convert('L')
            peak = ink.getextrema()[1]
            assert peak > 60, f'missing or illegible tool label: {label}'
            # verify_caption thresholds observed/reference at 60/100.
            normalized = ink.point(lambda p: p * 153 / peak).convert('RGB')
            return verify_caption(normalized, '000000', label, size)

        def button(frame, x, label, *, required=False, disabled=False, primary=False, below=0, above=None):
            # Sample inside the rounded end, then match the actual glyphs.
            candidates = []
            end = x + 14*len(label) + 46
            fill = signal if primary else chip
            for y in bands(frame, x+9, fill):
                if y <= below or (above is not None and y >= above):
                    continue
                # A short label can match the first two glyphs of a format or
                # sort plate. Require the trailing dot and gap of the full button.
                if pixels(frame, (end+1, y-3, end+5, y+3), panel, 3) != 24:
                    continue
                dot = (end-17, y-1, end-13, y+2)
                # Back and Add share a column, width and four-character label.
                # Only Add and Preview are disabled on the empty form.
                ink = '161616' if primary else quiet if disabled else body
                if pixels(frame, dot, ink, 12) < 9:
                    continue
                try:
                    region = frame.crop((x+14, y-11, x+18+14*len(label), y+11))
                    score = caption(region, fill, label, 14)
                    # These same-width actions occupy the identical position on
                    # different pages. A coarse glyph mask alone matches both.
                    for group in [('开始测试', '抓取样例'), ('检查出口', '审阅测试', '清空结果')]:
                        if label not in group:
                            continue
                        for other in group:
                            if other == label:
                                continue
                            try:
                                other_score = caption(region, fill, other, 14)
                            except AssertionError:
                                other_score = 0
                            assert score > other_score, f'wrong action: {label} vs {other}'
                except AssertionError as error:
                    candidates.append((y, str(error)))
                    continue
                return y
            if required:
                raise AssertionError(f'missing tool button {label}: {candidates}')
            return None

        return bands, caption, button, chip, panel, quiet

    def exercise_converter(subscriptions):
        # The subscription bank uses the fresh, no-profile process. Never type
        # a path or a node into this window: all frames are public evidence.
        narrow = subscriptions.width == 720
        pad = (16 if narrow else 24) + 16
        left, right = 116 + pad, subscriptions.width - pad
        dock = subscriptions.height - (52 if narrow else 60)

        def frame(name, ready):
            return capture(name + ('-720' if narrow else ''), ready)
        bands, caption, button, chip, panel, quiet = tool_controls(subscriptions)
        entry = left + 6*14 + 46 + 10  # after 返回本地配置
        entry_y = button(subscriptions, entry, '节点转换', required=True)
        assert button(subscriptions, left, '返回本地配置', required=True) == entry_y, 'missing converter entry'
        mouse(entry+44, entry_y)
        back = right - (4*14 + 46)
        preview = left + 2*14 + 46 + 8  # after 清空
        form = frame('node-conversion-empty', lambda im: button(im, preview, '预览转换', disabled=True) and button(im, back, '返回订阅'))
        top = button(form, back, '返回订阅', required=True)
        add = button(form, back, '添加列表', required=True, disabled=True)
        bottom = button(form, preview, '预览转换', required=True, disabled=True)
        clear = button(form, left, '清空', required=True)
        assert clear == bottom, f'misaligned converter controls: clear={clear}, preview={bottom}'
        assert top-22 >= 80 and bottom+38 < dock, 'converter clipped by header or command dock'
        caption(form.crop((left-2, top-2, left+82, top+21)), panel, '节点转换', 20)

        # Two selected format plates plus the other source and output choices.
        # A source record would push the target row down.
        source, target = bands(form, left+9, body)
        assert top < source < add < target < bottom and 65 < target-add < 95, (
            f'expected empty source list: {top=}, {source=}, {add=}, {target=}, {bottom=}')
        def choices(y):
            fill = tuple(bytes.fromhex(chip))
            runs = groupby(range(left, right), lambda x: form.getpixel((x, y-13)) == fill)
            for solid, run in runs:
                if solid:
                    xs = list(run)
                    if len(xs) > 45:
                        yield xs[0], xs[-1]+1, y

        # On the minimum-width dashboard the source choices must reflow, not
        # shrink, clip, or paint through the right edge of the panel.
        wrapped = [y for y in bands(form, left+9, chip) if source < y < add]
        assert wrapped == ([source+50] if narrow else []), 'unexpected source layout'
        formats = [plate for y in [source, *wrapped] for plate in choices(y)]
        assert len(formats) == 6 and len(list(choices(target))) == 3, 'format choices clipped'
        fields = [y for y in bands(form, left+5, paper) if source < y < bottom]
        assert len(fields) == 2 and abs(fields[0]-add) <= 1, 'expected source and filter fields only'
        caption(form.crop((left+8, add-11, left+102, add+11)), paper, '本地列表文件', 15)
        for x in (left, (left+right)//2+4):
            caption(form.crop((x+8, fields[1]-11, x+57, fields[1]+11)), paper, '可留空', 15)
        # The two 44 px option buttons sit one 10 px gap above the last row.
        for x, label in ((left, '按名称排序：关'), (left+7*14+28+8, '相同节点去重：关')):
            caption(form.crop((x+12, bottom-65, x+16+14*len(label), bottom-43)), chip, label, 14)
        # Disabled actions have quiet end dots, not the active ink. There is
        # no enabled primary action or additional export row below Preview.
        for x, y in ((back, add), (preview, bottom)):
            assert pixels(form, (x+83, y-4, x+91, y+4), quiet, 8) >= 10, 'empty action enabled'
        assert not pixels(form, (left, top-22, right, dock), signal, 4), 'unexpected primary action'
        assert pixels(form, (left, bottom+38, right, dock), paper, 3) == (right-left)*(dock-bottom-38), 'unexpected export row'

        # Select the real plates, checking the bundled label and selection ink
        # independently; do not enter paths, credentials or node names here.
        for (x, end, y), label, key in zip(formats[-2:], ('Quantumult X', 'Loon'), ('qx', 'loon')):
            caption(form.crop((x+10, y-11, end-10, y+11)), chip, label, 14)
            mouse((x+end)//2, y)
            changed = frame('node-source-' + key, lambda im: y in bands(im, x+9, body)
                            and source not in bands(im, left+9, body) and target in bands(im, left+9, body))
            caption(changed.crop((x+10, y-11, end-10, y+11)), body, label, 14)
            assert button(changed, preview, '预览转换', disabled=True) == bottom

        # Require complete controls and active/disabled inks in both themes.
        chain = preview + 4*14 + 46 + 8
        assert button(form, chain, '处理链', required=True) == bottom, 'misaligned recipe entry'
        mouse(chain+40, bottom)
        editor = frame('node-recipe-empty', lambda im: button(im, back, '返回转换') and
                         button(im, left, '启用', disabled=True) and button(im, left, '保留'))
        assert button(editor, back, '返回转换', required=True) == top
        caption(editor.crop((left-2, top-2, left+62, top+21)), panel, '处理链', 20)
        assert button(editor, back, '载入启用', required=True, disabled=True) == button(
            editor, back-102-8, '新建保存', required=True, disabled=True)
        rows = []
        for labels in (('保留', '移除', '前缀', '后缀'), ('替换', '优先级', '排序', '设置'), ('地区标记', '节点去重')):
            x = left
            centres = []
            for label in labels:
                centres.append(button(editor, x, label, required=True, below=rows[-1] if rows else top))
                x += 14*len(label) + 46 + 8
            assert len(set(centres)) == 1, 'misaligned recipe operations'
            rows.append(centres[0])
        assert top < rows[0] < rows[1] < rows[2] < dock-22, 'clipped recipe operations'

        # Adding steps 9 and 10 must each open its own two-way editor. Change
        # the choice before adding the next step so a stale frame cannot pass.
        second = left + 4*14 + 28 + 8
        for x, key, first_label, second_label in [(left, 'flag', '添加前缀', '移除前缀'),
                                                  (left+102+8, 'deduplicate', '保留首个', '保留末个')]:
            mouse(x+44, rows[2])
            def choice_y(im):
                return next((y for y in bands(im, left+9, body) if rows[2]+44 < y < dock-22
                             and y in bands(im, second+9, chip)), None)

            opened = frame('node-recipe-' + key, choice_y)
            y = choice_y(opened)
            caption(opened.crop((left+12, y-11, left+72, y+11)), body, first_label, 14)
            caption(opened.crop((second+12, y-11, second+72, y+11)), chip, second_label, 14)
            mouse(second+42, y)
            switched = frame('node-recipe-' + key + '-changed', lambda im: y in bands(im, left+9, chip)
                             and y in bands(im, second+9, body))
            caption(switched.crop((second+12, y-11, second+72, y+11)), body, second_label, 14)
        clear_x = left + 2*14 + 46 + 8
        mouse(clear_x+44, button(switched, clear_x, '清空步骤', required=True, above=rows[0]))
        frame('node-recipe-cleared', lambda im: button(im, left, '启用', disabled=True) and
              button(im, clear_x, '清空步骤', disabled=True))
        mouse(back+44, top)
        frame('node-recipe-return', lambda im: button(im, chain, '处理链') == bottom and
              button(im, preview, '预览转换', disabled=True) == bottom and button(im, back, '返回订阅') == top)
        print(f'NODE_RECIPE_LINUX_X11 theme={theme} empty=private operations=10 return=converter')
        print(f'NODE_FILTERS_LINUX_X11 theme={theme} width={form.width} sources=qx,loon flag=remove deduplicate=last')

        subprocess.run(['xdotool', 'key', 'Escape'], check=True, timeout=4)
        cancelled = frame('node-conversion-cancelled', lambda im: (button(im, preview, '预览转换', disabled=True) or 0) > bottom)
        # Cancellation inserts a notice below the unchanged privacy caption.
        shift = button(cancelled, preview, '预览转换', required=True, disabled=True) - bottom
        caption(cancelled.crop((left-2, top+54, left+105, top+54+shift)), panel, '已取消，未导出', 15)
        assert button(cancelled, back, '返回订阅') == top, 'missing return after cancellation'
        mouse(back+44, top)
        frame('node-conversion-return', lambda im: selected(im, 398) and button(im, entry, '节点转换') == entry_y
                and button(im, left, '返回本地配置') == entry_y)
        print(f'{theme}: X11 node conversion {form.size}, empty list, add/preview disabled, no export, Escape and return to subscriptions')

    def exercise_documents(subscriptions):
        left, back = 116 + 24 + 16, subscriptions.width - 24 - 16 - 102
        bands, caption, button, _, panel, _ = tool_controls(subscriptions)
        template = left + 130 + 10 + 102 + 10
        profile = template + 102 + 10
        confirm = left + 5*14 + 46 + 8
        entry_y = button(subscriptions, template, '模板产物', required=True)
        assert button(subscriptions, profile, '完整配置转换', required=True) == entry_y
        assert button(subscriptions, template-112, '节点转换', required=True) == entry_y

        with tempfile.TemporaryDirectory() as temp:
            scratch = Path(temp)
            source, target = scratch / 'input', scratch / 'output'

            def private(ready):
                return capture(scratch / 'form', ready, private=True)

            def type_path(path, y):
                mouse(left+45, y)
                subprocess.run(['xdotool', 'type', '--delay', '14', '--file', '-'],
                               input=str(path), text=True, check=True, timeout=5)

            for entry, label, text in [
                (template, '模板产物', '{"version":1,"artifact":{"kind":"rule-set","behavior":"classical",'
                 '"format":"text","rules":["DOMAIN,review.test"]}}'),
                (profile, '完整配置转换', "rules: ['DOMAIN,review.test,REJECT', 'MATCH,DIRECT']\n"),
            ]:
                source.write_text(text)
                mouse(entry+44, entry_y)
                empty = capture('document-template' if entry == template else 'document-profile',
                                lambda im: button(im, back, '返回订阅') and button(im, left, '预览文件', disabled=True))
                top = button(empty, back, '返回订阅', required=True)
                caption(empty.crop((left-2, top-2, left+20*len(label)+2, top+21)), panel, label, 20)
                select = button(empty, back, '选择文件', below=top+30, required=True)
                assert top < select < button(empty, left, '预览文件', required=True, disabled=True) < empty.height-82
                type_path(source, select)

                def review():
                    ready = private(lambda im: button(im, left, '预览文件', primary=True))
                    mouse(left+40, button(ready, left, '预览文件', primary=True, required=True))
                    pending = private(lambda im: button(im, left, '取消并修改') and
                                      button(im, confirm, '确认导出明文', disabled=True))
                    type_path(target, button(pending, back, '选择位置', below=top+30, required=True))
                    approved = private(lambda im: button(im, confirm, '确认导出明文', primary=True))
                    return button(approved, confirm, '确认导出明文', primary=True, required=True)

                def notice(im, prefix):
                    try:
                        caption(im.crop((left-1, top+54, left+15*len(prefix), top+84)), panel, prefix, 15)
                        return True
                    except AssertionError:
                        return False

                if entry == profile:
                    # The two initial Clash plates are selected. Switch the
                    # target to sing-box: global mode cannot be preserved.
                    source.write_text('mode: global\n' + text)
                    first, second = bands(empty, left+9, body)
                    assert first < second < select
                    mouse(left+100, second)
                    changed = private(lambda im: len(list(bands(im, left+9, body))) == 1 and
                                      button(im, left, '预览文件', primary=True))
                    mouse(left+40, button(changed, left, '预览文件', primary=True, required=True))
                    refused = private(lambda im: notice(im, '无法无损转换') and button(im, left, '预览文件', primary=True))
                    assert not target.exists() and not button(refused, left, '取消并修改')
                    # The refusal notice shifts the whole form by one text row.
                    target_y = second + button(refused, back, '选择文件', below=top+30, required=True) - select
                    mouse(left+26, target_y)
                    private(lambda im: len(list(bands(im, left+9, body))) == 2 and
                            button(im, left, '预览文件', primary=True))
                    source.write_text(text)

                review()
                assert not target.exists()
                subprocess.run(['xdotool', 'key', 'Escape'], check=True, timeout=4)
                private(lambda im: notice(im, '已取消') and button(im, left, '预览文件', primary=True))
                assert not target.exists()
                y = review()
                source.write_text(text + '\n')
                mouse(confirm+52, y)
                private(lambda im: notice(im, '预览已失效') and button(im, left, '预览文件', primary=True))
                assert not target.exists()
                y = review()
                target.write_bytes(b'keep')
                original = target.stat()
                mouse(confirm+52, y)
                private(lambda im: notice(im, '目标已存在') and button(im, left, '预览文件', primary=True))
                assert target.stat().st_ino == original.st_ino and target.read_bytes() == b'keep'
                target.unlink()
                y = review()
                assert not target.exists()
                mouse(confirm+52, y)
                private(lambda im: target.exists() and notice(im, '已新建私有文件') and
                        button(im, left, '预览文件', disabled=True))
                assert target.stat().st_mode & 0o777 == 0o600
                output = target.read_text()
                if entry == template:
                    assert output == 'DOMAIN,review.test\n'
                else:
                    assert 'DOMAIN,review.test,REJECT' in output and 'MATCH,DIRECT' in output
                assert source.read_text() == text + '\n'
                target.unlink()
                mouse(back+44, top)
                private(lambda im: selected(im, 398) and button(im, template, '模板产物') == entry_y and
                        button(im, profile, '完整配置转换') == entry_y)
        print(f'REVIEWED_DOCUMENTS_LINUX_X11 theme={theme} template=rule-set profile=clash '
              'lossy=refused cancel=passed stale=refused overwrite=refused private_export=0600 return=subscriptions')

    def exercise_dns_lab(page, scratch):
        # Use the existing window, after disconnecting its disposable listener.
        # Keep paths and PCAP in the private tempdir, never in uploaded frames.
        left, right = 116 + 24 + 16, page.width - 24 - 16
        bands, caption, button, _, panel, _ = tool_controls(page)
        back = right - 102
        clear = left + 102 + 8
        assert button(page, back, '打开覆写', required=True)
        mouse(55, 496)

        def matches(im, x, y, label, size):
            try:
                caption(im.crop((x-1, y-12, x+size*len(label)+1, y+12)), panel, label, size)
                return True
            except AssertionError:
                return False

        def ready(im):
            top = button(im, back, '路由模拟')
            return (selected(im, 496) and top and button(im, back-110, '节点测速') == top
                    and matches(im, left, top+42, '未接管', 15) and button(im, left, '开始测试', primary=True))

        idle = capture('dns-lab-offline', ready)
        y = button(idle, left, '开始测试', primary=True, required=True)
        verify_caption(idle.crop((138, 23, 216, 70)), paper, '测试', 34)
        assert button(idle, clear, '清除', required=True) == y
        assert button(idle, back-220, '主动测试', required=True) == button(idle, back, '路由模拟', required=True)
        assert not button(idle, left, '抓取样例', primary=True)
        policy_y = button(idle, back, '规则列表', required=True, below=y)
        enhanced_y = button(idle, back, '解析统计', required=True, below=policy_y)
        assert button(idle, back-110, '路由策略', required=True, below=y) == policy_y
        assert button(idle, back-124, '接管与覆写', required=True, below=policy_y) == enhanced_y
        for cy, label in [(policy_y, '普通功能'), (enhanced_y, '增强功能')]:
            caption(idle.crop((left-1, cy-22, left+65, cy)), panel, label, 16)
        assert not button(idle, back, '确认导出', disabled=True, below=y, above=policy_y)
        # Locate the selected mode plate. Its inner border excludes the two
        # short edge strips; the first plate is Fake-IP, the second Redir-Host.
        def mode_selected(im, fake):
            start = left if fake else left+132
            return next((cy for cy in bands(im, start+9, body) if y-115 < cy < y-55
                         # Stay inside the solid lower edge, away from the upper-right hatching.
                         and pixels(im, (start+88, cy+9, start+113, cy+13), body, 3) > 80), None)

        mode_y = mode_selected(idle, False)
        assert mode_y and not mode_selected(idle, True), 'expected Redir-Host selected'
        mouse(left+46, y)

        def passed(im, captured):
            return (matches(im, left, y+51, '自测通过', 16)
                    and matches(im, left+76, y+51, '已抓包' if captured else '未抓包', 16))

        plain = capture('dns-lab-redir-host', lambda im: passed(im, False))
        policy_y = button(plain, back, '规则列表', required=True, below=y)
        assert not button(plain, back, '确认导出', disabled=True, below=y, above=policy_y)
        assert not button(plain, back, '确认导出', below=y, above=policy_y)
        mouse(left+56, mode_y)
        capture(scratch / 'mode', lambda im: mode_selected(im, True) and not passed(im, False))
        mouse(back-60, button(plain, back-110, '节点测速', required=True))
        capture(scratch / 'speed', lambda im: selected(im, 656))
        mouse(55, 496)
        test = capture(scratch / 'return-test', ready)
        mouse(back+42, button(test, back, '路由模拟', required=True))
        capture(scratch / 'simulation', lambda im: selected(im, 616))
        mouse(55, 536)
        offline = capture('tun-capture-offline', lambda im: selected(im, 536) and button(im, left, '打开隔离样例'))
        verify_caption(offline.crop((138, 23, 216, 70)), paper, '抓包', 34)
        assert not button(offline, left, '审阅抓包范围', primary=True)
        assert not button(offline, left, '开始测试', primary=True)
        mouse(left+40, button(offline, left, '打开隔离样例', required=True))
        sample = capture(scratch / 'sample', lambda im: button(im, back, '返回抓包') and button(im, left, '抓取样例', primary=True))
        assert not button(sample, left, '开始测试', primary=True)
        y = button(sample, left, '抓取样例', primary=True, required=True)
        assert button(sample, clear, '清除', required=True) == y
        mode_y = mode_selected(sample, False)
        assert mode_y and not mode_selected(sample, True)
        mouse(left+56, mode_y)
        capture(scratch / 'sample-mode', lambda im: mode_selected(im, True) and not passed(im, False))
        mouse(left+46, y)
        recorded = capture('dns-lab-fake-ip', lambda im: passed(im, True) and button(im, back, '确认导出', disabled=True, below=y))
        assert mode_selected(recorded, True)
        save_y = button(recorded, back, '确认导出', required=True, disabled=True, below=y)
        target = scratch / 'dns.pcap'
        assert not target.exists()

        def save():
            mouse(left+50, save_y)
            subprocess.run(['xdotool', 'type', '--delay', '25', str(target)], check=True, timeout=4)
            capture(scratch / 'destination', lambda im: button(im, back, '确认导出', below=y) == save_y, private=True)
            mouse(back+42, save_y)

        save()
        saved = capture(scratch / 'published', lambda im: target.exists() and matches(im, left, save_y+42, '已新建抓包文件', 15)
                        and button(im, back, '确认导出', disabled=True, below=y), private=True)
        assert passed(saved, True)
        verify_dns_capture(target)
        original = target.stat()
        save()
        capture(scratch / 'rejected', lambda im: matches(im, left, save_y+42, '目标已存在', 15), private=True)
        assert target.stat().st_ino == original.st_ino and target.stat().st_mtime_ns == original.st_mtime_ns
        mouse(clear+30, y)
        cleared = capture(scratch / 'cleared', lambda im: matches(im, left, y+42, '已清除本次自测', 15), private=True)
        assert not passed(cleared, True) and not button(cleared, back, '确认导出', below=y)
        assert not button(cleared, back, '确认导出', disabled=True, below=y)
        cleared.save(directory / f'dns-lab-cleared-{theme}.png')
        verify_dns_capture(target)
        mouse(back+45, button(cleared, back, '返回抓包', required=True))
        capture(scratch / 'back', lambda im: selected(im, 536) and button(im, left, '打开隔离样例'))
        print(f'TUN_HEADERS_LINUX_X11 theme={theme} independent_pages=passed takeover=off live=disabled sample=explicit')
        print(f'DNS_LAB_LINUX_X11 theme={theme} takeover=off redir-host=0 fake-ip=2 raw=101 '
              'dns_pair=verified private_export=0600 overwrite=refused clear=passed')

    def exercise_manual(frame, scratch):
        # Only the blank form is evidence. Do not persist the URL or the review.
        import io
        left, entry = 116 + 24 + 16, frame.width - 24 - 16 - 102 - 220
        _, caption, button, _, _, _ = tool_controls(frame)
        mouse(entry+42, button(frame, entry, '主动测试', required=True))
        form = capture(scratch / 'manual-blank', lambda im: selected(im, 496)
                       and button(im, left, '审阅测试', disabled=True) and button(im, left, '检查出口'))
        exit_y = button(form, left, '检查出口', required=True)
        review_y = button(form, left, '审阅测试', disabled=True, below=exit_y, required=True)
        mouse(left+55, exit_y-51)
        url = f'http://127.0.0.1:{probe_sink.getsockname()[1]}/test'
        subprocess.run(['xdotool', 'type', '--delay', '25', '--file', '-'], input=url, text=True,
                       check=True, timeout=4)

        def click(label, offset=0, primary=False):
            deadline = time.monotonic() + 8
            while True:
                png = subprocess.check_output(['import', '-window', window, 'png:-'], timeout=5)
                with Image.open(io.BytesIO(png)) as shot:
                    frame = shot.convert('RGB')
                    # Review and the exit opt-in have the same width. Resolve
                    # Review at the actual disabled row, below the exit switch.
                    if label == '审阅测试':
                        y = button(frame, left, label, below=review_y-2, above=review_y+2)
                    elif label == '取消':
                        confirm = button(frame, left+82, '确认测试', primary=True)
                        y = confirm and button(frame, left, label, below=confirm-1, above=confirm+1)
                    elif label == '清空结果':
                        review = button(frame, left, '审阅测试', disabled=True)
                        # The second board's 节点路径 is also a four-glyph action.
                        y = review and button(frame, left, label, below=review, above=review+122)
                    else:
                        y = button(frame, left+offset, label, primary=primary)
                if y:
                    mouse(left+offset+38, y)
                    return
                if time.monotonic() >= deadline:
                    raise AssertionError('missing private control: ' + label)
                time.sleep(.15)

        click('审阅测试')
        click('取消')
        click('审阅测试')
        assert not select.select([probe_sink], [], [], 0)[0], 'request before explicit confirmation'
        click('确认测试', 82, True)
        with probe_sink.accept()[0] as peer:
            peer.settimeout(3)
            data = bytearray()
            while b'\r\n\r\n' not in data:
                part = peer.recv(2048)
                assert part and len(data) < 4096
                data.extend(part)
            assert data.startswith(b'GET /test HTTP/1.1\r\n')
            click('停止测试', primary=True)
            assert not peer.recv(1), 'manual test left the HTTP request open'
        click('清空结果')
        def cleared(im):
            review = button(im, left, '审阅测试', disabled=True)
            if not review or not button(im, left, '检查出口', above=review):
                return False
            # The acknowledgement adds one 15px text row and a 10px gap to
            # the original form. Match it and the original (empty) input.
            delta = review - review_y
            if not 24 <= delta <= 34:
                return False
            try:
                caption(im.crop((left+8, exit_y+delta-62, left+103, exit_y+delta-40)), paper, '填写测速地址', 15)
            except AssertionError:
                return False
            # Only the results block can own stop, clear or report. The path
            # board beneath it has its own independent buttons.
            for name, primary in [('清空结果', False), ('停止测试', True), ('脱敏报告', False)]:
                if button(im, left, name, primary=primary, below=review, above=review+122):
                    return False
            return True
        capture(scratch / 'manual-cleared', cleared)
        print('MEASUREMENTS_LINUX_X11 review=cancel-confirm start=loopback stop=peer-eof clear=passed')

    def exercise_network(home, scratch):
        # The shortcut sits immediately to the right of the central switch.
        # Use the same bundled-glyph and enabled-control checks as the lab.
        left = 116 + 24 + 16
        _, caption, button, chip, panel, _ = tool_controls(home)
        caption(home.crop((780, 439, 840, 461)), chip, '网络增强', 14)
        mouse(817, 450)

        def control(name, label, *, confirm=False, page=None):
            x = left + 82 if confirm else left
            frame = capture(scratch / name, lambda im: (page is None or selected(im, page))
                            and button(im, x, label, primary=confirm))
            y = button(frame, x, label, primary=confirm, required=True)
            return frame, y

        initial, y = control('guard-off', '开启故障阻断')
        verify_caption(initial.crop((138, 23, 282, 70)), paper, '网络增强', 34)
        # Validate the independent current and next-start lines, not the
        # explanatory text in the lower takeover or override panels.
        caption(initial.crop((left-1, 93, left+36, 124)), panel, '当前', 18)
        caption(initial.crop((left-1, 125, left+52, 153)), panel, '下次启动', 13)
        initial.crop((116, 0, initial.width, y+28)).save(directory / f'network-enhancements-{theme}.png')
        mouse(left+36, y)
        review, cy = control('guard-review', '确认开启', confirm=True)
        assert button(review, left, '取消', required=True) == cy
        mouse(left+30, cy)
        _, y = control('guard-cancel', '开启故障阻断')
        mouse(left+36, y)
        _, cy = control('guard-confirm', '确认开启', confirm=True)
        mouse(left+115, cy)
        armed, cy = control('guard-armed', '关闭故障阻断')
        assert cy == y
        assert ImageChops.difference(initial, armed).crop((left+14, y-11, left+44, y+11)).getbbox()
        mouse(left+36, cy)
        _, cy = control('guard-disarm', '确认关闭', confirm=True)
        mouse(left+115, cy)
        cleared, cy = control('guard-cleared', '开启故障阻断')
        region = (left+14, y-11, left+44, y+11)
        assert cy == y and not ImageChops.difference(initial.crop(region), cleared.crop(region)).getbbox()
        mouse(55, 576)
        verify_guard(capture(scratch / 'guard-check', lambda im: selected(im, 576)), light)
        print(f'NETWORK_CONTROLS_LINUX_X11 theme={theme} overview=direct readings=current-next guard=cancel-arm-disarm')

        mouse(55, 496)
        _, y = control('auto-off', '开启定期测速', page=496)
        mouse(left+36, y)
        review, cy = control('auto-review', '确认本次开启', confirm=True, page=496)
        assert button(review, left, '取消', required=True) == cy
        subprocess.run(['xdotool', 'key', 'Escape'], check=True, timeout=4)
        _, y = control('auto-cancel', '开启定期测速', page=496)
        mouse(left+36, y)
        _, cy = control('auto-confirm', '确认本次开启', confirm=True, page=496)
        if probe_sink is not None:
            assert not select.select([probe_sink], [], [], 0)[0]
        mouse(left+115, cy)
        if probe_sink is not None:
            with probe_sink.accept()[0] as peer:
                peer.settimeout(3)
                assert peer.recv(3, socket.MSG_WAITALL) == b'\x05\x01\x00'
                active = capture(scratch / 'auto-running', lambda im: selected(im, 496)
                                 and button(im, left, '停止定期测速', primary=True))
                mouse(left+36, button(active, left, '停止定期测速', primary=True, required=True))
                assert not peer.recv(1), 'stop did not cancel the local probe'
            stopped, _ = control('auto-stopped', '开启定期测速', page=496)
            exercise_manual(stopped, scratch)
            result = 'loopback-start-stop'
        else:
            # The bundled select-only profile cannot grant periodic testing.
            refused, y = control('auto-ineligible', '开启定期测速', page=496)
            caption(refused.crop((left-1, y+30, left+52, y+53)), panel, '当前配置', 13)
            result = 'ineligible'
        print(f'SESSION_PROBES_LINUX_X11 theme={theme} review=cancel-confirm result={result}')

    if probe_sink is not None:
        subprocess.run(['xdotool', 'windowsize', '--sync', window, '1160', '980',
                        'windowfocus', '--sync', window, 'mousemove', '--window', window,
                        '125', '50'], check=True, timeout=5)
        home = capture('network-home', lambda im: im.size == (1160, 980) and selected(im, 100) and sampled_rates(im))
        exercise_network(home, directory)
        return

    # The default 1160 x 760 window is also the geometry used by LXQt's
    # disconnect action. Park the mouse outside buttons before sampling ink.
    subprocess.run(['xdotool', 'windowfocus', '--sync', window, 'mousemove', '--window', window,
                    '125', '50'], check=True, timeout=4)
    home = capture('no-profile', lambda im: selected(im, 100) and sampled_rates(im))
    verify_dock(home)
    assert pixels(home, (138, 66, 153, 111), body, 50) > 25, 'missing left stroke of 控'
    assert pixels(home, (140, 22, 225, 63), body, 30) > 300, 'missing solid 工业'
    verify_wordmark(home, paper, body, 20)
    for x, color in ((822, 'ffaa65'), (985, '56d5d8')):
        assert pixels(home, (x, 43, x+155, 91), color) > 20, f'{color}: rate capsule missing'
    verify_banks(home, light, 424)
    for i, (route, rail, day, night) in enumerate(BANKS):
        color = day if light else night
        mouse(270 if i < 4 else 955, 155 + (i % 4) * 74)
        page = capture(f'no-profile-{route}', lambda im: selected(im, rail) and
                       pixels(im, (135, 20, 370, 70), color, 25) > 60)
        assert pixels(page, (36, rail-12, 105, rail+12), '161616', 45) > 8, f'{route}: selected ink'
        assert pixels(page, (38, 14, 76, 19), signal, 5) > 100, 'CN seal damaged on navigation'
        if route == 'policies':
            verify_caption(page.crop((138, 23, 216, 70)), paper, '策略', 34)
        if route == 'subscriptions':
            exercise_converter(page)
            exercise_documents(page)
        mouse(55, 100)
        capture('no-profile', lambda im: selected(im, 100) and
                pixels(im, (138, 66, 153, 111), body, 50) > 25)

    # Tab through the 15 built-in destinations to focus (not hover) Policies.
    subprocess.run(['xdotool', 'key', '--delay', '60', *(['Tab'] * 16)], check=True, timeout=5)
    focus = capture('no-profile-focus', lambda im: pixels(im, (175, 130, 430, 177), signal, 4) > 5000)
    assert pixels(focus, (178, 143, 204, 167), '161616', 35) > 10, 'focused bank icon must turn ink'
    assert pixels(focus, (210, 134, 305, 175), '161616', 35) > 25, 'focused labels must turn ink'
    subprocess.run(['xdotool', 'key', 'Return'], check=True, timeout=4)
    capture('no-profile-policies', lambda im: selected(im, 229) and
            pixels(im, (135, 20, 370, 70), BANKS[0][2 if light else 3], 25) > 60)

    # Resize only after the fixed-coordinate navigation and focus checks.
    # The process exits here; distribution and LXQt use fresh windows.
    mouse(55, 100)
    command = '33353d' if light else '2c2f3b'
    panel = 'ffffff' if light else '1d1f27'
    def resized_home(im, width, height, cx, sy):
        # X11 may crop the previous frame to the new drawable before iced
        # reflows. Overlapping yellow plates alone cannot prove the new centre.
        return (im.size == (width, height) and selected(im, 100)
                and pixels(im, (cx+92, sy+21, cx+102, sy+31), '161616', 30) > 45
                and pixels(im, (cx-120, sy, cx+120, sy+52), signal, 5) > 8500
                and pixels(im, (width-12, height-10, width, height), command, 3) > 80
                and sampled_rates(im))

    def tool_page(im, tool, x, y):
        _, _, rail, day, night = tool
        return (selected(im, rail) and pixels(im, (128, 16, 360, 68), day if light else night, 25) > 60
                and pixels(im, (x-15, y-15, x+15, y+15), signal, 5) > 350)

    def hint(im, x, y):
        return (pixels(im, (x-18, y-53, x+18, y-29), command, 5) > 550
                and pixels(im, (x-16, y-51, x+16, y-31), 'ecedef', 55) > 12)

    with tempfile.TemporaryDirectory() as scratch:
        # The CSS container excludes the 116px rail. Test both sides of each
        # boundary in addition to the five original window sizes and minimum.
        for width in (1440, 1280, 1217, 1216, 1180, 1057, 1056, 1024, 900, 720):
            subprocess.run(['xdotool', 'windowmove', window, '0', '0', 'windowsize', '--sync',
                            window, str(width), '900'], check=True, timeout=5)
            main = width - 116
            cx = 116 + main//2
            if main <= 940:
                top, diameter = 120, 336
            elif main <= 1100:
                top, diameter = 50, 368
            else:
                top, diameter = 70, min((main - 72) * .4, 480)
            sy = round(top + diameter + 6)
            dock = 900 - (52 if main <= 940 else 60)
            frame = capture(f'no-profile-{width}x900', lambda im: resized_home(im, width, 900, cx, sy))
            assert pixels(frame, (cx-10, sy+8, cx+74, sy+44), '161616', 40) > 70, 'switch label'
            assert pixels(frame, (cx-130, sy+57, cx+130, sy+75), body, 55) > 50, 'connection state'
            assert pixels(frame, (116, dock, width, 900), command, 3) > main * 25, 'command dock'
            for left in (132, width-180):
                assert pixels(frame, (left, dock+10, left+150, 890), 'ecedef', 35) > 100, 'dock controls'
            badges, y = verify_dock(frame)
            verify_banks(frame, light, sy)
            verify_wordmark(frame, paper, body, 20 if main <= 1100 else 28)
            # Prove the switch receives the click, then cancel without ever
            # disconnecting the real loopback listener.
            mouse(cx, sy+26)
            capture(Path(scratch) / 'confirm', lambda im: not selected(im, 100)
                    and pixels(im, (10, 430, 110, 470), panel, 3) > 3500
                    and pixels(im, (width//2, 465, width//2+130, 515), signal, 5) > 1000)
            subprocess.run(['xdotool', 'key', 'Escape'], check=True, timeout=4)
            capture(Path(scratch) / 'returned', lambda im: selected(im, 100))
            print(f'{theme}: X11 {frame.size}, switch ({cx}, {sy+26}), eight shortcuts visible')
            if width not in (1217, 1216, 1057, 1056, 900, 720):
                continue
            for tool, x in zip(TOOLS, badges):
                route, name = tool[:2]
                if main <= 940:
                    subprocess.run(['xdotool', 'mousemove', '--window', window, str(x), str(y)],
                                   check=True, timeout=4)
                    hover = capture(Path(scratch) / f'hover-{route}', lambda im: hint(im, x, y))
                    if width == 1056 and route == 'trace':
                        hover.save(directory / f'dock-940-hover-{theme}.png')
                    if name != 'DNS':
                        verify_caption(hover.crop((x-16, y-51, x+16, y-31)), command, name, 12)
                # Exercise the name itself when visible and the square otherwise.
                mouse(x if main <= 940 else x+26, y)
                page = capture(Path(scratch) / route, lambda im: tool_page(im, tool, x, y))
                if route == 'diagnostics' and width in (1217, 720):
                    page.save(directory / f'guard-{width}-{theme}.png')
                    verify_guard(page, light)
                    print(f'{theme}: X11 {width} guard off confirmed on diagnostics')
            if width == 720:
                mouse(55, 398)
                subscriptions = capture(Path(scratch) / 'subscriptions', lambda im: selected(im, 398)
                                        and pixels(im, (128, 16, 360, 68), BANKS[5][2 if light else 3], 25) > 60)
                exercise_converter(subscriptions)
            mouse(55, 100)
            capture(Path(scratch) / 'home', lambda im: selected(im, 100) and sampled_rates(im))
            print(f'{theme}: X11 {frame.size}, reached trace, speed, diagnostics and DNS')

        # At the minimum window size tab backwards past the three appearance
        # choices. The pointer stays parked away from the tool and its hint.
        subprocess.run(['xdotool', 'windowsize', '--sync', window, '720', '520'], check=True, timeout=5)
        minimum = capture('no-profile-720x520', lambda im: resized_home(im, 720, 520, 418, 406))
        badges, y = verify_dock(minimum)
        x = badges[-1]
        subprocess.run(['xdotool', 'key', '--delay', '60', *(['shift+Tab'] * 4)], check=True, timeout=5)
        capture('no-profile-720x520-focus', lambda im: hint(im, x, y)
                and pixels(im, (x-16, y-17, x+16, y-15), 'ecedef', 35) > 40)
        subprocess.run(['xdotool', 'key', 'Return'], check=True, timeout=4)
        capture('no-profile-720x520-dns', lambda im: tool_page(im, TOOLS[-1], x, y))

        # Use only the private state directory of this disposable GUI process.
        # Scroll once, then locate each new row after layout has settled. Sending
        # more wheel events during a click can move the row under the pointer.
        authority = state / 'clashnext-certificates' / 'authority'
        assert not authority.exists()
        subprocess.run(['xdotool', 'windowsize', '--sync', window, '1160', '980',
                        'key', 'alt+6'], check=True, timeout=5)
        capture(Path(scratch) / 'settings', lambda im: im.size == (1160, 980) and selected(im, 705))
        chip = 'eceae2' if light else '262935'
        refresh = '刷新证书状态'
        left = 116 + 24 + 16  # rail, wide page, panel

        subprocess.run(['xdotool', 'mousemove', '--window', window, '125', '450',
                        'click', '--repeat', '65', '--delay', '12', '5'], check=True, timeout=5)

        def find_action(frame, labels, cancel=False):
            # At 9 px inside the rounded edge, a solid vertical stripe remains
            # clear of text. Verify every label with the packaged Chinese face.
            ink = tuple(bytes.fromhex(chip))
            for filled, rows in groupby(range(frame.height - 60), lambda y: frame.getpixel((left+9, y)) == ink):
                if not filled:
                    continue
                ys = list(rows)
                if not 24 <= len(ys) <= 44:
                    continue
                cy = (ys[0]+ys[-1]+1)//2
                # 取消 and 撤销 share a glyph, width and location. Require the
                # adjacent primary button exactly when a review is open.
                reviewing = pixels(frame, (380, cy-12, 474, cy+12), signal, 4) > 900
                if reviewing != (len(labels) == 3):
                    continue
                x = left
                try:
                    for label in labels:
                        w = len(label)*14
                        fill = signal if label.startswith('确认') else chip
                        verify_caption(frame.crop((x+14, cy-11, x+18+w, cy+11)), fill, label, 14)
                        if label == ('取消' if cancel else labels[-1]):
                            target = (x+16+w//2, cy)
                        x += w+46+8
                except AssertionError:
                    continue
                return target
            return None

        def certificate_action(label, *, cancel=False, save=None):
            labels = (refresh,)
            if label.startswith('确认'):
                labels += ('取消', label)
            elif label != refresh:
                labels += (label,)
            target = None
            def ready(frame):
                nonlocal target
                last = target
                target = find_action(frame, labels, cancel)
                return target is not None and target == last
            image = capture(Path(scratch) / ('certificate-' + label), ready)
            if save:
                image.save(directory / f'{save}-{theme}.png')
            mouse(*target)

        certificate_action(refresh)
        certificate_action('创建')
        certificate_action('确认创建', cancel=True)
        certificate_action('创建')
        assert not (authority / 'ca.der').exists(), 'cancelling creation wrote an identity'
        certificate_action('确认创建')
        certificate_action('撤销', save='local-certificate')
        key = authority / 'ca.key.der'
        public = authority / 'ca.der'
        assert key.stat().st_mode & 0o777 == 0o600
        digest = hashlib.sha256(public.read_bytes()).hexdigest()
        certificate_action('确认撤销', cancel=True, save='local-revoke-review')
        certificate_action('撤销')
        assert hashlib.sha256(public.read_bytes()).hexdigest() == digest
        certificate_action('确认撤销')
        capture(Path(scratch) / 'revoked', lambda im: find_action(im, (refresh, '重新创建')) is not None)
        marker = json.loads((authority / 'revoked.json').read_bytes())
        assert marker == {'status': 'revoked', 'revoked_sha256': digest}
        assert not key.exists() and not public.exists() and not (authority / 'ca.pem').exists()
        print(f'{theme}: X11 local certificate cancel, create, protected key, revoke and matching marker passed')

        # The earlier switch checks cancel on purpose. Disconnect only after
        # every listener-dependent check, and require the live scope readback.
        mouse(55, 100)
        before = capture(Path(scratch) / 'before-stop', lambda im: selected(im, 100) and sampled_rates(im))
        exercise_network(before, Path(scratch))
        mouse(55, 100)
        capture(Path(scratch) / 'network-return', lambda im: selected(im, 100) and sampled_rates(im))
        mouse(638, 450)
        capture(Path(scratch) / 'stop', lambda im: not selected(im, 100)
                and pixels(im, (590, 515, 650, 540), signal, 4) > 850)
        mouse(620, 527)
        capture(Path(scratch) / 'after-stop', lambda im: selected(im, 100))
        mouse(55, 447)
        page = capture('dns-features', lambda im: selected(im, 447) and
                       pixels(im, (135, 20, 370, 70), BANKS[3][2 if light else 3], 25) > 60)
        exercise_dns_lab(page, Path(scratch))


if __name__ == '__main__':
    exercise(sys.argv[1], Path(sys.argv[2]), sys.argv[3], Path(sys.argv[4]))
