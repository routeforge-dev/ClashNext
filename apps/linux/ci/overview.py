"""Check real, no-user-profile X11 frames and the destinations reached from the two banks."""
from pathlib import Path
from PIL import Image, ImageChops, ImageDraw, ImageFont
import subprocess
import sys
import tempfile
import time


# (route, rail centre, light ink, dark ink) in west then east reading order.
BANKS = [
    ('policies', 229, '2256ae', '90b5ff'), ('requests', 140, '006c71', '56d5d8'),
    ('rules', 269, '954409', 'ffaa65'), ('dns', 309, '9e2058', 'ff85b7'),
    ('nodes', 438, '176843', '78dead'), ('subscriptions', 398, '633da9', 'bea3ff'),
    ('trace', 487, '795818', 'e0be82'), ('diagnostics', 567, '445668', 'b0c0d0'),
]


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
        assert abs(bounds[2] - bounds[0] - len(label) * size) < size, f'clipped caption: {label}'
        # Downsample tiny captions before comparing: the two rasterizers
        # can snap the same stem to opposite sides of a pixel boundary.
        scale = size // 2 if size < 20 else 32
        return strokes.crop(bounds).resize((len(label) * scale, scale), Image.Resampling.BILINEAR)

    actual, expected = mask(observed, 60), mask(reference, 100)
    union = sum(ImageChops.lighter(actual, expected).getdata())
    overlap = sum(ImageChops.darker(actual, expected).getdata()) / union
    assert overlap > .50, f'{label} does not match bundled HYTangMeiRen: {overlap:.2f}'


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


def exercise(window, directory, theme):
    light = theme == 'light'
    signal, paper, body = ('e5df19', 'f6f5f0', '1e2027') if light else ('d6d119', '15161c', 'ecedef')

    def mouse(x, y):
        subprocess.run(['xdotool', 'mousemove', '--window', window, str(x), str(y), 'click', '1',
                        'mousemove', '--window', window, '125', '50'], check=True, timeout=4)

    def capture(name, ready):
        path = directory / f'{name}-{theme}.png'
        deadline = time.monotonic() + 8
        while True:
            subprocess.run(['import', '-window', window, path], check=True, timeout=5)
            with Image.open(path) as shot:
                frame = shot.convert('RGB')
            if ready(frame):
                return frame
            if time.monotonic() >= deadline:
                raise AssertionError(f'Expected dashboard state not rendered: {path}')
            time.sleep(.15)

    def selected(frame, y):
        return pixels(frame, (4, y-15, 111, y+15), signal, 3) > 1000

    # The default 1160 x 760 window is also the geometry used by LXQt's
    # disconnect action. Park the mouse outside buttons before sampling ink.
    subprocess.run(['xdotool', 'windowfocus', '--sync', window, 'mousemove', '--window', window,
                    '125', '50'], check=True, timeout=4)
    home = capture('no-profile', lambda im: selected(im, 100) and
                   all(pixels(im, (515, 702, 970, 758), ink) >= 5 for ink in ('ffaa65', '56d5d8')))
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
        mouse(55, 100)
        capture('no-profile', lambda im: selected(im, 100) and
                pixels(im, (138, 66, 153, 111), body, 50) > 25)

    # Tab through the 13 built-in destinations to focus (not hover) Policies.
    subprocess.run(['xdotool', 'key', '--delay', '60', *(['Tab'] * 14)], check=True, timeout=5)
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
    with tempfile.TemporaryDirectory() as scratch:
        for width in (1440, 1280, 1180, 1024, 900):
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
            # ConfigureNotify precedes the first complete frame. Require both
            # the resized drawable and the switch at the new dial centre.
            frame = capture(f'no-profile-{width}x900', lambda im: im.size == (width, 900)
                            and selected(im, 100)
                            and pixels(im, (cx-120, sy, cx+120, sy+52), signal, 5) > 8500
                            and pixels(im, (width-12, 890, width, 900), command, 3) > 80)
            assert pixels(frame, (cx-10, sy+8, cx+74, sy+44), '161616', 40) > 70, 'switch label'
            assert pixels(frame, (cx+92, sy+21, cx+102, sy+31), '161616', 30) > 45, 'switch knob'
            assert pixels(frame, (cx-130, sy+57, cx+130, sy+75), body, 55) > 50, 'connection state'
            assert pixels(frame, (116, dock, width, 900), command, 3) > main * 25, 'command dock'
            for left in (132, width-180):
                assert pixels(frame, (left, dock+10, left+150, 890), 'ecedef', 35) > 100, 'dock controls'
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


if __name__ == '__main__':
    exercise(sys.argv[1], Path(sys.argv[2]), sys.argv[3])
