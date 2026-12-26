"""Check real, no-user-profile X11 frames and the destinations reached from the two banks."""
from pathlib import Path
from PIL import Image, ImageChops, ImageDraw, ImageFont
import subprocess
import sys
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


def verify_typeface(frame, paper):
    # Compare actual large title strokes against the shipped face, not a list
    # of the runner's installed fonts. Discard absolute origin and hinting.
    reference = Image.new('L', (100, 60))
    font = ImageFont.truetype('../shared/fonts/HYTangMeiRen55W.ttf', 34)
    ImageDraw.Draw(reference).text((0, 0), '策略', font=font, fill=255)
    title = frame.crop((138, 23, 216, 70))
    observed = ImageChops.difference(title, Image.new('RGB', title.size, '#' + paper)).convert('L')

    def mask(image, threshold):
        strokes = image.point(lambda p: 255 if p > threshold else 0)
        assert strokes.getbbox(), 'missing policy heading'
        return strokes.crop(strokes.getbbox()).resize((64, 32), Image.Resampling.BILINEAR)

    actual, expected = mask(observed, 60), mask(reference, 100)
    union = sum(ImageChops.lighter(actual, expected).getdata())
    overlap = sum(ImageChops.darker(actual, expected).getdata()) / union
    assert overlap > .50, f'policy title does not match bundled HYTangMeiRen: {overlap:.2f}'


def verify_banks(home, light):
    for i, (route, rail, day, night) in enumerate(BANKS):
        color = day if light else night
        y = 155 + (i % 4) * 74
        outer = i % 4 in (0, 3)
        x = (160 if outer else 136) if i < 4 else (822 if outer else 846)
        for box, role in [((x+18, y-13, x+44, y+13), 'icon'),
                          ((x+50, y-20, x+145, y+1), 'title'),
                          ((x+50, y+5, x+154, y+19), 'English key'),
                          ((8, rail-12, 32, rail+12), 'rail icon'),
                          ((36, rail-12, 105, rail+12), 'rail title')]:
            assert pixels(home, box, color, 36) >= 6, f'{route}: missing {color} {role}'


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
    for x, color in ((822, 'ffaa65'), (985, '56d5d8')):
        assert pixels(home, (x, 43, x+155, 91), color) > 20, f'{color}: rate capsule missing'
    verify_banks(home, light)
    for i, (route, rail, day, night) in enumerate(BANKS):
        color = day if light else night
        mouse(270 if i < 4 else 955, 155 + (i % 4) * 74)
        page = capture(f'no-profile-{route}', lambda im: selected(im, rail) and
                       pixels(im, (135, 20, 370, 70), color, 25) > 60)
        assert pixels(page, (36, rail-12, 105, rail+12), '161616', 45) > 8, f'{route}: selected ink'
        assert pixels(page, (38, 14, 76, 19), signal, 5) > 100, 'CN seal damaged on navigation'
        if route == 'policies':
            verify_typeface(page, paper)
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


if __name__ == '__main__':
    exercise(sys.argv[1], Path(sys.argv[2]), sys.argv[3])
