#!/usr/bin/env python3
"""Render the ClashNext terminal icons for each native asset catalog (requires Pillow)."""
from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parents[1]
PAPER = '#F4F4F2'
INK = '#161616'
SIGNAL = '#E5DF19'

def render(kind, size, *, full_bleed=True, template=False):
    canvas = Image.new('RGBA', (1024, 1024), INK if full_bleed and not template else (0, 0, 0, 0))
    draw = ImageDraw.Draw(canvas)
    material = INK if template else PAPER
    screen = (0, 0, 0, 0) if template else INK
    detail = INK if template else SIGNAL

    def shape(points, color):
        draw.polygon([(10 * x, 10 * y) for x, y in points], fill=color)

    def bar(x, y, width, height, color):
        draw.rectangle((10 * x, 10 * y, 10 * (x + width) - 1, 10 * (y + height) - 1), fill=color)

    if not full_bleed and not template:
        shape([(4, 13), (13, 4), (98, 4), (98, 89), (89, 98), (4, 98)], INK)

    mobile = kind == 'A'
    small = size < 32
    if mobile:
        shape([(21, 23), (32, 12), (72, 12), (80, 20), (80, 78), (69, 89), (21, 89)], material)
        shape([(27, 28), (35, 20), (67, 20), (74, 27), (74, 71), (27, 71)], screen)
        bar(43, 78, 15, 4, screen)
    else:
        shape([(9, 30), (20, 19), (83, 19), (93, 29), (93, 72), (82, 83), (9, 83)], material)
        shape([(16, 33), (23, 26), (79, 26), (86, 33), (86, 66), (16, 66)], screen)
        if not small:
            bar(19, 72, 21, 5, screen)
            bar(65, 72, 7, 5, screen)
            bar(77, 72, 6, 5, screen)

    # The path and square destination stay legible in monochrome tray templates.
    left, right = (32, 69) if mobile else (21, 81)
    weight = 10 if small else 7
    x = 58 if mobile else 65
    shape([(left, 56 - weight), (39, 56 - weight), (54, 32), (x, 32),
           (x, 32 + weight), (57, 32 + weight), (42, 56), (left, 56)], material)
    bar(x, 29 if mobile else 31, right - x, 15 if small else 12, detail)
    if size >= 64 and not template:
        bar(x + 2, 31 if mobile else 33, right - x - 4, 8, screen)
        bar(x + 3, 32 if mobile else 34, right - x - 6, 6, detail)
        for step in range(3):
            start = right - 15 + step * 5
            shape([(start, 60), (start + 5, 51), (start + 7, 51), (start + 2, 60)], '#888985')
    result = canvas.resize((size, size), Image.Resampling.LANCZOS)
    return result.convert('RGB') if full_bleed and not template else result



def save(path, kind, size, **options):
    destination = ROOT / path
    destination.parent.mkdir(parents=True, exist_ok=True)
    render(kind, size, **options).save(destination, optimize=True)


def main():
    apple = 'apps/apple/Assets.xcassets'
    save(f'{apple}/AppIcon.appiconset/Instrument.png', 'A', 1024)
    for size in (16, 32, 64, 128, 256, 512, 1024):
        save(f'{apple}/AppIcon.appiconset/mac_{size}.png', 'B', size, full_bleed=False)
    for scale in (1, 2, 3):
        save(f'{apple}/RouteStatus.imageset/route-{scale}.png', 'B', 16 * scale, template=True)

    android = 'apps/android/app/src/main/res'
    for density, size in (('mdpi', 48), ('hdpi', 72), ('xhdpi', 96), ('xxhdpi', 144), ('xxxhdpi', 192)):
        save(f'{android}/mipmap-{density}/ic_launcher.png', 'A', size)
    save('apps/harmonyos/AppScope/resources/base/media/app_icon.png', 'A', 128)
    save('apps/linux/clashnext.png', 'B', 256, full_bleed=False)

    sizes = (16, 24, 32, 48, 64, 128, 256)
    render('B', 256, full_bleed=False).save(
        ROOT / 'apps/windows/Instrument/AppIcon.ico',
        sizes=[(size, size) for size in sizes],
        append_images=[render('B', size, full_bleed=False) for size in sizes[:-1]],
    )


if __name__ == '__main__':
    main()
