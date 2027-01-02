"""Operate two fresh, disconnected X11 clients; only a CNS1 file crosses between them."""
import io
import json
import subprocess
import sys
import time
from itertools import groupby
from pathlib import Path

from PIL import Image
from overview import pixels, verify_caption


window, mode, scratch, output = sys.argv[1:]
work, out = Path(scratch), Path(output)
creating = mode.endswith('save')
preferences = mode.startswith('prefs-')
chip, paper, signal = ('eceae2', 'f6f5f0', 'e5df19') if creating else ('262935', '15161c', 'd6d119')
left = 116 + 24 + 16
vault = work / ('prefs.cns' if preferences else 'portable.cns')
slots = work / mode / 'clashnext' / 'sync'


def xdo(*args):
    subprocess.run(['xdotool', *map(str, args)], check=True, timeout=6)


def click(x, y):
    xdo('mousemove', '--window', window, x, y, 'click', 1, 'mousemove', '--window', window, 125, 50)


def scroll_end():
    xdo('mousemove', '--window', window, 125, 400, 'click', '--repeat', 65, '--delay', 12, 5)


def wait_for(name, locate):
    deadline, before = time.monotonic() + 10, None
    while True:
        png = subprocess.check_output(['import', '-window', window, 'png:-'], timeout=5)
        frame = Image.open(io.BytesIO(png)).convert('RGB')
        position = locate(frame)
        if position and position == before:
            return frame, position
        if time.monotonic() >= deadline:
            frame.save(out / f'failed-backup-{mode}-{name}.png')
            raise AssertionError(f'No stable {name} in the disconnected {mode} window')
        before = position
        time.sleep(.15)


def bands(frame, x, ink):
    color = tuple(bytes.fromhex(ink))
    for filled, run in groupby(range(frame.height-60), lambda y: frame.getpixel((x, y)) == color):
        if filled:
            rows = list(run)
            if 23 <= len(rows) <= 44:
                yield (rows[0]+rows[-1]+1)//2


def file_choice(frame):
    # In the providers row the last chip is immediately followed by 清除凭据.
    # Locate its right edge from the surface, not from Latin font advance widths.
    for y in bands(frame, left+9, '1e2027' if creating else 'ecedef'):
        for x in range(left+100, left+220):
            if frame.getpixel((x, y)) == tuple(bytes.fromhex(chip)) and frame.getpixel((x-1, y)) != tuple(bytes.fromhex(chip)):
                try:
                    verify_caption(frame.crop((x+12, y-11, x+72, y+11)), chip, '加密文件', 14)
                    return x+42, y
                except AssertionError:
                    continue
    return None


def row(frame, review=False):
    labels = ('保留当前配置', '确认采用此版本') if review else ('新建加密备份', '打开并审阅')
    for y in bands(frame, left+9, chip):
        x = left
        try:
            for label in labels:
                width = len(label)*14
                bg = signal if label == '确认采用此版本' else chip
                verify_caption(frame.crop((x+14, y-11, x+18+width, y+11)), bg, label, 14)
                x += width + 46 + 8
        except AssertionError:
            continue
        return y
    return None


def decision(frame, expanded):
    y = row(frame, review=True)
    if not y:
        return None
    x = left + (6+7)*14 + 2*(46+8)
    try:
        verify_caption(frame.crop((x+14, y-11, x+74, y+11)), chip, '收起详情' if expanded else '技术详情', 14)
    except AssertionError:
        return None
    # Fingerprints and expanded comparison appear only after an explicit click.
    below = pixels(frame, (left, y+44, left+660, min(y+159, frame.height-60)), 'ecedef', 50)
    if expanded and below < 180 or not expanded and below > 80:
        return None
    return x+44, y


def verify_rule_change(frame, bottom):
    # Isolate the actual orange rule row. Its count and arrow use variable
    # advances; the Chinese status at the right edge uses full-width cells.
    region = frame.crop((left, 165, left+365, bottom))
    ink = tuple(bytes.fromhex('ffaa65'))
    points = [(x, y) for y in range(region.height) for x in range(region.width)
              if max(abs(c-ref) for c, ref in zip(region.getpixel((x, y)), ink)) <= 32]
    right = max(x for x, _ in points) + 1
    mid = (min(y for _, y in points) + max(y for _, y in points)) // 2
    status = '内容与顺序有变'
    verify_caption(region.crop((right-len(status)*15, mid-9, right+2, mid+10)), '1d1f27', status, 15)


def verify_source_range(frame, bottom):
    # The source comparison is part of the collapsed review, not hidden in
    # technical details. Find the profile-ink row in the right-hand column.
    region = frame.crop((frame.width//2, 165, frame.width-52, bottom))
    ink = tuple(bytes.fromhex('bea3ff'))
    points = [(x, y) for y in range(region.height) for x in range(region.width)
              if max(abs(c-ref) for c, ref in zip(region.getpixel((x, y)), ink)) <= 32]
    assert points, 'missing source comparison'
    start = min(x for x, _ in points)
    mid = (min(y for _, y in points) + max(y for _, y in points)) // 2
    verify_caption(region.crop((start-1, mid-9, start+60, mid+10)), '1d1f27', '原文对照', 15)


def fields(frame):
    y = row(frame)
    if not y:
        return None
    entries = [cy for cy in bands(frame, frame.width-90, paper) if y-175 < cy < y]
    if len(entries) != 2:
        return None
    return entries


def open_file_form():
    scroll_end()
    _, point = wait_for('provider', file_choice)
    click(*point)
    frame, (path_y, password_y) = wait_for('fields', fields)
    frame.save(out / f'backup-form-{mode}.png')
    click(left+30, path_y)
    xdo('type', '--delay', 12, vault)
    click(left+30, password_y)
    # Only generated test data. Do not echo input, persist it in screenshots,
    # or pass it through a process argument.
    subprocess.run(['xdotool', 'type', '--delay', '12', '--file', '-'], input=phrase, check=True, timeout=5)


def pref_button(frame, text, offset=0, bg=None, inset=16):
    bg = bg or chip
    x = left + offset
    for y in bands(frame, x+9, bg):
        try:
            verify_caption(frame.crop((x+inset-2, y-11, x+inset+len(text)*14+2, y+11)), bg, text, 14)
        except AssertionError:
            continue
        return x+40, y
    return None


def preference_flow():
    settings = slots.parent / 'dns-overrides.json'
    before = settings.read_bytes()
    scroll_end()
    _, (file_x, file_y) = wait_for('file-choice', file_choice)
    click(file_x, file_y)
    # The native file chip has width 84. The next two 102px actions are
    # 清除凭据 and 选择偏好. Verify the latter's caption before clicking it.
    offset = file_x-42-left + 84+8+102+8
    _, entry = wait_for('pref-entry', lambda f: pref_button(f, '选择偏好', offset))
    click(*entry)
    frame, route = wait_for('route-pref', lambda f: pref_button(f, '路由模式', inset=14))
    frame.save(out / f'backup-{mode}-empty.png')
    click(*route)
    if creating:
        click(route[0], route[1]+50)  # second setting: node IPv6
    scroll_end()
    def entries(frame):
        rows = [y for y in bands(frame, frame.width-90, paper) if y > 360]
        return rows if len(rows) == 2 else None
    _, (path_y, key_y) = wait_for('preference-fields', entries)
    click(left+30, path_y)
    xdo('type', '--delay', 12, vault)
    click(left+30, key_y)
    subprocess.run(['xdotool', 'type', '--delay', '12', '--file', '-'], input=phrase, check=True, timeout=5)
    xdo('mousemove', '--window', window, 125, 400, 'click', '--repeat', 12, '--delay', 12, 4)
    action = '导出' if creating else '导入'
    prior = None if creating else vault.read_bytes()
    for cancel in (True, False):
        _, point = wait_for('preview', lambda f: pref_button(f, '预览'+action, 0 if creating else 110))
        click(*point)
        review, point = wait_for('confirm', lambda f: pref_button(f, '确认'+action, 110, signal))
        assert settings.read_bytes() == before and not slots.exists()
        assert not vault.exists() if creating else vault.read_bytes() == prior
        assert point[1]+22 < review.height-60
        review.save(out / f'backup-{mode}-review.png')
        if cancel:
            click(*pref_button(review, '取消操作'))
        else:
            click(*point)
    if creating:
        wait_for('exported', lambda f: vault.exists() and pref_button(f, '预览导出'))
        assert vault.read_bytes().startswith(b'CNS1\x01') and vault.stat().st_mode & 0o777 == 0o600
        assert settings.read_bytes() == before
        print('Linux preferences: two explicit pins exported from disconnected light window; cancellation wrote nothing')
    else:
        def applied(frame):
            if json.loads(settings.read_bytes()) != {'mode':'global', 'ipv6':True, 'mixed-port':7201}:
                return None
            # Only the active GLOBAL dock chip uses this white fill in the dark window.
            if pixels(frame, (185, 717, 225, 742), 'ecedef', 8) < 400:
                return None
            return pref_button(frame, '撤销导入', 220)
        frame, point = wait_for('adopted', applied)
        frame.save(out / 'backup-prefs-applied.png')
        assert vault.read_bytes() == prior
        vault.unlink()
        click(*point)
        review, point = wait_for('undo', lambda f: pref_button(f, '确认撤销', 110, signal))
        review.save(out / 'backup-prefs-undo.png')
        click(*point)
        wait_for('restored', lambda f: json.loads(settings.read_bytes()) == json.loads(before)
                 and pixels(f, (140, 717, 179, 742), 'ecedef', 8) > 400 and pref_button(f, '预览导入', 110))
        print('Linux preferences: imported only mode, kept IPv6 and port, dock readback global then rule after media removal and undo')
    assert not slots.exists()


phrase = sys.stdin.buffer.read()
assert len(phrase) == 24
xdo('key', 'alt+4')
wait_for('profile', lambda im: pixels(im, (5, 348, 108, 369), signal, 4) > 900)
if preferences:
    preference_flow()
    sys.exit(0)
open_file_form()
if creating:
    _, y = wait_for('export', row)
    click(left+52, y)
    wait_for('ciphertext', lambda im: vault.is_file() and row(im))
    data = vault.read_bytes()
    assert data.startswith(b'CNS1\x01') and b'Local policy' not in data
    assert vault.stat().st_mode & 0o777 == 0o600 and not list(slots.glob('*/active'))
    print('Linux file backup: created private CNS1 without publishing a checkpoint')
else:
    encoded = vault.read_bytes()
    for cancel in (True, False):
        scroll_end()
        _, y = wait_for('open', row)
        click(left+180, y)
        preview, (x, y) = wait_for('review', lambda frame: decision(frame, False))
        assert y < preview.height//2, 'review opened below the working area'
        assert y+22 < preview.height-60, 'review decision obscured by dock'
        assert pixels(preview, (left, 165, left+365, y-22), '90b5ff', 32) >= 55, 'missing routing comparison'
        assert pixels(preview, (left, 165, left+365, y-22), 'ffaa65', 32) >= 55, 'missing rule comparison'
        # In the wide layout the two DNS rows must not split the last state word.
        assert pixels(preview, (preview.width-185, 185, preview.width-52, y-100), 'ecedef', 42) == 0, 'setting wraps at the edge'
        assert not list(slots.glob('*/active'))
        preview.save(out / 'backup-reviewed.png')
        verify_rule_change(preview, y-22)
        verify_source_range(preview, y-22)
        click(x, y)
        detail, (x, y) = wait_for('detail', lambda frame: decision(frame, True))
        detail.save(out / 'backup-details.png')
        assert not list(slots.glob('*/active'))
        if not cancel:
            click(x, y)
            _, (_, y) = wait_for('collapsed', lambda frame: decision(frame, False))
        click(left+52 if cancel else left+180, y)
        if cancel:
            wait_for('cancel', lambda frame: not row(frame, review=True))
            assert not list(slots.glob('*/active'))
    wait_for('adoption', lambda frame: bool(list(slots.glob('*/active/profile.yaml'))))
    saved, = slots.glob('*/active')
    assert (saved / 'profile.yaml').read_bytes() == (work / 'from.yaml').read_bytes()
    assert (saved / 'profile.yaml.bak').read_bytes() == (work / 'to.yaml').read_bytes()
    assert (saved / 'profile.yaml.sync.json').is_file() and vault.read_bytes() == encoded
    print('Linux rule review: repeated AAB to BAB shows content and order changes on both opens')
    print('Linux source review: source range visible before expanding details on both opens')
    print('Linux file review: summary, expanded details, cancelled, reopened collapsed and explicit hide passed')
    print('Linux file backup: second client cancelled, re-read, adopted and retained its prior version')
