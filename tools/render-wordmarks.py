"""Build the nine-glyph ClashNext display face from Noto Sans SC (SIL OFL 1.1).

Use fonttools 4.59.2 + skia-pathops 0.8.0.post2. No build-time dependencies
are required by the clients: all five hosts share the finished OpenType file.
"""
from pathlib import Path
import sys

from fontTools.fontBuilder import FontBuilder
from fontTools.pens.cu2quPen import Cu2QuPen
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.ttLib import TTFont
import pathops


FAMILY = 'ClashNext Display'
MARKS = '便携终端工业控制台'
# NotoSansSC[wght].ttf, google/fonts ofl/notosanssc at a85815a42757630ce188fdad368c2dfc444d4773.
# Em cells align both rows without negative tracking or native font-leading corrections.

# Optical drawings on a 1000-unit, y-down grid. The original bold master joins
# 纟 to 夂 and closes the return on 而. These gaps have to survive rasterization,
# not merely have disjoint paths. Keep the vertical stems on the same grid.
MOBILE = {
    '终': (
        [(212, 62), (307, 100), (178, 359), (246, 354), (295, 265), (365, 308),
         (212, 548), (342, 531), (347, 625), (85, 670), (55, 597), (113, 546),
         (180, 448), (79, 460), (49, 376), (93, 331)],
        [(57, 775), (352, 707), (362, 802), (76, 884)],
        [(552, 64), (656, 86), (626, 151), (830, 151), (899, 191), (842, 309),
         (748, 432), (843, 486), (954, 525), (898, 618), (787, 565), (673, 499),
         (562, 565), (423, 625), (366, 540), (504, 487), (594, 434), (520, 337),
         (452, 412), (385, 348), (482, 221)],
        [(584, 242), (673, 371), (733, 299), (762, 242)],
        [(607, 589), (709, 628), (811, 684), (749, 758), (649, 705), (546, 663)],
        [(508, 730), (694, 779), (879, 852), (817, 943), (643, 868), (441, 814)],
    ),
    '端': (
        [(141, 78), (231, 49), (279, 160), (188, 187)],
        [(57, 213), (380, 213), (380, 303), (57, 303)],
        [(76, 365), (161, 349), (194, 653), (109, 672)],
        [(267, 340), (358, 355), (302, 695), (374, 677), (385, 771),
         (73, 861), (47, 754), (207, 718)],
        [(417, 96), (510, 96), (510, 238), (624, 238), (624, 49), (719, 49),
         (719, 238), (827, 238), (827, 96), (922, 96), (922, 333), (417, 333)],
        [(399, 383), (951, 383), (951, 475), (710, 475), (684, 553), (930, 553),
         (930, 853), (921, 901), (892, 933), (843, 949), (803, 949), (788, 861),
         (835, 861), (840, 852), (840, 639), (754, 639), (754, 931), (673, 931),
         (673, 639), (622, 639), (622, 931), (541, 931), (541, 639), (493, 639),
         (493, 949), (405, 949), (405, 553), (581, 553), (604, 475), (399, 475)],
    ),
}


def glyph(source, character):
    outline = pathops.Path()
    if character in MOBILE:
        pen = outline.getPen()
        for first, *points in MOBILE[character]:
            pen.moveTo(first)
            for point in points:
                pen.lineTo(point)
            pen.closePath()
        outline = outline.transform(1, 0, 0, -1, 0, 880)
    else:
        source.draw(outline.getPen())
    # The variable masters can have intersecting contours for individual strokes.
    # Applying a stroke first exposes seams *inside* 终, 端 and the desktop mark.
    outline.simplify(clockwise=True)
    x0, y0, x1, y1 = outline.bounds
    scale = min(0.99, 900 / max(x1 - x0, y1 - y0))
    outline = outline.transform(scale, 0, 0, scale, 500 - scale * (x0+x1)/2, 380 - scale * (y0+y1)/2)
    if character in MOBILE or character in '控制台':
        # Optical sizes: ~1.46 pt at 86 pt and ~1.06 pt at 44 pt.
        boundary = pathops.Path(outline)
        boundary.stroke(34 if character in MOBILE else 48, pathops.LineCap.BUTT_CAP, pathops.LineJoin.MITER_JOIN, 2)
        boundary.convertConicsToQuads(0.15)
        # Keep the border inside the ink: two close components must never
        # consume each other's negative space, even on a one-pixel display.
        outline = pathops.op(outline, boundary, pathops.PathOp.INTERSECTION, clockwise=True)
    pen = TTGlyphPen(None)
    outline.draw(Cu2QuPen(pen, 0.35))
    return pen.glyph()


def build(path, destination):
    with TTFont(path) as parent:
        cmap = parent.getBestCmap()
        bold = parent.getGlyphSet(location={'wght': 900})
        heavy = parent.getGlyphSet(location={'wght': 710})
        names = {ord(c): f'uni{ord(c):04X}' for c in MARKS}
        glyphs = {'.notdef': TTGlyphPen(None).glyph()}
        for code, name in names.items():
            source = heavy if chr(code) in '终端控制台' else bold
            glyphs[name] = glyph(source[cmap[code]], chr(code))
        result = FontBuilder(1000, isTTF=True)
        result.setupGlyphOrder(list(glyphs))
        result.setupCharacterMap(names)
        result.setupGlyf(glyphs)
        result.setupHorizontalMetrics({n: (1000, getattr(g, 'xMin', 0)) for n, g in glyphs.items()})
        result.setupHorizontalHeader(ascent=880, descent=-120, lineGap=0)
        result.setupNameTable({
            'familyName': FAMILY, 'styleName': 'Regular', 'fullName': FAMILY + ' Regular',
            'uniqueFontIdentifier': '1.000;ClashNextDisplay-Regular', 'version': 'Version 1.000',
            'psName': 'ClashNextDisplay-Regular', 'copyright': parent['name'].getDebugName(0),
            'licenseDescription': parent['name'].getDebugName(13), 'licenseInfoURL': 'https://openfontlicense.org/',
            'description': 'Modified from Noto Sans SC for the ClashNext two-line display marks. SIL OFL 1.1.'})
        result.setupOS2(sTypoAscender=880, sTypoDescender=-120, sTypoLineGap=0, usWinAscent=880,
                        usWinDescent=120, usWeightClass=400, fsType=0)
        result.setupPost()
        result.setupMaxp()
        result.font['head'].created = result.font['head'].modified = parent['head'].modified
        result.font.recalcTimestamp = False
        result.save(destination)
    with TTFont(destination) as check:
        assert check.getBestCmap() == names
        for name in names.values():
            g = check['glyf'][name]
            assert 24 <= g.xMin < g.xMax <= 976 and -96 <= g.yMin < g.yMax <= 856, name
            print(name, g.numberOfContours, g.xMin, g.yMin, g.xMax, g.yMax)
            if name in ('uni7EC8', 'uni7AEF'):
                # Five and six components respectively. Hollowing each component
                # doubles its contours, including both sides of 夂's inner cutout.
                assert g.numberOfContours == 12, (name, g.numberOfContours)


if __name__ == '__main__':
    build(Path(sys.argv[1]), Path(sys.argv[2]))
