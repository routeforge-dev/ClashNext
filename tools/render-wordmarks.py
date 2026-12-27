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


def glyph(source, character):
    outline = pathops.Path()
    source.draw(outline.getPen())
    # The variable masters can have intersecting contours for individual strokes.
    # Applying a stroke first exposes seams *inside* 终, 端 and the desktop mark.
    outline.simplify(clockwise=True)
    x0, y0, x1, y1 = outline.bounds
    scale = min(0.99, 900 / max(x1 - x0, y1 - y0))
    outline = outline.transform(scale, 0, 0, scale, 500 - scale * (x0+x1)/2, 380 - scale * (y0+y1)/2)
    if character in '终端控制台':
        # Optical sizes: ~1.46 pt at 86 pt and ~1.06 pt at 44 pt.
        boundary = pathops.Path(outline)
        boundary.stroke(34 if character in '终端' else 48, pathops.LineCap.BUTT_CAP, pathops.LineJoin.MITER_JOIN, 2)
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


if __name__ == '__main__':
    build(Path(sys.argv[1]), Path(sys.argv[2]))
