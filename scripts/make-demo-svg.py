"""Build docs/assets/demo.svg from a captured terminal run of `assay scan alpine:3.19`.

usage: make_demo_svg.py <capture: stderr+stdout as a terminal shows them> <out.svg> <capture date> <build>

Nothing is added to or removed from the capture. Lines longer than the
terminal are wrapped at its width, as a terminal wraps them. The only colors
are the ones the binary itself emits on a terminal (the SEVERITY cell, the
finding count, the counts by severity) plus the shell's own prompt.
"""
import re
import sys
from xml.sax.saxutils import escape

COLS = 136          # the summary line is 134 characters; it stays on one line
CW = 7.83           # advance of a 13px monospace glyph, close enough for layout
LH = 18
X0 = 18
Y0 = 64
DUR = 14

FG = '#c9d1d9'
BAND = {
    'critical': ('#f85149', True),
    'high': ('#f85149', False),
    'medium': ('#d29922', False),
    'low': ('#39c5cf', False),
    'unknown': ('#6e7681', False),
    'none': ('#6e7681', False),
}


def span(text, fill=None, bold=False):
    return (text, fill, bold)


def color_line(line, sev_cols):
    """One captured line -> list of (text, fill, bold) segments."""
    if sev_cols and len(line) > sev_cols[0] and not line.startswith('PACKAGE'):
        a, b = sev_cols
        cell = line[a:b]
        word = cell.strip().split(' ')[0]
        if word in BAND:
            trimmed = cell.rstrip(' ')
            fill, bold = BAND[word]
            return [span(line[:a]), span(trimmed, fill, bold), span(cell[len(trimmed):] + line[b:])]
    m = re.search(r'\d+ finding\(s\)', line)
    if m and 'component(s) seen' in line and not m.group().startswith('0 '):
        return [span(line[:m.start()]), span(m.group(), '#f0f6fc', True), span(line[m.end():])]
    if line.startswith('by severity: '):
        segs = [span('by severity: ')]
        parts = line[len('by severity: '):].split(', ')
        for i, p in enumerate(parts):
            n, word = p.split(' ')
            if n != '0':
                fill, bold = BAND[word]
                segs.append(span(p, fill, bold))
            else:
                segs.append(span(p))
            if i < len(parts) - 1:
                segs.append(span(', '))
        return segs
    return [span(line)]


def wrap(segs):
    """Hard-wrap segments at COLS, the way a terminal does."""
    rows, row, used = [], [], 0
    for text, fill, bold in segs:
        while text:
            room = COLS - used
            piece, text = text[:room], text[room:]
            row.append((piece, fill, bold))
            used += len(piece)
            if used == COLS and text:
                rows.append(row)
                row, used = [], 0
    rows.append(row)
    return rows


def render(row):
    """Segments -> tspans. A run of two or more spaces (a column gap, an
    indent) is not written as spaces: the text after it is placed by its
    column, because renderers differ on whether SVG text keeps repeated
    spaces, and a table whose columns depend on that collapses."""
    out = []
    col = 0
    place = False
    for text, fill, bold in row:
        for piece in re.split(r'( {2,}|^ +)', text):
            if not piece:
                continue
            if piece.strip(' ') == '' and (len(piece) > 1 or col == 0):
                col += len(piece)
                place = True
                continue
            attrs = ''
            if place:
                attrs += ' x="%.1f"' % (X0 + col * CW)
                place = False
            if fill:
                attrs += ' fill="%s"' % fill
            if bold:
                attrs += ' font-weight="bold"'
            out.append('<tspan%s>%s</tspan>' % (attrs, escape(piece)) if attrs else escape(piece))
            col += len(piece)
    return ''.join(out)


def main():
    capture, out_path, when, build = sys.argv[1:5]
    with open(capture, encoding='utf-8', newline='') as f:
        lines = f.read().replace('\r\n', '\n').rstrip('\n').split('\n')

    sev_cols = None
    for line in lines:
        if line.startswith('PACKAGE'):
            sev_cols = (line.index('SEVERITY'), line.index('ALIASES'))

    rows = []
    for line in lines:
        rows.extend(wrap(color_line(line, sev_cols)))

    width = int(X0 * 2 + COLS * CW)
    prompt_y = Y0 + LH * (len(rows) + 2)
    height = prompt_y + 22

    # Timeline: the command types on, then each screen row prints in turn,
    # then the loop holds on the full frame.
    t_typed = 0.121
    t_first, t_last = 0.15, 0.55
    step = (t_last - t_first) / max(1, len(rows) - 1)

    o = []
    o.append('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" '
             'font-family="ui-monospace, SFMono-Regular, \'SF Mono\', Menlo, Consolas, \'Liberation Mono\', monospace" '
             'role="img" aria-label="Terminal recording: assay scan alpine:3.19 prints what it read, a table of 10 findings in Alpine packages, and the counts by severity">'
             % (width, height, width, height))
    o.append('''  <!-- Real output of `assay scan alpine:3.19`: stderr and stdout as a
       terminal shows them, captured %s with %s and replayed as a
       %ds SMIL loop. Nothing is added or left out; a line longer than the
       %d-column terminal is wrapped at its width. The colors are the ones
       the binary emits on a terminal (the SEVERITY cell, the finding
       count, the counts by severity) and the shell's prompt. Generated
       from the capture, not edited by hand.
       Every element's BASE state is the fully-visible frame and the
       animations only override it while they run, so anywhere SMIL does
       not run the image degrades to the complete static screenshot. -->'''
             % (when, build, DUR, COLS))
    o.append('  <rect x="0" y="0" width="%d" height="%d" rx="10" fill="#0d1117"/>' % (width, height))
    o.append('  <rect x="0" y="0" width="%d" height="34" rx="10" fill="#161b22"/>' % width)
    o.append('  <rect x="0" y="24" width="%d" height="10" fill="#161b22"/>' % width)
    o.append('  <circle cx="20" cy="17" r="6" fill="#ff5f56"/>')
    o.append('  <circle cx="40" cy="17" r="6" fill="#ffbd2e"/>')
    o.append('  <circle cx="60" cy="17" r="6" fill="#27c93f"/>')
    o.append('  <text x="%d" y="21" text-anchor="middle" font-size="12" fill="#8b949e">assay</text>' % (width // 2))
    o.append('')
    o.append('  <defs>')
    o.append('    <clipPath id="type1">')
    o.append('      <rect x="18" y="50" width="220" height="20">')
    o.append('        <animate attributeName="width" dur="%ds" repeatCount="indefinite" calcMode="discrete"' % DUR)
    o.append('          values="0;28;56;84;112;140;168;196;220;220"')
    o.append('          keyTimes="0;0.030;0.043;0.056;0.069;0.082;0.095;0.108;%.3f;1"/>' % t_typed)
    o.append('      </rect>')
    o.append('    </clipPath>')
    o.append('  </defs>')
    o.append('')
    o.append('  <g font-size="13" xml:space="preserve" style="white-space: pre" fill="%s">' % FG)
    o.append('    <g clip-path="url(#type1)">')
    o.append('      <text x="18" y="%d"><tspan fill="#7ee787">$</tspan> assay scan <tspan fill="#d2a8ff">alpine:3.19</tspan></text>' % Y0)
    o.append('    </g>')
    for i, row in enumerate(rows):
        body = render(row)
        if not body:
            continue
        t = t_first + step * i
        o.append('    <text x="%d" y="%d">%s<animate attributeName="opacity" dur="%ds" repeatCount="indefinite" '
                 'calcMode="discrete" values="0;1;1" keyTimes="0;%.3f;1"/></text>'
                 % (X0, Y0 + LH * (i + 1), body, DUR, t))
    o.append('    <g>')
    o.append('      <animate attributeName="opacity" dur="%ds" repeatCount="indefinite" calcMode="discrete" values="0;1;1" keyTimes="0;%.3f;1"/>' % (DUR, t_last + 0.03))
    o.append('      <text x="18" y="%d"><tspan fill="#7ee787">$</tspan></text>' % prompt_y)
    o.append('      <rect x="30" y="%d" width="8" height="14" fill="%s">' % (prompt_y - 11, FG))
    o.append('        <animate attributeName="opacity" values="1;1;0;0" keyTimes="0;0.5;0.5;1" dur="1.1s" repeatCount="indefinite"/>')
    o.append('      </rect>')
    o.append('    </g>')
    o.append('  </g>')
    o.append('</svg>')
    with open(out_path, 'w', encoding='utf-8', newline='') as f:
        f.write('\n'.join(o) + '\n')
    print('rows', len(rows), 'size', width, height)


main()
