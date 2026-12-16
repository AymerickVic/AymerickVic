#!/usr/bin/env python3
"""Génère assets/console.svg : une session console Cisco IOS, jouée une fois.

Usage : python3 scripts/console.py assets/console.svg [nombre de labs CCNA]
Le workflow console.yml compte les labs du dépôt ccna-labs et relance ce script.
"""
import sys
from html import escape

OUT = sys.argv[1]
LABS = int(sys.argv[2]) if len(sys.argv) > 2 else 0

W = 860
PAD_X = 30
TOP = 44          # hauteur de la barre de titre
LH = 27           # interligne
FS = 17
CHAR_T = 0.065    # secondes par caractère tapé

C = dict(
    bg="#0d1117", bar="#161b22", border="#30363d", title="#8b949e",
    prompt="#7ee787", text="#e6edf3", dim="#8b949e", name="#79c0ff",
    conn="#79c0ff", ospf="#d2a8ff", static="#ffa657",
)

HOST = "MTL-AYMERICK"
parts = []
y = TOP + 34
t = 0.4


def line_y():
    global y
    cur = y
    y += LH
    return cur


def typed(prompt_char, cmd, pause_after=0.25):
    """Prompt visible, puis la commande tapée caractère par caractère."""
    global t
    yy = line_y()
    start = t
    spans = []
    for i, ch in enumerate(cmd):
        at = start + 0.25 + i * CHAR_T
        spans.append(
            f'<tspan visibility="hidden">{escape(ch)}'
            f'<set attributeName="visibility" to="visible" begin="{at:.2f}s" fill="freeze"/></tspan>'
        )
    parts.append(
        f'<g opacity="0"><set attributeName="opacity" to="1" begin="{start:.2f}s" fill="freeze"/>'
        f'<text x="{PAD_X}" y="{yy}" xml:space="preserve">'
        f'<tspan fill="{C["prompt"]}">{HOST}{prompt_char}</tspan>'
        f'<tspan fill="{C["text"]}">{"".join(spans)}</tspan></text></g>'
    )
    t = start + 0.25 + len(cmd) * CHAR_T + pause_after


def out(inner, step=0.16, extra=""):
    """Ligne de sortie qui apparaît d'un coup (fondu court)."""
    global t
    yy = line_y()
    parts.append(
        f'<g opacity="0"{extra}><animate attributeName="opacity" from="0" to="1" '
        f'begin="{t:.2f}s" dur="0.2s" fill="freeze"/>{inner(yy)}</g>'
    )
    t += step
    return yy


def blank():
    line_y()


def txt(x, yy, s, fill, extra=""):
    return f'<text x="{x}" y="{yy}" fill="{fill}" xml:space="preserve"{extra}>{escape(s)}</text>'


# --- la session ---------------------------------------------------------
typed(">", "enable")
typed("#", "show version", 0.3)
out(lambda yy: txt(PAD_X, yy, "Aymerick Victoire", C["name"], ' font-weight="700"'))
out(lambda yy: txt(PAD_X, yy, "Technicien support N2/N3 et réseau", C["text"]))
out(lambda yy: txt(PAD_X, yy, "Montréal, QC · uptime : depuis octobre 2026", C["dim"]), step=0.4)
blank()

typed("#", "show ip route", 0.3)
out(lambda yy: txt(PAD_X, yy, "Codes: C - connected, O - OSPF, S - static, * - candidate default", C["dim"]))
out(lambda yy: txt(PAD_X, yy, "Gateway of last resort is 0.0.0.0 to sécurité-offensive", C["dim"]), step=0.3)
blank()

COLS = (PAD_X, PAD_X + 46, PAD_X + 250, PAD_X + 560)
ROUTES = [
    ("C", C["conn"], "helpdesk", "is directly connected", "fait"),
    ("C", C["conn"], "admin-sys-réseau", "is directly connected", "alternance"),
    ("O", C["ospf"], "ccna-200-301",
     f"[110/{LABS}] via labs" if LABS else "[110/2] via révisions",
     (f"{LABS} lab fait" if LABS == 1 else f"{LABS} labs faits") if LABS else "en cours"),
    ("S*", C["static"], "0.0.0.0/0", "via sécurité-offensive", "le cap"),
]
route_ys = []
for code, col, net, via, note in ROUTES:
    def row(yy, code=code, col=col, net=net, via=via, note=note):
        return (txt(COLS[0], yy, code, col, ' font-weight="700"')
                + txt(COLS[1], yy, net, C["text"])
                + txt(COLS[2], yy, via, C["dim"])
                + txt(COLS[3], yy, "! " + note, C["dim"], ' font-style="italic"'))
    route_ys.append(out(row, step=0.22))

# la route par défaut ressort une fois tout affiché (pas de boucle)
hy = route_ys[-1]
t += 0.35
hl_begin = t
parts.insert(
    len(parts) - 1,
    f'<g opacity="0"><animate attributeName="opacity" from="0" to="1" begin="{hl_begin:.2f}s" '
    f'dur="0.6s" fill="freeze"/>'
    f'<rect x="{PAD_X - 14}" y="{hy - 19}" width="{W - 2 * PAD_X + 4}" height="{LH}" rx="5" '
    f'fill="{C["static"]}" fill-opacity="0.09"/>'
    f'<rect x="{PAD_X - 14}" y="{hy - 19}" width="3" height="{LH}" fill="{C["static"]}"/></g>',
)
t += 0.5
blank()

# prompt final + curseur qui clignote (le seul mouvement qui reste)
yy = line_y()
parts.append(
    f'<g opacity="0"><set attributeName="opacity" to="1" begin="{t:.2f}s" fill="freeze"/>'
    f'<text x="{PAD_X}" y="{yy}"><tspan fill="{C["prompt"]}">{HOST}#</tspan>'
    f'<tspan fill="{C["prompt"]}">▌<animate attributeName="fill-opacity" values="1;1;0;0" '
    f'keyTimes="0;0.5;0.5;1" dur="1.1s" begin="{t + 0.1:.2f}s" repeatCount="indefinite"/></tspan>'
    f'</text></g>'
)

H = y + 4
svg = f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" aria-labelledby="t d">
<title id="t">Aymerick Victoire : technicien support et réseau à Montréal</title>
<desc id="d">Session console Cisco. show version : Aymerick Victoire, technicien support N2/N3 et réseau, Montréal. show ip route : helpdesk et admin système et réseau sont des routes connectées, le CCNA est en cours, la route par défaut mène à la sécurité offensive.</desc>
<style>text{{font-family:ui-monospace,"SF Mono",Menlo,"Cascadia Mono",Consolas,"Liberation Mono",monospace;font-size:{FS}px}}</style>
<rect x="1" y="1" width="{W - 2}" height="{H - 2}" rx="12" fill="{C["bg"]}" stroke="{C["border"]}"/>
<path d="M1 13 a12 12 0 0 1 12 -12 h{W - 26} a12 12 0 0 1 12 12 v{TOP - 13} h-{W - 2} z" fill="{C["bar"]}"/>
<line x1="1" y1="{TOP}" x2="{W - 1}" y2="{TOP}" stroke="{C["border"]}"/>
<circle cx="{PAD_X}" cy="{TOP / 2 + 1}" r="4.5" fill="{C["prompt"]}"><animate attributeName="fill-opacity" values="1;0.35;1" dur="2.4s" repeatCount="1"/></circle>
<text x="{PAD_X + 16}" y="{TOP / 2 + 6}" fill="{C["title"]}" style="font-size:14px">console · 9600 8N1 · {HOST}</text>
{chr(10).join(parts)}
</svg>
'''
open(OUT, "w").write(svg)
print(f"{OUT}: {W}x{H}, fin de l'animation à {t:.1f}s")
