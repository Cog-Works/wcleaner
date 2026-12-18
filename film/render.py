"""Render the WCleaner launch film. All timings are seconds on a 60 Hz timeline."""

import argparse
import io
import math
import random
import subprocess
import tempfile
from functools import lru_cache
from pathlib import Path

import numpy as np
from fontTools.ttLib import TTFont
from PIL import Image, ImageDraw, ImageFont

from score import DURATION, compose

ASSETS = Path(__file__).resolve().parents[1] / 'site' / 'assets'
FPS = 60
ORANGE, CREAM, GRAY, MINT = '#ff803e', '#faf9f6', '#b5b5c3', '#63efb1'
INK, CARD, LINE = '#101013', '#19191e', '#39393f'
NAMES = ['Cache folder', 'Setup log', 'Registry key', 'Shared library']
PATHS = [r'AppData\Local\Orbit\Cache', r'Temp\Orbit\setup.log', r'HKCU\Software\Orbit', 'Used by other apps']
FONT_BYTES = io.BytesIO()
face = TTFont(ASSETS / 'space-grotesk.woff2')
face.flavor = None
face.save(FONT_BYTES)


def unit(x):
    return max(0., min(1., x))


def ease(t, start, duration):
    u = unit((t - start) / duration)
    return u * u * (3 - 2 * u)


def arrive(t, start, duration):
    return 1 - (1 - unit((t - start) / duration)) ** 4


def lerp(a, b, u):
    return a + (b - a) * u


@lru_cache(maxsize=140)
def font(size, weight):
    f = ImageFont.truetype(io.BytesIO(FONT_BYTES.getvalue()), size)
    f.set_variation_by_axes([weight])
    return f


def sprites():
    icons = {}
    for name in ['wcleaner', 'shield', 'restore', 'cleanup', 'grid']:
        icons[name] = Image.open(ASSETS / (name + '.png')).convert('RGBA')
    for name in ['folder', 'log', 'key', 'shared', 'orbit', 'vault']:
        im = Image.new('RGBA', (48, 48))
        d = ImageDraw.Draw(im)
        box, poly = d.rectangle, d.polygon
        if name == 'folder':
            poly([(2, 7), (17, 7), (22, 12), (43, 12), (43, 40), (2, 40)], '#e98723')
            d.line([(3, 34), (3, 8), (16, 8), (21, 13), (42, 13)], '#ffe884', 2)
            box((6, 16, 40, 32), '#fffde4')
            poly([(2, 40), (6, 20), (46, 20), (42, 40)], '#ffce33')
            poly([(3, 39), (5, 33), (43, 29), (42, 39)], '#ffaf22')
            d.line([(3, 38), (7, 21), (45, 21)], '#fff495', 2)
        elif name == 'log':
            poly([(8, 3), (29, 3), (40, 14), (40, 45), (8, 45)], '#89a2d4')
            poly([(8, 3), (28, 3), (38, 14), (38, 42), (8, 42)], '#fff8e8')
            poly([(28, 3), (28, 14), (39, 14)], '#b8ccf0')
            for y in (18, 23, 28, 33):
                box((13, y, 33 if y < 33 else 26, y + 1), '#9eb7da')
        elif name in ('key', 'shared'):
            colors = ('#9bdaff', '#3a94fa', '#3851bf') if name == 'key' else ('#ddc4ff', '#aa80fc', '#6441ae')
            for x, y in [(12, 23), (35, 23), (24, 29), (24, 8)]:
                poly([(x-10, y), (x, y-5), (x+10, y), (x, y+5)], colors[0])
                poly([(x-10, y), (x, y+5), (x, y+16), (x-10, y+11)], colors[1])
                poly([(x, y+5), (x+10, y), (x+10, y+11), (x, y+16)], colors[2])
        elif name == 'orbit':
            d.rounded_rectangle((2, 2, 45, 45), 10, '#5840ba')
            d.rounded_rectangle((2, 2, 45, 42), 10, '#926bf2', '#cdbaff', 2)
            d.ellipse((12, 10, 35, 33), '#372774', '#e9dfff', 2)
            d.line([(5, 33), (7, 30), (39, 13), (42, 13), (35, 20), (14, 32), (5, 33)], '#ffda75', 3)
            box((33, 7, 35, 13), CREAM)
            box((31, 9, 37, 11), CREAM)
        else:
            box((5, 7, 42, 42), '#29825e')
            box((5, 7, 42, 38), '#47d59c')
            box((3, 5, 44, 14), '#83ffd2')
            box((5, 14, 42, 17), '#209776')
            box((17, 22, 30, 26), '#195649')
        icons[name] = im
    return icons


ART = sprites()
FILES = ['folder', 'log', 'key', 'shared']
COLORS = ['#ffcc3b', '#fffae9', '#73bcff', '#be93ff']


class Canvas:
    def __init__(self, width):
        self.ratio = width / 1920
        self.size = (width, round(width * 9 / 16))
        # A fixed dark field with pinpoints, warmed only behind the subject.
        yy, xx = np.mgrid[-1:1:270j, -1:1:480j]
        light = np.exp(-3.6 * (xx ** 2 + (yy - .15) ** 2))
        field = np.array([15, 15, 19]) + light[:, :, None] * [28, 10, 4]
        self.bg = Image.fromarray(field.astype('uint8')).resize(self.size, Image.Resampling.BILINEAR)
        dots = ImageDraw.Draw(self.bg)
        for x in range(0, 1920, 40):
            for y in range(0, 1080, 40):
                dots.rectangle(self.coords(x, y, x + 1, y + 1), '#393237')
        rng = random.Random(301)
        self.particles = [(rng.random(), rng.random(), rng.random(), rng.random()) for _ in range(260)]
        self.fragments = {}
        for name in ('orbit', 'wcleaner'):
            tiny = ART[name].resize((48, 48))
            self.fragments[name] = [(x - 23.5, y - 23.5, tiny.getpixel((x, y))[:3], rng.random(), rng.random())
                                    for y in range(48) for x in range(48) if tiny.getpixel((x, y))[3] > 100]

    def coords(self, *args):
        return tuple(round(a * self.ratio) for a in args)

    def rect(self, x, y, w, h, col, radius: float = 0, edge=None, line=2):
        self.d.rounded_rectangle(self.coords(x, y, x+w, y+h), round(radius*self.ratio),
                                 col, edge, max(1, round(line*self.ratio)))

    def text(self, words, x, y, size: float = 68, color=CREAM, weight=550, anchor='mm'):
        f = font(max(1, round(size*self.ratio)), weight)
        self.d.text(self.coords(x, y), words, font=f, fill=color, anchor=anchor)

    def icon(self, name, x, y, w):
        if w < 2:
            return
        image = ART[name]
        h = w * image.height / image.width
        method = Image.Resampling.LANCZOS if name == 'wcleaner' else Image.Resampling.NEAREST
        patch = image.resize(self.coords(w, h), method)
        self.im.paste(patch, self.coords(x-w/2, y-h/2), patch)

    def logo(self, x, y, scale: float = 1):
        self.icon('wcleaner', x-314*scale, y, 171*scale)
        self.text('WCleaner', x+99*scale, y-4*scale, 135*scale, weight=700)

    def pointer(self, x, y, click):
        if 0 < click < .36:
            r = 18 + 70 * arrive(click, 0, .36)
            self.d.ellipse(self.coords(x-r, y-r, x+r, y+r), outline=ORANGE,
                           width=max(1, round((1-click/.36)*7*self.ratio)))
        k = 1 - .17 * max(0, 1-abs(click)/.09)
        shape = [(0, 0), (4, 67), (21, 51), (36, 81), (50, 74), (35, 45), (60, 43)]
        self.d.polygon([self.coords(x+k*a, y+k*b) for a, b in shape], CREAM, '#080810',
                       width=max(1, round(4*self.ratio)))

    def burst(self, name, x, y, width, amount):
        # Map each source pixel to its own curved path, then reverse for the signature.
        if amount <= 0:
            self.icon(name, x, y, width)
            return
        if amount >= 1:
            return
        for dx, dy, rgb, delay, speed in self.fragments[name]:
            q = unit((amount - delay*.22) / .78)
            a = math.atan2(dy, dx) + q * 1.7
            dist = (220 + speed*1010) * q ** 1.5
            px = x + dx*width/48 + math.cos(a)*dist
            py = y + dy*width/48 + math.sin(a)*dist
            r = width/82*(1-q*q)
            if r > .6:
                self.d.rectangle(self.coords(px-r, py-r, px+r, py+r), rgb)

    def sweep(self, t, at):
        # A stepped scan front wipes between scenes, opaque at the editorial cut.
        if abs(t-at) >= .32:
            return
        for i in range(27):
            x = 960 + (t-at)*9350 + self.particles[i][0]*240 - 120
            y = i * 40
            self.rect(x-1150, y, 2290, 40, '#ec5521')
            self.rect(x-1060, y, 2150, 40, '#51291e')
            self.rect(x-1010, y, 2070, 40, '#291b1b')
            self.rect(x+985, y, 105, 40, ORANGE)
            self.rect(x+1090, y, 26, 40, '#ffca79')

    def opening(self, t):
        if t < .9:
            exit_q = ease(t, .5, .38)
            self.burst('orbit', 960, 343, 288 + 47*arrive(t, -.1, .56), ease(t, .5, .4))
            self.text('Orbit Editor', 960, 561 + exit_q*600, 72, weight=650)
            w = 400 - 28*max(0, 1-abs(t-.5)/.08)
            y = 732 + exit_q*580
            self.rect(960-w/2, y-61, w, 122, ORANGE, 24)
            self.text('Uninstall', 960, y-3, 55, INK, 700)
            u = ease(t, -.1, .58)
            self.pointer(1460-395*u, 1020-264*u+exit_q*500, t-.5)
        if t < .78:
            return
        title_in = arrive(t, .78, .4)
        if t < 3.83:
            if t < 2.38:
                self.text('App uninstalled.', 960, 291 + 110*(1-title_in) - 700*ease(t, 2.18, .2), 102)
            else:
                self.text('What stayed behind?', 960, 291-380*(1-arrive(t, 2.38, .32)), 96)
        else:
            self.logo(960, 268, .92)
            self.text('Windows uninstaller', 960, 392, 48, GRAY)
        for i, (name, label) in enumerate(zip(FILES, NAMES, strict=True)):
            v = arrive(t, .82+i*.114, .68)
            x = lerp(960, 345+i*410, v)
            y = lerp(350, 603, v) + 12*math.sin(3*t+i)
            if t > 3.83:
                y += 42
            self.icon(name, x, y, 192*v)
            if t >= 2.38:
                self.text(label, x, 806+500*(1-arrive(t, 2.38+.07*i, .42)), 45,
                          COLORS[i] if t < 3.83 or t >= 4.24+.35*i else GRAY)
        if 3.83 < t < 5.97:
            x = -70+2060*ease(t, 4, 1.7)
            for j in range(15):
                self.rect(x-j*4, 489+j*6, 4, 310-j*12, (254-13*j, 169-10*j, 87-4*j))
            self.rect(x, 480, 5, 328, '#ffedb7')
        self.sweep(t, 3.83)

    def demo(self, t):
        # Editorial enlargement of the website's Orbit Editor sample, not a desktop capture.
        focus = ease(t, 7.25, .68) - ease(t, 9.22, .58)
        protect = ease(t, 9.8, .57) - ease(t, 11.53, .45)
        zoom = 1 + .24*focus
        left, top = 960-640*zoom, 540-456*zoom + 75*focus
        def xy(x, y):
            return left+x*zoom, top+y*zoom

        def text(s, x, y, size, color=CREAM, weight=550, anchor='lm'):
            self.text(s, *xy(x, y), size*zoom, color, weight, anchor)

        def box(x, y, w, h, color, radius=0, outline=None):
            self.rect(*xy(x, y), w*zoom, h*zoom, color, radius*zoom, outline)

        plan = t >= 12.67
        summary_slide = arrive(t, 12.67, .64) if plan else 0.
        if protect < 1:
            self.rect(left, top + 1100*protect, 1280*zoom, 912*zoom, CARD, 36, LINE)
            text('Cleanup preview', 54, 57-300*protect, 42)
            text('Sample data', 1220, 57-300*protect, 35, ORANGE, anchor='rm')
            box(0, 113-300*protect, 1280, 2, LINE)
            text('Your cleanup plan' if plan else 'Orbit Editor', 54, 185-520*protect, 56, weight=650)
        selected = t >= 8.5
        for i, name in enumerate(FILES):
            if i == 3 and plan:
                continue
            intro = arrive(t, 5.95 + i*.095, .55)
            y = 306 + i*137
            off = 1460*(1-intro) + (i%2*2-1)*1810*protect
            if plan:
                off -= 68*arrive(t, 12.67+.095*i, .54)
            checked = i in (0, 2) or (i == 1 and selected)
            if not plan:
                box(54+off, y-20, 41, 41, ORANGE if checked else '#28282e', 7, ORANGE if checked else '#60616c')
                if checked:
                    self.d.line([self.coords(*xy(x+off, y+j)) for x, j in [(62, 0), (72, 9), (88, -10)]],
                                INK, max(2, round(6*zoom*self.ratio)))
            icon_x, icon_y = xy(165 + (0 if i == 3 else off), y)
            if i == 3:
                icon_x = lerp(icon_x, 960, protect)
                icon_y = lerp(icon_y, 557, protect)
            self.icon(name, icon_x, icon_y, 83*zoom + (282*protect if i == 3 else 0))
            text(NAMES[i], 240+off, y-25, 42)
            text(PATHS[i], 240+off, y+26, 32, GRAY)
            text(['32 MB', '450 KB', '—', 'Protected'][i], 1222+(0 if plan else off), y, 38,
                 MINT if i == 3 else GRAY, anchor='rm')
            box(54+(0 if plan else off), y+68, 1172, 2, LINE)
        if plan:
            box(54, 702, 1172*ease(t, 12.85, .71), 97, '#34251f', 16)
        text('3 selected · 32.45 MB' if selected else '2 selected · 32 MB',
             54+32*summary_slide, 836-88*summary_slide+500*protect, 43, ORANGE if selected else CREAM)
        if not plan:
            box(863, 786+500*protect, 361, 96, ORANGE, 18)
            text('Review plan', 1044, 832+500*protect, 42, INK, 700, 'mm')
            if 7.2 < t < 9.7:
                u = ease(t, 7.22, 1.16)
                self.pointer(*xy(1550-1476*u, 706-262*u+500*ease(t, 8.85, .64)), t-8.5)
            if t > 11.7:
                u = ease(t, 11.75, .7)
                self.pointer(*xy(1400-302*u, 1100-250*u), t-12.5)
        if protect > 0:
            reveal = ease(protect, .66, .34)
            self.text('Shared files stay put.', 960, 239-340*(1-reveal), 94)
            self.icon('shield', 1090, 660, (179+11*math.sin((t-10.33)*5))*arrive(t, 10.32, .32)*reveal)
            self.text('Used by other apps', 960, 860+370*(1-reveal), 55, MINT)

    def backup(self, t):
        returning = ease(t, 16.68, .86)
        self.text('Back up before cleanup.' if t < 16.6 else 'Restore a single file.', 960,
                  204-320*(ease(t, 16.38, .22) if t < 16.6 else 1-arrive(t, 16.6, .39)), 90)
        self.icon('vault', 960, 772, 316)
        if t < 16.62:
            for i, name in enumerate(FILES[:3]):
                x0 = 520 + i*440
                start = 14.47 + i*.25
                q = ease(t, start, .76)
                if q < 1:
                    self.icon(name, lerp(x0, 960, q), 431+q*285-106*math.sin(q*math.pi), 166*(1-q))
                for a, b, c, e in self.particles[i*70:i*70+70]:
                    u = unit((t-start-.24*a)/.79)
                    if 0 < u < 1:
                        x = lerp(x0, 960, u) + (b-.5)*240*math.sin(math.pi*u)
                        y = 431 + 264*u - 205*c*math.sin(math.pi*u)
                        self.rect(x, y, 6+12*e, 6+12*e, COLORS[i])
            if t >= 15.65:
                a = arrive(t, 15.65, .37)
                self.icon('shield', 960, 429, 158*a)
                self.text('Verified backup', 960, 552+660*(1-a), 47, MINT)
        else:
            for a, b, c, e in self.particles:
                u = unit((t-16.72-.31*a)/.93)
                if 0 < u < 1:
                    x = 960+math.sin(u*math.pi)*(b-.5)*780
                    y = 708-291*u-210*c*math.sin(u*math.pi)
                    self.rect(x, y, 4+10*e, 4+10*e, COLORS[1])
            self.icon('log', 960, 713-310*returning+9*math.sin(4*t), 184*returning)
            self.text('setup.log', 960+1240*(1-arrive(t, 17.35, .46)), 543, 50, MINT)
            self.icon('restore', 1098, 421, 91*arrive(t, 17.54, .47))

    def ending(self, t):
        if t < 21.4:
            self.icon('grid', 960, 485, 1160)
            shrink = 1 - ease(t, 20.96, .44)
            self.icon('cleanup', 960, 412+14*math.sin(t*4), (828+46*ease(t, 19, 2))*shrink)
            if t < 20.04:
                self.text('Uninstall apps.', 960, 898+390*ease(t, 19.9, .14), 96)
            else:
                self.text('Keep control.', 960, 898+335*(1-arrive(t, 20.04, .26))+400*(1-shrink), 99, ORANGE)
        else:
            a = arrive(t, 21.96, .75)
            self.burst('wcleaner', 960-314*a, 487, 171, .77*(1-ease(t, 21.4, .56)))
            self.text('WCleaner', 1059+1330*(1-a), 483, 135, weight=700)
            self.text('Free & open source for Windows', 960, 657+600*(1-arrive(t, 22.1, .65)), 54, GRAY)

    def frame(self, index):
        t = index / FPS
        self.im = self.bg.copy()
        self.d = ImageDraw.Draw(self.im)
        if t < 6:
            self.opening(t)
        elif t < 14:
            self.demo(t)
        elif t < 19:
            self.backup(t)
        else:
            self.ending(t)
        for at in (6, 14, 19):
            self.sweep(t, at)
        return self.im


def render(output, width, start, end):
    canvas = Canvas(width)
    first, last = round(start*FPS), round(end*FPS)
    with tempfile.TemporaryDirectory() as work:
        audio = Path(work) / 'cue.wav'
        compose(audio)
        args = ['ffmpeg', '-v', 'error', '-n', '-f', 'rawvideo', '-pixel_format', 'rgb24',
                '-video_size', f'{width}x{canvas.size[1]}', '-framerate', str(FPS), '-i', 'pipe:0',
                '-ss', str(first/FPS), '-t', str((last-first)/FPS), '-i', str(audio),
                '-vf', 'scale=out_color_matrix=bt709:out_range=tv,format=yuv420p,setsar=1,'
                'setparams=range=limited:color_primaries=bt709:color_trc=bt709:colorspace=bt709',
                '-c:v', 'libx264', '-preset', 'fast', '-threads', '6', '-crf', '17', '-g', '120',
                '-x264-params', 'colorprim=bt709:transfer=bt709:colormatrix=bt709:range=tv',
                '-c:a', 'aac', '-ar', '48000', '-b:a', '192k', '-af', 'volume=3.4dB,alimiter=limit=0.80:level=false:latency=true',
                '-movflags', '+faststart+write_colr', str(output)]
        with subprocess.Popen(args, stdin=subprocess.PIPE) as encoder:
            if encoder.stdin is None:
                raise RuntimeError('Could not open video pipe')
            for index in range(first, last):
                encoder.stdin.write(canvas.frame(index).tobytes())
            encoder.stdin.close()
            if encoder.wait():
                raise RuntimeError('Video encode failed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--width', type=int, choices=(640, 960, 1920), default=1920)
    parser.add_argument('--start', type=float, default=0)
    parser.add_argument('--end', type=float, default=DURATION)
    options = parser.parse_args()
    if not 0 <= options.start < options.end <= DURATION or options.output.exists():
        parser.error('Use a new output path and a valid time range.')
    render(options.output, options.width, options.start, options.end)
