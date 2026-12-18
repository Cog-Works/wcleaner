"""Original 120 BPM, twelve-bar synth cue and synchronized effects, no samples."""

import wave

import numpy as np

RATE = 48000
DURATION = 24


def compose(path):
    rng = np.random.default_rng(451)
    music, fx = np.zeros((2, RATE * DURATION, 2))

    def add(at, sound, pan: float = 0, bus=music):
        start = round(at * RATE)
        dest = bus[start:start + len(sound)]
        dest += sound[:len(dest), None] * np.sqrt([1 - pan, 1 + pan])

    def tspan(length):
        return np.arange(round(length * RATE)) / RATE

    def note(at, key, length, vol, pan, voice='pluck', bus=music):
        t = tspan(length)
        phase = (2 * np.pi * 440 * 2 ** ((key - 69) / 12)) * t
        if voice == 'pad':
            osc = sum(np.sin(phase * detune) for detune in (1, 1.004, .997)) / 3
            env = np.minimum(1, t * 5) * np.minimum(1, (length - t) * 1.9)
        elif voice == 'bass':
            osc = np.tanh(np.sin(phase) + .24 * np.sin(2 * phase) + .17 * np.sin(3 * phase))
            env = (1 - np.exp(-t * 95)) * np.exp(-2.2 * t)
        else:
            osc = np.sin(phase + .5 * np.sin(phase * 2) * np.exp(-14 * t))
            osc += .21 * np.sin(phase * 3.003) * np.exp(-8 * t)
            env = (1 - np.exp(-t * 460)) * np.exp(-5.5 * t / length)
        add(at, vol * osc * env * np.clip((length - t) * 60, 0, 1), pan, bus)

    # G minor / Eb major 7 / Bb add 9 / F 6. The high motif returns in half time.
    chords = [(31, 58, 62, 65, 69), (27, 55, 58, 62, 65),
              (34, 53, 60, 62, 65), (29, 57, 60, 62, 65)]
    for bar, change in enumerate([0, 1, 2, 3, 0, 1, 2, 3, 1, 3, 2, 2]):
        start = bar * 2
        root, *chord = chords[change]
        for i, key in enumerate(chord):
            note(start, key, 2.0 if bar == 11 else 2.36, .052, -.67 + i * .44, 'pad')
        if bar == 11:
            for i, key in enumerate([46, 58, 65, 74, 77]):
                note(22 + i * .052, key, 1.8, .115, (i - 2) * .19)
            break
        sparse = bar in (0, 5, 8, 10)
        for i, cell in enumerate([0, 3, 6, 8, 11, 14] if not sparse else [0, 6, 10]):
            pitch = chord[[1, 3, 2, 0, 3, 1][i]] + (12 if i != 3 else 0)
            note(start + cell * .125, pitch, .72, .101 if i % 2 == 0 else .071, .32 * (-1) ** i)
        for cell in ([0, 8] if sparse else [0, 5, 8, 11, 14]):
            note(start + cell * .125, root + (12 if cell == 11 else 0), .43, .225, 0, 'bass')
        for cell in ([0] if sparse else [0, 6, 8, 14]):
            t = tspan(.33)
            kick = np.sin(2 * np.pi * (49 * t + 2.5 * (1 - np.exp(-36 * t))))
            add(start + cell * .125, .50 * kick * np.exp(-14 * t))
        if not sparse:
            for cell in [4, 12]:
                t = tspan(.17)
                noise = np.diff(rng.normal(size=len(t) + 1))
                snap = np.sin(2 * np.pi * 189 * t) + .45 * noise
                add(start + cell * .125, .125 * snap * np.exp(-30 * t), .09)
            for cell in [2, 5, 7, 10, 13, 15]:
                t = tspan(.08)
                hat = np.diff(rng.normal(size=len(t) + 1)) * np.exp(-65 * t)
                add(start + cell * .125, .038 * hat, -.33 if cell % 2 else .36)

    # Short stereo delay, with a hole before the protected-file reveal.
    for lag, gain in [(.1875, .16), (.375, .10)]:
        n = round(lag * RATE)
        music[n:] += music[:-n, ::-1] * gain
    time = tspan(DURATION)
    music *= (1 - .78 * np.exp(-((time - 10.3) / .32) ** 2))[:, None]
    for at, pan in [(.5, .18), (8.5, -.55), (12.5, .45)]:
        t = tspan(.062)
        click = .21 * np.sin(2 * np.pi * (1450 * t - 5400 * t ** 2)) + .10 * rng.normal(size=len(t))
        add(at, click * np.exp(-121 * t), pan, fx)
        note(at + .034, 79, .2, .112, pan, bus=fx)
    for at, pan, key in [(1, -.6, 72), (1.125, -.2, 74), (1.25, .2, 77), (1.375, .6, 81),
                         (4, 0, 77), (10.5, 0, 82), (14.5, -.4, 77), (14.75, 0, 74),
                         (15, .4, 70), (17.5, 0, 74), (17.625, 0, 77), (17.75, 0, 82),
                         (21.75, 0, 74), (22, .14, 82)]:
        note(at, key, .75, .126, pan, bus=fx)
    for at, length in [(.72, .43), (3.99, .57), (6, .44), (10.25, .38), (14.05, .5),
                       (16.92, .54), (19.04, .44), (21.63, .58)]:
        t = tspan(length)
        sweep = np.convolve(rng.normal(size=len(t)), np.hanning(28) / 14, mode='same')
        sweep *= .20 * np.sin(np.pi * t / length) ** 3
        add(at - length * .65, sweep, -.44, fx)
        add(at - length * .65 + .036, sweep, .44, fx)
    mix = np.tanh(music + fx) * np.clip((DURATION - time[:, None]) * 2, 0, 1)
    with wave.open(str(path), 'wb') as wav:
        wav.setparams((2, 2, RATE, 0, 'NONE', ''))
        wav.writeframes((mix * 32767).astype('<i2').tobytes())
