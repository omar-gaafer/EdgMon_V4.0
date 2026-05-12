"""
One-time script to generate alert sound files for EdgeMon.
Produces:
  static/sounds/system_alert.wav  — calm dual-tone beep (system alert)
  static/sounds/ids_alert.wav     — urgent rapid multi-tone siren (IDS alert)
Run once: python generate_sounds.py
"""

import wave
import struct
import math
import os

OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "static", "sounds")
os.makedirs(OUTPUT_DIR, exist_ok=True)

SAMPLE_RATE = 44100


def sine_wave(freq, duration, amplitude=0.5, sample_rate=SAMPLE_RATE):
    """Return a list of 16-bit PCM samples for a sine wave."""
    num_samples = int(sample_rate * duration)
    samples = []
    for i in range(num_samples):
        t = i / sample_rate
        value = amplitude * math.sin(2 * math.pi * freq * t)
        # Apply fade-in/out (5 ms each)
        fade_samples = int(sample_rate * 0.005)
        if i < fade_samples:
            value *= i / fade_samples
        elif i > num_samples - fade_samples:
            value *= (num_samples - i) / fade_samples
        samples.append(int(value * 32767))
    return samples


def silence(duration, sample_rate=SAMPLE_RATE):
    return [0] * int(sample_rate * duration)


def write_wav(filename, samples, sample_rate=SAMPLE_RATE):
    path = os.path.join(OUTPUT_DIR, filename)
    with wave.open(path, "w") as wf:
        wf.setnchannels(1)          # Mono
        wf.setsampwidth(2)          # 16-bit
        wf.setframerate(sample_rate)
        packed = struct.pack(f"<{len(samples)}h", *samples)
        wf.writeframes(packed)
    print(f"  Created: {path}")


# ── System Alert: two gentle ascending beeps (880 Hz → 1100 Hz) ──────────────
def make_system_alert():
    beep1 = sine_wave(freq=880,  duration=0.18, amplitude=0.45)
    gap   = silence(0.08)
    beep2 = sine_wave(freq=1100, duration=0.22, amplitude=0.50)
    tail  = silence(0.10)
    samples = beep1 + gap + beep2 + tail
    write_wav("system_alert.wav", samples)


# ── IDS Alert: rapid urgent 4-pulse siren (alternates 1400 Hz / 1800 Hz) ─────
def make_ids_alert():
    pattern = []
    freqs = [1400, 1800, 1400, 1800]
    for i, freq in enumerate(freqs):
        pulse = sine_wave(freq=freq, duration=0.12, amplitude=0.70)
        pattern += pulse
        if i < len(freqs) - 1:
            pattern += silence(0.04)
    # Add a short final escalation chirp
    chirp_samples = int(SAMPLE_RATE * 0.10)
    chirp = []
    for j in range(chirp_samples):
        t = j / SAMPLE_RATE
        freq_sweep = 1800 + (j / chirp_samples) * 600   # sweeps to 2400 Hz
        val = 0.75 * math.sin(2 * math.pi * freq_sweep * t)
        fade = min(1.0, (chirp_samples - j) / (SAMPLE_RATE * 0.005))
        chirp.append(int(val * fade * 32767))
    pattern += silence(0.04) + chirp + silence(0.10)
    write_wav("ids_alert.wav", pattern)


if __name__ == "__main__":
    print("Generating EdgeMon alert sounds...")
    make_system_alert()
    make_ids_alert()
    print("Done. Files saved to static/sounds/")
