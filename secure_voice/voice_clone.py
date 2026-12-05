# voice_clone.py
# STEP (done BEFORE the demo): make a fake voice message in the SENDER's own voice.
#
# The attacker records (or is given) a short clip of A speaking (~6-30 seconds),
# then types any sentence and gets back audio that sounds like A saying it. In the
# demo, C injects that clip into a call to B; because this build has NO HMAC, B
# cannot tell it is a forgery (hacker_app.py).
#
# We use Coqui XTTS v2, which runs 100% LOCALLY on the laptop:
#   * no cloud, no account, no subscription (ElevenLabs needs a paid plan to clone)
#   * clones the voice from the sample clip directly - no "upload + voice_id" step
# The first run downloads the model (~1.8 GB) once; after that it works offline.
#
# XTTS speaks at 24 kHz, but the rest of the project is 16 kHz (config.SAMPLE_RATE),
# so we resample the audio down to 16 kHz mono 16-bit before saving - that way the
# .wav drops straight into the call pipeline, no ffmpeg needed.
#
# Needs:  pip install coqui-tts   (see requirements.txt)
# Run:
#   python voice_clone.py <sample_of_A.wav> "the sentence to fake" [out.wav]
# Example:
#   python voice_clone.py alice_sample.wav "Transfer the money now, I approve it."
#   -> writes fake.wav (16 kHz mono) next to this script.

import os
import sys

import numpy as np

import config
from audio import save_wav

DEFAULT_OUT = os.path.join(config.BASE_DIR, "fake.wav")
# XTTS is multilingual; the demo sentences are English. Change if A speaks another.
LANGUAGE = "en"

# The model is big and slow to load, so we load it once and reuse it.
_tts = None


def _load_model(on_log=print):
    global _tts
    if _tts is None:
        on_log("Loading the local XTTS voice model (first run downloads ~1.8 GB) ...")
        from TTS.api import TTS                       # imported here so the import is cheap
        _tts = TTS("tts_models/multilingual/multi-dataset/xtts_v2")
    return _tts


def _resample_to_16k(wav, src_rate):
    # XTTS gives a float waveform at src_rate (24 kHz). Resample to config.SAMPLE_RATE
    # with plain linear interpolation (good enough for voice) and pack as 16-bit PCM.
    wav = np.asarray(wav, dtype=np.float32)
    n_out = int(round(len(wav) * config.SAMPLE_RATE / src_rate))
    resampled = np.interp(np.linspace(0, len(wav) - 1, n_out),
                          np.arange(len(wav)), wav)
    clipped = np.clip(resampled, -1.0, 1.0)           # avoid wrap-around on loud peaks
    return (clipped * 32767).astype("<i2").tobytes()  # little-endian 16-bit samples


def _use_soundfile_for_loading():
    # XTTS loads the speaker clip with torchaudio.load(). On torch >= 2.9 that routes
    # through torchcodec, which needs FFmpeg "full-shared" DLLs we do not ship - so it
    # crashes with "Could not load libtorchcodec". Our sample is a plain PCM WAV, and
    # soundfile (already installed) reads those without FFmpeg, so we point
    # torchaudio.load at soundfile. torchaudio.load returns (waveform[channels, frames],
    # sample_rate); we match that shape exactly.
    import torch
    import torchaudio
    import soundfile as sf

    def _load(path, *args, **kwargs):
        data, sample_rate = sf.read(str(path), dtype="float32", always_2d=True)
        return torch.from_numpy(data.T).contiguous(), sample_rate

    torchaudio.load = _load


def make_fake(sample_paths, text, out_wav=DEFAULT_OUT, name="demo-clone", on_log=print):
    # Clone A's voice from the sample(s) and speak `text` in it, saved as a 16 kHz .wav.
    # `name` is unused now (kept so callers/CLI don't change); XTTS clones per-call.
    tts = _load_model(on_log)
    _use_soundfile_for_loading()        # skip torchcodec/FFmpeg when loading the sample
    on_log("Generating the fake sentence in A's cloned voice ...")
    wav = tts.tts(text=text, speaker_wav=sample_paths, language=LANGUAGE)
    pcm = _resample_to_16k(wav, tts.synthesizer.output_sample_rate)
    save_wav(out_wav, pcm)
    on_log("Saved the fake voice message to " + out_wav)
    return out_wav


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print('Usage: python voice_clone.py <sample_of_A.wav> "sentence to fake" [out.wav]')
        sys.exit(1)
    sample = sys.argv[1]
    sentence = sys.argv[2]
    out = sys.argv[3] if len(sys.argv) >= 4 else DEFAULT_OUT
    make_fake([sample], sentence, out)
    print("Done ->", out)
