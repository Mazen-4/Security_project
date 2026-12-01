# voice_clone.py
# STEP (done BEFORE the demo): make a fake voice message in the SENDER's own voice.
#
# The attacker records (or is given) a short clip of A speaking, sends it to the
# ElevenLabs cloud to clone the voice, then types any sentence and gets back audio
# that sounds like A saying it. In the demo, C injects that clip into a call to B;
# because this build has NO HMAC, B cannot tell it is a forgery (hacker_app.py).
#
# We ask ElevenLabs for raw 16 kHz PCM (output_format=pcm_16000), which is EXACTLY
# the format the rest of the project uses, so we can save it straight to a .wav with
# no audio converter (no ffmpeg) needed.
#
# Needs:
#   * an ElevenLabs account on the Starter plan (Instant Voice Cloning is not on the
#     free tier) and its API key in the ELEVENLABS_API_KEY environment variable.
#
# Run:
#   python voice_clone.py <sample_of_A.wav> "the sentence to fake" [out.wav]
# Example:
#   python voice_clone.py alice_sample.wav "Transfer the money now, I approve it."
#   -> writes fake.wav (16 kHz mono) next to this script.

import os
import sys

import requests

import config
from audio import save_wav

API = "https://api.elevenlabs.io/v1"
MODEL = "eleven_multilingual_v2"
DEFAULT_OUT = os.path.join(config.BASE_DIR, "fake.wav")


def _api_key():
    # strip stray quotes too: `setx KEY "sk_..."` sometimes stores the quotes.
    key = os.environ.get("ELEVENLABS_API_KEY", "").strip().strip('"').strip("'")
    if not key:
        raise RuntimeError(
            "ELEVENLABS_API_KEY is not set. In PowerShell run:\n"
            '   setx ELEVENLABS_API_KEY "sk_your_key_here"\n'
            "then open a NEW terminal and try again.")
    return key


def clone_voice(name, sample_paths, on_log=print):
    # Upload one or more voice samples -> ElevenLabs returns a voice_id for the clone.
    on_log("Uploading voice sample(s) to ElevenLabs to clone the voice ...")
    files = [("files", (os.path.basename(p), open(p, "rb"), "audio/wav")) for p in sample_paths]
    try:
        response = requests.post(API + "/voices/add",
                                 headers={"xi-api-key": _api_key()},
                                 data={"name": name}, files=files, timeout=120)
    finally:
        for _, (_, handle, _) in files:
            handle.close()
    if response.status_code == 401:
        # show ElevenLabs' own reason - 401 covers a bad key, a key missing the
        # voices_write permission, AND a free-tier account flagged for cloning.
        raise RuntimeError("ElevenLabs rejected the request (401). Its reason:\n   "
                           + response.text.strip())
    if response.status_code in (402, 403):
        raise RuntimeError("Voice cloning is not allowed on this plan (" + str(response.status_code)
                           + "). Instant Voice Cloning needs the Starter plan.")
    if not response.ok:
        raise RuntimeError("ElevenLabs refused the clone (" + str(response.status_code)
                           + "). Its reason:\n   " + response.text.strip())
    voice_id = response.json()["voice_id"]
    on_log("Voice cloned. voice_id = " + voice_id)
    return voice_id


def speak(voice_id, text, out_wav=DEFAULT_OUT, on_log=print):
    # Turn text into speech in the cloned voice, as raw 16 kHz PCM, saved to a .wav.
    on_log("Generating the fake sentence in the cloned voice ...")
    response = requests.post(
        API + "/text-to-speech/" + voice_id + "?output_format=pcm_16000",
        headers={"xi-api-key": _api_key(), "accept": "audio/pcm", "content-type": "application/json"},
        json={"text": text, "model_id": MODEL}, timeout=120)
    if response.status_code != 200:
        raise RuntimeError("ElevenLabs TTS failed (" + str(response.status_code) + "): "
                           + response.text[:300])
    save_wav(out_wav, response.content)      # response.content is raw 16-bit 16 kHz PCM
    on_log("Saved the fake voice message to " + out_wav)
    return out_wav


def make_fake(sample_paths, text, out_wav=DEFAULT_OUT, name="demo-clone", on_log=print):
    voice_id = clone_voice(name, sample_paths, on_log)
    return speak(voice_id, text, out_wav, on_log)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print('Usage: python voice_clone.py <sample_of_A.wav> "sentence to fake" [out.wav]')
        sys.exit(1)
    sample = sys.argv[1]
    sentence = sys.argv[2]
    out = sys.argv[3] if len(sys.argv) >= 4 else DEFAULT_OUT
    make_fake([sample], sentence, out)
    print("Done ->", out)
