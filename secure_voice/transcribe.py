# transcribe.py
# Speech-to-text for the ATTACKER: after we decrypt a captured call
# (decrypt_call.py), turn the recovered audio into readable text so C can see
# exactly what A and B said - without sitting and listening to the whole call.
#
# We use faster-whisper: it runs 100% LOCALLY on the laptop (no cloud, no
# account, no subscription), which fits the story of an attacker sitting on an
# isolated Wi-Fi. The first run downloads a small model (~150 MB) once.
#
# The decrypted call is already 16 kHz 16-bit mono PCM (config.SAMPLE_RATE),
# which is EXACTLY what Whisper wants, so no audio conversion is needed.
#
# Needs:  pip install faster-whisper   (see requirements.txt)
# Run:    python transcribe.py captured\18-44-09_decrypted.wav

import sys

# One model, loaded the first time we actually transcribe (keeps import cheap and
# lets the rest of decrypt_call.py run even if faster-whisper isn't installed).
_model = None


def transcribe(wav_path, on_log=print):
    # Return the spoken words in wav_path as one plain-text string.
    global _model
    if _model is None:
        on_log("Loading the local speech-to-text model (first run downloads it) ...")
        from faster_whisper import WhisperModel
        # "base" is accurate enough and small; int8 on CPU runs on any laptop.
        _model = WhisperModel("base", device="cpu", compute_type="int8")

    on_log("Transcribing the decrypted call ...")
    segments, _info = _model.transcribe(wav_path)
    # faster-whisper yields the text in pieces (segments); join them into one line.
    text = " ".join(segment.text.strip() for segment in segments).strip()
    return text


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python transcribe.py <decrypted.wav>")
        sys.exit(1)
    print("Transcript:\n" + transcribe(sys.argv[1]))
