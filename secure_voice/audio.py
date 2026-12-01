# audio.py
# Everything about sound: recording from the microphone, playing on the
# speakers, and saving / loading .wav files.
# This file knows NOTHING about encryption or the network.
#
# The audio is kept as raw "PCM" bytes: a long list of 16-bit numbers,
# each number is the loudness of the sound at one moment in time.

import wave
import pyaudio

import config


def record_audio(max_seconds, stop_event=None):
    # Record from the microphone for up to max_seconds.
    # stop_event is an optional "flag" (threading.Event). When the GUI sets
    # this flag (user pressed Stop), the recording ends early.

    p = pyaudio.PyAudio()
    stream = p.open(format=pyaudio.paInt16,       # 16-bit samples (2 bytes)
                    channels=config.CHANNELS,
                    rate=config.SAMPLE_RATE,
                    input=True,                    # input = microphone
                    frames_per_buffer=config.CHUNK)

    # How many chunks fit in max_seconds
    # (16000 samples per second / 1024 samples per chunk = about 15.6 chunks per second)
    total_chunks = int(config.SAMPLE_RATE / config.CHUNK * max_seconds)

    chunks = []
    for i in range(total_chunks):
        # Stop early if the user pressed Stop
        if stop_event is not None and stop_event.is_set():
            break
        chunk = stream.read(config.CHUNK)          # read one small piece of sound
        chunks.append(chunk)

    # Always close the microphone when done
    stream.stop_stream()
    stream.close()
    p.terminate()

    # Join all the small pieces into one long bytes object
    return b"".join(chunks)


# ---------------------------------------------------------------
# LIVE CALL helpers (Advanced version): stream the mic frame by frame, and play
# frames as they arrive, instead of recording one whole message first.
# ---------------------------------------------------------------

def mic_frames(stop_event):
    # A generator: open the microphone and keep yielding one "frame" of audio at a
    # time (FRAME_CHUNKS mic chunks joined together, ~0.5s). Stops when the caller
    # sets stop_event (pressed "Hang up"). Always closes the mic at the end.
    p = pyaudio.PyAudio()
    stream = p.open(format=pyaudio.paInt16,
                    channels=config.CHANNELS,
                    rate=config.SAMPLE_RATE,
                    input=True,
                    frames_per_buffer=config.CHUNK)
    try:
        while not stop_event.is_set():
            chunks = []
            for _ in range(config.FRAME_CHUNKS):
                if stop_event.is_set():
                    break
                chunks.append(stream.read(config.CHUNK))
            if chunks:
                yield b"".join(chunks)
    finally:
        stream.stop_stream()
        stream.close()
        p.terminate()


def open_speaker():
    # Open a speaker stream for playing live frames. Returns (p, stream); pass them
    # to play_frame() for each frame, then close_speaker() when the call ends.
    p = pyaudio.PyAudio()
    stream = p.open(format=pyaudio.paInt16,
                    channels=config.CHANNELS,
                    rate=config.SAMPLE_RATE,
                    output=True)
    return p, stream


def play_frame(stream, audio_bytes):
    # Play one live frame on an already-open speaker stream.
    stream.write(audio_bytes)


def close_speaker(p, stream):
    stream.stop_stream()
    stream.close()
    p.terminate()


def play_audio(audio_bytes):
    # Play raw PCM bytes on the speakers (waits until playing is finished)
    p = pyaudio.PyAudio()
    stream = p.open(format=pyaudio.paInt16,
                    channels=config.CHANNELS,
                    rate=config.SAMPLE_RATE,
                    output=True)                   # output = speakers
    stream.write(audio_bytes)
    stream.stop_stream()
    stream.close()
    p.terminate()


def save_wav(filename, audio_bytes):
    # Save raw PCM bytes as a normal .wav file (can be opened by any media player)
    wav_file = wave.open(filename, "wb")
    wav_file.setnchannels(config.CHANNELS)
    wav_file.setsampwidth(config.SAMPLE_WIDTH)
    wav_file.setframerate(config.SAMPLE_RATE)
    wav_file.writeframes(audio_bytes)
    wav_file.close()


def load_wav(filename):
    # Read a .wav file and return its raw PCM bytes.
    # The file must have the same format we use everywhere (16000 Hz, mono, 16-bit),
    # otherwise it would play at the wrong speed on the other side.
    wav_file = wave.open(filename, "rb")

    if (wav_file.getnchannels() != config.CHANNELS
            or wav_file.getsampwidth() != config.SAMPLE_WIDTH
            or wav_file.getframerate() != config.SAMPLE_RATE):
        wav_file.close()
        raise ValueError("The .wav file must be 16000 Hz, mono, 16-bit")

    audio_bytes = wav_file.readframes(wav_file.getnframes())
    wav_file.close()
    return audio_bytes


def audio_length_seconds(audio_bytes):
    # How long is this audio? (2 bytes per sample, 16000 samples per second)
    return len(audio_bytes) / (config.SAMPLE_WIDTH * config.SAMPLE_RATE)


# ---------------------------------------------------------------
# Quick check of the microphone and speakers.
# Run:  python audio.py
# It records 5 seconds, saves mic_test.wav, then plays it back.
# ---------------------------------------------------------------
if __name__ == "__main__":
    print("Recording 5 seconds... speak now!")
    sound = record_audio(5)
    print("Recorded", round(audio_length_seconds(sound), 1), "seconds")

    save_wav("mic_test.wav", sound)
    print("Saved to mic_test.wav")

    print("Playing it back...")
    play_audio(sound)
    print("Done.")
