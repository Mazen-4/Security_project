# IEEE Paper — how to use this folder

The finished paper is **`CS401_Secure_Voice_Paper.pdf`** (IEEE conference format, 7 pages).

## Files

| File | What it is |
|------|-----------|
| `CS401_Secure_Voice_Paper.pdf` | **The paper to submit** |
| `paper.html` | The source of the paper (edit this, then rebuild the PDF) |
| `build_pdf.py` | Turns `paper.html` into the PDF using Microsoft Edge |
| `figures/` | All images used by the paper (also reusable in the slides) |
| `results.json` | Every measured number the paper quotes |
| `make_figures.py` | Measures the numbers and draws `fig_histogram.png` + `fig_timing.png` |
| `make_diagrams.py` | Draws `fig_architecture.png` + `fig_protocol.png` |
| `speech_sample.wav` | The speech used for the statistics figure (see note below) |

## Fill in before submitting (search `paper.html` for `TODO`)

- [ ] **Names and e-mails** of both team members (near the top).
- [ ] **Instructor's name** in the Acknowledgment.
- [ ] **Wireshark screenshot**: save it as `figures/fig_wireshark.png`, then replace the
      dashed placeholder box with `<img src="figures/fig_wireshark.png" style="width:100%">`.
- [ ] **UAT table** (Table VIII): after the 3-laptop test, change each `pending` to `Pass`
      (or what really happened).

Open `paper.html` in any text editor (VS Code is fine), make the change, then from the
project root run:

```
secure_voice\.venv\Scripts\python paper\build_pdf.py
```

## (Recommended) Regenerate the statistics with your own voice

`speech_sample.wav` was generated with the Windows text-to-speech voice so the figure
could be made before you had a real recording. To use your own voice, record 30–60 s,
then from the project root run:

```
secure_voice\.venv\Scripts\python paper\make_figures.py path\to\your_voice.wav
```

and copy the new numbers from `results.json` into Section V-B and Table VII of
`paper.html` (they change slightly every run because keys are random and timing varies).
