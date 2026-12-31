# Fixtures for the tests of `entangle image`

| File | What it is |
|---|---|
| `image-dehaze.wasm` | The component of `plugins/image-dehaze`, unsigned. Rebuild it with `build.sh`. |
| `image-dehaze.sha256` | The sources that `image-dehaze.wasm` was built from. Written by `build.sh`. |
| `rotated.jpg` | 16 x 8 pixels, left half red, right half blue, with the EXIF orientation 6 (turn right), an EXIF text and an ICC profile that is not a real one. Made with Pillow. |
| `grey.jpg` | 16 x 8 pixels with one grey sample each, left half 60, right half 180, with an ICC profile that is not a real one, for the colour space `GRAY`. Made with Pillow. |
| `cmyk.jpg` | An 8 x 8 CMYK JPEG, which the command refuses. Made with Pillow. |

The build gives the same bytes in every checkout and with every
`CARGO_HOME`: `build.sh` sources
[`scripts/fixture-env.sh`](../../../../scripts/fixture-env.sh). CI compares the
file with a rebuild on x86_64 Linux; a build on another system is not compared.
