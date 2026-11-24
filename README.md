# chomp for Windows (static recompilation)

Pac-Man Battle Royale Chompionship 0.5.12 (Raspberry Pi, armhf) statically recompiled to native Win64 C.
No emulator: every ARM function becomes a C function, and a small runtime (`rt\`) supplies Linux libc,
pthreads, GLUT/OpenGL, ALSA, libjpeg and the cabinet hardware (I/O board, EEPROM, TEST button).

## Build

```powershell
python tools\recomp.py bin\chomp.elf genchomp
```
```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
```

Needs Python 3 and Visual Studio (MSVC x64). Objects and the linked `chomp.exe`/`chomp.pdb` go to
`build\`; the script then installs both into `game\`, next to the assets.

## Run

Run `game\chomp.exe`. Like the original binary it lives in the game folder next to its assets (`art\`,
`sounds\`, ...), and that folder is its working directory wherever it is launched from; the folder can be
moved or renamed. With no arguments it runs as `--no_hub`. `eeprom.bin` (settings and audits) and `rt.log`
are kept in the same folder.

| Key | Action |
|---|---|
| Arrows, Space/Z, 5 | Player 1: stick, push, coin |
| W A S D, Q, 6 | Player 2: stick, push, coin |
| 1 2 3 4 | Operator buttons (select, up, down, back); `1` opens the operator menu, `4` backs out / exits |
| F2 | TEST switch (cabinet self-test / info screen) |
| Alt+Enter / F11 | Toggle fullscreen |
| F12 | Screenshot (`shot_NNN.bmp`) |

Environment: `CHOMP_WINDOWED=1` (stay windowed), `CHOMP_MUTE=1`, `CHOMP_VSYNC=0/1`, `CHOMP_FPS=1`,
`CHOMP_CTL=<file>` (scripted input: lines `k0 <hex>`, `op <hex>`, `test 0|1`),
`CHOMP_SHOT_EVERY=<s>` + `CHOMP_SHOT_DIR=<dir>` (periodic screenshots). Log: `rt.log`.

## Not supported

The mobile-player server (sockets, node.js), the hub serial port, and the USB-stick software update
(it mounts `/dev/sdX1`, unzips with `system()` and reboots). Housekeeping `system()` calls
(xset, cec-client, alsactl, sudo) are logged and skipped.
