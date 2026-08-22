# gadget-patch

Inject the [Frida Gadget](https://frida.re/docs/gadget/) into an APK so it can be instrumented on a non-rooted device over USB. Mostly useful in CTFs, where apps don't have integrity checks.

Completely vibecoded (pretty simple though)

## How to use

### Using Docker (Recommended)

```bash
docker build -t gadgetpatch .
docker run --rm -v "$PWD:/work" gadgetpatch /work/app.apk
docker run --rm -v "$PWD:/work" gadgetpatch /work/app.apk --frida-version 17.17.0
```

Gadget downloads are cached in `/work/.gadget-cache`, so repeat runs are offline.

### Without Docker

```bash
./patch-gadget.sh app.apk
```
