# Session modes: LightDM, xinit, and XFCE fallback

StormOS boots into **AuroraDE** on the live medium and on an installed system.
XFCE stays installed and selectable as the fallback desktop.

## 1. LightDM (default in the ISO)

`airootfs/etc/lightdm/lightdm.conf`:

```ini
user-session=aurora-de
autologin-session=aurora-de
```

`user-session` is what the greeter preselects; `autologin-session` is what
autologin starts. Both name the desktop file without its `.desktop` suffix, so
they point at `airootfs/usr/share/xsessions/aurora-de.desktop`
(`Name=AuroraDE`, `Exec=/usr/bin/storm-session`).

The greeter lists **AuroraDE**, **AetherDE** and **XFCE**. XFCE is installed
from the `xfce4` group, so selecting it at the greeter is a real fallback, not
just a config entry.

After installation, Calamares applies the same default twice:

- `airootfs/etc/calamares/modules/displaymanager.conf`:
  `defaultDesktopEnvironment: { executable: storm-session, desktopFile: aurora-de }`
- `shellprocess@aurora` (`shellprocess-aurora.conf`) rewrites
  `user-session`/`autologin-session` in the target's `lightdm.conf` after the
  displaymanager module has run.

## 2. No display manager (xinit)

`storm-session` is a normal X session command; it does not require LightDM.
`startx` with no arguments uses `/etc/skel/.xinitrc`, which execs
`/usr/bin/storm-session`. `xorg-xinit` is in `packages.x86_64`.

```bash
startx
# or explicitly:
startx /usr/bin/storm-session -- -nolisten tcp
```

To make this the default with **no login manager at all**:

1. Disable the display manager:

   ```bash
   sudo systemctl disable --now lightdm.service
   sudo systemctl set-default multi-user.target
   ```

2. Enable getty autologin on tty1 by creating
   `/etc/systemd/system/getty@tty1.service.d/autologin.conf`:

   ```ini
   [Service]
   ExecStart=
   ExecStart=-/usr/bin/agetty --autologin YOURUSER --noclear %I $TERM
   ```

   Enable it with `sudo systemctl enable getty@tty1.service`.

3. In `YOURUSER`'s `~/.bash_profile` (or `~/.zprofile`), start X only on tty1:

   ```bash
   if [ -z "$DISPLAY" ] && [ "$(tty)" = "/dev/tty1" ]; then
       exec startx
   fi
   ```

Keep `lightdm` installed so you can switch back with
`sudo systemctl enable lightdm` and
`sudo systemctl set-default graphical.target`.

## 3. XFCE fallback behaviour

- **At the greeter:** choose the XFCE session from the session menu.
- **From a TTY:** `startx /usr/bin/startxfce4 -- -nolisten tcp`.
- **By config:** set `user-session=xfce` and `autologin-session=xfce` in
  `/etc/lightdm/lightdm.conf`.
- **Automatic:** if the shell exits non-zero (no Electron and no supported
  browser, or a crash before the first window), `storm-session` execs
  `startxfce4` instead of leaving a black screen. A deliberate logout exits
  cleanly and does not trigger this.

## 4. Session processes

`storm-session` starts only the Xfce substrate Aurora needs:

- `xfsettingsd` — XSETTINGS for GTK theme/font/cursor
- `xfwm4` — window manager and compositor
- `xfce4-notifyd` — `org.freedesktop.Notifications`
- a polkit authentication agent, when one is installed
- `stormd` — the Python system bridge on `127.0.0.1:9876`
- `stormui` — the shell; the session ends when it exits

`xfce4-session` and `xfce4-panel` are deliberately not started.

On Arch, `electron` is installed, so `stormui` uses the native borderless
desktop-layer window. On Gentoo (no `electron` atom) the same launcher falls
back to a kiosk Firefox/Chromium window; every panel and app still works
because the UI only speaks HTTP to `stormd`.
