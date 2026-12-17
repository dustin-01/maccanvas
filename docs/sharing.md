# Clipboard and files

MacCanvas uses macOS Screen Sharing for the desktop and standard SSH/SFTP for
encrypted file transfer. No extra Mac application or Windows helper executable
is installed.

## VNC clipboard

HEVC sessions use the encrypted SSH clipboard described below. Automatic VNC
clipboard sharing is available in the standard VNC modes.

1. Connect to the Mac.
2. Before SSH is connected, click **Copy Mac** in the toolbar to open the Clipboard
   authentication panel and enable **Share plain-text clipboard over VNC**.
3. Use Ctrl+C / Ctrl+V with the default Ctrl-to-Command mapping.

Windows clipboard text is read only when you request a paste, not continuously
monitored. Incoming Mac text is applied while the remote canvas has focus and
the viewer is the foreground window. An incoming update can replace the Windows
clipboard. Pending Mac text is discarded if the Windows clipboard changes first.
Disabling sharing clears the viewer's cached clipboard text.

Standard RFB CutText uses ISO-8859-1 (Latin-1). MacCanvas never guesses that an
unnegotiated server uses UTF-8 and never replaces unsupported characters with `?`.
The Clipboard panel shows whether UTF-8 was negotiated through the documented
Extended Clipboard extension. Text is limited to 1 MiB; images, files, rich text,
embedded NULs, and unsupported formats are not transferred.

VNC clipboard and desktop traffic are not encrypted. Use a trusted network or VPN.
Use the toolbar clipboard buttons for encrypted SSH clipboard access when the Mac does not offer
the UTF-8 VNC extension.

## SSH setup and identity

On the Mac, enable **System Settings > General > Sharing > Remote Login** and
allow your account. Screen Sharing alone does not provide SSH/SFTP.
Keep both services behind a VPN rather than exposing ports 5900 or 22 publicly.

Click **Copy Mac**, **Send Windows**, or **Files** in an active screen-sharing session.
The clipboard buttons open **Clipboard** for authentication when needed. The host is the connected
Mac; the default SSH port is 22. Enter the Mac account login or choose its saved
login. A separate classic VNC password is not an SSH account password.

Both panels share one SSH connection. Clipboard keeps **Copy Mac** and
**Send Windows**, login, and host-key approval in place; it never redirects
to Files. Files contains the browser and transfer controls. Closing a panel
keeps an established SSH session open, so switching panels does not reconnect.

Before any password is read from the vault or sent over SSH:

1. The SSH handshake presents the Mac's host key.
2. An existing pinned key must match. A changed key is blocked, without a bypass.
3. A first-use key requires explicit confirmation. Compare the displayed
   SHA-256 fingerprint on the Mac through a trusted channel.
4. If **Require Windows Hello for saved logins** is enabled in the sidebar, approve the Windows Hello prompt.

For an Ed25519 host key, run this in the Mac's Terminal:

```sh
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256
```

For ECDSA, use `/etc/ssh/ssh_host_ecdsa_key.pub`. The confirmation panel displays
the appropriate command. IP addresses, machine names, and a successful VNC
connection do not replace fingerprint verification.

Pins are public-key fingerprints in `ssh_host_keys` in the profile settings,
not passwords. For a legitimate key rotation, close MacCanvas, independently
verify the replacement on the Mac, back up the settings, and remove only the
matching host/port entry. The next connection will ask you to verify it again.
There is deliberately no “accept changed keys” switch.

## Files

- Browse the Mac account's folders; enter a path directly or use **Up**.
- Choose **Send a file...** to upload to the displayed folder. The optional
  name field lets you choose a different destination name.
- Choose **Receive** beside a file to select a new Windows destination.
- Existing files are never replaced. Folders, symlinks, and special files are
  not transferred or followed as file entries.
- Files are streamed in bounded chunks, with a 1 TiB per-file limit. A folder
  listing is limited to 2,048 entries; enter a smaller subfolder directly.
- Uploads use an owner-only temporary file, optionally fsync it when OpenSSH
  supports that extension, read it back, compare SHA-256, then perform a standard
  non-overwriting SFTP rename.
- Downloads use a local temporary file, check reported size/modification time,
  flush it, and publish it without replacing an existing file.
- Cancel and failure paths attempt to remove their temporary files. A cleanup
  failure is reported with the exact remaining path. Abrupt termination can
  leave a `.maccanvas-*.part` or `.maccanvas-download-*.part` file.

The progress display shows the current phase and effective file-data rate.
The main network graph includes VNC, HEVC/SRTP, and SSH traffic. The VNC bandwidth
target does not throttle SSH transfers.

### Permission denied

SSH login permission and file access are separate. If the Mac allows your home
or Public folder but denies Desktop, Documents or Downloads, check
**System Settings > General > Sharing > Remote Login > Allow full disk access
for remote users** on the Mac. Reconnect SSH after changing that setting.
Also check the folder's **Get Info > Sharing & Permissions** for the SSH account.
MacCanvas cannot override macOS privacy rules or filesystem permissions.

A denied folder leaves SSH connected and keeps the last accessible folder
visible. Enter another path to continue. If the initial home folder is denied,
file sending stays disabled until an accessible folder has been opened.

Downloads produce a SHA-256 receipt of the received stream, not an independently
signed checksum or an APFS snapshot. Avoid transferring a file while another
application is modifying it. A trusted host key authenticates the server; it
does not prove that the server or its filesystem is uncompromised.

## Encrypted SSH clipboard

**Automatically connect clipboard SSH** starts the shared SSH connection when
you connect with a Mac account. **Automatically sync clipboard contents**
tracks the Mac you are viewing and sends a new local copy when MacCanvas
regains focus. The first connection establishes a baseline. Copy or Cut in
the remote view triggers an early check so you can paste in a local app sooner.

Switching Macs checks the outgoing Mac for a last-minute copy. MacCanvas
updates its local clipboard and sends the contents to the selected Mac when
SSH is ready. A newer local copy takes priority over a pending remote read.
If you press Paste during a transfer, MacCanvas waits for the send to finish
while the remote view stays focused.
Both settings are on by default. You can also transfer once with **Copy Mac**
or **Send Windows**.

| Format | SSH clipboard support |
| --- | --- |
| Plain text | Unicode, up to 1 MiB |
| Formatted text | HTML and RTF, including a plain-text fallback when the source app provides one |
| Images | PNG, including macOS TIFF images and Windows clipboard bitmaps converted to PNG |
| Files and folders | Use the **Files** panel for supported file transfers |

The combined clipboard representations are limited to 16 MiB and bitmap images
to 32 megapixels. VNC clipboard sharing remains available for plain text.

Enable **Remote Login** and use the same Mac account as the shared desktop.
Classic VNC password sessions need a separate SSH login. macOS pasteboard
access depends on the logged-in desktop session and its permissions.

Clipboard data travels through SSH standard input and output. Audit events
include direction, byte counts, and outcomes. Helper diagnostics report
allowlisted stages and categories without including clipboard contents.

## Protocol references

- [Apple: Share another Mac's screen, clipboard, and files](https://support.apple.com/guide/mac-help/share-the-screen-of-another-mac-mh14066/mac)
- [RFB protocol: CutText and Extended Clipboard](https://github.com/rfbproto/rfbproto/blob/master/rfbproto.rst#extended-clipboard-pseudo-encoding)
- [Apache Guacamole: VNC clipboard encoding](https://guacamole.apache.org/doc/gug/configuring-guacamole.html#clipboard-encoding)
- [SFTP version 3 specification](https://datatracker.ietf.org/doc/html/draft-ietf-secsh-filexfer-02)
- [Apple NSPasteboard](https://developer.apple.com/documentation/appkit/nspasteboard)
- [iShareScreen: Apple High Performance protocol](https://github.com/renegadelink/iShareScreen/blob/9ab40d3a3151524f954cff9d6239d891197c1705/docs/apple_vnc_rfc.md)

Apple documents richer Mac-to-Mac sharing, but those features are not a portable
standard-RFB file-transfer contract. Extended Clipboard's file-format bit is
reserved, not a defined file-transfer protocol. MacCanvas does not advertise
UltraVNC, TightVNC, or RealVNC vendor file-transfer formats as Apple-compatible.
