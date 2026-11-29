# Remote Desktop Production Readiness

## Scope and baseline

Repository baseline: commit `e7db77d` on branch `v_2.0.0`.

The work is limited to the existing Remote Desktop broker, session agent, Setup provisioning, viewer and Remote Desktop regression coverage. Existing Endpoint Protection, File Manager, licensing trust, authentication, navigation and unrelated application code are not part of this implementation.

## Implementation assessment

The repository previously contained V110, a managed-only, signed-in, view-only desktop preview. It used GDI/JPEG capture over bounded named-pipe polling and explicitly lacked keyboard/mouse control, high-performance capture, WebSocket streaming and pre-login access.

This implementation adds a separate administrator-approved full-control policy and HMAC-authenticated named-pipe input channel. Full control is enabled on connection only when the viewing and control approvals name the same Windows account; otherwise the session starts view-only. The browser can switch modes during a session. Mouse movement, buttons, wheel, keyboard virtual keys and Unicode text use documented Windows `SendInput` APIs. The agent attempts to release remotely held inputs when control or the session ends.

## Implemented functionality

- Managed HTTPS-only desktop connection.
- Separate view-only and full-control setup approval markers.
- Server-side continuous session and agent verification.
- Authenticated, replay-bounded local input IPC.
- Mouse move, left/right/middle buttons, wheel and horizontal wheel input.
- Keyboard virtual-key input and Unicode text input.
- A Send keys menu in the desktop toolbar, including fullscreen, for common Windows shortcuts. Ctrl+Alt+Del is unavailable because secure-attention and secure-desktop access are not implemented.
- Input cleanup when the desktop session ends.
- Existing standalone viewer, fullscreen, floating toolbar and display preferences.
- HMAC-authenticated, monotonic frame and input IPC sequences.
- Existing explicit setup revocation and automatic startup policy.
- Individual monitor selection by the existing GDI/JPEG capture engine.
- Automatic JPEG width based on the viewing window, with a 480–1920 pixel limit; this does not change Windows display settings.
- Bounded plain-text clipboard set/read under separate full-control authorization.
- Remote Desktop-specific audit action classification in the existing audit/user-audit pipeline. Successful keyboard and mouse activity produces one input-start event per desktop session instead of an event for every request; failed input and clipboard operations remain audited.
- Preliminary development HTTP setting under **Developer Options**; the viewer still requires HTTPS and the bypass has not been validated end to end.

## Security architecture

- Browser authorization remains in the existing LinkScope administrator/MFA/license gate.
- Full control is disabled unless a protected Windows account control marker exists.
- The agent verifies the core SID and the approved interactive account.
- Input IPC is restricted to the core service SID and the approved interactive account.
- Every input message is length-bounded and HMAC-authenticated.
- Lease requests use a bounded replay window; authenticated agent IPC uses monotonic sequences.
- The agent attempts to release remotely held mouse buttons and keys on disconnect or when control is disabled.
- Secure desktop, UAC and Winlogon boundaries are not bypassed.
- No password storage, automatic logon, service elevation or protected-process injection is implemented.

## Windows session handling

The session state machine remains based on WTS console state and active desktop verification. Signed-in, unlocked sessions can be detected. Locked, inactive, signed-out and unavailable consoles are refused.

Pre-login access is intentionally blocked. The existing in-session agent cannot capture Winlogon or the secure desktop. Supporting those screens requires a separately designed and reviewed console provider.

Windows does not treat ordinary injected Ctrl+Alt+Del keystrokes as a secure attention sequence. The documented [SendSAS API](https://learn.microsoft.com/en-us/windows/win32/api/sas/nf-sas-sendsas) requires a suitable service or signed UIAccess application and an explicitly enabled Windows policy. The resulting [Winlogon desktop](https://learn.microsoft.com/en-us/windows/win32/winstation/desktops) has restricted access; the existing agent stops when the input desktop is not Default. Supporting that screen would require a separately designed and reviewed privileged component, explicit authorization and native security testing. No policy or privilege changes are made here.

## Desktop agent setup

Automatic Setup includes a desktop agent deployment step. To update only the agent, use **Advanced / manual → Install / update desktop agent**. Close running desktop agents in all Windows sessions before deployment; Setup retains the existing unattended-access approval. Afterward, start the agent in the approved account and refresh Remote Desktop readiness. The approved agent also starts at that account's next sign-in; Setup does not start it immediately. It uses a GUI-subsystem executable, so no console window is opened. Its notification-area icon (possibly in Windows' overflow area) shows waiting or sharing status and offers **Open desktop viewing** and **Stop and close**. Approval is configured separately under **Unattended desktop policy**. Broker and agent updates must be deployed together for monitor selection and mouse mapping.

The service-verification permissions and deployment changes still require end-to-end testing against the installed Windows service.

## Performance and session duration

The viewer sends JPEG-compressed full frames; the custom profile exposes JPEG quality, and automatic mode adapts image width to capture and backpressure. Additional ZIP-style compression of JPEG frames is not used. The target frame rate is configurable up to 30 FPS, but actual throughput depends on capture, encoding, decoding and the network; 30 FPS has not been demonstrated end to end. WSS limits outstanding frames and the browser discards superseded frames. Its displayed decode time is not network latency. HTTP polling fallback is capped at 10 FPS to leave capacity for input and other requests under the existing per-client request limit.

In fullscreen, the bottom status strip is hidden and the toolbar's show/hide control displays the current frame rate and JPEG payload throughput. **Connection options → Display → Show fullscreen toolbar statistics** controls the toolbar figures independently; use **Save preferences** to keep the choice. Throughput is not a network speed test and excludes protocol overhead.

Administrators can set a maximum session duration of 1–1440 minutes (default 60) for new connections. The existing LinkScope sign-in can expire sooner, including its eight-hour absolute limit; the viewer then requires signing in again and reconnecting. The current broker and agent changes must be deployed together, and no deployment of these performance changes has been performed.

For transient interruptions, the viewer attempts to resume its existing authorized lease up to five times, with an option to reconnect manually. Remote input is paused during recovery and held keys are released before control resumes. An expired or revoked lease requires a new manual connection; the existing idle and authentication limits are unchanged. Recovery has only been exercised with a mocked browser transport.

Pending pointer movements are coalesced without reordering clicks or keyboard events, reducing input backlog on slow links. If non-coalescible input still exceeds the bounded queue, the viewer pauses input and attempts recovery rather than disconnecting immediately.

Pointer moves target up to 20 updates per second and retain the latest position for a trailing update; outstanding moves are still coalesced under load. The cap leaves some capacity under the existing per-client HTTP rate limit. Keyboard input uses physical key codes for letters, digits and punctuation so shifted keys and `-`/`=` retain their Windows virtual-key identities. This relies on compatible local and remote keyboard layouts. Browser tests cover key mapping and pointer updates with a mock transport; native typing, dragging and WAN latency remain unverified.

The viewer batches up to eight ordered mouse or keyboard events per request; the agent still processes them individually. After an input failure or pointer cancellation, recovery pauses input and releases held keys and buttons before resuming. WSS permits up to eight outstanding frames with a 1 MiB pending-byte threshold (one frame may exceed the threshold), and capture no longer holds the shared input/lease lock. The broker rechecks authorization after capture. Mocked browser and local concurrency tests cover these changes; they do not establish native or Internet performance.

On this machine, isolated agent measurements showed roughly 48–63 ms per GDI capture and JPEG encode, depending on size, with a 1280-pixel GDI stretch taking roughly 44–47 ms. These are component timings, not end-to-end frame rates. Hardware video encoding and H.264 are not implemented, and these changes have not demonstrated a fix for the reported 7 FPS.

With full control, Ctrl+C copies in the remote application and attempts to write the resulting plain text to the local clipboard. Ctrl+V preserves a recently copied remote clipboard; if the local text changes after a successful synchronization, it transfers the new local text before pasting. If browser clipboard writing is denied, remote paste remains available and the local-to-remote button can explicitly select local text. The toolbar's **Copy remote text** button copies the current remote clipboard locally; connection options also provide buttons in both directions. Transfers require browser permission and are limited to 32,768 characters; file and image clipboard transfer is not supported. The broker and agent must be updated together. These changes have not been tested end to end against the installed agent.

## Outstanding blockers

The following remain release blockers and are not falsely reported as complete:

- Pre-login console capture before Windows sign-in.
- Locked/Secure Desktop/Winlogon capture and control.
- DXGI Desktop Duplication or Windows Graphics Capture capture engine.
- H.264/WebCodecs streaming; the existing binary JPEG WebSocket transport also needs native validation.
- Native validation of persistent streaming and frame/backpressure controls.
- Comprehensive monitor enumeration and per-monitor input mapping.
- Capture of a single monitor above 16 megapixels.
- Bidirectional clipboard synchronization.
- Remote audio.
- Authenticated network speed test.
- 30/60 FPS measured benchmark evidence.
- 24-hour and 72-hour native soak tests.
- Firefox and Edge native integration testing.
- Windows 10/11/Server 2019/2022/2025 native validation.
- Independent security review and native threat validation.

## Browser compatibility

The existing desktop viewer and Chromium browser lifecycle passed the local source/browser regression test. Native Firefox and Edge testing has not been performed.

## Native Windows validation

The core and agent compile with the .NET Framework compiler. Process and token query grants were checked locally. Notification-area behavior and console-free startup need native validation after installation. Installed-service transport, `SendInput`, mixed-DPI displays, secure desktop denial, lock/logoff transitions and installer lifecycle require further native testing.

## Requirement status

- Managed unattended access on signed-in/unlocked consoles: **Earlier version manually connected; current changes not yet tested end to end**.
- Pre-login access: **Blocked**.
- Interactive mouse and keyboard: **Implemented but untested**.
- Screen capture: **Implemented with GDI/JPEG fallback only**.
- Persistent streaming: **Implemented but untested**.
- Multiple monitors: **Implemented but untested**.
- Clipboard: **Implemented but untested**.
- Audio: **Not started**.
- Viewer: **Unit tested**.
- Security controls: **Implemented but untested**.
- Installer lifecycle: **Implemented but untested**.
- Native Windows, browser, performance and stability acceptance: **Blocked**.

## Production acceptance checklist

- [ ] Native Windows compilation confirmed on the target toolchain.
- [ ] Pre-login console provider implemented and independently verified.
- [ ] Locked desktop and secure desktop boundaries verified.
- [ ] Full-control input verified on Windows 10/11 and supported Server releases.
- [ ] DXGI or Windows capture engine implemented and benchmarked.
- [ ] Persistent binary transport implemented.
- [ ] Firefox, Chrome and Edge verified over real TLS.
- [ ] 24-hour stability and 72-hour soak testing completed.
- [ ] No unresolved critical or high-severity security findings.
- [ ] Existing LinkScope regression suites pass.

## Modified Remote Desktop files

- `src/DesktopPolicy.cs`
- `src/DesktopProtocol.cs`
- `src/DesktopViewer.cs`
- `src/desktop.js`
- `src/remote-control.html`
- `src/remote-viewer.html`
- `remote/AttendedDesktop.cs`
- `setup/RemoteSetup.cs`
- `tests/validate_desktop_v110.py`
- `REMOTE-DESKTOP-PRODUCTION-READINESS.md`
