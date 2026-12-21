# External Host Software, Desktop Agents & 3D/WebGL Contracts (`gemini-design`)

Load this reference ONLY when the blueprint touches desktop workstation agents, commercial CAD/CAE/EDA/Optical/Static-Analysis/Testing software, desktop window lifecycles, or Three.js / R3F 3D canvases.

## 1. Host-Software Dual-Track Physical Isolation (Banning Production Mocks)

- **Production Track**:
  - Implement the exact vendor format and kernel protocol (e.g., all 26+ EULUMDAT header rows, symmetric half-plane Type C folding without blind `360°` padding, valid binary glTF 2.0 `buffers`/`accessors`, valid STEP `MANIFOLD_SOLID_BREP`, per-module batch loops, valid C function-pointer stub declarations, non-double-negated boolean/MC-DC truth tables).
  - When the commercial binary, dongle, or target OS (e.g., Windows COM/ZOS-API on a Linux/macOS server) is unavailable, production services MUST dispatch through `workstation_agent_hub` or fail explicitly with `HOST_TOOL_UNAVAILABLE` / `AGENT_OFFLINE`.
  - **Strictly Forbidden in Production Code**: Auto-generating `mock_*` executables (`create_mock_qacli`), returning synthetic math formulas as solver results, or exposing request-body backdoors (`qacli_bin`, `target_disk_path`, `simulate_converged_on_attempt`).
- **Test Double Track**:
  - Keep all fake binaries/drivers strictly inside `tests/` injected via explicit dependency seams, and test parsers against frozen real vendor output files.

## 2. Workstation Agent Lifecycle, STA, Modals & Floating Licenses

- **Cross-Reconnect Tunnel**: Bind an instance-level bounded task queue surviving WebSocket drops with automatic HTTP `POST /result` retry fallback and Header-only token auth (`X-Workstation-Agent-Token`).
- **Non-Blocking STA & PID-Scoped Modal Guard**: Run COM calls on a dedicated STA thread without blocking `asyncio` heartbeats (poll COM/modal state concurrently via `asyncio.create_task`, never sequentially after a blocking `await RunProcess`). Filter Win32 `#32770` / VCL modal enumeration strictly by `GetWindowThreadProcessId == target_pid` (or watched child compiler PIDs)—never send `WM_CLOSE` to arbitrary desktop windows.
- **License-Safe Teardown Order**: In `finally:` blocks, ALWAYS run the vendor's graceful disconnect/release command (`tessycmd disconnect`, etc.) with a bounded timeout **before** killing the child process tree, and avoid POSIX-only `os.killpg` / `["sh", "-c"]` on Windows agents.

## 3. Three.js / R3F 60fps Canvas & Desktop Window Rules

- **Static Rest-Pose Bounds**: Snapshot bounding boxes and part centers once from the undeformed static rest pose (including root local transforms), never re-measuring an already-exploded scene per frame.
- **Part-Scoped Material Isolation**: Key cloned materials by `${partId}::${srcMaterial.uuid}` (never `srcMaterial.uuid` alone) and `.dispose()` only self-cloned materials on unmount.
- **Slider Uniforms vs. Shader Macros**: Attach `clippingPlanes` / `needsUpdate = true` only on boolean toggle/unmount; mutate `THREE.Plane.constant` or uniforms in-place during continuous slider drags.
- **Desktop Window Close**: Guard close events with an `AtomicBool` re-entrancy flag + `window.hide()` + bounded async teardown (never block the UI thread with `block_on`).
