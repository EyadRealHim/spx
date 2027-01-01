# sbx Kernel Driver Design v2 (M4.1 / M4.2)

Status: **Draft for REVIEW** (no kernel code changes yet).

This design addresses the four gaps identified in the security review of `driver/SbxFlt.c` (v1):
1. No process filter in the kernel (every user-mode open waited on the broker).
2. Raw `\Device\HarddiskVolume...` paths were treated as raw volumes instead of drive paths.
3. Timeout / bad reply / oversized path failed open.
4. No copy-before-redirect before sending a write to the shadow path.

---

## 1. Architecture

```text
  [Boxed Process]          [Unboxed Process]
         |                        |
         v                        v
  +-----------------------------------------+
  |        SbxFlt.sys (Minifilter)          |
  |  - PID table (boxed PID -> box rules)   |---> Unboxed: FLT_PREOP_SUCCESS_NO_CALLBACK
  |  - Volume map (\Device\HarddiskVolumeN  |
  |    -> C:\, D:\, ...)                    |
  |  - Pure C decision engine (no IPC for   |
  |    allow / deny / already-copied)       |
  +-----------------------------------------+
         | (only when a host file needs
         |  copy-on-write seeding)
         v
  +-----------------------------------------+
  |        sbx-broker (User Mode)           |
  |  - Registers boxes & root PIDs          |
  |  - Copies host file -> <box>\drive\...  |
  |  - Receives denial/diagnostic events    |
  +-----------------------------------------+
```

- **Fast path for host apps:** `PsSetCreateProcessNotifyRoutineEx` maintains a kernel table of boxed PIDs (inheriting box membership on child creation and removing entries on exit). Any PID not in the table returns `FLT_PREOP_SUCCESS_NO_CALLBACK` with zero IPC and zero allocations.
- **In-kernel decisions:** Box rules (`block`, `passthrough`, `network`, box root) are pushed once at box registration. The driver evaluates `allow` / `deny` / `redirect` directly without calling user mode.
- **Broker role:** The broker only executes copy-on-write file copies requested by the driver (and receives diagnostic event records).

## 2. Path Normalization

- On instance setup (`SbxFltInstanceSetup`), query the volume's DOS name (`IoVolumeDeviceToDosName` / `RtlVolumeDeviceToDosName`) and store `\Device\HarddiskVolumeN` → `X:\` in the instance context.
- Before evaluating rules, normalize the target path to canonical `X:\rest\of\path` using dynamic allocation (no fixed 512-char limit that fails open).
- Reject `..` traversal components, unrecognized `\Device\` aliases, and paths that cannot be normalized with `STATUS_ACCESS_DENIED` for boxed processes.

## 3. Fail-Closed Contract

For any **boxed** PID:
- Broker disconnected during a required `CopyRequest` → `STATUS_ACCESS_DENIED`.
- Broker reply timeout → `STATUS_ACCESS_DENIED`.
- Unknown protocol version, truncated header, length mismatch, or unknown enum value → `STATUS_ACCESS_DENIED`.
- Out-of-memory allocating path buffer → `STATUS_ACCESS_DENIED`.

Unboxed PIDs are never blocked by broker state.

## 4. Protocol v2 (`SBXF` v2, little-endian)

Header (12 bytes):
| Offset | Size | Field | Notes |
| --- | --- | --- | --- |
| 0 | 4 | `magic` | `"SBXF"` |
| 4 | 2 | `version` | `2` (reject anything else) |
| 6 | 2 | `msg_type` | See table below |
| 8 | 4 | `payload_len` | Strictly bounded (`<= 65536` bytes) |

Message types:
| `msg_type` | Name | Direction | Purpose |
| --- | --- | --- | --- |
| `1` | `RegisterBox` | broker → driver | Box ID, root shadow path, `block`/`passthrough` rules |
| `2` | `AddProcess` | broker → driver | Attach root PID to a registered Box ID |
| `3` | `RemoveProcess` | broker → driver | Detach PID |
| `4` | `CopyRequest` | driver → broker | Request CoW copy of `src_path` into `dst_shadow_path` |
| `5` | `CopyReply` | broker → driver | `status` (`0` = copied, non-zero = failed) |
| `6` | `DecisionEvent` | driver → broker | Async refusal/audit event (`pid`, `op`, `reason`, `path`) |

## 5. Copy-Before-Redirect Sequence

1. Boxed PID requests write/truncate/append/delete/rename on host path `P`.
2. Driver normalizes `P`, checks rules:
   - Inside `block` or box internal files → deny + emit `DecisionEvent`.
   - Inside `passthrough` (and not `block`) → allow.
   - Shadow file already exists in `<box>\drive\...` → reparse directly to shadow.
   - Whiteout exists in `<box>\deleted\...` → treat as new file in shadow.
3. Host file exists and shadow does not:
   - Driver sends `CopyRequest(src=P, dst=shadow(P))` to broker and waits (bounded timeout).
   - On `CopyReply(0)`, driver reparses open to `shadow(P)`.
   - On any error/timeout, driver returns `STATUS_ACCESS_DENIED`.

## 6. Shared Test Vectors (M4.4)

Before writing kernel code in M5, maintain a single vector file (e.g., `driver/vectors.txt`) listing:
`box_rules | path | op | expected_action`

Run the exact same vectors in CI against:
- Rust decision logic (`sbx-core`)
- User-mode compiled C decision logic (`driver/policy_core.c`)

## 7. Scope Boundary (Honest Note)

A filesystem minifilter closes direct-syscall **file** escapes (M5). It does **not** by itself close:
- Registry writes (requires `CmRegisterCallbackEx`, M6.1)
- Network traffic (requires WFP, M6.2)
- Cross-process handle abuse (requires `ObRegisterCallbacks`, M6.3)
- Services acting on a program's behalf: COM / WMI / Task Scheduler (requires restricted token / AppContainer boundary, M6.4)
