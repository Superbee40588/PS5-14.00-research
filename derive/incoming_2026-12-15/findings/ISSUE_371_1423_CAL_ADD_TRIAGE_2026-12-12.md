# Issue #371 (14.23 `CAL_ADD`) — offline triage against our 14.10 chain

Date: 2026-12-12. Grade **[S]** for the offline cross-check; the 14.23
observations quoted below stay reporter-grade **[R]** and the WebKit source
comparison is **[R]** (public source, not Sony's build). No console was used,
no payload was sent, and no reply was posted to the issue.

Sources: https://github.com/ZigZagBoi1/V14.00-v14.23-Research/issues/371 ,
`exploit/webkit/arw.js`, `findings/ATTACK_PRIORITY_REFERENCE.md`,
`findings/FONTFACE_MEMBER_MAP_14_10.md`, W3C CSS Font Loading §3
(https://www.w3.org/TR/css-font-loading/ ), WebKit `FontFaceSet.cpp` and
`CSSFontFace.cpp` on main
(https://raw.githubusercontent.com/WebKit/WebKit/main/Source/WebCore/css/FontFaceSet.cpp ,
https://raw.githubusercontent.com/WebKit/WebKit/main/Source/WebCore/css/CSSFontFace.cpp ).

## What is actually new

The reporter has a 14.23 console and reaches `CAL_ADD` with `stages=12` and
`faceSpray=301`, so the string/carrier geometry carries over. `add()` throws
`InvalidModificationError`, and their F17/F18/F21/F22/F23 updates report 27
failed byte variants. Their F23 head-offset sweep found only two PS5-shaped
pointers in the 192-byte carrier, at `+0x58` and `+0x68`, with `+0x00..+0x1F`
all zero on the winner.

## Correction 1: the quoted guard is being read backwards

The report says `CSSFontFace::cssConnection()` "switchOn"s a
`variant<Ref<MutableStyleProperties>, Ref<StyleRuleFontFace>>` that is "always
constructed to a non-null `MutableStyleProperties::create()`", and concludes
that a non-null connection makes `add()` throw. In the public source the
switch is:

- `MutableStyleProperties` alternative → `return nullptr`
- `StyleRuleFontFace` alternative → `return connection.ptr()`

So a non-null *properties* object is precisely the **unconnected** case;
`InvalidModificationError` means the variant currently selects
`StyleRuleFontFace` (or 14.23 has an additional precondition). The W3C `add()`
steps agree: already-in-set returns early; CSS-connected throws. WebKit's
`has()` also calls `updateStyleIfNeeded()` only when `cssConnection()` is
non-null, which gives a cheap discriminator (below).

## Correction 2: the 14.23 winner is missing bytes our 14.10 face always has

Our 14.10 chain's measured face layout (`arw.js:28-44`, `803-814`) and the
reporter's winner differ at the head:

| Field | Our 14.10 calibrated/disarmed face | Reporter's 14.23 winner |
|-------|------------------------------------|-------------------------|
| `+0x00` | 3 — engine-written refcount (`ATTACK_PRIORITY_REFERENCE.md:21`) | zero |
| `+0x08` | `PROPERTY_POINTER_OFFSET` — pointer to our properties buffer | zero |
| `+0x10` | `PROPERTY_TAG_OFFSET` = 0 — variant selects properties, not CSS rule | zero, but their F22 puts the "index" at `+0x00` |
| `+0x58` | `TABLE_OFFSET` = target table (`T`) | nonzero pointer |
| `+0x64` | `MAX_OP_OFFSET` = 512; byte `+0x65` = 2 | `65:2` observed on control carrier |
| `+0x68` | `WRAPPER_OFFSET` = wrapper (`W`) | nonzero pointer |
| `+0x82` | `STATUS_OFFSET` = 4 after `disarm_face()` | they tried 0..5, control seeds 3 |
| `+0x85` | engine-written 0 (`ATTACK_PRIORITY_REFERENCE.md:21`) | not reported |
| `+0x87` | `OVERRIDE_OFFSET` = 0 | not reported |

The "only two pointers at `+0x58`/`+0x68`" observation is itself the
fingerprint of the missing `+0x08` properties pointer: on 14.10 that third
pointer is written by `configure_map_face()` and is present in every
successful calibration. F22 C1 writes a pointer at `+0x08` but the report also
rewrites `+0x00`, which on our build is a refcount, not a variant index.

## Hypothesis ranking (offline judgment)

1. **Head mismatch (most testable).** No valid properties pointer at `+0x08`,
   no variant tag at `+0x10`, and no refcount at `+0x00`. A single exact-shape
   variant can settle this; 27 blind shapes did not test it as one tuple.
2. **Object grew past 192 bytes.** The issue's own hypothesis (c). Plausible,
   but `stages=12` and engine writes at `+0x58`/`+0x68` argue the reclaim and
   those two members are still in the 192-byte lane.
3. **Guard changed on 14.23.** Cannot be excluded offline; needs the
   differential probes below before claiming a Sony-specific guard.

## F24 — one decisive, non-blind probe

Ask the console owner to write the *exact 14.10 proven tuple* into the winner
immediately before `add()`, rather than another sweep:

```
+0x00 = 3                         (engine refcount)
+0x08 = pointer to valid properties/PACK buffer
+0x10 = 0                         (variant = MutableStyleProperties)
+0x18 = 0
+0x48/+0x50/+0x54 = 0             (source pointer/capacity/size)
+0x58 = target table T
+0x60 = 0                         (op count)
+0x64 = 512                       (bytes 00 02 00 00; +0x65 = 2)
+0x68 = wrapper W
+0x82 = 4                         (disarmed status, not 3)
+0x85 = 0, +0x87 = 0
```

Then read back all eleven fields and beacon them before calling `add()`. If it
still throws, head mismatch is closed and the next probes should target guard
identity, not bytes.

## Two cheap discriminators before more heap work

- **Guard-order split:** call `font_sets[0].has(target)` immediately before
  `add(target)`. Per WebKit, `hasFace()` true means `add()` should be a no-op;
  if `has()` is true while `add()` still throws, `face.backing()` is resolving
  differently between the two calls or the 14.23 guard order changed.
- **Known-good CSS-connected face:** add a real `@font-face` rule and call
  `add()` on its `FontFace`. If that also throws `InvalidModificationError`,
  the guard behaves as upstream; if not, the forged object is not reaching the
  same path. With ARW already working, also read the first 32 bytes of a live
  connected face's backing object and diff them against the forged carrier —
  that directly identifies the variant index and properties pointer without
  guessing a libc++ layout.

## Scope gates

This note does not claim a 14.23 exploit, does not assert Sony's WebKit version
or guard implementation, and does not validate any 14.23 byte. All 14.23 facts
are quoted from the issue and remain `[R]`. The validator
`tools/validate_issue371_triage.py` pins the `arw.js` offsets/disarm writes
this note relies on; if the live chain changes, the note must be re-audited.
