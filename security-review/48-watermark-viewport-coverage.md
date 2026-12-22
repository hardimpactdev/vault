# Watermark viewport coverage — 2026-10-31

This visual slice starts at cb0d522. The fixed 31 accepted contours ended at
x≈337 pt and several inner/outer contours had empty highlight arrays. Animation
was working after the prior slice, but those finite paths left a blank outer band
in the desktop window and sparse sections could spend their time offscreen.

The accepted point coordinates and small central logo stay unchanged. Layout
extends the outer convex polygon using intersections of its outward parallel
half-planes at 10 pt normal increments. It adds enough rings to enclose all four
viewport corners plus one full spacing. It does not scale the seed pattern or
replace its straight lower flanks/angular corners with circles. The original
precomputed points retain their accepted rounding precision. No Clipper, SVG
parser, Node runtime or new package is introduced.

Each visible outline is clipped into open polylines for highlights. Clipping a
filled polygon would add false connecting strokes on viewport edges; this code
does not close those visible runs. Every run has a whole number of repeated dash
periods, with at most 16 percent highlighted ink and the existing .12 highlight
opacity. This ensures even a short corner fragment has highlighted ink at every
phase, rather than placing a few sections along a mostly offscreen perimeter.
The small center logo also receives partial dashed highlights. Base opacity,
stroke width, solid ink, logo shape and glass foreground remain unchanged; there
are no gradients or edge fades.

Geometry, clipping and paths are cached in SwiftUI state on size changes only.
Timeline frames use those paths and change only dash phase. The existing motion
clock and phase-preserving speed updates remain: 14.0625 pt/s normally, 140.625
pt/s during authentication evaluation. Resizing recaches viewport geometry using
the same traveled-distance clock. Hidden and Reduce Motion pauses are unchanged.
No sensor-contact claim or product animation toggle is introduced.

Four focused geometry/renderer regressions independently sample all four edges
and corners, check distance to adjacent paths, retain the original coordinates
across viewport sizes and reject a rounded bottom. Core Graphics dashing confirms
actual nonempty highlighted paths at arbitrary phases on every visible run.
Together with existing SSH/request/motion checks, 17 signed tests pass.

Native public-fixture captures cover desktop 900×600 and 1200×760, and actual
content-sized popups 360×223 and 360×263 (long named-key copy), light/dark, with two
normal-speed phases 0.6 seconds apart. Every visible capture was fully onscreen;
these use ScreenCaptureKit, not a cropped/offscreen substitute. The enlarged
popup preserves the product's 360 pt width and grows naturally with its content.
Additional geometry checks cover a wider 540×360 popup and a 1400×900 desktop.
All eight native phase pairs were inspected. Pixel comparisons find movement in
all four edge bands and all four corner regions of every size/theme pair. The
separate normal/fast proof has 1546/3188 changed path pixels above a two-level
threshold; hidden native-view-cache and injected Reduce Motion pairs each have
zero.

The demo's static fingerprint is layout evidence only; no real account, protected
Keychain read or physical authentication was automated. Authentication, browser
continuation, cache access and signing/provisioning behavior are outside this
slice and unchanged. Actual X click/refocus acceptance remains separate.
