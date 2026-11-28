---
version: alpha
name: Scale
description: A minimal, enterprise-forward AI brand system with dark surfaces, crisp white type, and restrained rounded controls.
colors:
  primary: "#FFFFFF"
  secondary: "#193A29"
  tertiary: "#FFFFFF66"
  neutral: "#F5F5F5"
  surface: "#000000"
  on-surface: "#FFFFFF"
  error: "#D64545"
typography:
  headline-display:
    fontFamily: Aeonik
    fontSize: 56px
    fontWeight: 500
    lineHeight: 70px
    letterSpacing: -0.56px
  headline-lg:
    fontFamily: Aeonik
    fontSize: 24px
    fontWeight: 500
    lineHeight: 29px
    letterSpacing: 0px
  headline-md:
    fontFamily: Aeonik
    fontSize: 20px
    fontWeight: 500
    lineHeight: 24px
    letterSpacing: 0px
  headline-sm:
    fontFamily: Aeonik
    fontSize: 18px
    fontWeight: 500
    lineHeight: 22px
    letterSpacing: 0px
  body-lg:
    fontFamily: Aeonik
    fontSize: 18px
    fontWeight: 400
    lineHeight: 28px
    letterSpacing: 0px
  body-md:
    fontFamily: Aeonik
    fontSize: 16px
    fontWeight: 400
    lineHeight: 24px
    letterSpacing: 0px
  body-sm:
    fontFamily: Mono
    fontSize: 14px
    fontWeight: 400
    lineHeight: 21px
    letterSpacing: 1.4px
  label-lg:
    fontFamily: Aeonik
    fontSize: 16px
    fontWeight: 400
    lineHeight: 24px
    letterSpacing: 0px
  label-md:
    fontFamily: Aeonik
    fontSize: 14px
    fontWeight: 400
    lineHeight: 20px
    letterSpacing: 0px
  label-sm:
    fontFamily: Aeonik
    fontSize: 12px
    fontWeight: 400
    lineHeight: 16px
    letterSpacing: 0.04em
  nav-md:
    fontFamily: Aeonik
    fontSize: 16px
    fontWeight: 400
    lineHeight: 24px
    letterSpacing: 0px
  nav-sm:
    fontFamily: Aeonik
    fontSize: 14px
    fontWeight: 400
    lineHeight: 20px
    letterSpacing: 0px
rounded:
  none: 0px
  sm: 4px
  md: 8px
  lg: 12px
  xl: 16px
  full: 9999px
spacing:
  xs: 10px
  sm: 20px
  md: 28px
  lg: 80px
  xl: 160px
components:
  button-primary:
    backgroundColor: "{colors.primary}"
    textColor: "{colors.secondary}"
    typography: "{typography.label-lg}"
    rounded: "{rounded.full}"
    padding: 8px 16px
    minHeight: 50px
  button-secondary:
    backgroundColor: "transparent"
    textColor: "{colors.primary}"
    typography: "{typography.label-lg}"
    rounded: "{rounded.full}"
    padding: 8px 16px
    minHeight: 50px
  button-link:
    backgroundColor: "transparent"
    textColor: "{colors.primary}"
    typography: "{typography.label-lg}"
    rounded: "{rounded.none}"
    padding: 0px
  card:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.primary}"
    rounded: "{rounded.md}"
    padding: 16px
  input:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.primary}"
    typography: "{typography.body-md}"
    rounded: "{rounded.full}"
    padding: 8px 16px
  chip:
    backgroundColor: "{colors.secondary}"
    textColor: "{colors.primary}"
    typography: "{typography.label-sm}"
    rounded: "{rounded.full}"
    padding: 6px 12px
---

# Scale

## Overview
Scale feels precise, restrained, and enterprise-ready, with a strong bias toward clarity over ornament. The visual language is spacious and cinematic: large black fields, centered messaging, and minimal chrome create a confident, high-trust tone suited to AI and infrastructure buyers. Interaction design should feel polished but understated, with just enough contrast and shape to make the interface feel current.

## Colors
- **Primary (#FFFFFF):** Clean white is the dominant foreground color for text, icons, and primary interactive elements. It creates strong contrast against the dark interface and keeps the brand feeling crisp and high-clarity.
- **Secondary (#193A29):** A deep green-black used as the brand’s dark backdrop and identity anchor. It reads as premium, technical, and grounded rather than playful.
- **Tertiary (#FFFFFF66):** A translucent white used for subtle borders, dividers, and secondary affordances. It softens the system without introducing new hues.
- **Neutral (#F5F5F5):** A soft off-white for restrained utility surfaces where pure white would feel too stark.
- **Surface (#000000):** The main canvas color in the screenshot. It supports the immersive, high-contrast hero treatment and keeps attention on messaging.
- **On-surface (#FFFFFF):** The default readable foreground color on dark surfaces. Use it for body text, labels, navigation, and iconography.
- **Error (#D64545):** Reserved for validation and destructive states only; it should remain visually isolated from the brand’s otherwise calm palette.

## Typography
Aeonik is the primary UI and editorial family, used for headings, navigation, buttons, and most body content. It feels modern, neutral, and slightly humanist, which helps the brand read as sophisticated rather than futuristic.

Headlines use medium weight for a polished, confident appearance. The display treatment is large and tightly tracked at -0.56px, with the hero H1 set at 56px/70px for a calm, centered statement. Supporting headline tiers descend cleanly through 24px, 20px, and 18px with consistent line-height discipline.

Body text should remain lightweight and highly legible. The mono style is reserved for small supporting labels or technical annotations, echoing the subtle coded feel visible in the source while keeping most copy in Aeonik for readability.

Uppercase is not a dominant convention in the screenshot. Letter spacing is mostly neutral, with only the mono body style using wider tracking for utility emphasis.

## Layout
The layout is simple and wide, with generous outer margins and a fixed-feeling centered hero area inside a broad viewport. Content is organized in horizontal bands: a thin announcement bar, a nav row, then a large immersive hero panel with substantial breathing room.

Spacing should follow a sparse rhythm using 10px, 20px, 28px, 80px, and 160px increments. Small UI clusters use the tighter values, while section separation and hero framing rely on the larger steps. The overall impression is spacious rather than dense.

Cards and panels should feel cleanly inset with modest padding rather than heavy internal segmentation. Use 16px card padding as a default, and reserve larger padding only for feature or marketing surfaces that need to feel expansive.

## Elevation & Depth
The system is intentionally flat. Depth comes from contrast, boundaries, and tonal separation rather than layered shadows. The screenshot uses a nearly black hero surface against a white page shell, so hierarchy is created through value contrast and scale instead of elevation effects.

Shadows should be avoided in most cases. If depth is needed, prefer subtle borders like the card outline token or translucent white strokes rather than drop shadows. This keeps the interface crisp and enterprise-grade.

## Shapes
The shape language is mostly rounded but controlled. The strongest signature is the pill shape on buttons and inputs, which softens the otherwise geometric layout and gives the interface a friendly but serious finish.

Use 9999px for primary controls and capsule-like elements. Secondary containers and cards should stay at 8px or 12px radius to preserve structure without becoming playful. Sharp corners are acceptable for links and other text-only actions.

## Components
Buttons should be highly legible, compact, and pill-shaped. `button-primary` uses a white fill on dark backgrounds with dark text, while `button-secondary` is transparent with a translucent white border. `button-link` should remain text-only and understated, with no surrounding chrome. Keep button height around 50px and padding at 8px 16px for a balanced desktop feel.

Primary CTA behavior should feel decisive and simple. Avoid heavy shadows, gradients, or oversized icon treatments. Disabled and hover states should stay tonal and minimal, changing opacity or border contrast rather than introducing new colors.

Cards should use the `card` treatment: dark surface, 1px border, 8px radius, and 16px padding. They should feel like contained modules rather than floating tiles. Use cards sparingly so the overall page remains open and editorial.

Inputs should inherit the same capsule geometry as buttons. Keep borders subtle and text high-contrast. The UI should never feel form-heavy; inputs exist as supporting tools, not dominant surfaces.

Chips should be compact, rounded, and low-contrast. Use them for categories, tags, or metadata only, with small type and controlled padding so they do not compete with headline content.

Navigation should be text-first and quiet. Use Aeonik with medium or regular weight, no decorative separators, and plenty of horizontal breathing room. The header buttons can mirror the primary and secondary button treatments to keep the system coherent.

## Do's and Don'ts
- Do keep the interface spacious, with generous margins and large typographic breathing room.
- Do use white text and controls on dark surfaces for the main brand expression.
- Do preserve the pill-shaped button language for primary actions.
- Do use subtle borders instead of shadows when defining structure.
- Don't introduce bright accent colors that compete with the dark, minimal palette.
- Don't make cards or panels overly elevated or glossy.
- Don't use heavy uppercase labeling or dense UI clustering.
- Don't round every surface equally; reserve full rounding for interactive elements.