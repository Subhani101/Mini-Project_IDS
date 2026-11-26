---
name: NIDS Operations System
colors:
  surface: '#f9f9ff'
  surface-dim: '#d2daf0'
  surface-bright: '#f9f9ff'
  surface-container-lowest: '#ffffff'
  surface-container-low: '#f1f3ff'
  surface-container: '#e9edff'
  surface-container-high: '#e0e8ff'
  surface-container-highest: '#dbe2f9'
  on-surface: '#141b2c'
  on-surface-variant: '#434655'
  inverse-surface: '#293041'
  inverse-on-surface: '#edf0ff'
  outline: '#747686'
  outline-variant: '#c4c5d7'
  surface-tint: '#2151da'
  primary: '#0037b0'
  on-primary: '#ffffff'
  primary-container: '#1d4ed8'
  on-primary-container: '#cad3ff'
  inverse-primary: '#b7c4ff'
  secondary: '#4b5f7d'
  on-secondary: '#ffffff'
  secondary-container: '#c7dbfe'
  on-secondary-container: '#4c607e'
  tertiary: '#384558'
  on-tertiary: '#ffffff'
  tertiary-container: '#505d70'
  on-tertiary-container: '#c8d6ed'
  error: '#ba1a1a'
  on-error: '#ffffff'
  error-container: '#ffdad6'
  on-error-container: '#93000a'
  primary-fixed: '#dce1ff'
  primary-fixed-dim: '#b7c4ff'
  on-primary-fixed: '#001551'
  on-primary-fixed-variant: '#0039b5'
  secondary-fixed: '#d4e3ff'
  secondary-fixed-dim: '#b3c8ea'
  on-secondary-fixed: '#041c37'
  on-secondary-fixed-variant: '#344864'
  tertiary-fixed: '#d6e3fb'
  tertiary-fixed-dim: '#bac7de'
  on-tertiary-fixed: '#0f1c2d'
  on-tertiary-fixed-variant: '#3b485a'
  background: '#f9f9ff'
  on-background: '#141b2c'
  surface-variant: '#dbe2f9'
typography:
  headline-lg:
    fontFamily: Inter
    fontSize: 24px
    fontWeight: '600'
    lineHeight: 32px
    letterSpacing: -0.02em
  headline-md:
    fontFamily: Inter
    fontSize: 18px
    fontWeight: '600'
    lineHeight: 24px
    letterSpacing: -0.01em
  headline-sm:
    fontFamily: Inter
    fontSize: 14px
    fontWeight: '600'
    lineHeight: 20px
    letterSpacing: -0.005em
  title-md:
    fontFamily: Inter
    fontSize: 13px
    fontWeight: '600'
    lineHeight: 18px
    letterSpacing: 0em
  body-md:
    fontFamily: Inter
    fontSize: 13px
    fontWeight: '400'
    lineHeight: 18px
    letterSpacing: 0em
  body-sm:
    fontFamily: Inter
    fontSize: 12px
    fontWeight: '400'
    lineHeight: 16px
    letterSpacing: 0em
  label-md:
    fontFamily: Inter
    fontSize: 12px
    fontWeight: '500'
    lineHeight: 16px
    letterSpacing: 0.01em
  label-sm:
    fontFamily: Inter
    fontSize: 11px
    fontWeight: '600'
    lineHeight: 14px
    letterSpacing: 0.04em
  code-md:
    fontFamily: JetBrains Mono
    fontSize: 12px
    fontWeight: '400'
    lineHeight: 16px
    letterSpacing: 0em
  code-sm:
    fontFamily: JetBrains Mono
    fontSize: 11px
    fontWeight: '400'
    lineHeight: 14px
    letterSpacing: 0em
  code-table:
    fontFamily: JetBrains Mono
    fontSize: 12px
    fontWeight: '500'
    lineHeight: 16px
    letterSpacing: -0.01em
rounded:
  sm: 0.125rem
  DEFAULT: 0.25rem
  md: 0.375rem
  lg: 0.5rem
  xl: 0.75rem
  full: 9999px
spacing:
  gutter: 1rem
  margin: 1.5rem
  gutter-compact: 0.5rem
  margin-mobile: 1rem
  space-xxs: 0.125rem
  space-xs: 0.25rem
  space-sm: 0.5rem
  space-md: 0.75rem
  space-lg: 1rem
  space-xl: 1.5rem
  space-2xl: 2rem
---

## Brand & Style

This design system is engineered specifically for campus network operations centers (NOC) and academic security teams analyzing sustained high-throughput traffic, intrusion vectors, and telemetry anomaly streams. The operational mandate demands absolute visual sobriety, high information density, rapid scan-efficiency, and institutional authority.

The aesthetic framework draws directly from rigorous engineering interfaces:
- **Tone:** Methodical, quiet, unyielding, and precise. Visual elements exist purely to expose data relationships without decorative friction.
- **Style Archetype:** Utilitarian Enterprise Minimalism. Flat surfaces, rigid structural boundaries, clear contrast ratios, and complete absence of non-functional ornament.
- **Visual Restraint Policy:**
  - Strictly no gradients, glow effects, or decorative illustrations.
  - Zero glassmorphism, floating volumetric shadows, or blurred backdrops.
  - No novelty iconography or emoji indicators.
  - Border geometry is strictly governed with tight, disciplined corners.

## Colors

The palette establishes clear visual separation between fixed structural navigation, operational data planes, and categorical severity statuses.

### Surface & Canvas Foundations
- **Page Canvas:** `#F4F6F8` provides a low-strain, neutral structural ground.
- **Surface Elevation (Cards, Panels, Tables):** `#FFFFFF`.
- **System Borders & Dividers:** `#D9DEE5` (strictly 1px solid stroke).
- **Navigation Shell (Sidebar):** Deep Navy `#0F2540` anchored by secondary item text `#C9D3E0`.
  - Active item container: `#17335A` with active label `#FFFFFF`.
  - Active status indicator: 3px solid left accent bar in `#3B82F6`.

### Typography Colors
- **Primary Text:** `#101828` for operational metrics, table values, and headers.
- **Secondary Text:** `#475467` for column headers, structural metadata, and descriptive labels.
- **Muted & Placeholder Text:** `#98A2B3` for deactivated controls, empty states, and field prompts.

### Action & Accent Tokens
- **Interactive Accent Primary:** `#1D4ED8`.
- **Interactive Accent Hover:** `#1E40AF`.
- **Interactive Accent Active / Pressed:** `#172554`.

### Operational Status & Severity Tokens
Statuses are rendered using subdued, high-legibility tonal pairings with no saturated glow:
- **Severity High / Critical:** Text `#B42318` on Background `#FEF3F2` (Border `#FECDCA`).
- **Severity Medium / Warning:** Text `#B54708` on Background `#FFFAEB` (Border `#FEDF89`).
- **Severity Low / Success:** Text `#027A48` on Background `#ECFDF3` (Border `#A6F4C5`).
- **Normal / Informational:** Text `#475467` on Background `#F2F4F7` (Border `#E4E7EC`).

### Categorical Attack-Type Chart Tokens
Deterministic chart data channels assign categorical colors consistently across packet charts, flow distributions, and protocol timelines:
- **DoS:** `#C2410C`
- **Probe:** `#1D4ED8`
- **R2L (Remote to Local):** `#0F766E`
- **U2R (User to Root):** `#A16207`
- **Normal Flow:** `#94A3B8`

## Typography

The type system prioritizes technical legibility, dense information packing, and numerical vertical alignment.

### Type Pairing Architecture
- **Inter:** Serves as the UI foundation for navigation elements, standard data labels, form fields, filter dropdowns, and section titles. Features tabular lining figures enabled by default (`tnum`) to keep multi-row values aligned.
- **JetBrains Mono:** Applied to all machine-derived text: IPv4/IPv6 addresses, subnet CIDRs, MAC addresses, TCP/UDP ports, protocol payloads, SHA256 hashes, system IDs, millisecond timestamps, and raw packet rates.

### Application Rules
- Use `label-sm` with uppercase transformation exclusively for table headers, panel captions, and column category flags.
- Apply `code-table` to all IP addresses, port numbers, and signature rules in interactive data grids.
- Line heights are intentionally compact (1.25x to 1.38x) to maximize above-the-fold telemetry visibility without causing visual collisions.

## Layout & Spacing

The layout model is anchored to an uncompromising 8px baseline grid with a 4px half-step for micro-alignment in dense tables and inspector panes.

### Shell Architecture
- **Persistent Left Navigation:** Fixed width at `240px`, non-collapsing in desktop NOC environments, containing top-level system context, alert badges, and node selectors.
- **Header Bar:** Fixed height at `48px`, flush with panel canvas, housing global sensor health, time-range pickers (`Last 15m`, `Last 1h`, `Last 24h`), and stream pause/resume controls.
- **Main Canvas:** Fluid grid with fixed minimum width constraint (`1280px` standard NOC monitor minimum). Grid uses 12 standard columns with `16px` gutters.

### Viewport Adaptation
- **Desktop (>= 1440px):** 12-column telemetry dashboard layout. 4-column breakdown for active threat feeds, 8-column for high-density packet timelines and connection tables.
- **Narrow Desktop / Workstation (1024px - 1439px):** Inspector side-drawers dock to bottom or fold into stacked panels with `12px` gaps.
- **Field Terminal / Tablet (<= 1023px):** Left navigation collapses to an icon rail (`56px`). Multi-column tables convert to horizontal scroll containers with sticky primary identification columns (Source IP/Host).

## Elevation & Depth

Visual hierarchy is maintained almost entirely via structural containment and 1px borders rather than simulated depth or elevation layers.

### Structural Depth Scale
- **Base Canvas:** Flat ground `#F4F6F8`.
- **Card / Surface Tier:** `#FFFFFF` surrounded by a uniform `1px solid #D9DEE5` border.
- **Floating Overlays (Dropdowns, Menus, Tooltips):** 
  - Background: `#FFFFFF`.
  - Border: `1px solid #D9DEE5`.
  - Shadow: Strictly subtle ambient micro-shadow: `0 1px 2px rgba(16, 24, 40, 0.05)`.
- **Modals & Critical Alert Overlays:** 
  - Backdrop: `rgba(15, 37, 64, 0.4)` solid dimming filter.
  - Container: `#FFFFFF` with `1px solid #D9DEE5` and `0 4px 6px -1px rgba(16, 24, 40, 0.1)`.

### Rule of Stacking
Never stack bordered cards directly inside bordered cards without transitioning the nested container to `#F4F6F8` background with no border, or separating children strictly with hairline dividers (`#D9DEE5`).

## Shapes

The interface enforces an ultra-disciplined, near-flat geometric profile. 

- **Global Corner Radius:** Maximum `6px` (`rounded-lg`), with default components set to `4px` (`rounded-md` / `roundedness: 1`).
- **Inner Elements (Tags, Badges, Code Snippets, Inputs):** Set strictly to `3px` or `4px`.
- **Prohibited Shapes:** Fully rounded pills (`border-radius: 9999px`) are forbidden across all controls, filter chips, and alert tags. Circles are permitted only for 6px status LED pips and avatar initials.

## Components

### Buttons
- **Primary:** Solid `#1D4ED8` background, `#FFFFFF` text, `4px` radius, `0 1px 2px rgba(16, 24, 40, 0.05)`. Hover: `#1E40AF`. Active: `#172554`. Height: `32px` standard, `28px` compact.
- **Secondary / Outline:** `#FFFFFF` background, `1px solid #D9DEE5`, `#101828` text. Hover: `#F4F6F8`, border `#D9DEE5`.
- **Destructive:** `#B42318` background, `#FFFFFF` text. Hover: `#912018`.
- **Ghost / Utility:** Transparent background, `#475467` text. Hover: `#F2F4F7`, text `#101828`.

### Severity Chips & Badges
- Non-pill rectangles with `3px` radius. Padding: `2px 6px`. Typography: `label-sm` (11px, weight 600).
- High: Text `#B42318`, Background `#FEF3F2`, Border `1px solid #FECDCA`.
- Medium: Text `#B54708`, Background `#FFFAEB`, Border `1px solid #FEDF89`.
- Low: Text `#027A48`, Background `#ECFDF3`, Border `1px solid #A6F4C5`.
- Normal / Neutral: Text `#475467`, Background `#F2F4F7`, Border `1px solid #E4E7EC`.

### Data Grids & Tables
- **Container:** `#FFFFFF` background with `1px solid #D9DEE5` outer perimeter and `6px` radius.
- **Header Row:** Height `32px`, `#F4F6F8` background, bottom border `1px solid #D9DEE5`. Text `label-sm` in `#475467`, uppercase, non-wrapping.
- **Data Rows:** Height `36px` default (`28px` in dense log mode). Bottom divider `1px solid #D9DEE5`. Hover state: `#F8FAFC`.
- **Cell Content:** Left-aligned strings, right-aligned metrics/bytes, center-aligned status flags. IP and Port columns must render in `code-table`.

### Form Inputs & Search Filters
- **Text Inputs:** Height `32px`, `#FFFFFF` background, `1px solid #D9DEE5`, `4px` radius, typography `body-md`. Focus: `1px solid #1D4ED8` with a flat `0 0 0 1px #1D4ED8` ring (no glowing fuzz). Placeholder: `#98A2B3`.
- **Search Query Bar (NIDS Filter):** Monospace query input (`JetBrains Mono`, 12px) featuring persistent syntax helper prefix (`filter:`) and inline clear control.

### Selection Controls
- **Checkboxes:** Standard square `14px` x `14px`, `2px` corner radius. Unchecked: `1px solid #D9DEE5` on `#FFFFFF`. Checked: Solid `#1D4ED8` with crisp white SVG checkmark.
- **Radio Buttons:** `14px` circular container, `1px solid #D9DEE5`. Selected: `4px` solid dot in `#1D4ED8` on `#FFFFFF`.

### Metric KPI & Status Cards
- Surface: `#FFFFFF`, `6px` radius, `1px solid #D9DEE5`, padding `16px`.
- Header: `12px` medium `#475467` uppercase label paired with optional secondary metric delta indicator.
- Value: `24px` semibold `#101828` tabular figures. Subtext: `11px` `#98A2B3`.

### Packet Inspection / Hex Panel
- Dark-mode exception container for raw packet inspection within the light UI.
- Background: `#0A1626`, border `1px solid #17335A`, text `#C9D3E0`, font `JetBrains Mono` 11px. Header row with offset indices, payload bytes grouped in pairs, and ASCII decoded column.