---
name: gemini-frontend-design
description: Build high-craft web UIs, dashboards, and engineering workbenches respecting repo design systems, theming, and typography.
---

# gemini-frontend-design

Establish a cohesive, purposeful visual direction up front, sustain craft from header to footer, and verify rendered layout integrity before shipping.

## When to Use

- Creating new web pages, dashboards, portals, interactive workbenches, or landing pages
- Upgrading the visual polish, information hierarchy, or interaction quality of existing UI screens

## Core Design Principles

1. **Respect Local Design Systems First**: If the repository defines shared UI components, tokens, or reuse gates (check via `gemini-domain-router`), reuse them verbatim—never invent duplicate tables, modals, or selects.
2. **Deliberate Palette & Dual-Theme Parity**: Commit to a crisp, domain-appropriate palette with intentional contrast and full light/dark theme parity. Avoid generic washed-out cards or decorative clutter in high-density engineering tools.
3. **Typography & Numerical Discipline**:
   - Limit to at most 2 complementary font families.
   - Apply `tabular-nums` (`font-variant-numeric: tabular-nums`) to all KPIs, counters, timestamps, prices, percentages, and numerical table columns.
   - Keep prose line length comfortable (`<= 65ch`) with clear heading-to-body contrast.
4. **Restrained, Performant Motion**:
   - Keep UI transitions brisk (`140ms–240ms`, `cubic-bezier(0.22, 1, 0.36, 1)`).
   - Animate only compositor-friendly properties (`transform`, `opacity`). Never use `transition: all`.
5. **Pre-Delivery Layout Audit**:
   - Verify single-line navigation without awkward wrapping, zero unintended horizontal overflow, no clipped labels, accessible focus states, and clean empty/loading/error states.
