---
name: gemini-deep-research
description: Multi-track deep research on complex standards or architectures using parallel investigation tracks and verified primary sources.
---

# gemini-deep-research

Execute structured, multi-angle investigations where accuracy, primary evidence, and clear trade-off synthesis matter.

## When to Use

- Evaluating external technical standards, RFCs, protocols, or compliance frameworks
- Comparing competing libraries, architectures, or vendor platforms across multiple dimensions
- Surveying unfamiliar domains where a single search query cannot establish ground truth

## Five-Step Protocol

1. **Orient**: Decompose the topic into 3–5 orthogonal, non-overlapping research tracks (e.g., architecture/protocol, performance/limits, security/compliance, ecosystem/maintenance, migration cost).
2. **Gather in Parallel**: Dispatch concurrent research tracks with a bounded step budget (8–12 tool calls per track) so tracks do not block each other.
3. **Verify Primary Evidence**: Validate every critical claim, benchmark number, version requirement, API signature, and date against primary documentation, specifications, or source code—never rely solely on secondary summaries.
4. **Wrap Stragglers Cleanly**: If one track hits a paywall, missing spec, or ambiguous source, record the exact gap explicitly instead of looping endlessly.
5. **Synthesize**:
   - Lead with a 2-sentence executive summary and clear recommendation.
   - Present structured comparisons (tables/matrices) with 1-to-1 inline clickable citations.
   - Conclude with an **Unresolved / Open Risks** section listing any conflicting or missing evidence.
