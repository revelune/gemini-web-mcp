---
name: gemini-media-intake
description: Auto-intake downloaded AI images, TTS audio, or videos from outputs/inbox/ into project deliverables and verify integrity.
---

# gemini-media-intake

Bridge cloud-generated Gemini media attachments (images from `image_gen`, WAV voiceovers from `text_to_speech`, or exported videos) into the active local repository using `<project>/outputs/inbox/` as the zero-popup drop-in folder.

## When to Use

- User saves or downloads AI-generated images (`.png`, `.jpg`, `.webp`), TTS audio (`.wav`, `.mp3`, `.m4a`), or videos (`.mp4`, `.mov`) and says "存好了", "下载好了", "从 inbox 导入素材", or asks to archive generated media into the project
- Right after generating media assets in Gemini Desktop, to prepare `<project>/outputs/inbox/` and tell the user the exact drop-in folder

## Steps

### 1. Prepare & Scan `<project>/outputs/inbox/` (Zero Popups)

Run one offline command (`RequiresNetworkAccess: false`):

```bash
mkdir -p "<PROJECT_ROOT>/outputs/inbox"
find "<PROJECT_ROOT>/outputs/inbox" -maxdepth 2 -type f \
  \( -iname "*.png" -o -iname "*.jpg" -o -iname "*.jpeg" -o -iname "*.webp" -o -iname "*.wav" -o -iname "*.mp3" -o -iname "*.m4a" -o -iname "*.mp4" -o -iname "*.mov" \) \
  -print0 2>/dev/null | xargs -0 ls -lt 2>/dev/null | head -n 30
```

- Never probe unconnected folders like `~/Downloads` or `~/Music` unless they are explicitly listed in Connected Folders.

### 2. Semantic Rename & Archive

- **Images / Covers**: Move (`mv`) to `<PROJECT_ROOT>/outputs/<topic>/` or target `assets/` folder, renaming generic `watermarked_img_*` files to semantic slugs (e.g. `cover_ai.jpg`, `hero_banner.png`).
- **TTS Audio Clips**: Move to `<PROJECT_ROOT>/outputs/<topic>/audio_gemini/` preserving scene ordering.
- **Videos**: Move to `<PROJECT_ROOT>/outputs/<topic>/video/`.

### 3. Integrity Check & Downstream Handoff

- Verify audio/video files offline via `ffprobe -v error -show_entries format=duration,size` (when `ffprobe` is installed) and spot-check key images via `dev_pack_slices`.
- Remind users to download `.wav` clips via the audio card's `... -> Download` menu into `outputs/inbox/` rather than left-clicking.
