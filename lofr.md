# lofr - A LibreOffice Font Consolidation, MS Remnant Purge, and PNG Stream Repair Tool

**lofr** = LibreOffice Font Remover

Written for Hackweek 26 [-> Hackweek lofr description](https://hackweek.opensuse.org/26/projects/older-libreoffice-slide-consolidation-for-sles16)

Consolidating and modernizing legacy LibreOffice slides, alongside a CLI tool (`lofr`) to automate font replacement, Microsoft remnants removal, format conversion, and lossless PNG media stream repair.

**Corporate Identity (CI) Alignment:** Update legacy presentations—some up to 15 years old—to comply with current Corporate Identity guidelines. To streamline this, a custom helper utility (**LibreOffice Font Converter / `lofr`**) has been developed to automate font replacements, handle Microsoft Office format remnants, and permanently repair broken embedded PNG streams without external CGO or image libraries.

## Prerequisites & Resources

- **Go** `1.25+` (developed with 1.27.x, pure Go with `CGO_ENABLED=0`)
- **LibreOffice** (fully compatible with strict OASIS ODF 1.2/1.3 checks in LibreOffice 26.8+)

## LibreOffice Font Replacer (`lofr`) — User Guide

`lofr` is a high-performance cross-platform command-line utility designed to inspect, audit, and recursively batch-replace embedded font declarations and sanitize legacy media streams directly within LibreOffice and OpenOffice documents (`.odt`, `.ods`, `.odp`, `.odg`, `.ott`, `.ots`, `.otp`) across Linux (32/64-bit & ARM), macOS (Intel & Apple Silicon), and Windows (32/64-bit).

It operates directly on the underlying OpenDocument XML structure (`content.xml`, `styles.xml`, `meta.xml`, `settings.xml`, `META-INF/manifest.xml`) and binary `Pictures/*` streams, modifying font declarations and repairing malformed PNG chunks while keeping slide graphics, layout frames, textboxes, and strict OpenDocument `mimetype` local headers intact.

## Key Features

* **Direct ODF Editing (LibreOffice 26.8 Compliant)**: Modifies document XML internal font references without distorting textbox positioning or slide layouts, writing the uncompressed `mimetype` header first with `Flags=0x0000` (no Bit-3 Data Descriptor), zero extra fields, and exact IEEE CRC32 checksums so LibreOffice 26.8+ opens every updated file cleanly without corruption or repair prompts.
* **Automatic Safety Backups**: Automatically creates `.bak` copies of target files prior to performing replacements (can be disabled via `-n` / `--nobackup` / `--no-backup`).
* **Macro-Driven Configuration**: Uses `lofr.ini` (or `suse.ini`) with dynamic variables (`$MasterProp`, `$MasterNonProp`, `$MasterEmoji`) or hardcoded fonts for centralized brand typography control.
* **Deep Microsoft Office & Office 365 Purge (`-m`, `--ms`)**:
  * **Office 365 & Legacy Font Cleanup**: Replaces classic MS Office fonts (`Calibri`, `Segoe UI`, `Tahoma`, `Consolas`, `Cambria`) as well as modern Office 365 Cloud defaults (`Aptos`, `Bierstadt`, `Grandview`, `Seaford`, `Skeena`, `Tenorite`, `Sitka`, `Cascadia Code`, `Segoe Fluent Icons`, `Meiryo`, `Yu Gothic`, `Malgun Gothic`) and theme placeholders (`+mn-lt`, `+mn-ea`, `+mj-*`).
  * **Wingdings & Symbol Bullet Repair**: Automatically converts Microsoft Private Use Area (`U+F000..U+F0FF`) bullet and icon characters (such as `Wingdings`, `Webdings`, and `Symbol` bullets, squares, arrows, and checkmarks) into standard Unicode symbols (`•`, `▪`, `➔`, `✓`) so slide bullets never turn into empty boxes (`□`) after font replacement.
  * **Hidden Word & PowerPoint Clutter Removal**: Strips `mso-*` CSS style attributes, fragmented Word revision session IDs (`rsid`), hidden `_GoBack` cursor bookmarks, Microsoft generator tags, and broken `Normal.dotm` / `.dotx` / `.potx` / `.potm` / `.xltx` / `.xltm` template links, while flipping `EmbedFonts*` settings to `false` in `settings.xml`.
  * **Embedded Font Binary Stripping**: Removes bloated proprietary font files stored inside `Fonts/` within imported presentations or documents and updates `META-INF/manifest.xml` automatically, often shrinking `.odp` and `.odt` files by several megabytes.
* **Lossless PNG Media Stream Sanitizer (`--png`, `--png-only`)**:
  * **Missing `IEND` Trailer Repair**: Appends the canonical 12-byte PNG `IEND` chunk (`CRC32=0xAE426082`) to legacy `Pictures/*.png` streams that end abruptly after `IDAT`, permanently eliminating `libpng error: Stream read: no data read from the stream.` during headless PDF conversion.
  * **Corrupt & Duplicate `iCCP` Profile Stripping**: Losslessly strips broken or duplicated Photoshop `iCCP` color profile chunks and duplicate `sRGB` chunks without decompressing or re-encoding `IDAT` pixel data, permanently eliminating `libpng warning: iCCP: known incorrect sRGB profile` and `too many profiles`.
  * **Dead 0-Byte Stream Cleanup**: Removes empty 0-byte media entries along with their `META-INF/manifest.xml` declarations and dangling self-closing `<draw:image>` tags.
* **SUSE Corporate Preset (`-s`, `--suse`)**: Automatically locates `suse.ini` in `~/src/go/lofr/suse.ini` or in the `lofr` program directory and activates full **MS Purge Mode** in one step.
* **Pager-Safe Output (`-p` / `--plain` & Automatic Pipe Detection)**: Displays rich Unicode emojis and tree glyphs on interactive terminals, and automatically switches to clean 7-bit ASCII when piped to `less`, `grep`, or log files (overrideable via `--emoji`).
* **Smart Font Normalization**:
  * **Case-Insensitive**: Matches font names regardless of capitalization (`arial` $\rightarrow$ `Arial`) as well as mixed-case style attributes.
  * **Multi-Font Stack Cleanup**: Splits and normalizes comma-separated fallback font lists (`Calibri, sans-serif`) without leaving duplicate entries behind.
  * **Numbered Alias Collapsing**: Resolves LibreOffice duplicate style suffixes (`SUSE1`, `SUSE2`, `Tahoma1`, `ＭＳ Ｐゴシック1`) back to their clean base font.
  * **PDF Subset Cleanup**: Automatically strips 6-character PDF subset prefixes (`EAAAAD+FreeMono` $\rightarrow$ `FreeMono`).
* **Safe File Handling & Protection**:
  * **Trusted Symlink Verification**: Follows symbolic links only when owned by the system administrator (`root` / `Administrators` / `SYSTEM`) or by the user running `lofr`, protecting shared environments from untrusted file redirection.
  * **Oversized Archive & Path Protection**: Guards system memory against malformed or oversized archive entries (64 MiB XML cap, 128 MiB media stream cap) and blocks unsafe archive paths (`../`).
  * **Crash-Safe Saving**: Writes updates through temporary files with automatic rollback protection so interrupted runs or Windows 11 file-lock delays never corrupt your original documents.

---

## Command Line Usage

```bash
lofr [OPTIONS] [FILE_OR_DIRECTORY_PATH...]
```

If no directory or file path is specified, `lofr` automatically scans the current working directory **recursively** for supported OpenDocument files. Multiple files and directories can be passed in a single run.

> [!IMPORTANT]
> `--dry` and `--fix` are mutually exclusive modes and cannot be used simultaneously. Run without either flag to simply list detected fonts (and audit PNG streams if `--png` is given), use `--dry` to preview planned replacements/repairs, and use `--fix` when you are ready to update your documents.

### Command Line Options

| Short Flag | Long Flag | Description |
| --- | --- | --- |
| `-?`, `-h` | `--help`, `--usage` | Displays detailed application help, usage examples, configuration search order, and exit codes. |
| `-V` | `--version` | Displays Build target (`OS.Arch`), Go compiler version, CVS Build ID, and GitHub version. |
| `-v` | `--verbose` | Enables verbose execution logging during document scanning and processing. |
| `-w` | `--writeini`, `--write-ini` | Generates a fresh default `lofr.ini` file in the current directory and exits. |
| `-i <path>` | `--ini <path>` | Specifies a custom `.ini` configuration file path (also supports `-i=<path>` and `--ini=<path>`), overriding the default search order. |
| `-m` | `--ms` | Enables **MS Purge Mode**: Replaces Microsoft Office & Office 365 fonts and theme placeholders (`+mn-*`, `+mj-*`), repairs Wingdings/Symbol bullets, removes Word RSIDs/`_GoBack`/`Normal.dotm`/`.potx` links, disables `EmbedFonts*`, and strips embedded `Fonts/*` binary blobs. |
| `-s` | `--suse` | Enables **SUSE Mode**: Uses `suse.ini` (searched in `~/src/go/lofr/suse.ini` and in the `lofr` executable directory) and automatically enables **MS Purge Mode**. |
|  | `--png` | Enables **Lossless PNG Stream Sanitizer**: Appends missing 12-byte `IEND` trailers, strips corrupt/duplicate `iCCP` sRGB chunks, and removes 0-byte dead `Pictures/*` streams alongside normal processing. |
|  | `--png-only` | Runs `--png` lossless PNG stream inspection/repairs **without** modifying any document font declarations (cannot be combined with `-m`, `-s`, or `-i`). |
| `-p` | `--plain`, `--ascii`, `--no-emoji` | Forces clean 7-bit ASCII output (enabled automatically whenever `stdout` is piped to `less`, `grep`, or a file). |
|  | `--emoji` | Forces Unicode emojis and box-drawing tree characters even when output is piped. |
| `-n` | `--nobackup`, `--no-backup` | Disables automatic creation of `.bak` backup files prior to fixing documents. |
| `-l <path>` | `--logfile <path>` | Appends audit notices and skipped untrusted symlink warnings to `<path>` (also supports `-l=<path>` and `--logfile=<path>`). |
|  | `--dry` | **Dry-Run Mode**: Audits documents and displays projected font replacements, MS artifact purges, and PNG stream repairs without altering any files on disk. |
|  | `--fix` | **Fix Mode**: Permanently applies font replacements and selected cleanups inside target document archives. |

### Advanced Command Line Examples

Pre-run analysis for enhancing the `.ini` file (automatic 7-bit ASCII when piped):

```bash
lofr --dry -s | grep -E "File: |No replacement" | grep -v SUSE

## Audit MS Office artifacts and broken PNG streams together across a workshop tree:
lofr --dry -s --png ~/Documents/SLES16-Workshop | less
```

---

## Configuration (`lofr.ini`) & Search Order

`lofr` automatically resolves which configuration rules to load based on your flags and environment. If no external `.ini` file is present, embedded brand defaults are used out of the box.

```mermaid
flowchart TD
    A([Start lofr]) --> P{--png-only enabled?}
    P -- Yes --> Z[Skip font INI loading; inspect/repair PNG streams only]
    P -- No --> B{-i / --ini specified?}
    B -- Yes --> C[Load specified custom .ini file]
    B -- No --> D{-s / --suse enabled?}
    D -- Yes --> E{Check ~/src/go/lofr/suse.ini}
    E -- Found --> F[Load ~/src/go/lofr/suse.ini]
    E -- Not Found --> G[Load suse.ini from lofr executable directory]
    D -- No --> H{lofr.ini in executable directory?}
    H -- Found --> I[Load lofr.ini from executable directory]
    H -- Not Found --> J{lofr.ini in current working directory?}
    J -- Found --> K[Load ./lofr.ini]
    J -- Not Found --> L[Use embedded default font matrix]
```

> [!TIP]
> Placing `lofr.ini` or `suse.ini` right next to your `lofr` binary (for example in `~/bin/` on Linux/macOS or `C:\tools\` on Windows) allows you to run `lofr` or `lofr -s` from any folder on your system while sharing one central configuration file. Ready-to-use `.ini` files are provided.

You can generate a customizable `lofr.ini` template in your current working directory at any time by running:

```bash
lofr -w
```

### INI File Structure

> [!NOTE]
> The `.ini` file is intended to be enhanced by you by adding fonts to be replaced. You can use the keywords `$MasterProp`, `$MasterEmoji`, and `$MasterNonProp` or specify a direct replacement font (recommended for Symbols and Emojis).

Example file:

```ini
; ===============================================================================
; Master Replacements Matrix
; ===============================================================================
[MasterReplacements]
MasterProp    = SUSE
MasterNonProp = Fira Code
MasterEmoji   = Noto Sans Symbols

[FontReplacements]
; Core Brand Guidelines
Arial = $MasterProp
Courier = $MasterNonProp
Courier New = $MasterNonProp
Liberation Sans = $MasterProp
Poppins = $MasterProp
Poppins Light = $MasterProp

; Microsoft Office 365 Cloud Fonts & Theme Placeholders
Aptos = $MasterProp
Aptos Display = $MasterProp
Bierstadt = $MasterProp
+mn-lt = $MasterProp
+mn-ea = $MasterProp
+mn-cs = $MasterProp

; Monospace & Code Fonts
Cascadia Code = $MasterNonProp
Consolas = $MasterNonProp
DejaVu Sans Mono = $MasterNonProp
Liberation Mono = $MasterNonProp

; Symbol & Emoji Fonts
OpenSymbol = $MasterEmoji
Segoe Fluent Icons = $MasterEmoji
StarSymbol = $MasterEmoji
Symbol = $MasterEmoji
Wingdings = $MasterEmoji
```

---

## What Microsoft Purge Mode (`-m` / `--ms` / `-s`) Cleans Up

Documents that started life in Microsoft Word, PowerPoint, or Excel (or had slides and paragraphs pasted from Office 365) carry hidden formatting baggage even after saving them as `.odt`, `.odp`, or `.ods`. Enabling `-m` / `--ms` (or `-s` / `--suse`) automatically resolves all of the following issues during `--fix`:

| Microsoft Artifact | Typical Symptom in LibreOffice | How `lofr -m --fix` Resolves It |
| --- | --- | --- |
| **Office 365 & Legacy MS Fonts** (`Aptos`, `Calibri`, `Segoe UI`, `Cascadia Code`, `+mn-*`) | Inconsistent typography, missing font substitutions, and off-brand slides | Maps proportional, monospace, Asian CJK, and icon fonts cleanly to `$MasterProp`, `$MasterNonProp`, and `$MasterEmoji`. |
| **Wingdings / Symbol Private Use Bullets** | Bullet lists and checkmarks turn into unreadable empty boxes (`□`) once `Wingdings` or `Symbol` is replaced | Converts Private Use Area (`U+F000..U+F0FF`) bullet characters into standard Unicode symbols (`•`, `▪`, `□`, `➔`, `✓`, `✗`). |
| **Embedded `Fonts/*` Binary Files** | `.odp` and `.odt` files balloon by 5–20 MB due to embedded Windows `.ttf` / `.odttf` font subsets | Strips embedded font binaries from `Fonts/`, disables `EmbedFonts*` flags in `settings.xml`, and cleans `META-INF/manifest.xml`. |
| **Word Revision Spans & `_GoBack` Bookmarks** | Single sentences split into dozens of tiny style fragments and leftover cursor bookmarks | Removes `rsid` revision attributes, `mso-*` CSS properties, and hidden `_GoBack` bookmarks. |
| **Broken `Normal.dotm` / `.potx` Template Links** | Slow startup or warnings about missing Windows template paths (`C:\Users\...\Normal.dotm`) | Purges stale `.dotm`, `.dotx`, `.potx`, `.potm`, `.xltx`, and `.xltm` template links and removes MS generator metadata. |

---

## Lossless PNG Stream Sanitizer (`--png` / `--png-only`)

When converting legacy `.odp` or `.odt` decks to PDF via `libreoffice --headless --convert-to pdf`, LibreOffice's internal C++ `libpng` decoder often floods `stderr` with warnings and stream errors. Binary inspection of real-world legacy  decks revealed the exact causes—all of which `lofr --png --fix` repairs **losslessly** in pure Go without touching a single compressed `IDAT` pixel:

| `libpng` Message on `stderr` | Binary Root Cause Inside `Pictures/*.png` | How `lofr --png --fix` Repairs It |
| --- | --- | --- |
| `libpng error: Stream read: no data read from the stream.` | Legacy StarOffice / OpenOffice / Impress exports wrote valid, CRC-verified `IHDR` + `IDAT` chunks into `Pictures/*.png` and closed the stream **without writing the mandatory 12-byte `IEND` trailer**. `libpng` finishes decoding the image, tries to read the next chunk header, and hits `EOF` (0 bytes). | Verifies every chunk CRC32 and appends the canonical 12-byte `IEND` chunk (`00 00 00 00 49 45 4E 44 AE 42 60 82`). Also removes genuine 0-byte dead `Pictures/*` streams + manifest/XML refs. |
| `libpng warning: iCCP: known incorrect sRGB profile` | Older PNGs exported from legacy GIMP, Photoshop, or PowerPoint embed an outdated HP/Microsoft `Photoshop ICC profile` (`iCCP` chunk) rejected by modern `libpng`. | Losslessly strips `iCCP` chunks at the binary chunk boundary while keeping `IDAT` pixel data 100% untouched. |
| `libpng warning: iCCP: too many profiles` | Multi-generation edits left **multiple consecutive `iCCP` chunks** (up to 5 `Photoshop ICC profile` chunks inside a single PNG!) or duplicate `sRGB` chunks. | Strips all `iCCP` chunks and any duplicate `sRGB` chunks beyond the first, storing the clean PNG with `Method=Store` and exact IEEE CRC32. |

---

## Safe File & Symbolic Link Handling

When scanning shared folders, network mounts, or multi-user systems, `lofr` automatically verifies symbolic links before opening or modifying any file:

* **Trusted Symbolic Links**: Links owned by the user running `lofr` or by the system administrator (`root` on Linux/macOS, `Administrators` or `SYSTEM` on Windows) are followed normally.
* **Untrusted Symbolic Links**: Links owned by any other user are skipped automatically to protect your files. When `-l` / `--logfile` or `-v` / `--verbose` is enabled, `lofr` records the event with:
  ```text
  refusing to follow a symlink owned by an untrusted user
  ```

> [!WARNING]
> When running with `--fix` and `--nobackup`, font, MS formatting, and PNG stream changes are written directly to the original documents. Always run `--dry` first or omit `--nobackup` when testing new `.ini` rules on important presentations or templates.

---

## Typical Workflows & Examples

### 1. Generate Configuration File

Create an initial `lofr.ini` file in your current folder:

```bash
lofr -w
```

### 2. Audit Document Fonts (Default Mode)

List all embedded/referenced fonts without proposing changes:

```bash
lofr /path/to/documents
```

### 3. Preview Font Replacements, MS Cleanup & PNG Repairs (Dry-Run)

Perform a dry-run test across a presentation directory with Microsoft purge and PNG stream inspection enabled:

```bash
lofr --dry -m --png /path/to/presentations
```

### 4. Repair Legacy PNG Streams Only (`--png-only`)

Fix missing `IEND` trailers and broken Photoshop `iCCP` profiles across legacy `.odp` decks **without** changing any document fonts:

```bash
lofr --png-only --fix /path/to/presentations
```

### 5. Execute Full SUSE Brand Consolidation + PNG Repair (`-s --png --fix`)

Apply your `suse.ini` rules, purge Microsoft Office formatting, and repair all embedded PNG streams in a single pass (creating `.bak` backups automatically):

```bash
lofr -s --png --fix /path/to/presentations
```

### 6. Execute Replacements Without Backups

Perform batch replacements directly without creating `.bak` backup copies:

```bash
lofr --fix -s --png --nobackup /path/to/presentations
```

### 7. Use a Specific Custom INI File

Override automatic configuration discovery with a dedicated project `.ini` file:

```bash
lofr --fix -m -i /etc/lofr/corporate_brand.ini /path/to/templates
```

### 8. Process a Single File with Verbose Output & Audit Log

Target a specific document with detailed console logging and write an audit trail to a log file:

```bash
lofr --fix -s --png -v -l lofr_audit.log my_report.odt
```

---

## System Exit Codes

`lofr` returns unique operational exit codes for script automation, batch wrappers, and scheduled pipeline integration:

| Exit Code | Constant | Meaning | Description |
| --- | --- | --- | --- |
| **0** | `giExitSuccess` | Success | Operation completed successfully without errors. |
| **1** | `giExitErrGeneral` | Processing Error | General operational failure or one or more documents failed processing. |
| **2** | `giExitErrArgs` | Argument Error | Invalid, missing, or conflicting command-line options (e.g., combining `--dry` and `--fix`, or `--png-only` with `-s`). |
| **3** | `giExitErrIni` | Configuration Error | Configuration file (`lofr.ini` / `suse.ini`) could not be found or parsed. |
| **4** | `giExitErrIO` | File / Archive I/O Error | File system scan, read/write error, backup failure, or document archive issue. |
| **5** | `giExitErrNoFiles` | No Documents Found | No supported OpenDocument files (`.odt`, `.ods`, `.odp`, `.odg`, `.ott`, `.ots`, `.otp`) were found. |
| **6** | `giExitErrWriteIni` | Write INI Error | Failed to create the default `lofr.ini` file in the current directory (`-w` / `--writeini`). |
| **7** | `giExitErrHomeDir` | Home Directory Error | Failed to resolve the current user's home directory when required. |
| **8** | `giExitErrSecurity` | Security Policy Refusal | Blocked an untrusted symbolic link, unsafe archive entry path, or oversized XML stream (> 64 MiB). |
| **9** | `giExitErrLogFile` | Log File Error | Failed to open or write to the log file specified via `-l` / `--logfile`. |
| **10** | `giExitErrPng` | PNG Media Stream Error | Embedded media stream exceeded safety ceiling (> 128 MiB) or failed bounded stream read. |

---

## SUSE Example

Before cleaning up a technical document, too many non-SUSE fonts and broken legacy PNG streams had accumulated over the years:

```text
$ lofr -s --png --dry Cluster+Multipath_Timings.odp
[!] ℹ️  📄 Starting LibreOffice Font Replacement Utility
[!] ℹ️  Found external configuration file '/home/ralph/src/go/lofr/suse.ini'. Loading custom settings...
[!] ℹ️  🧹 MS Purge Mode (--ms) ACTIVE: MS Office fonts, PUA symbols, RSIDs, EmbedFonts flags & Fonts/* blobs will be purged.
[!] ℹ️  🖼️  PNG Stream Sanitizer (--png) ACTIVE: Missing IEND trailers, corrupt/duplicate iCCP profiles & 0-byte streams will be repaired.
[!] ℹ️  Found 1 LibreOffice document(s) to process.

[!] ℹ️  🔍 File: Cluster+Multipath_Timings.odp
   ├─ [DRY-RUN] Projected Font Replacements:
   │  • Arial                     ➡️  SUSE
   │  • Cousine                   ➡️  SUSE Mono
   │  • DejaVu Sans Mono          ➡️  SUSE Mono
   │  • Fira Code                 ➡️  SUSE Mono
   │  • Liberation Mono           ➡️  SUSE Mono
   │  • Liberation Sans           ➡️  SUSE
   │  • Liberation Serif          ➡️  SUSE
   │  • OpenSymbol                ➡️  Noto Sans Symbols
   │  • Poppins                   ➡️  SUSE
   │  • SUSE                      ➡️  (No replacement rule)
   │  • Segoe UI                  ➡️  SUSE
   │  • StarSymbol                ➡️  Noto Sans Symbols
   │  • Tahoma                    ➡️  SUSE
   ├─ [DRY-RUN] Projected MS Office Artifacts to Fix (-m):
   │  └─ (No additional MS XML/PUA/binary artifacts detected)
   ├─ [DRY-RUN] Projected PNG Media Stream Repairs (--png):
   │  • PNG files sanitized:         5 image(s)
   │  • Missing IEND trailers added: 3 stream(s) (fixes 'Stream read' error)
   │  • Corrupt/dup iCCP chunks:     6 chunk(s) stripped
```

After cleaning up the document (`lofr -s --png --fix Cluster+Multipath_Timings.odp`), fonts are consolidated down to the three brand fonts and every embedded PNG stream passes headless LibreOffice PDF export with zero `libpng` warnings or errors:

```text
$ lofr -s --png --dry Cluster+Multipath_Timings.odp
[!] ℹ️  🔍 File: Cluster+Multipath_Timings.odp
   ├─ [DRY-RUN] Projected Font Replacements:
   │  • Noto Sans Symbols         ➡️  (No replacement rule)
   │  • SUSE                      ➡️  (No replacement rule)
   │  • SUSE Mono                 ➡️  (No replacement rule)
   ├─ [DRY-RUN] Projected MS Office Artifacts to Fix (-m):
   │  └─ (No additional MS XML/PUA/binary artifacts detected)
   ├─ [DRY-RUN] Projected PNG Media Stream Repairs (--png):
   │  └─ (All embedded PNG streams are valid and clean)
```
## FAQ

If someone opens a file modified by `lofr` in an older LibreOffice release, Apache OpenOffice, or legacy StarOffice, a few concrete behavioral differences matter—mostly good news, with a couple of version-specific quirks to keep in mind.

### 1. `mimetype` & ZIP Container Compatibility (Actually *Better* Across Versions)

* **ODF Package Rule:** Under the OASIS OpenDocument specification, `mimetype` must be the very first entry in the ZIP, uncompressed (`Method=Store`), and have no ZIP extra field.
* **Older LibreOffice / OpenOffice / StarOffice:** Writing `mimetype` first with `Method=Store`, `Flags=0x0000` (no data descriptor), `Extra=nil`, and exact IEEE `CRC32` + sizes in the local header is standard ZIP/ODF behavior, so older LibreOffice versions and OpenOffice/StarOffice handle it without issue—while LibreOffice 26.8+ specifically requires avoiding the Bit-3 `0x0008` data descriptor / extra-field quirks that trigger corruption warnings.
* **Watch out on *input* files from very old suites:** Older StarOffice/OpenOffice exports sometimes produced `Pictures/*.png` files with missing `IEND` chunks or non-PNG blobs (`VCLMTF`/StarView Metafile, WMF, or mislabeled extensions), which `--png` / `--png-only` already targets.



### 2. Font Embedding & XML Differences in Older Suites

* **Embedded fonts (`Fonts/` & `EmbedFonts*`):** Document font embedding in LibreOffice started in **LibreOffice 4.1** (2013), whereas older OpenOffice / StarOffice builds did not embed document fonts the same way. If an older suite opens an archive where `Fonts/*` was stripped and `EmbedFonts*` was set to `false` in `settings.xml`, it simply ignores unknown `EmbedFonts*` config items and falls back to installed system fonts—which is desirable when consolidating to brand fonts like `SUSE` and `Fira Code`.


* **Numbered font aliases (`Arial1`, `Tahoma1`, etc.):** Older OpenOffice/StarOffice and LibreOffice versions frequently accumulated duplicate/numbered style entries when documents were edited across machines; `fnGetBaseFontName` and `fnDeduplicateFontFaceDecls` normalize those cleanly.


* **Legacy StarOffice/OpenOffice font names:** Older decks often contain legacy names like `Albany AMT`, `Thorndale AMT`, `Cumberland AMT`, `StarSymbol`, or `Helv`/`Tms Rmn`. Make sure those stay mapped in your `lofr.ini` / `suse.ini` (as they already are in the default INI matrix).



### 3. Running `lofr` *Itself* on Older Systems

* **`lofr` binary:** Because `lofr` compiles as a standalone static binary (`CGO_ENABLED=0` across `linux/amd64`, `linux/386`, `linux/arm64`, `linux/arm`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`, `windows/386`), it does not depend on whatever office version is installed on the machine—only on Go `1.25+` when building from source.


* **Older OS / glibc / shell note:** If you ever run on an older Linux distro or older `less` pager, `-p` / `--plain` (and automatic non-TTY ASCII detection) keeps output strictly 7-bit ASCII.



### 4. Practical Rule of Thumb for Mixed-Version Environments

* Always keep `.bak` backups enabled (`--fix` without `-n`) when running against files that might be round-tripped back into an older office suite.


* Test one sample deck in the target older LibreOffice/OpenOffice version after `--fix` to verify slide layout and bullets (especially custom bullets or PUA glyphs) look right before batch-processing a whole archive.

## Wishlist, Open, Todos etc.

Maybe one of the following items is worth implementing next:

- [x] Lossless PNG sanitizer (`--png` / `--png-only`) to repair missing `IEND` trailers and strip broken/duplicate Photoshop `iCCP` color profiles directly inside ODF `Pictures/*` streams.
- [ ] Color replacer: Consolidate various off-brand colors to a standard `.soc` color palette:
  - [ ] Linux: `~/.config/libreoffice/4/user/config/SUSE.soc`
  - [ ] Windows: `%APPDATA%\LibreOffice\4\user\config\`
  - [ ] macOS: `~/Library/Application Support/LibreOffice/4/user/config/`
  - WARNING: Complex default paths across distributions and nearest-color perceptual matching (`svg:fill-color`, `fo:color`, `draw:fill-color`) require careful design so syntax-highlighted code blocks or diagrams are not flattened unintentionally.

// end of document //