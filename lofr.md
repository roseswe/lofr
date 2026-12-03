# lofr - A LibreOffice Font Consolidation and Conversion Tool

**lofr** = LibreOffice Font Remover

Written for Hackweek 26 [-> Hackweek lofr description](https://hackweek.opensuse.org/26/projects/older-libreoffice-slide-consolidation-for-sles16)

Consolidating and modernizing legacy LibreOffice consulting slides (SLES 11/12/15) for SLES 16, alongside a CLI tool (`lofr`) to automate font replacement, Microsoft remnants remover and format conversion.

**Corporate Identity (CI) Alignment:** Update legacy presentations—some up to 15 years old—to comply with current Corporate Identity guidelines. To streamline this, a custom helper utility (**LibreOffice Font Converter / `lofr`**) has been developed to automate font replacements and handle partial MS Office format conversions.

## Prerequisites & Resources

- **Go** `1.25+` (developed with 1.27.x)
- **LibreOffice**

## LibreOffice Font Replacer (`lofr`) — User Guide

`lofr` is a high-performance cross-platform command-line utility designed to inspect, audit, and recursivly batch-replace embedded font declarations directly within LibreOffice and OpenOffice documents (`.odt`, `.ods`, `.odp`, `.odg`, `.ott`, `.ots`, `.otp`) across Linux, macOS, and Windows.

It operates directly on the underlying OpenDocument XML structure (`content.xml`, `styles.xml`, `meta.xml`, `settings.xml`), modifying font declarations while keeping slide graphics, layout frames, textboxes, and standard OpenDocument headers intact.

## Key Features

* **Direct ODF Editing**: Modifies document XML internal font references without distorting textbox positioning or slide layouts, while preserving valid OpenDocument archive headers so LibreOffice opens every updated file cleanly without repair prompts.
* **Automatic Safety Backups**: Automatically creates `.bak` copies of target files prior to performing replacements (can be disabled via `-n` / `--nobackup` / `--no-backup`).
* **Macro-Driven Configuration**: Uses `lofr.ini` (or `suse.ini`) with dynamic variables (`$MasterProp`, `$MasterNonProp`, `$MasterEmoji`) or hardcoded fonts for centralized brand typography control.
* **Deep Microsoft Office & Office 365 Purge (`-m`, `--ms`)**:
  * **Office 365 & Legacy Font Cleanup**: Replaces classic MS Office fonts (`Calibri`, `Segoe UI`, `Tahoma`, `Consolas`, `Cambria`) as well as modern Office 365 Cloud defaults (`Aptos`, `Bierstadt`, `Grandview`, `Seaford`, `Skeena`, `Tenorite`, `Sitka`, `Cascadia Code`, `Segoe Fluent Icons`, `Meiryo`, `Yu Gothic`, `Malgun Gothic`) and theme placeholders (`+mn-lt`, `+mn-ea`, `+mj-*`).
  * **Wingdings & Symbol Bullet Repair**: Automatically converts Microsoft Private Use Area bullet and icon characters (such as `Wingdings`, `Webdings`, and `Symbol` bullets, squares, arrows, and checkmarks) into standard Unicode symbols (`•`, `▪`, `➔`, `✓`) so slide bullets never turn into empty boxes (`□`) after font replacement.
  * **Hidden Word & PowerPoint Clutter Removal**: Strips `mso-*` CSS style attributes, fragmented Word revision session IDs (`rsid`), hidden `_GoBack` cursor bookmarks, Microsoft generator tags, and broken `Normal.dotm` / `.potx` template links.
  * **Embedded Font Binary Stripping**: Removes bloated proprietary font files stored inside `Fonts/` within imported presentations or documents and updates the archive manifest automatically, often shrinking `.odp` and `.odt` files by several megabytes.
* **SUSE Corporate Preset (`-s`, `--suse`)**: Automatically locates `suse.ini` in `~/src/go/lofr/suse.ini` or in the `lofr` program directory and activates full **MS Purge Mode** in one step.
* **Smart Font Normalization**:
  * **Case-Insensitive**: Matches font names regardless of capitalization (`arial` $\rightarrow$ `Arial`) as well as mixed-case style attributes.
  * **Multi-Font Stack Cleanup**: Splits and normalizes comma-separated fallback font lists (`Calibri, sans-serif`) without leaving duplicate entries behind.
  * **Numbered Alias Collapsing**: Resolves LibreOffice duplicate style suffixes (`SUSE1`, `SUSE2`, `Tahoma1`, `ＭＳ Ｐゴシック1`) back to their clean base font.
  * **PDF Subset Cleanup**: Automatically strips 6-character PDF subset prefixes (`EAAAAD+FreeMono` $\rightarrow$ `FreeMono`).
* **Safe File Handling & Protection**:
  * **Trusted Symlink Verification**: Follows symbolic links only when owned by the system administrator (`root` / `Administrators` / `SYSTEM`) or by the user running `lofr`, protecting shared environments from untrusted file redirection.
  * **Oversized Archive & Path Protection**: Guards system memory against malformed or oversized archive entries and blocks unsafe archive paths.
  * **Crash-Safe Saving**: Writes updates through temporary files with automatic rollback protection so interrupted runs or Windows file-lock delays never corrupt your original documents.

---

## Command Line Usage

```bash
lofr [OPTIONS] [FILE_OR_DIRECTORY_PATH...]
```

If no directory or file path is specified, `lofr` automatically scans the current working directory **recursively** for supported OpenDocument files. Multiple files and directories can be passed in a single run.

> [!IMPORTANT]
> `--dry` and `--fix` are mutually exclusive modes and cannot be used simultaneously. Run without either flag to simply list detected fonts and embedded font files, use `--dry` to preview planned replacements, and use `--fix` when you are ready to update your documents.

### Command Line Options

| Short Flag | Long Flag | Description |
| --- | --- | --- |
| `-?`, `-h` | `--help`, `--usage` | Displays detailed application help, usage examples, configuration search order, and exit codes. |
| `-V` | `--version` | Displays current application version number. |
| `-v` | `--verbose` | Enables verbose execution logging during document scanning and processing. |
| `-w` | `--writeini`, `--write-ini` | Generates a fresh default `lofr.ini` file in the current directory and exits. |
| `-i <path>` | `--ini <path>` | Specifies a custom `.ini` configuration file path (also supports `-i=<path>` and `--ini=<path>`), overriding the default search order. |
| `-m` | `--ms` | Enables **MS Purge Mode**: Replaces Microsoft Office & Office 365 fonts and theme placeholders (`+mn-*`, `+mj-*`), repairs Wingdings/Symbol bullets, removes Word RSIDs/`_GoBack`/`Normal.dotm` links, and strips embedded `Fonts/*` binary blobs. |
| `-s` | `--suse` | Enables **SUSE Mode**: Uses `suse.ini` (searched in `~/src/go/lofr/suse.ini` and in the `lofr` executable directory) and automatically enables **MS Purge Mode**. |
| `-n` | `--nobackup`, `--no-backup` | Disables automatic creation of `.bak` backup files prior to fixing documents. |
| `-l <path>` | `--logfile <path>` | Appends audit notices and skipped untrusted symlink warnings to `<path>` (also supports `-l=<path>` and `--logfile=<path>`). |
|  | `--dry` | **Dry-Run Mode**: Audits documents and displays projected font replacements and embedded font cleanup without altering any files on disk. |
|  | `--fix` | **Fix Mode**: Permanently applies font replacements and selected cleanups inside target document archives. |

### Advanced Command Line Examples

Pre run analysis for enhancing the .ini file...

```bash
lofr --dry -m  -s|grep -E "File: |No replacement"|grep -v SUSE

## not perfect....
lofr --dry -m  -s|grep -A2 -E  " File: |Projected MS Office Artifacts"

```
---

## Configuration (`lofr.ini`) & Search Order

`lofr` automatically resolves which configuration rules to load based on your flags and environment. If no external `.ini` file is present, embedded brand defaults are used out of the box.

```mermaid
flowchart TD
    A([Start lofr]) --> B{-i / --ini specified?}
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
> Placing `lofr.ini` or `suse.ini` right next to your `lofr` binary (for example in `~/bin/` on Linux/macOS or `C:\tools\` on Windows) allows you to run `lofr` or `lofr -s` from any folder on your system while sharing one central configuration file. Ready to use .ini files are provided.

You can generate a customizable `lofr.ini` template in your current working directory at any time by running:

```bash
lofr -w
```

### INI File Structure

> [!NOTE]
> The `.ini` file is intended to be enhanced by you, by adding fonts to be replaced. You can use the keywords `$MasterProp`, `$MasterEmoji`, and `$MasterNonProp` or specify a direct replacement font (recommended for Symbols and Emojis).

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
| **Wingdings / Symbol Private Use Bullets** | Bullet lists and checkmarks turn into unreadable empty boxes (`□`) once `Wingdings` or `Symbol` is replaced | Converts Private Use Area bullet characters into standard Unicode symbols (`•`, `▪`, `○`, `➔`, `✓`, `✗`). |
| **Embedded `Fonts/*` Binary Files** | `.odp` and `.odt` files balloon by 5–20 MB due to embedded Windows `.ttf` / `.odttf` font subsets | Strips embedded font binaries from `Fonts/` and cleans `META-INF/manifest.xml` so files open fast and lean. |
| **Word Revision Spans & `_GoBack` Bookmarks** | Single sentences split into dozens of tiny style fragments and leftover cursor bookmarks | Removes `rsid` revision attributes, `mso-*` CSS properties, and hidden `_GoBack` bookmarks. |
| **Broken `Normal.dotm` Template Links** | Slow startup or warnings about missing Windows template paths (`C:\Users\...\Normal.dotm`) | Purges stale `.dotm`, `.dotx`, `.potx`, and `.xltx` template links and normalizes the document generator metadata. |

---

## Safe File & Symbolic Link Handling

When scanning shared folders, network mounts, or multi-user systems, `lofr` automatically verifies symbolic links before opening or modifying any file:

* **Trusted Symbolic Links**: Links owned by the user running `lofr` or by the system administrator (`root` on Linux/macOS, `Administrators` or `SYSTEM` on Windows) are followed normally.
* **Untrusted Symbolic Links**: Links owned by any other user are skipped automatically to protect your files. When `-l` / `--logfile` or `-v` / `--verbose` is enabled, `lofr` records the event with:
  ```text
  refusing to follow a symlink owned by an untrusted user
  ```

> [!WARNING]
> When running with `--fix` and `--nobackup`, font and formatting changes are written directly to the original documents. Always run `--dry` first or omit `--nobackup` when testing new `.ini` rules on important presentations or templates.

---

## Typical Workflows & Examples

### 1. Generate Configuration File

Create an initial `lofr.ini` file in your current folder:

```bash
lofr -w
```

### 2. Audit Document Fonts (Default Mode)

List all embedded/referenced fonts (and detect whether binary font files are embedded inside the archive) without proposing changes:

```bash
lofr /path/to/documents
```

### 3. Preview Font Replacements & Embedded Font Cleanup (Dry-Run)

Perform a dry-run test across a presentation directory with Microsoft purge enabled:

```bash
lofr --dry -m /path/to/presentations
```

### 4. Execute Batch Replacements (With Backup)

Replace fonts and purge Microsoft artifacts across all documents in a directory. Each modified file will automatically generate a `.bak` safety copy (e.g., `report.odp.bak`):

```bash
lofr --fix -m /path/to/presentations
```

### 5. Execute SUSE Brand Replacements (`-s` / `--suse`)

Apply your `suse.ini` rules (from `~/src/go/lofr/suse.ini` or the `lofr` program folder) and purge Microsoft Office formatting in a single command:

```bash
lofr -s --fix /path/to/presentations
```

### 6. Execute Replacements Without Backups

Perform batch font replacements directly without creating `.bak` backup copies:

```bash
lofr --fix -m --nobackup /path/to/presentations
```

### 7. Use a Specific Custom INI File

Override automatic configuration discovery with a dedicated project `.ini` file:

```bash
lofr --fix -m -i /etc/lofr/corporate_brand.ini /path/to/templates
```

### 8. Process a Single File with Verbose Output & Audit Log

Target a specific document with detailed console logging and write an audit trail to a log file:

```bash
lofr --fix -s -v -l lofr_audit.log my_report.odt
```


## System Exit Codes

`lofr` returns unique operational exit codes for script automation, batch wrappers, and scheduled pipeline integration:

| Exit Code | Meaning | Description |
| --- | --- | --- |
| **0** | Success | Operation completed successfully without errors. |
| **1** | Processing Error | General operational failure or one or more documents failed processing. |
| **2** | Argument Error | Invalid, missing, or conflicting command-line options (for example combining `--dry` and `--fix`). |
| **3** | Configuration Error | Configuration file (`lofr.ini` / `suse.ini`) could not be found or parsed. |
| **4** | File / Archive I/O Error | File system scan, read/write error, backup failure, or document archive issue. |
| **5** | No Documents Found | No supported OpenDocument files (`.odt`, `.ods`, `.odp`, `.odg`, `.ott`, `.ots`, `.otp`) were found. |
| **6** | Write INI Error | Failed to create the default `lofr.ini` file in the current directory (`-w` / `--writeini`). |
| **7** | Home Directory Error | Failed to resolve the current user's home directory when required. |
| **8** | Security Policy Refusal | Blocked an untrusted symbolic link, unsafe archive entry path, or oversized XML stream. |
| **9** | Log File Error | Failed to open or write to the log file specified via `-l` / `--logfile`. |

---

## SUSE Example

Before cleaning up a technical document, too much non-SUSE fonts embedded over the years:

```text
$ lofr -s --dry Cluster+Multipath_Timings.odp
[!] ℹ️  📄 Starting LibreOffice Font Replacement Utility
[!] ℹ️  Found external configuration file '/home/ralph/src/go/lofr/suse.ini'. Loading custom settings...
[!] ℹ️  🧹 MS Purge Mode (--ms) ACTIVE: MS Office fonts, PUA bullets, RSIDs, Normal.dotm links & embedded Fonts/* blobs will be purged.
[!] ℹ️  Found 1 LibreOffice document(s) to process.

[!] ℹ️  🔍 File: Cluster+Multipath_Timings.odp
   ├─ [DRY-RUN] Projected Font Replacements:
   │  • Arial                     ➡️  SUSE
   │  • Arial Unicode MS          ➡️  SUSE
   │  • Cousine                   ➡️  SUSE Mono
   │  • DejaVu Sans Mono          ➡️  SUSE Mono
   │  • Fira Code                 ➡️  SUSE Mono
   │  • Liberation Mono           ➡️  SUSE Mono
   │  • Liberation Sans           ➡️  SUSE
   │  • Liberation Serif          ➡️  SUSE
   │  • Linux Libertine G         ➡️  SUSE
   │  • Lohit Devanagari          ➡️  SUSE
   │  • Lucida Sans               ➡️  SUSE
   │  • Microsoft YaHei           ➡️  SUSE
   │  • Noto Sans                 ➡️  SUSE
   │  • Noto Sans CJK SC          ➡️  SUSE
   │  • Noto Sans Devanagari      ➡️  SUSE
   │  • OpenSymbol                ➡️  Noto Sans Symbols
   │  • PingFang SC               ➡️  SUSE
   │  • Poppins                   ➡️  SUSE
   │  • Poppins Light             ➡️  SUSE
   │  • Poppins Medium            ➡️  SUSE
   │  • Poppins SemiBold          ➡️  SUSE
   │  • Roboto                    ➡️  SUSE
   │  • SUSE                      ➡️  (No replacement rule)
   │  • Segoe UI                  ➡️  SUSE
   │  • StarSymbol                ➡️  Noto Sans Symbols
   │  • Tahoma                    ➡️  SUSE
[!] ℹ️
✨ Execution complete. Successfully processed 1 file(s). Errors: 0
```

After cleaning up the document (`lofr -s --fix Cluster+Multipath_Timings.odp`), we have reduced the fonts to three Fonts:

```text
$ lofr -s --dry Cluster+Multipath_Timings.odp
[!] ℹ️  📄 Starting LibreOffice Font Replacement Utility
[!] ℹ️  Found external configuration file '/home/ralph/src/go/lofr/suse.ini'. Loading custom settings...
[!] ℹ️  🧹 MS Purge Mode (--ms) ACTIVE: MS Office fonts, PUA bullets, RSIDs, Normal.dotm links & embedded Fonts/* blobs will be purged.
[!] ℹ️  Found 1 LibreOffice document(s) to process.

[!] ℹ️  🔍 File: Cluster+Multipath_Timings.odp
   ├─ [DRY-RUN] Projected Font Replacements:
   │  • Noto Sans Symbols         ➡️  (No replacement rule)
   │  • SUSE                      ➡️  (No replacement rule)
   │  • SUSE Mono                 ➡️  (No replacement rule)
[!] ℹ️
✨ Execution complete. Successfully processed 1 file(s). Errors: 0
```

## Wishlist, Open, Todos etc.

Maybe one of the following items are worth to implement?

- [ ] Color replacer. Consolidate various colors to a standard .soc color table
  - [ ] SUSE:  -> ~/.config/libreoffice/4/user/config/SUSE.soc
  - [ ] Windows: %APPDATA%\LibreOffice\4\user\config\
  - [ ] MacOS:  ~/Library/Application Support/LibreOffice/4/user/config/
  - WARNING: Complex default paths for different distros and how to replace a color correctly?

## More areas to care about

The `libpng` warnings and errors printed during headless LibreOffice PDF conversion come from LibreOffice's internal C++ image decoder (`stderr`) when unpacking legacy `.odp` or `.odt` files, and they have **zero negative impact** on the resulting PDFs.

### Root Causes

* **`libpng warning: iCCP: known incorrect sRGB profile` / `too many profiles`:** Older PNG images embedded in your presentations—typically exported years ago from older versions of GIMP, Photoshop, or PowerPoint—contain a non-standard ICC color profile chunk (most famously an outdated HP/Microsoft sRGB profile). Modern `libpng` versions strictly validate ICC headers, flag the broken profile on `stderr`, ignore it, and cleanly fall back to standard sRGB rendering.
* **`libpng error: Stream read: no data read from the stream.`:** OpenDocument files (`.odp`, `.odt`) are ZIP archives storing media under `Pictures/`. Decks that have been edited, migrated, or converted across multiple presentation suites over the years often retain zero-byte image placeholders, stale thumbnail streams, or mislabeled XML media references. When LibreOffice passes these empty streams to `libpng`, `libpng` reports 0 bytes read, LibreOffice skips the empty object, and the export continues normally.

### How to Handle It

* **Filter in build scripts (recommended):** Avoid blind `2>/dev/null` redirection so genuine LibreOffice crashes remain visible. Instead, capture output to a temporary log file, print the full log only on a non-zero exit code, and filter out benign lines via `grep -vE '^libpng (warning|error):'`.
* **Permanent cleanup inside `.odp` files (optional):** If you ever want to sanitize a presentation permanently, unzip the `.odp` into a temporary folder, strip corrupt color profiles and metadata from `Pictures/*.png` using ImageMagick (`mogrify -strip Pictures/*.png`) or `optipng`, remove any 0-byte files, and re-pack the archive.
  
// end of document //