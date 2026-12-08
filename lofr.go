/*
 * $Header: /home/cvs/src/go/lofr/lofr.go,v 1.20 2026/12/04 08:36:05 ralph Exp $
 * -----------------------------------------------------------------------------
 * Go (Golang) program with English output. It must run on Linux, macOS,
 * ARM, and Windows 32/64-bit architectures without external C CGO dependencies.
 *
 * Requirements:
 * 1. Search all LibreOffice documents (.odt, .ods, .odp, .odg, .ott, .ots, .otp)
 *    in the current directory or specified target path ($1).
 * 2. Print all embedded/referenced fonts in default mode.
 * 3. --dry flag: Print all detected fonts along with their mapped target replacements.
 * 4. --fix flag: Execute actual font replacements in the documents.
 * 5. Create a .bak backup file prior to modifying documents in fix mode,
 *    unless -n / --nobackup flag is supplied.
 * 6. -m, --ms flag: Purge Microsoft Office fonts and theme placeholders (+mn-*).
 * 7. -w, --writeini flag: Generate a default 'lofr.ini' file.
 * 8. -i, --ini <path> flag: Specify a custom INI file path overriding search order.
 * 9. Search hierarchy for INI: Custom path (-i) -> Executable Dir -> Local Dir -> Embedded.
 * 10. Windows 11 file lock release fix prior to file replacement/rename operations.
 * 11. Master replacements section [MasterReplacements] in INI to avoid hardcoded fonts.
 * 12. Automatic PDF subset prefix stripping (EAAAAD+FreeMono -> FreeMono) and
 *     Unicode trailing digit collapsing (ＭＳ Ｐゴシック1 -> ＭＳ Ｐゴシック).
 * 13. Variable and function names must strictly use Hungarian Notation (with 'g'
 *     prefix for global variables/constants, e.g., gbFixMode, gszAppVersion).
 * 14. Target Go version 1.25+ and avoid deprecated/obsolete standard library functions.
 * 15. Use unique OS exit codes for error handling and document them in detailed help.
 * 16. Use Emojis and '[!]' tags for interactive TTY output, and automatically
 *     fall back to clean 7-bit ASCII when piped (e.g. | less) or via -p / --plain.
 * 17. CLI parameters supporting short and long options:
 *     - '-?', '-h', '--help', '--usage' for detailed help (purpose, usage, examples, exit codes).
 *     - '-V', '--version' for Build target (OS/Arch/Compiler/Go) and CVS Build ID.
 *     - '-v', '--verbose' for verbose output.
 *     - '-m', '--ms' for MS formatting purge mode (reports MS items in --dry & --fix).
 *     - '-s', '--suse' for SUSE mode (looks up suse.ini in ~/src/go/lofr/ and
 *       additionally in the lofr executable directory, plus enables --ms).
 *     - '--png' to losslessly repair embedded PNG streams (append missing IEND
 *       trailers, strip corrupt/duplicate iCCP Photoshop sRGB chunks, and purge
 *       zero-byte dead Pictures/* entries).
 *     - '--png-only' to run '--png' stream repairs without modifying document fonts.
 *     - '-n', '--nobackup', '--no-backup' to skip creation of .bak files.
 *     - '-w', '--writeini' to write default INI file.
 *     - '-i', '--ini <path>' to specify custom INI file path.
 *     - '-l', '--logfile <path>' to write silent security/audit events to a log file.
 *     - '-p', '--plain', '--ascii' to force plain 7-bit ASCII output (auto when piped).
 *     - '--emoji' to force Unicode emojis & box-drawing even when piped.
 *
 * Code Review Findings, Security Fixes & Enhancements (Rev 1.12 - 1.18):
 * - [ENHANCEMENT - Rev 1.18] Dedicated '--png' & '--png-only' Lossless PNG Sanitizer:
 *   Diagnostic inspection of legacy SLES 11-15 .odp/.odt decks revealed two exact
 *   binary causes behind headless LibreOffice 'libpng' stderr noise:
 *   1) "libpng error: Stream read: no data read from the stream." -> Legacy
 *      OpenOffice/StarOffice/Impress exports wrote valid IHDR + IDAT PNG chunks
 *      into Pictures/*.png (e.g., 30 images in SLES4SAPApps, 3 in ReaR.odp, 2 in
 *      systemd.odp) without the mandatory 12-byte IEND trailer! libpng hits EOF
 *      reading the chunk header after IDAT. '--png' losslessly appends the
 *      canonical 12-byte IEND chunk (CRC32=0xAE426082) without touching pixels.
 *   2) "libpng warning: iCCP: known incorrect sRGB profile" & "too many profiles"
 *      -> Legacy PNGs carried outdated 'Photoshop ICC profile' iCCP chunks (some
 *      with 5 consecutive iCCP chunks in one PNG!). '--png' losslessly strips
 *      iCCP and duplicate sRGB chunks while preserving compressed IDAT data.
 *   3) Zero-byte Pictures/* streams -> Safely removed along with manifest.xml
 *      and dangling self-closing <draw:image> tags.
 * - [ENHANCEMENT - Rev 1.18] Extended gpRegexMsTemplateMeta to also strip stale
 *   PowerPoint (.potx/.potm) and Excel (.xltx/.xltm) template links per lofr.md.
 * - [CRITICAL BUGFIX - Rev 1.17] LibreOffice 26.8 'mimetype' Data Descriptor Fix:
 *   Go's zip.Writer.CreateHeader() unconditionally sets General Purpose Bit 3
 *   (0x0008 Data Descriptor) with CRC32=0 and Size=0 in the local header, which
 *   LibreOffice 26.8 flags as "The file is corrupt... document manipulation"!
 *   Switched 'mimetype' and zero-byte directory entries to zip.Writer.CreateRaw()
 *   with Flags=0x0000, exact IEEE CRC32, exact UncompressedSize64, and Extra=nil.
 * - [BUGFIX - Rev 1.17] Fixed slash-in-attribute matching ('application/x-font-...'
 *   and 'file:///...') when stripping Fonts/* entries from META-INF/manifest.xml
 *   and MS template links from meta.xml, plus disabled EmbedFonts* in settings.xml.
 * - [SECURITY] Symlink Ownership Enforcement (root or current user only).
 * - [SECURITY] ZIP Bomb / DoS Prevention (64 MiB XML cap, 128 MiB media cap).
 * - [SECURITY] XML Attribute Escaping & ZIP Slip Path Traversal Rejection.
 * - [FEATURE] Automatic Pipe/Pager ASCII Detection (clean output in 'less').
 * - [STYLE] Strict Hungarian Notation with unique loop/local names & no nested comments.
 * -----------------------------------------------------------------------------
 */

package main

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

// Global Constants & Versioning (Hungarian 'g' prefix for global scope)
const (
	// Version comes from CVS $Id: lofr.go,v 1.20 2026/12/04 08:36:05 ralph Exp $ keyword; keep untouched inside program logic
	gszAppVersion          string = "@(#) $Id: lofr.go,v 1.20 2026/12/04 08:36:05 ralph Exp $"
	gszDefaultIniFilename  string = "lofr.ini"
	gszSuseIniFilename     string = "suse.ini"
	gszUntrustedSymlinkMsg string = "refusing to follow a symlink owned by an untrusted user"

	// Security Cap: Maximum uncompressed bytes allowed per ODF XML file (64 MiB)
	giMaxXmlEntrySizeBytes int64 = 64 * 1024 * 1024

	// Security Cap: Maximum uncompressed bytes allowed per ODF PNG media stream (128 MiB)
	giMaxMediaEntrySizeBytes int64 = 128 * 1024 * 1024

	// Unique OS Exit Codes (Documented in --help and header)
	giExitSuccess     int = 0  // All operations completed without error
	giExitErrGeneral  int = 1  // One or more documents failed processing
	giExitErrArgs     int = 2  // Invalid, missing, or conflicting CLI arguments
	giExitErrIni      int = 3  // INI configuration missing, unreadable, or malformed
	giExitErrIO       int = 4  // File system, backup, or ZIP I/O error
	giExitErrNoFiles  int = 5  // No matching LibreOffice documents discovered
	giExitErrWriteIni int = 6  // Failed writing default lofr.ini file
	giExitErrHomeDir  int = 7  // Failed resolving user home directory
	giExitErrSecurity int = 8  // Security violation (untrusted symlink, ZIP bomb, traversal)
	giExitErrLogFile  int = 9  // Failed opening or writing specified audit log file
	giExitErrPng      int = 10 // Oversized or unrecoverable PNG media stream error
)

// Sentinel errors used internally for security and PNG stream enforcement
var (
	gerrUntrustedSymlink = errors.New(gszUntrustedSymlinkMsg)
	gerrPngStreamFailure = errors.New("embedded PNG stream exceeded safety bounds")
)

// Canonical PNG 8-byte signature and 12-byte IEND trailer (length=0, "IEND", IEEE CRC32=0xAE426082)
var (
	gabPngMagicSignature = []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}
	gabPngCanonicalIend  = []byte{0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82}
)

// stMsPurgeStats tracks itemized Microsoft Office artifacts detected or purged
// when gbMsFormatMode (-m / --ms / -s / --suse) is enabled.
type stMsPurgeStats struct {
	iMsoStyleProps     int
	iMsoUserMetaTags   int
	iWordRsidAttrs     int
	iWordGoBackTags    int
	iMsTemplateLinks   int
	iMsGeneratorTags   int
	iFontFaceSrcBlocks int
	iEmbedFontFlags    int
	iPuaCharsRemapped  int
	iManifestEntries   int
	arrszStrippedFonts []string
	arrszReplacedFonts []string
} // end:stMsPurgeStats

// stPngSanitizeStats tracks itemized PNG binary stream repairs detected or
// applied when gbPngCleanMode (--png / --png-only) is enabled.
type stPngSanitizeStats struct {
	iMissingIendFixed    int
	iIccpChunksStripped  int
	iDupSrgbStripped     int
	iTrailingBytesTrim   int
	iPngFilesModified    int
	iZeroByteStreamsDrop int
	iManifestPicsCleaned int
	iXmlEmptyDrawCleaned int
	arrszRepairedPngs    []string
	arrszDroppedZeroPics []string
} // end:stPngSanitizeStats

// stUiGlyphs holds console glyphs that switch between Unicode/Emoji (TTY) and
// pure 7-bit ASCII (piped to less/grep/files or -p / --plain).
type stUiGlyphs struct {
	szInfoPrefix    string
	szErrorPrefix   string
	szVerbosePrefix string
	szDocIcon       string
	szBroomIcon     string
	szImageIcon     string
	szSearchIcon    string
	szPackageIcon   string
	szCheckIcon     string
	szSparkleIcon   string
	szBulbIcon      string
	szNoteIcon      string
	szTreeBranch    string
	szTreeLast      string
	szTreePipe      string
	szBullet        string
	szArrow         string
} // end:stUiGlyphs

// Default template for 'lofr.ini' (includes Office 365 Cloud, CJK & legacy aliases)
const gszDefaultIniContent string = `; @(#) $Id: lofr.go,v 1.20 2026/12/04 08:36:05 ralph Exp $
; ===============================================================================
; SUSE Font Replacements Matrix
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
Courrier New = $MasterNonProp
Liberation Sans = $MasterProp
Poppins = $MasterProp
Poppins Light = $MasterProp

; Microsoft Office Theme Placeholders
+mn-lt = $MasterProp
+mn-ea = $MasterProp
+mn-cs = $MasterProp
+mj-lt = $MasterProp
+mj-ea = $MasterProp
+mj-cs = $MasterProp

; Microsoft Office 365 Cloud Fonts (2024+ Defaults) -> $MasterProp / $MasterNonProp
Aptos = $MasterProp
Aptos Display = $MasterProp
Aptos Narrow = $MasterProp
Aptos Serif = $MasterProp
Aptos Mono = $MasterNonProp
Bierstadt = $MasterProp
Grandview = $MasterProp
Seaford = $MasterProp
Skeena = $MasterProp
Tenorite = $MasterProp
Cascadia Code = $MasterNonProp
Cascadia Mono = $MasterNonProp

; Microsoft Proprietary Sans-Serif, ClearType & Decorative Fonts -> $MasterProp / $MasterNonProp
Arial Black = $MasterProp
Arial Narrow = $MasterProp
Arial Unicode MS = $MasterProp
Bahnschrift = $MasterProp
Calibri = $MasterProp
Calibri Light = $MasterProp
Cambria = $MasterProp
Cambria Math = $MasterProp
Candara = $MasterProp
Century Gothic = $MasterProp
Comic Sans MS = $MasterProp
Consolas = $MasterNonProp
Constantia = $MasterProp
Corbel = $MasterProp
Franklin Gothic Book = $MasterProp
Franklin Gothic Medium = $MasterProp
Futura Bk = $MasterProp
Garamond = $MasterProp
Georgia = $MasterProp
Helv = $MasterProp
Impact = $MasterProp
Lucida Console = $MasterNonProp
MS Gothic = $MasterProp
MS PGothic = $MasterProp
MS Sans Serif = $MasterProp
MS Serif = $MasterProp
Palatino Linotype = $MasterProp
Segoe UI = $MasterProp
Segoe UI Light = $MasterProp
Segoe UI Semibold = $MasterProp
Segoe UI Historic = $MasterProp
Segoe UI Variable = $MasterProp
Sitka Banner = $MasterProp
Sitka Display = $MasterProp
Sitka Heading = $MasterProp
Sitka Small = $MasterProp
Sitka Subheading = $MasterProp
Sitka Text = $MasterProp
Tahoma = $MasterProp
Tms Rmn = $MasterProp
Trebuchet MS = $MasterProp
Verdana = $MasterProp
Microsoft YaHei = $MasterProp
Microsoft YaHei UI = $MasterProp
Microsoft JhengHei = $MasterProp
Malgun Gothic = $MasterProp
Meiryo = $MasterProp
Meiryo UI = $MasterProp
Yu Gothic = $MasterProp
Yu Gothic UI = $MasterProp
Yu Mincho = $MasterProp
ＭＳ Ｐゴシック = $MasterProp

; Japanese & Asian Mincho / Gothic Families -> $MasterProp
Gothic = $MasterProp
HG Gothic = $MasterProp
HG Gothic B = $MasterProp
HG Gothic J = $MasterProp
HG Mincho = $MasterProp
HG Mincho J = $MasterProp
HG Mincho L = $MasterProp
HG Mincho Light J = $MasterProp
Mincho = $MasterProp
MS Mincho = $MasterProp
MS PMincho = $MasterProp

; Open Source, Display & Classic Sans-Serif Fonts -> $MasterProp
Andale Sans = $MasterProp
Andale Sans UI = $MasterProp
BahamasLight = $MasterProp
DejaVu Sans = $MasterProp
DejaVu Sans Light = $MasterProp
FreeSans = $MasterProp
Helvetica = $MasterProp
Lucida Sans = $MasterProp
Lucida Sans Unicode = $MasterProp
Lucidasans = $MasterProp
Noto Sans = $MasterProp
Poppins Medium = $MasterProp
Poppins SemiBold = $MasterProp
Quantum = $MasterProp
sans-serif = $MasterProp
Univers = $MasterProp
Univers Light Condensed = $MasterProp
URW Palladio L = $MasterProp
Work Sans = $MasterProp
Work Sans Light = $MasterProp
Work Sans Medium = $MasterProp

; Asian & Indic / Devanagari Fonts -> $MasterProp
Droid Sans Devanagari = $MasterProp
Droid Sans Fallback = $MasterProp
Lohit Devanagari = $MasterProp
Mangal = $MasterProp
Noto Sans CJK SC = $MasterProp
Noto Sans Devanagari = $MasterProp
SimSun = $MasterProp

; Legacy StarOffice / OpenOffice / Template Fonts -> $MasterProp
Akzidenz Grotesk BE Bold = $MasterProp
Akzidenz Grotesk BE Medium = $MasterProp
Albany A = $MasterProp
Albany AMT = $MasterProp
BankGothic Md BT = $MasterProp
Swiss 72 1 BT = $MasterProp

; Monospace / Code Fonts & Embedded Subsets -> $MasterNonProp
; REVIEW NOTE: 'Consolas' also appeared above; duplicate INI keys overwrite cleanly.
Consolas = $MasterNonProp
Cousine = $MasterNonProp
Courier 10 Pitch = $MasterNonProp
DejaVu Sans Mono = $MasterNonProp
FreeMono = $MasterNonProp
Liberation Mono = $MasterNonProp
Luxi Mono = $MasterNonProp
Mono = $MasterNonProp
Nimbus Mono L = $MasterNonProp
Simplified Arabic Fixed = $MasterNonProp

; Serif & Antique Fonts -> $MasterProp
Book Antiqua = $MasterProp
CG Times = $MasterProp
Liberation Serif = $MasterProp
LiberationSerif = $MasterProp
Thorndale AMT = $MasterProp
Times = $MasterProp
Times New Roman = $MasterProp

; Symbol, Icon & Emoji Fonts -> $MasterEmoji
Bookshelf Symbol 7 = $MasterEmoji
MS Reference Specialty = $MasterEmoji
MT Extra = $MasterEmoji
OpenSymbol = $MasterEmoji
Segoe Fluent Icons = $MasterEmoji
Segoe MDL2 Assets = $MasterEmoji
Segoe UI Emoji = $MasterEmoji
Segoe UI Symbol = $MasterEmoji
StarSymbol = $MasterEmoji
Symbol = $MasterEmoji
Webdings = $MasterEmoji
Wingdings = $MasterEmoji
Wingdings 2 = $MasterEmoji
Wingdings 3 = $MasterEmoji
`

// Global Configuration Variables (Hungarian Notation with 'g' global prefix)
var (
	gbVerboseMode      bool   = false
	gbDryRunMode       bool   = false
	gbFixMode          bool   = false
	gbMsFormatMode     bool   = false
	gbPngCleanMode     bool   = false
	gbPngOnlyMode      bool   = false
	gbNoBackupMode     bool   = false
	gbWriteIniMode     bool   = false
	gbSuseMode         bool   = false
	gbPlainAsciiMode   bool   = false
	gbForceEmojiMode   bool   = false
	gbShowHelp         bool   = false
	gbShowVersion      bool   = false
	gszCustomIniPath   string = ""
	gszLogFilePath     string = ""
	gszMasterProp      string = "SUSE"
	gszMasterNonProp   string = "Fira Code"
	gszMasterEmoji     string = "Noto Sans Symbols"
	garrszInputPaths   []string
	gmapszReplacements map[string]string
	garrszRefusedLog   []string
	gstUi              stUiGlyphs = fnBuildUiGlyphs(true)
)

// Global precompiled Regex patterns.
// XML SAFETY NOTE: Use `(?:[^/>]|/[^>])*` inside start tags so slashes inside
// attribute values (like `application/x-font-truetype` or `file:///C:/...`) match
// cleanly, while self-closing `/>` NEVER crosses into sibling XML elements!
var (
	gpRegexFontFace           = regexp.MustCompile(`(?i)<style:font-face[^>]*style:name="([^"]+)"`)
	gpRegexFontFamily         = regexp.MustCompile(`(?i)(?:svg:font-family|fo:font-family|style:font-name|style:font-name-asian|style:font-name-complex|fo:font-family-asian|fo:font-family-complex)="([^"]+)"`)
	gpRegexNumberedAttr       = regexp.MustCompile(`(?i)(style:font-name|style:font-name-asian|style:font-name-complex|fo:font-family|fo:font-family-asian|fo:font-family-complex|svg:font-family)="([^"]+?)"`)
	gpRegexTrailingDigits     = regexp.MustCompile(`^(.+?)\d+$`)
	gpRegexPdfSubset          = regexp.MustCompile(`^[A-Z]{6}\+(.+)$`)
	gpRegexMsoStyleProperties = regexp.MustCompile(`(?i)mso-[a-zA-Z0-9\-]+:[^;"]*;?`)
	gpRegexMsoUserMetaSelf    = regexp.MustCompile(`(?i)<meta:user-defined\b(?:[^/>]|/[^>])*\bmeta:name="(?:mso|Microsoft|Custom|pid)[^"]*"(?:[^/>]|/[^>])*/>`)
	gpRegexMsoUserMetaPair    = regexp.MustCompile(`(?is)<meta:user-defined\b(?:[^/>]|/[^>])*\bmeta:name="(?:mso|Microsoft|Custom|pid)[^"]*"(?:[^/>]|/[^>])*>[^<]*</meta:user-defined>`)
	gpRegexWordRsid           = regexp.MustCompile(`(?i)\s+officeooo:(?:paragraph-)?rsid="[^"]*"`)
	gpRegexWordGoBackSingle   = regexp.MustCompile(`(?i)<text:bookmark\b(?:[^/>]|/[^>])*\btext:name="_GoBack"(?:[^/>]|/[^>])*/>`)
	gpRegexMsTemplateMeta     = regexp.MustCompile(`(?i)<meta:template\b(?:[^/>]|/[^>])*\bxlink:href="[^"]*?(?:Normal\.dotm|\.dotx|\.dotm|\.potx|\.potm|\.xltx|\.xltm)"(?:[^/>]|/[^>])*/>`)
	gpRegexMsGeneratorMeta    = regexp.MustCompile(`(?is)<meta:generator>[^<]*?(?:Microsoft|Word|PowerPoint|Excel)[^<]*?</meta:generator>`)
	gpRegexFontFaceSrc        = regexp.MustCompile(`(?is)<svg:font-face-src\b(?:[^/>]|/[^>])*>.*?</svg:font-face-src>`)
	gpRegexFontFaceSrcSelf    = regexp.MustCompile(`(?i)<svg:font-face-src\b(?:[^/>]|/[^>])*/>`)
	gpRegexEmbedFontsTrue     = regexp.MustCompile(`(<config:config-item\b(?:[^/>]|/[^>])*\bconfig:name="Embed(?:Fonts|OnlyUsedFonts|LatinScriptFonts|AsianScriptFonts|ComplexScriptFonts)"(?:[^/>]|/[^>])*>)\s*true\s*(</config:config-item>)`)
	gpRegexManifestFontSelf   = regexp.MustCompile(`(?i)[ \t]*<manifest:file-entry\b(?:[^/>]|/[^>])*\bmanifest:full-path="Fonts/[^"]*"(?:[^/>]|/[^>])*/>\r?\n?`)
	gpRegexManifestFontPair   = regexp.MustCompile(`(?is)[ \t]*<manifest:file-entry\b(?:[^/>]|/[^>])*\bmanifest:full-path="Fonts/[^"]*"(?:[^/>]|/[^>])*>[^<]*</manifest:file-entry>\r?\n?`)
	gpRegexPuaHexEntity       = regexp.MustCompile(`&#[xX]([fF]0[0-9a-fA-F]{2});`)
	gpRegexPuaDecEntity       = regexp.MustCompile(`&#(61[456][0-9]{2});`)
	gpRegexFontFaceDecls      = regexp.MustCompile(`(?s)<office:font-face-decls>.*?</office:font-face-decls>`)
)

// Global MS Private Use Area (U+F000..U+F0FF) Wingdings/Webdings/Symbol map
// translating legacy Windows PUA glyphs into standard cross-platform Unicode.
var gmaprMsPuaToUnicode = map[rune]rune{
	0xF020: ' ', // Space
	0xF028: '☎', // Wingdings telephone
	0xF02A: '✉', // Wingdings envelope
	0xF034: '✓', // Webdings/Wingdings check
	0xF06C: '●', // Wingdings solid circle
	0xF06E: '■', // Wingdings solid square
	0xF06F: '□', // Wingdings hollow square
	0xF075: '◆', // Wingdings solid diamond
	0xF076: '❖', // Wingdings four-diamond bullet
	0xF077: '▪', // Wingdings small solid square
	0xF09F: '•', // Bullet variant
	0xF0A7: '▪', // Wingdings square bullet (very common in PPTX)
	0xF0A8: '▫', // Hollow square bullet
	0xF0AB: '★', // Solid star
	0xF0B2: '❖', // Diamond star
	0xF0B7: '•', // Symbol round bullet (most common MS Word/PPTX bullet)
	0xF0D8: '➢', // Wingdings 3D right arrowhead bullet
	0xF0E0: '➔', // Wingdings heavy right arrow
	0xF0E8: '➔', // Wingdings right arrow
	0xF0F0: '⇨', // Outline right arrow
	0xF0FB: '✗', // Wingdings ballot X
	0xF0FC: '✓', // Wingdings checkmark (very common in DOCX/PPTX tables)
	0xF0FD: '☒', // Wingdings checked ballot box
	0xF0FE: '☑', // Wingdings ballot box with check
}

// ---------------------------------------------------------------------------
// fnIsStdoutInteractiveTty returns true when os.Stdout is connected to a live
// character-device terminal (and TERM is not "dumb"), false when piped.
// ---------------------------------------------------------------------------
func fnIsStdoutInteractiveTty() bool {
	pOutStat, errStat := os.Stdout.Stat()
	if errStat != nil {
		return false
	} // end:if errStat != nil
	if pOutStat.Mode()&os.ModeCharDevice == 0 {
		return false
	} // end:if piped or redirected to file
	if strings.EqualFold(os.Getenv("TERM"), "dumb") {
		return false
	} // end:if dumb terminal
	return true
} // end:fnIsStdoutInteractiveTty

// ---------------------------------------------------------------------------
// fnBuildUiGlyphs constructs either rich Unicode/Emoji glyphs (for live TTYs)
// or pure 7-bit ASCII glyphs (safe for 'less', pipes, log captures, and CI).
// ---------------------------------------------------------------------------
func fnBuildUiGlyphs(bUseRichUnicode bool) stUiGlyphs {
	if bUseRichUnicode {
		return stUiGlyphs{
			szInfoPrefix:    "[!] ℹ️  ",
			szErrorPrefix:   "[!] ❌ ERROR: ",
			szVerbosePrefix: "[!] 🔍 [VERBOSE] ",
			szDocIcon:       "📄 ",
			szBroomIcon:     "🧹 ",
			szImageIcon:     "🖼️  ",
			szSearchIcon:    "🔍 ",
			szPackageIcon:   "📦 ",
			szCheckIcon:     "✅ ",
			szSparkleIcon:   "✨ ",
			szBulbIcon:      "💡 ",
			szNoteIcon:      "ℹ️  ",
			szTreeBranch:    "├─",
			szTreeLast:      "└─",
			szTreePipe:      "│",
			szBullet:        "•",
			szArrow:         "➡️",
		}
	} // end:if bUseRichUnicode

	return stUiGlyphs{
		szInfoPrefix:    "[!] INFO: ",
		szErrorPrefix:   "[!] ERROR: ",
		szVerbosePrefix: "[!] [VERBOSE] ",
		szDocIcon:       "",
		szBroomIcon:     "",
		szImageIcon:     "",
		szSearchIcon:    "",
		szPackageIcon:   "",
		szCheckIcon:     "[OK] ",
		szSparkleIcon:   "",
		szBulbIcon:      "",
		szNoteIcon:      "",
		szTreeBranch:    "+--",
		szTreeLast:      "`--",
		szTreePipe:      "|",
		szBullet:        "*",
		szArrow:         "->",
	}
} // end:fnBuildUiGlyphs

// ---------------------------------------------------------------------------
// fnConfigureOutputGlyphs selects ASCII vs Emoji mode based on CLI flags and
// automatic TTY/pipe detection (prevents <E2><84><B9> in 'less').
// ---------------------------------------------------------------------------
func fnConfigureOutputGlyphs() {
	if gbPlainAsciiMode {
		gstUi = fnBuildUiGlyphs(false)
		return
	} // end:if gbPlainAsciiMode
	if gbForceEmojiMode {
		gstUi = fnBuildUiGlyphs(true)
		return
	} // end:if gbForceEmojiMode
	gstUi = fnBuildUiGlyphs(fnIsStdoutInteractiveTty())
} // end:fnConfigureOutputGlyphs

// ---------------------------------------------------------------------------
// main orchestrates CLI flag parsing, TTY output setup, INI loading, document
// discovery, batch ODF processing, and exits with documented exit codes.
//  _        __                           _
// | | ___  / _|_ __      _ __ ___   __ _(_)_ __
// | |/ _ \| |_| '__|____| '_ ` _ \ / _` | | '_ \
// | | (_) |  _| | |_____| | | | | | (_| | | | | |
// |_|\___/|_| |_|       |_| |_| |_|\__,_|_|_| |_|
//
// ---------------------------------------------------------------------------
func main() {
	iArgExitCode := fnParseCommandLineArgs()
	fnConfigureOutputGlyphs()

	if iArgExitCode != giExitSuccess {
		os.Exit(iArgExitCode)
	} // end:if iArgExitCode != giExitSuccess

	if gbShowHelp {
		fnPrintHelp()
		os.Exit(giExitSuccess)
	} // end:if gbShowHelp

	if gbShowVersion {
		fnPrintVersion()
		os.Exit(giExitSuccess)
	} // end:if gbShowVersion

	if gszLogFilePath != "" {
		if errTestLog := fnAppendToLogFile("lofr session initialized"); errTestLog != nil {
			fnLogError(fmt.Sprintf("Failed to open log file '%s': %v", gszLogFilePath, errTestLog))
			os.Exit(giExitErrLogFile)
		} // end:if errTestLog != nil
	} // end:if gszLogFilePath != ""

	if gbWriteIniMode {
		errWriteIni := fnWriteDefaultIniFile()
		if errWriteIni != nil {
			fnLogError(fmt.Sprintf("Failed to create configuration file: %v", errWriteIni))
			os.Exit(giExitErrWriteIni)
		} // end:if errWriteIni != nil
		os.Exit(giExitSuccess)
	} // end:if gbWriteIniMode

	fnLogInfo(gstUi.szDocIcon + "Starting LibreOffice Font Replacement Tool v" + gszAppVersion)

	if !gbPngOnlyMode {
		var errLoadIni error
		gmapszReplacements, errLoadIni = fnLoadFontReplacements()
		if errLoadIni != nil {
			if errors.Is(errLoadIni, gerrUntrustedSymlink) {
				fnLogError(fmt.Sprintf("Security policy blocked INI configuration load: %v", errLoadIni))
				os.Exit(giExitErrSecurity)
			} // end:if errors.Is untrusted symlink
			fnLogError(fmt.Sprintf("Failed to parse font replacement table: %v", errLoadIni))
			os.Exit(giExitErrIni)
		} // end:if errLoadIni != nil
	} else {
		gmapszReplacements = make(map[string]string)
	} // end:if !gbPngOnlyMode

	if gbMsFormatMode {
		fnLogInfo(gstUi.szBroomIcon + "MS Purge Mode (--ms) ACTIVE: MS Office fonts, PUA symbols, RSIDs, EmbedFonts flags & Fonts/* blobs will be purged.")
	} // end:if gbMsFormatMode

	if gbPngCleanMode {
		fnLogInfo(gstUi.szImageIcon + "PNG Stream Sanitizer (--png) ACTIVE: Missing IEND trailers, corrupt/duplicate iCCP profiles & 0-byte streams will be repaired.")
	} // end:if gbPngCleanMode

	if gbVerboseMode && !gbPngOnlyMode {
		fnLogInfo(fmt.Sprintf("Master Mappings: Prop='%s', NonProp='%s', Emoji='%s'", gszMasterProp, gszMasterNonProp, gszMasterEmoji))
		fnLogInfo(fmt.Sprintf("Loaded %d font replacement rules.", len(gmapszReplacements)))
		for szOldFontKey, szNewFontVal := range gmapszReplacements {
			fnLogVerbose(fmt.Sprintf("Mapping: '%s' %s '%s'", szOldFontKey, gstUi.szArrow, szNewFontVal))
		} // end:for gmapszReplacements
	} // end:if gbVerboseMode

	if len(garrszInputPaths) == 0 {
		garrszInputPaths = append(garrszInputPaths, ".")
	} // end:if len(garrszInputPaths) == 0

	arrszDiscoveredFiles, errScanDirs := fnFindLibreOfficeDocuments(garrszInputPaths)
	if errScanDirs != nil {
		fnLogError(fmt.Sprintf("Error scanning directories: %v", errScanDirs))
		os.Exit(giExitErrIO)
	} // end:if errScanDirs != nil

	if len(arrszDiscoveredFiles) == 0 {
		fnLogError("No matching LibreOffice documents found (.odt, .ods, .odp, .odg, .ott, .ots, .otp). Try --help for usage instructions.")
		os.Exit(giExitErrNoFiles)
	} // end:if len(arrszDiscoveredFiles) == 0

	fnLogInfo(fmt.Sprintf("Found %d LibreOffice document(s) to process.\n", len(arrszDiscoveredFiles)))

	iProcessedDocCount := 0
	iFailedDocCount := 0
	bSecurityErrorSeen := false
	bPngErrorSeen := false

	for iDocIdx, szCurrentDocPath := range arrszDiscoveredFiles {
		_ = iDocIdx
		errProcessDoc := fnProcessDocument(szCurrentDocPath)
		if errProcessDoc != nil {
			if errors.Is(errProcessDoc, gerrUntrustedSymlink) {
				bSecurityErrorSeen = true
				iFailedDocCount++
				continue
			} // end:if errors.Is untrusted symlink
			if errors.Is(errProcessDoc, gerrPngStreamFailure) {
				bPngErrorSeen = true
			} // end:if errors.Is PNG failure
			fnLogError(fmt.Sprintf("Failed to process '%s': %v", szCurrentDocPath, errProcessDoc))
			iFailedDocCount++
		} else {
			iProcessedDocCount++
		} // end:if errProcessDoc != nil
	} // end:for arrszDiscoveredFiles

	fnLogInfo(fmt.Sprintf("\n%sExecution complete. Successfully processed %d file(s). Errors: %d", gstUi.szSparkleIcon, iProcessedDocCount, iFailedDocCount))
	if bSecurityErrorSeen {
		os.Exit(giExitErrSecurity)
	} // end:if bSecurityErrorSeen
	if bPngErrorSeen {
		os.Exit(giExitErrPng)
	} // end:if bPngErrorSeen
	if iFailedDocCount > 0 {
		os.Exit(giExitErrGeneral)
	} // end:if iFailedDocCount > 0
	os.Exit(giExitSuccess)
} // end:main

// ---------------------------------------------------------------------------
// fnParseCommandLineArgs parses CLI flags and positional target paths,
// returning giExitSuccess (0) or a specific error exit code on bad syntax.
// ---------------------------------------------------------------------------
func fnParseCommandLineArgs() int {
	arrszRawCliArgs := os.Args[1:]

	for iCliArgIdx := 0; iCliArgIdx < len(arrszRawCliArgs); iCliArgIdx++ {
		szCurrentArg := arrszRawCliArgs[iCliArgIdx]

		switch szCurrentArg {
		case "-?", "-h", "--help", "--usage":
			gbShowHelp = true
		case "-V", "--version":
			gbShowVersion = true
		case "-v", "--verbose":
			gbVerboseMode = true
		case "--dry":
			gbDryRunMode = true
		case "--fix":
			gbFixMode = true
		case "-m", "--ms":
			gbMsFormatMode = true
		case "-s", "--suse":
			gbSuseMode = true
			gbMsFormatMode = true
		case "--png":
			gbPngCleanMode = true
		case "--png-only":
			gbPngCleanMode = true
			gbPngOnlyMode = true
		case "-p", "--plain", "--ascii", "--no-emoji":
			gbPlainAsciiMode = true
			gbForceEmojiMode = false
		case "--emoji":
			gbForceEmojiMode = true
			gbPlainAsciiMode = false
		case "-n", "--nobackup", "--no-backup":
			gbNoBackupMode = true
		case "-w", "--writeini", "--write-ini":
			gbWriteIniMode = true
		case "-i", "--ini":
			if iCliArgIdx+1 < len(arrszRawCliArgs) {
				iCliArgIdx++
				gszCustomIniPath = arrszRawCliArgs[iCliArgIdx]
			} else {
				fnLogError("Option '--ini' requires a file path argument.")
				return giExitErrArgs
			} // end:if iCliArgIdx+1 < len(arrszRawCliArgs)
		case "-l", "--logfile":
			if iCliArgIdx+1 < len(arrszRawCliArgs) {
				iCliArgIdx++
				gszLogFilePath = arrszRawCliArgs[iCliArgIdx]
			} else {
				fnLogError("Option '--logfile' requires a file path argument.")
				return giExitErrArgs
			} // end:if iCliArgIdx+1 < len(arrszRawCliArgs)
		default:
			if strings.HasPrefix(szCurrentArg, "--ini=") {
				gszCustomIniPath = strings.TrimPrefix(szCurrentArg, "--ini=")
			} else if strings.HasPrefix(szCurrentArg, "-i=") {
				gszCustomIniPath = strings.TrimPrefix(szCurrentArg, "-i=")
			} else if strings.HasPrefix(szCurrentArg, "--logfile=") {
				gszLogFilePath = strings.TrimPrefix(szCurrentArg, "--logfile=")
			} else if strings.HasPrefix(szCurrentArg, "-l=") {
				gszLogFilePath = strings.TrimPrefix(szCurrentArg, "-l=")
			} else if strings.HasPrefix(szCurrentArg, "-") {
				fnLogError(fmt.Sprintf("Unknown flag or option: %s", szCurrentArg))
				fnPrintHelp()
				return giExitErrArgs
			} else {
				garrszInputPaths = append(garrszInputPaths, szCurrentArg)
			} // end:if prefix dispatch
		} // end:switch szCurrentArg
	} // end:for arrszRawCliArgs

	if gbDryRunMode && gbFixMode {
		fnLogError("Cannot use '--dry' and '--fix' simultaneously. Please choose one mode.")
		return giExitErrArgs
	} // end:if gbDryRunMode && gbFixMode

	if gbPngOnlyMode && (gbMsFormatMode || gbSuseMode || gszCustomIniPath != "") {
		fnLogError("Cannot combine '--png-only' with font/MS options ('-m', '-s', '-i'). Use '--png' instead to run both.")
		return giExitErrArgs
	} // end:if conflicting --png-only

	return giExitSuccess
} // end:fnParseCommandLineArgs

// ---------------------------------------------------------------------------
// fnIsUidTrusted returns true only when iOwnerUid belongs to root (UID 0) or
// matches the running user's UID (iRunnerUid).
// ---------------------------------------------------------------------------
func fnIsUidTrusted(iOwnerUid int, iRunnerUid int) bool {
	return iOwnerUid == 0 || iOwnerUid == iRunnerUid
} // end:fnIsUidTrusted

// ---------------------------------------------------------------------------
// fnRecordUntrustedSymlinkRefusal logs the required refusal message silently
// to the audit log file (if configured) and internal test buffer.
// ---------------------------------------------------------------------------
func fnRecordUntrustedSymlinkRefusal(szRefusedPath string) {
	szFormattedEntry := fmt.Sprintf("%s: %s", gszUntrustedSymlinkMsg, szRefusedPath)
	garrszRefusedLog = append(garrszRefusedLog, szFormattedEntry)
	if gszLogFilePath != "" {
		_ = fnAppendToLogFile(szFormattedEntry)
	} // end:if gszLogFilePath != ""
	if gbVerboseMode {
		fnLogVerbose(szFormattedEntry)
	} // end:if gbVerboseMode
} // end:fnRecordUntrustedSymlinkRefusal

// ---------------------------------------------------------------------------
// fnAppendToLogFile writes a single line safely to gszLogFilePath without
// following untrusted symlinks on the log target itself.
// ---------------------------------------------------------------------------
func fnAppendToLogFile(szLogLine string) error {
	if gszLogFilePath == "" {
		return nil
	} // end:if gszLogFilePath == ""

	pExistingLogInfo, errLstat := os.Lstat(gszLogFilePath)
	if errLstat == nil && (pExistingLogInfo.Mode()&os.ModeSymlink != 0) {
		bTrustedLink, errCheck := fnCheckPlatformSymlinkOwner(gszLogFilePath, pExistingLogInfo)
		if errCheck != nil || !bTrustedLink {
			return gerrUntrustedSymlink
		} // end:if errCheck != nil || !bTrustedLink
	} // end:if symlink check

	pLogHandle, errOpenLog := os.OpenFile(gszLogFilePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if errOpenLog != nil {
		return errOpenLog
	} // end:if errOpenLog != nil
	defer pLogHandle.Close()

	_, errWriteLine := fmt.Fprintln(pLogHandle, szLogLine)
	return errWriteLine
} // end:fnAppendToLogFile

// ---------------------------------------------------------------------------
// fnSafeResolveAndStat validates every symlink hop so symlinks owned by
// anyone other than root or the current user are refused.
// ---------------------------------------------------------------------------
func fnSafeResolveAndStat(szTargetInputPath string) (string, os.FileInfo, error) {
	szCleanedPath := filepath.Clean(szTargetInputPath)

	pInitialInfo, errInitialLstat := os.Lstat(szCleanedPath)
	if errInitialLstat != nil {
		return "", nil, errInitialLstat
	} // end:if errInitialLstat != nil

	szCurrentResolved := szCleanedPath
	pCurrentInfo := pInitialInfo

	for iHopCount := 0; iHopCount < 40; iHopCount++ {
		if pCurrentInfo.Mode()&os.ModeSymlink == 0 {
			return szCurrentResolved, pCurrentInfo, nil
		} // end:if not a symlink

		bIsTrustedOwner, errOwner := fnCheckPlatformSymlinkOwner(szCurrentResolved, pCurrentInfo)
		if errOwner != nil {
			return "", nil, errOwner
		} // end:if errOwner != nil
		if !bIsTrustedOwner {
			fnRecordUntrustedSymlinkRefusal(szCurrentResolved)
			return "", nil, gerrUntrustedSymlink
		} // end:if !bIsTrustedOwner

		szLinkTarget, errReadLink := os.Readlink(szCurrentResolved)
		if errReadLink != nil {
			return "", nil, errReadLink
		} // end:if errReadLink != nil

		if !filepath.IsAbs(szLinkTarget) {
			szLinkTarget = filepath.Join(filepath.Dir(szCurrentResolved), szLinkTarget)
		} // end:if !filepath.IsAbs(szLinkTarget)
		szCurrentResolved = filepath.Clean(szLinkTarget)

		pNextInfo, errNextLstat := os.Lstat(szCurrentResolved)
		if errNextLstat != nil {
			return "", nil, errNextLstat
		} // end:if errNextLstat != nil
		pCurrentInfo = pNextInfo
	} // end:for iHopCount

	return "", nil, fmt.Errorf("too many symbolic link levels resolving '%s'", szTargetInputPath)
} // end:fnSafeResolveAndStat

// ---------------------------------------------------------------------------
// fnGetTrustedExecutableDir returns the directory containing the running lofr
// binary, verifying symlink ownership if the binary was invoked via symlink.
// ---------------------------------------------------------------------------
func fnGetTrustedExecutableDir() string {
	szRawExePath, errExe := os.Executable()
	if errExe != nil {
		return ""
	} // end:if errExe != nil

	szResolvedExePath, _, errSafeExe := fnSafeResolveAndStat(szRawExePath)
	if errSafeExe != nil {
		return ""
	} // end:if errSafeExe != nil

	return filepath.Dir(szResolvedExePath)
} // end:fnGetTrustedExecutableDir

// ---------------------------------------------------------------------------
// fnResolveSuseIniPathWithDirs locates suse.ini for -s / --suse mode, checking
// 1) ~/src/go/lofr/suse.ini and 2) <lofr_executable_dir>/suse.ini.
// ---------------------------------------------------------------------------
func fnResolveSuseIniPathWithDirs(szHomeDir string, szExeDir string) (string, error) {
	var arrszSuseCandidates []string

	if szHomeDir != "" {
		arrszSuseCandidates = append(arrszSuseCandidates, filepath.Join(szHomeDir, "src", "go", "lofr", gszSuseIniFilename))
	} // end:if szHomeDir != ""

	if szExeDir != "" {
		arrszSuseCandidates = append(arrszSuseCandidates, filepath.Join(szExeDir, gszSuseIniFilename))
	} // end:if szExeDir != ""

	var errLastSeen error
	for iCandIdx, szCandidatePath := range arrszSuseCandidates {
		_ = iCandIdx
		szSafeIni, pInfoIni, errStatIni := fnSafeResolveAndStat(szCandidatePath)
		if errStatIni == nil && !pInfoIni.IsDir() {
			return szSafeIni, nil
		} // end:if errStatIni == nil
		if errors.Is(errStatIni, gerrUntrustedSymlink) {
			errLastSeen = errStatIni
		} // end:if untrusted symlink
	} // end:for arrszSuseCandidates

	if errLastSeen != nil {
		return "", errLastSeen
	} // end:if errLastSeen != nil

	return "", fmt.Errorf("SUSE configuration '%s' not found in '~/src/go/lofr/' or executable directory '%s'", gszSuseIniFilename, szExeDir)
} // end:fnResolveSuseIniPathWithDirs

// ---------------------------------------------------------------------------
// fnWriteDefaultIniFile creates a fresh default INI configuration file in the
// current working directory while refusing untrusted destination symlinks.
// ---------------------------------------------------------------------------
func fnWriteDefaultIniFile() error {
	if pExistingInfo, errLstat := os.Lstat(gszDefaultIniFilename); errLstat == nil {
		if pExistingInfo.Mode()&os.ModeSymlink != 0 {
			bTrusted, errCheck := fnCheckPlatformSymlinkOwner(gszDefaultIniFilename, pExistingInfo)
			if errCheck != nil || !bTrusted {
				fnRecordUntrustedSymlinkRefusal(gszDefaultIniFilename)
				return gerrUntrustedSymlink
			} // end:if untrusted
		} // end:if symlink
	} // end:if file already exists

	errWrite := os.WriteFile(gszDefaultIniFilename, []byte(gszDefaultIniContent), 0644)
	if errWrite != nil {
		return errWrite
	} // end:if errWrite != nil

	fnLogInfo(fmt.Sprintf("Created default configuration file '%s'.", gszDefaultIniFilename))
	return nil
} // end:fnWriteDefaultIniFile

// ---------------------------------------------------------------------------
// fnLoadFontReplacements searches INI in: 1) Custom Path (-i/--ini), 2) SUSE
// Mode (-s/--suse: ~/src/go/lofr/suse.ini -> ExeDir/suse.ini), 3) ExeDir,
// 4) Local Working Dir, 5) Embedded Default Matrix.
// ---------------------------------------------------------------------------
func fnLoadFontReplacements() (map[string]string, error) {
	szIniRawContent := gszDefaultIniContent
	szSelectedIniPath := ""
	szExeDir := fnGetTrustedExecutableDir()

	if gszCustomIniPath != "" {
		szSafeCustom, pCustomInfo, errStatCustom := fnSafeResolveAndStat(gszCustomIniPath)
		if errStatCustom != nil {
			if errors.Is(errStatCustom, gerrUntrustedSymlink) {
				return nil, errStatCustom
			} // end:if untrusted symlink
			return nil, fmt.Errorf("specified custom INI file not found: '%s'", gszCustomIniPath)
		} // end:if errStatCustom != nil
		if pCustomInfo.IsDir() {
			return nil, fmt.Errorf("specified custom INI path is a directory: '%s'", gszCustomIniPath)
		} // end:if pCustomInfo.IsDir()
		szSelectedIniPath = szSafeCustom
	} else if gbSuseMode {
		szHomeDir, errHome := os.UserHomeDir()
		if errHome != nil && szExeDir == "" {
			return nil, errHome
		} // end:if errHome != nil
		szResolvedSuseIni, errSuse := fnResolveSuseIniPathWithDirs(szHomeDir, szExeDir)
		if errSuse != nil {
			return nil, errSuse
		} // end:if errSuse != nil
		szSelectedIniPath = szResolvedSuseIni
	} else {
		if szExeDir != "" {
			szExeIniCandidate := filepath.Join(szExeDir, gszDefaultIniFilename)
			if szSafeExeIni, pInfoExeIni, errStatExeIni := fnSafeResolveAndStat(szExeIniCandidate); errStatExeIni == nil && !pInfoExeIni.IsDir() {
				szSelectedIniPath = szSafeExeIni
			} // end:if valid executable dir ini
		} // end:if szExeDir != ""

		if szSelectedIniPath == "" {
			if szSafeLocalIni, pInfoLocalIni, errStatLocal := fnSafeResolveAndStat(gszDefaultIniFilename); errStatLocal == nil && !pInfoLocalIni.IsDir() {
				szSelectedIniPath = szSafeLocalIni
			} // end:if valid local ini
		} // end:if szSelectedIniPath == ""
	} // end:if INI path resolution

	if szSelectedIniPath != "" {
		fnLogInfo(fmt.Sprintf("Found external configuration file '%s'. Loading custom settings...", szSelectedIniPath))
		abIniBytes, errReadIni := os.ReadFile(szSelectedIniPath)
		if errReadIni != nil {
			return nil, errReadIni
		} // end:if errReadIni != nil
		szIniRawContent = string(abIniBytes)
	} else {
		fnLogVerbose("No external INI found in program or local directory. Utilizing embedded default font replacement matrix.")
	} // end:if szSelectedIniPath != ""

	return fnParseIniData(szIniRawContent)
} // end:fnLoadFontReplacements

// ---------------------------------------------------------------------------
// fnParseIniData parses [MasterReplacements] and [FontReplacements] sections
// and substitutes $MasterProp, $MasterNonProp, and $MasterEmoji variables.
// ---------------------------------------------------------------------------
func fnParseIniData(szIniText string) (map[string]string, error) {
	mapszParsedRules := make(map[string]string)
	arrszIniLines := strings.Split(szIniText, "\n")
	szActiveSection := ""

	for iPass1Idx, szPass1Line := range arrszIniLines {
		_ = iPass1Idx
		szTrimmedPass1 := strings.TrimSpace(szPass1Line)
		if szTrimmedPass1 == "" || strings.HasPrefix(szTrimmedPass1, ";") || strings.HasPrefix(szTrimmedPass1, "#") {
			continue
		} // end:if comment or blank

		if strings.HasPrefix(szTrimmedPass1, "[") && strings.HasSuffix(szTrimmedPass1, "]") {
			szActiveSection = strings.ToLower(strings.TrimSpace(szTrimmedPass1[1 : len(szTrimmedPass1)-1]))
			continue
		} // end:if section header

		if szActiveSection == "masterreplacements" && strings.Contains(szTrimmedPass1, "=") {
			arrszMasterKeyVal := strings.SplitN(szTrimmedPass1, "=", 2)
			szMasterKey := strings.ToLower(strings.TrimSpace(arrszMasterKeyVal[0]))
			szMasterVal := fnCleanFontName(arrszMasterKeyVal[1])

			switch szMasterKey {
			case "masterprop", "prop":
				if szMasterVal != "" {
					gszMasterProp = szMasterVal
				} // end:if szMasterVal != ""
			case "masternonprop", "nonprop", "mono":
				if szMasterVal != "" {
					gszMasterNonProp = szMasterVal
				} // end:if szMasterVal != ""
			case "masteremoji", "emoji", "symbol":
				if szMasterVal != "" {
					gszMasterEmoji = szMasterVal
				} // end:if szMasterVal != ""
			} // end:switch szMasterKey
		} // end:if masterreplacements key=val
	} // end:for Pass 1 arrszIniLines

	szActiveSection = ""
	for iPass2Idx, szPass2Line := range arrszIniLines {
		_ = iPass2Idx
		szTrimmedPass2 := strings.TrimSpace(szPass2Line)
		if szTrimmedPass2 == "" || strings.HasPrefix(szTrimmedPass2, ";") || strings.HasPrefix(szTrimmedPass2, "#") {
			continue
		} // end:if comment or blank

		if strings.HasPrefix(szTrimmedPass2, "[") && strings.HasSuffix(szTrimmedPass2, "]") {
			szActiveSection = strings.ToLower(strings.TrimSpace(szTrimmedPass2[1 : len(szTrimmedPass2)-1]))
			continue
		} // end:if section header

		if szActiveSection == "fontreplacements" && strings.Contains(szTrimmedPass2, "=") {
			arrszRuleKeyVal := strings.SplitN(szTrimmedPass2, "=", 2)
			szRuleKeyLower := strings.ToLower(fnCleanFontName(arrszRuleKeyVal[0]))
			szRuleTargetVal := fnCleanFontName(arrszRuleKeyVal[1])

			szRuleTargetVal = strings.ReplaceAll(szRuleTargetVal, "$MasterProp", gszMasterProp)
			szRuleTargetVal = strings.ReplaceAll(szRuleTargetVal, "$MasterNonProp", gszMasterNonProp)
			szRuleTargetVal = strings.ReplaceAll(szRuleTargetVal, "$MasterEmoji", gszMasterEmoji)

			if szRuleKeyLower != "" && szRuleTargetVal != "" {
				mapszParsedRules[szRuleKeyLower] = szRuleTargetVal
			} // end:if non-empty rule
		} // end:if fontreplacements key=val
	} // end:for Pass 2 arrszIniLines

	return mapszParsedRules, nil
} // end:fnParseIniData

// ---------------------------------------------------------------------------
// fnFindLibreOfficeDocuments locates target ODF extensions recursively while
// enforcing trusted symlink ownership (only root or running user allowed).
// ---------------------------------------------------------------------------
func fnFindLibreOfficeDocuments(arrszSearchRoots []string) ([]string, error) {
	var arrszMatchedDocs []string
	mapbSupportedExts := map[string]bool{
		".odt": true, ".ods": true, ".odp": true, ".odg": true,
		".ott": true, ".ots": true, ".otp": true,
	}

	mapbVisitedDirs := make(map[string]bool)

	var fnWalkTrustedTree func(szDirRoot string) error
	fnWalkTrustedTree = func(szDirRoot string) error {
		szAbsRoot, errAbs := filepath.Abs(szDirRoot)
		if errAbs == nil {
			if mapbVisitedDirs[szAbsRoot] {
				return nil
			} // end:if already visited
			mapbVisitedDirs[szAbsRoot] = true
		} // end:if errAbs == nil

		return filepath.WalkDir(szDirRoot, func(szEntryPath string, pDirEntry os.DirEntry, errWalkEntry error) error {
			if errWalkEntry != nil {
				return errWalkEntry
			} // end:if errWalkEntry != nil

			if pDirEntry.Type()&os.ModeSymlink != 0 {
				szResolvedTarget, pResolvedInfo, errSym := fnSafeResolveAndStat(szEntryPath)
				if errSym != nil {
					return nil
				} // end:if errSym != nil

				if pResolvedInfo.IsDir() {
					return fnWalkTrustedTree(szResolvedTarget)
				} // end:if symlink points to trusted directory

				szLinkExt := strings.ToLower(filepath.Ext(szEntryPath))
				if !mapbSupportedExts[szLinkExt] {
					szLinkExt = strings.ToLower(filepath.Ext(szResolvedTarget))
				} // end:if check target ext
				if mapbSupportedExts[szLinkExt] {
					arrszMatchedDocs = append(arrszMatchedDocs, szResolvedTarget)
				} // end:if supported ext
				return nil
			} // end:if entry is symlink

			if !pDirEntry.IsDir() {
				szFileExt := strings.ToLower(filepath.Ext(szEntryPath))
				if mapbSupportedExts[szFileExt] {
					arrszMatchedDocs = append(arrszMatchedDocs, szEntryPath)
				} // end:if mapbSupportedExts
			} // end:if !pDirEntry.IsDir()
			return nil
		})
	} // end:fnWalkTrustedTree

	for iRootIdx, szRootInput := range arrszSearchRoots {
		_ = iRootIdx
		szResolvedRoot, pRootInfo, errStatRoot := fnSafeResolveAndStat(szRootInput)
		if errStatRoot != nil {
			if errors.Is(errStatRoot, gerrUntrustedSymlink) {
				continue
			} // end:if untrusted symlink
			return nil, errStatRoot
		} // end:if errStatRoot != nil

		if !pRootInfo.IsDir() {
			szDirectExt := strings.ToLower(filepath.Ext(szRootInput))
			if !mapbSupportedExts[szDirectExt] {
				szDirectExt = strings.ToLower(filepath.Ext(szResolvedRoot))
			} // end:if fallback extension check
			if mapbSupportedExts[szDirectExt] {
				arrszMatchedDocs = append(arrszMatchedDocs, szResolvedRoot)
			} // end:if mapbSupportedExts
			continue
		} // end:if !pRootInfo.IsDir()

		if errWalk := fnWalkTrustedTree(szResolvedRoot); errWalk != nil {
			return nil, errWalk
		} // end:if errWalk != nil
	} // end:for arrszSearchRoots

	return arrszMatchedDocs, nil
} // end:fnFindLibreOfficeDocuments

// ---------------------------------------------------------------------------
// fnReadBoundedZipEntry safely reads an XML entry from an ODF ZIP archive and
// enforces giMaxXmlEntrySizeBytes to mitigate ZIP bomb memory exhaustion.
// ---------------------------------------------------------------------------
func fnReadBoundedZipEntry(pZipEntry *zip.File) ([]byte, error) {
	return fnReadBoundedZipEntryWithCap(pZipEntry, giMaxXmlEntrySizeBytes, "XML")
} // end:fnReadBoundedZipEntry

// ---------------------------------------------------------------------------
// fnReadBoundedZipEntryWithCap reads a ZIP entry stream with an explicit byte
// ceiling (iMaxAllowedBytes) to guard against oversized XML or media streams.
// ---------------------------------------------------------------------------
func fnReadBoundedZipEntryWithCap(pZipEntry *zip.File, iMaxAllowedBytes int64, szKindLabel string) ([]byte, error) {
	pEntryStream, errOpenStream := pZipEntry.Open()
	if errOpenStream != nil {
		return nil, errOpenStream
	} // end:if errOpenStream != nil
	defer pEntryStream.Close()

	pLimitedReader := io.LimitReader(pEntryStream, iMaxAllowedBytes+1)
	abStreamData, errReadStream := io.ReadAll(pLimitedReader)
	if errReadStream != nil {
		return nil, errReadStream
	} // end:if errReadStream != nil

	if int64(len(abStreamData)) > iMaxAllowedBytes {
		if szKindLabel == "PNG" {
			return nil, fmt.Errorf("%w: '%s' exceeds %d MiB", gerrPngStreamFailure, pZipEntry.Name, iMaxAllowedBytes/(1024*1024))
		} // end:if PNG stream limit exceeded
		return nil, fmt.Errorf("security limit exceeded: %s entry '%s' exceeds %d MiB", szKindLabel, pZipEntry.Name, iMaxAllowedBytes/(1024*1024))
	} // end:if security cap exceeded

	return abStreamData, nil
} // end:fnReadBoundedZipEntryWithCap

// ---------------------------------------------------------------------------
// fnIsEmbeddedFontEntry returns true when a ZIP archive entry resides inside
// the ODF Fonts/ folder (e.g. Fonts/Font_Calibri_1.ttf or Fonts/Aptos.odttf).
// ---------------------------------------------------------------------------
func fnIsEmbeddedFontEntry(szEntryName string) bool {
	szNormalizedEntry := strings.ReplaceAll(szEntryName, "\\", "/")
	return strings.HasPrefix(strings.ToLower(szNormalizedEntry), "fonts/")
} // end:fnIsEmbeddedFontEntry

// ---------------------------------------------------------------------------
// fnIsCandidateMediaEntry returns true when a ZIP entry is inside Pictures/,
// Thumbnails/, media/, or carries a .png file extension.
// ---------------------------------------------------------------------------
func fnIsCandidateMediaEntry(szEntryName string) bool {
	szNormMedia := strings.ToLower(strings.ReplaceAll(szEntryName, "\\", "/"))
	return strings.HasPrefix(szNormMedia, "pictures/") ||
		strings.HasPrefix(szNormMedia, "thumbnails/") ||
		strings.HasPrefix(szNormMedia, "media/") ||
		strings.HasSuffix(szNormMedia, ".png")
} // end:fnIsCandidateMediaEntry

// ---------------------------------------------------------------------------
// fnSanitizeSinglePngStream performs lossless binary chunk inspection and
// repair on a PNG byte slice:
// 1. Strips all 'iCCP' chunks (resolves 'libpng warning: iCCP: known incorrect
//    sRGB profile' and 'libpng warning: iCCP: too many profiles' when legacy
//    Photoshop PNGs embed up to 5 consecutive iCCP chunks).
// 2. Strips duplicate 'sRGB' chunks if more than one is present.
// 3. Appends the canonical 12-byte 'IEND' chunk if valid IHDR + IDAT chunks
//    were read cleanly right up to EOF without an IEND trailer (resolves
//    'libpng error: Stream read: no data read from the stream.' found in
//    legacy StarOffice / OpenOffice / Impress .odp exports!).
// 4. Trims extraneous trailing garbage bytes after a valid 'IEND' chunk.
// 5. Enforces unsigned 32-bit remaining-length bounds prior to int conversion
//    so 32-bit targets (linux/386, windows/386, linux/arm) cannot wrap around.
// All compressed IDAT pixel payloads and chunk CRCs remain 100% untouched.
// ---------------------------------------------------------------------------
func fnSanitizeSinglePngStream(abRawPng []byte) ([]byte, stPngSanitizeStats, bool) {
	var stLocalPngStats stPngSanitizeStats

	if len(abRawPng) < 8 || !bytes.Equal(abRawPng[:8], gabPngMagicSignature) {
		return abRawPng, stLocalPngStats, false
	} // end:if not a PNG signature

	var bufSanitizedPng bytes.Buffer
	bufSanitizedPng.Grow(len(abRawPng) + 12)
	bufSanitizedPng.Write(gabPngMagicSignature)

	iChunkCursor := 8
	bSeenIhdr := false
	iIdatCount := 0
	bSeenSrgb := false
	bSeenIend := false
	bAnyChunkEdited := false

	for iChunkCursor < len(abRawPng) {
		// Need at least 12 bytes for [4-byte length][4-byte ASCII tag][4-byte CRC]
		if iChunkCursor+12 > len(abRawPng) {
			return abRawPng, stPngSanitizeStats{}, false
		} // end:if truncated chunk header

		u32ChunkDataLen := binary.BigEndian.Uint32(abRawPng[iChunkCursor : iChunkCursor+4])
		u32RemainingPayloadCap := uint32(len(abRawPng) - (iChunkCursor + 12))
		if u32ChunkDataLen > u32RemainingPayloadCap {
			return abRawPng, stPngSanitizeStats{}, false
		} // end:if truncated or 32-bit-overflowing chunk payload

		szChunkTag := string(abRawPng[iChunkCursor+4 : iChunkCursor+8])
		iNextChunkOffset := iChunkCursor + 12 + int(u32ChunkDataLen)

		// Verify chunk IEEE CRC32 over [4-byte tag + chunk data] before editing
		u32StoredChunkCrc := binary.BigEndian.Uint32(abRawPng[iNextChunkOffset-4 : iNextChunkOffset])
		u32ComputedChunkCrc := crc32.ChecksumIEEE(abRawPng[iChunkCursor+4 : iNextChunkOffset-4])
		if u32StoredChunkCrc != u32ComputedChunkCrc {
			return abRawPng, stPngSanitizeStats{}, false
		} // end:if corrupt chunk CRC

		switch szChunkTag {
		case "IHDR":
			bSeenIhdr = true
		case "IDAT":
			iIdatCount++
		case "iCCP":
			// CRITICAL FIX: Drop broken/duplicate Photoshop iCCP color profiles!
			stLocalPngStats.iIccpChunksStripped++
			bAnyChunkEdited = true
			iChunkCursor = iNextChunkOffset
			continue
		case "sRGB":
			if bSeenSrgb {
				stLocalPngStats.iDupSrgbStripped++
				bAnyChunkEdited = true
				iChunkCursor = iNextChunkOffset
				continue
			} // end:if duplicate sRGB chunk
			bSeenSrgb = true
		case "IEND":
			bSeenIend = true
			bufSanitizedPng.Write(abRawPng[iChunkCursor:iNextChunkOffset])
			if iNextChunkOffset < len(abRawPng) {
				stLocalPngStats.iTrailingBytesTrim += len(abRawPng) - iNextChunkOffset
				bAnyChunkEdited = true
			} // end:if trailing garbage after IEND
			iChunkCursor = len(abRawPng)
			continue
		} // end:switch szChunkTag

		bufSanitizedPng.Write(abRawPng[iChunkCursor:iNextChunkOffset])
		iChunkCursor = iNextChunkOffset
	} // end:for iChunkCursor

	// CRITICAL FIX FOR "libpng error: Stream read: no data read from the stream.":
	// Legacy ODF slides frequently contain complete, CRC-valid IHDR + IDAT chunks
	// that end abruptly at EOF without the 12-byte IEND chunk!
	if bSeenIhdr && iIdatCount > 0 && !bSeenIend {
		bufSanitizedPng.Write(gabPngCanonicalIend)
		stLocalPngStats.iMissingIendFixed++
		bAnyChunkEdited = true
	} // end:if missing IEND trailer on valid PNG

	if !bAnyChunkEdited {
		return abRawPng, stPngSanitizeStats{}, false
	} // end:if PNG was already clean

	stLocalPngStats.iPngFilesModified = 1
	return bufSanitizedPng.Bytes(), stLocalPngStats, true
} // end:fnSanitizeSinglePngStream

// ---------------------------------------------------------------------------
// fnMergePngSanitizeStats accumulates per-image PNG repair counters into pDst.
// ---------------------------------------------------------------------------
func fnMergePngSanitizeStats(pDst *stPngSanitizeStats, stSrc stPngSanitizeStats) {
	pDst.iMissingIendFixed += stSrc.iMissingIendFixed
	pDst.iIccpChunksStripped += stSrc.iIccpChunksStripped
	pDst.iDupSrgbStripped += stSrc.iDupSrgbStripped
	pDst.iTrailingBytesTrim += stSrc.iTrailingBytesTrim
	pDst.iPngFilesModified += stSrc.iPngFilesModified
	pDst.iZeroByteStreamsDrop += stSrc.iZeroByteStreamsDrop
	pDst.iManifestPicsCleaned += stSrc.iManifestPicsCleaned
	pDst.iXmlEmptyDrawCleaned += stSrc.iXmlEmptyDrawCleaned
	pDst.arrszRepairedPngs = append(pDst.arrszRepairedPngs, stSrc.arrszRepairedPngs...)
	pDst.arrszDroppedZeroPics = append(pDst.arrszDroppedZeroPics, stSrc.arrszDroppedZeroPics...)
} // end:fnMergePngSanitizeStats

// ---------------------------------------------------------------------------
// fnHasAnyPngSanitizeActivity returns true if at least one PNG stream or dead
// 0-byte media entry requires (or received) repair.
// ---------------------------------------------------------------------------
func fnHasAnyPngSanitizeActivity(stPngStats stPngSanitizeStats) bool {
	return stPngStats.iPngFilesModified > 0 ||
		stPngStats.iZeroByteStreamsDrop > 0 ||
		stPngStats.iManifestPicsCleaned > 0 ||
		stPngStats.iXmlEmptyDrawCleaned > 0
} // end:fnHasAnyPngSanitizeActivity

// ---------------------------------------------------------------------------
// fnCleanSpecificManifestPaths removes manifest:file-entry elements whose
// manifest:full-path matches any path inside mapbDeadPaths (e.g. 0-byte pics).
// ---------------------------------------------------------------------------
func fnCleanSpecificManifestPaths(abManifestXml []byte, mapbDeadPaths map[string]bool) ([]byte, int, bool) {
	if len(mapbDeadPaths) == 0 {
		return abManifestXml, 0, false
	} // end:if no dead paths

	szManifestStr := string(abManifestXml)
	iTotalCleaned := 0

	for szDeadPath := range mapbDeadPaths {
		szQuotedMeta := regexp.QuoteMeta(szDeadPath)
		pDeadSelfRegex := regexp.MustCompile(`(?i)[ \t]*<manifest:file-entry\b(?:[^/>]|/[^>])*\bmanifest:full-path="` + szQuotedMeta + `"(?:[^/>]|/[^>])*/>\r?\n?`)
		if arrszMatches := pDeadSelfRegex.FindAllString(szManifestStr, -1); len(arrszMatches) > 0 {
			iTotalCleaned += len(arrszMatches)
			szManifestStr = pDeadSelfRegex.ReplaceAllString(szManifestStr, "")
		} // end:if self-closing dead manifest entry
	} // end:for mapbDeadPaths

	if iTotalCleaned == 0 {
		return abManifestXml, 0, false
	} // end:if nothing removed
	return []byte(szManifestStr), iTotalCleaned, szManifestStr != string(abManifestXml)
} // end:fnCleanSpecificManifestPaths

// ---------------------------------------------------------------------------
// fnCleanDeadImageHrefsInXml strips self-closing <draw:image xlink:href="..."/>
// tags referencing 0-byte dropped media entries so LibreOffice never opens a
// missing stream while keeping surrounding <draw:frame> XML well-formed.
// ---------------------------------------------------------------------------
func fnCleanDeadImageHrefsInXml(abXmlData []byte, mapbDeadPaths map[string]bool) ([]byte, int, bool) {
	if len(mapbDeadPaths) == 0 {
		return abXmlData, 0, false
	} // end:if no dead paths

	szXmlText := string(abXmlData)
	iRemovedDrawTags := 0

	for szDeadHref := range mapbDeadPaths {
		szEscHref := regexp.QuoteMeta(szDeadHref)
		pDeadDrawRegex := regexp.MustCompile(`(?i)<draw:image\b(?:[^/>]|/[^>])*\bxlink:href="(?:\./)?` + szEscHref + `"(?:[^/>]|/[^>])*/>`)
		if arrszDrawHits := pDeadDrawRegex.FindAllString(szXmlText, -1); len(arrszDrawHits) > 0 {
			iRemovedDrawTags += len(arrszDrawHits)
			szXmlText = pDeadDrawRegex.ReplaceAllString(szXmlText, "")
		} // end:if dead draw:image hit
	} // end:for mapbDeadPaths

	if iRemovedDrawTags == 0 {
		return abXmlData, 0, false
	} // end:if no draw:image tags removed
	return []byte(szXmlText), iRemovedDrawTags, szXmlText != string(abXmlData)
} // end:fnCleanDeadImageHrefsInXml

// ---------------------------------------------------------------------------
// fnPrintPngSanitizeReport outputs a structured summary of PNG stream repairs
// projected (--dry) or completed (--fix) when --png / --png-only is active.
// ---------------------------------------------------------------------------
func fnPrintPngSanitizeReport(stPngStats stPngSanitizeStats, bIsDryRun bool) {
	if bIsDryRun {
		fmt.Printf("   %s [DRY-RUN] Projected PNG Media Stream Repairs (--png):\n", gstUi.szTreeBranch)
		if !fnHasAnyPngSanitizeActivity(stPngStats) {
			fmt.Printf("   %s  %s (All embedded PNG streams are valid and clean)\n", gstUi.szTreePipe, gstUi.szTreeLast)
			return
		} // end:if no PNG issues in dry run
	} else {
		fmt.Printf("   %s %sRepaired PNG Media Streams (--png):\n", gstUi.szTreeBranch, gstUi.szImageIcon)
		if !fnHasAnyPngSanitizeActivity(stPngStats) {
			fmt.Printf("   %s  %s (No PNG streams required repair)\n", gstUi.szTreePipe, gstUi.szTreeLast)
			return
		} // end:if nothing repaired
	} // end:if bIsDryRun

	if stPngStats.iPngFilesModified > 0 {
		fmt.Printf("   %s  %s PNG files sanitized:         %d image(s)\n", gstUi.szTreePipe, gstUi.szBullet, stPngStats.iPngFilesModified)
	} // end:if iPngFilesModified > 0
	if stPngStats.iMissingIendFixed > 0 {
		fmt.Printf("   %s  %s Missing IEND trailers added: %d stream(s) (fixes 'Stream read' error)\n", gstUi.szTreePipe, gstUi.szBullet, stPngStats.iMissingIendFixed)
	} // end:if iMissingIendFixed > 0
	if stPngStats.iIccpChunksStripped > 0 {
		fmt.Printf("   %s  %s Corrupt/dup iCCP chunks:     %d chunk(s) stripped\n", gstUi.szTreePipe, gstUi.szBullet, stPngStats.iIccpChunksStripped)
	} // end:if iIccpChunksStripped > 0
	if stPngStats.iDupSrgbStripped > 0 {
		fmt.Printf("   %s  %s Duplicate sRGB chunks:       %d chunk(s) stripped\n", gstUi.szTreePipe, gstUi.szBullet, stPngStats.iDupSrgbStripped)
	} // end:if iDupSrgbStripped > 0
	if stPngStats.iTrailingBytesTrim > 0 {
		fmt.Printf("   %s  %s Trailing bytes after IEND:   %d byte(s) trimmed\n", gstUi.szTreePipe, gstUi.szBullet, stPngStats.iTrailingBytesTrim)
	} // end:if iTrailingBytesTrim > 0
	if stPngStats.iZeroByteStreamsDrop > 0 {
		fmt.Printf("   %s  %s Empty 0-byte media streams:  %d dead stream(s) removed\n", gstUi.szTreePipe, gstUi.szBullet, stPngStats.iZeroByteStreamsDrop)
	} // end:if iZeroByteStreamsDrop > 0
	if stPngStats.iManifestPicsCleaned > 0 {
		fmt.Printf("   %s  %s META-INF/manifest.xml refs:  %d dead media entry(ies) cleaned\n", gstUi.szTreePipe, gstUi.szBullet, stPngStats.iManifestPicsCleaned)
	} // end:if iManifestPicsCleaned > 0
	if stPngStats.iXmlEmptyDrawCleaned > 0 {
		fmt.Printf("   %s  %s Dead <draw:image> XML refs:  %d tag(s) removed\n", gstUi.szTreePipe, gstUi.szBullet, stPngStats.iXmlEmptyDrawCleaned)
	} // end:if iXmlEmptyDrawCleaned > 0
} // end:fnPrintPngSanitizeReport

// ---------------------------------------------------------------------------
// fnMergeMsPurgeStats adds per-file MS artifact counts from stSrc into pDst.
// ---------------------------------------------------------------------------
func fnMergeMsPurgeStats(pDst *stMsPurgeStats, stSrc stMsPurgeStats) {
	pDst.iMsoStyleProps += stSrc.iMsoStyleProps
	pDst.iMsoUserMetaTags += stSrc.iMsoUserMetaTags
	pDst.iWordRsidAttrs += stSrc.iWordRsidAttrs
	pDst.iWordGoBackTags += stSrc.iWordGoBackTags
	pDst.iMsTemplateLinks += stSrc.iMsTemplateLinks
	pDst.iMsGeneratorTags += stSrc.iMsGeneratorTags
	pDst.iFontFaceSrcBlocks += stSrc.iFontFaceSrcBlocks
	pDst.iEmbedFontFlags += stSrc.iEmbedFontFlags
	pDst.iPuaCharsRemapped += stSrc.iPuaCharsRemapped
	pDst.iManifestEntries += stSrc.iManifestEntries
	pDst.arrszStrippedFonts = append(pDst.arrszStrippedFonts, stSrc.arrszStrippedFonts...)
	pDst.arrszReplacedFonts = append(pDst.arrszReplacedFonts, stSrc.arrszReplacedFonts...)
} // end:fnMergeMsPurgeStats

// ---------------------------------------------------------------------------
// fnHasAnyMsPurgeActivity checks whether stStats recorded at least one MS
// artifact or MS/mapped font replacement to report for --dry / --fix.
// ---------------------------------------------------------------------------
func fnHasAnyMsPurgeActivity(stStats stMsPurgeStats, bIncludeFonts bool) bool {
	if bIncludeFonts && len(stStats.arrszReplacedFonts) > 0 {
		return true
	} // end:if bIncludeFonts
	return stStats.iMsoStyleProps > 0 ||
		stStats.iMsoUserMetaTags > 0 ||
		stStats.iWordRsidAttrs > 0 ||
		stStats.iWordGoBackTags > 0 ||
		stStats.iMsTemplateLinks > 0 ||
		stStats.iMsGeneratorTags > 0 ||
		stStats.iFontFaceSrcBlocks > 0 ||
		stStats.iEmbedFontFlags > 0 ||
		stStats.iPuaCharsRemapped > 0 ||
		stStats.iManifestEntries > 0 ||
		len(stStats.arrszStrippedFonts) > 0
} // end:fnHasAnyMsPurgeActivity

// ---------------------------------------------------------------------------
// fnPrintMsPurgeReport outputs a structured summary of MS Office items that
// will be fixed (--dry) or were fixed (--fix) when -m / --ms is enabled.
// ---------------------------------------------------------------------------
func fnPrintMsPurgeReport(stStats stMsPurgeStats, bIsDryRun bool) {
	if bIsDryRun {
		fmt.Printf("   %s [DRY-RUN] Projected MS Office Artifacts to Fix (-m):\n", gstUi.szTreeBranch)
		if !fnHasAnyMsPurgeActivity(stStats, false) {
			fmt.Printf("   %s  %s (No additional MS XML/PUA/binary artifacts detected)\n", gstUi.szTreePipe, gstUi.szTreeLast)
			return
		} // end:if no extra MS artifacts in dry run
	} else {
		fmt.Printf("   %s %sFixed MS Office Artifacts (-m):\n", gstUi.szTreeBranch, gstUi.szBroomIcon)
		if !fnHasAnyMsPurgeActivity(stStats, true) {
			fmt.Printf("   %s  %s (No MS artifacts required fixing)\n", gstUi.szTreePipe, gstUi.szTreeLast)
			return
		} // end:if nothing fixed
		for iFontSumIdx, szFontSummary := range stStats.arrszReplacedFonts {
			_ = iFontSumIdx
			fmt.Printf("   %s  %s Font replaced:               %s\n", gstUi.szTreePipe, gstUi.szBullet, szFontSummary)
		} // end:for stStats.arrszReplacedFonts
	} // end:if bIsDryRun

	if stStats.iMsoStyleProps > 0 {
		fmt.Printf("   %s  %s mso-* CSS style properties:  %d occurrence(s)\n", gstUi.szTreePipe, gstUi.szBullet, stStats.iMsoStyleProps)
	} // end:if iMsoStyleProps > 0
	if stStats.iMsoUserMetaTags > 0 {
		fmt.Printf("   %s  %s MS user-defined meta tags:   %d tag(s)\n", gstUi.szTreePipe, gstUi.szBullet, stStats.iMsoUserMetaTags)
	} // end:if iMsoUserMetaTags > 0
	if stStats.iWordRsidAttrs > 0 {
		fmt.Printf("   %s  %s Word RSID attributes:        %d attribute(s)\n", gstUi.szTreePipe, gstUi.szBullet, stStats.iWordRsidAttrs)
	} // end:if iWordRsidAttrs > 0
	if stStats.iWordGoBackTags > 0 {
		fmt.Printf("   %s  %s Word _GoBack bookmarks:      %d bookmark(s)\n", gstUi.szTreePipe, gstUi.szBullet, stStats.iWordGoBackTags)
	} // end:if iWordGoBackTags > 0
	if stStats.iMsTemplateLinks > 0 {
		fmt.Printf("   %s  %s MS Normal.dotm/.dotx links:  %d template link(s)\n", gstUi.szTreePipe, gstUi.szBullet, stStats.iMsTemplateLinks)
	} // end:if iMsTemplateLinks > 0
	if stStats.iMsGeneratorTags > 0 {
		fmt.Printf("   %s  %s MS Office generator tags:    %d tag(s)\n", gstUi.szTreePipe, gstUi.szBullet, stStats.iMsGeneratorTags)
	} // end:if iMsGeneratorTags > 0
	if stStats.iFontFaceSrcBlocks > 0 {
		fmt.Printf("   %s  %s Embedded font-face URIs:     %d declaration(s)\n", gstUi.szTreePipe, gstUi.szBullet, stStats.iFontFaceSrcBlocks)
	} // end:if iFontFaceSrcBlocks > 0
	if stStats.iEmbedFontFlags > 0 {
		fmt.Printf("   %s  %s EmbedFonts settings disabled:%d flag(s) set to false\n", gstUi.szTreePipe, gstUi.szBullet, stStats.iEmbedFontFlags)
	} // end:if iEmbedFontFlags > 0
	if stStats.iPuaCharsRemapped > 0 {
		fmt.Printf("   %s  %s Wingdings/Symbol PUA glyphs: %d remapped to Unicode\n", gstUi.szTreePipe, gstUi.szBullet, stStats.iPuaCharsRemapped)
	} // end:if iPuaCharsRemapped > 0
	if len(stStats.arrszStrippedFonts) > 0 {
		fmt.Printf("   %s  %s Embedded Fonts/* binaries:   %d file(s) (%s)\n",
			gstUi.szTreePipe, gstUi.szBullet, len(stStats.arrszStrippedFonts), strings.Join(stStats.arrszStrippedFonts, ", "))
	} // end:if len(stStats.arrszStrippedFonts) > 0
	if stStats.iManifestEntries > 0 {
		fmt.Printf("   %s  %s META-INF/manifest.xml refs:  %d Fonts/* entry(ies) cleaned\n", gstUi.szTreePipe, gstUi.szBullet, stStats.iManifestEntries)
	} // end:if iManifestEntries > 0
} // end:fnPrintMsPurgeReport

// ---------------------------------------------------------------------------
// fnCleanManifestFontEntries safely strips Fonts/* file-entry declarations
// from META-INF/manifest.xml while handling slashes in MIME types cleanly.
// ---------------------------------------------------------------------------
func fnCleanManifestFontEntries(abManifestXml []byte) ([]byte, int, bool) {
	szManifestContent := string(abManifestXml)
	iRemovedCount := 0

	if arrszSelf := gpRegexManifestFontSelf.FindAllString(szManifestContent, -1); len(arrszSelf) > 0 {
		iRemovedCount += len(arrszSelf)
		szManifestContent = gpRegexManifestFontSelf.ReplaceAllString(szManifestContent, "")
	} // end:if self-closing manifest font entries

	if arrszPair := gpRegexManifestFontPair.FindAllString(szManifestContent, -1); len(arrszPair) > 0 {
		iRemovedCount += len(arrszPair)
		szManifestContent = gpRegexManifestFontPair.ReplaceAllString(szManifestContent, "")
	} // end:if paired manifest font entries

	if iRemovedCount == 0 {
		return abManifestXml, 0, false
	} // end:if iRemovedCount == 0

	return []byte(szManifestContent), iRemovedCount, szManifestContent != string(abManifestXml)
} // end:fnCleanManifestFontEntries

// ---------------------------------------------------------------------------
// fnProcessDocument handles scanning, dry-run display, or actual font, MS
// Office artifact, and PNG stream repairs inside ODF ZIP archives atomically.
// ---------------------------------------------------------------------------
func fnProcessDocument(szDocFilePath string) error {
	szVerifiedDocPath, _, errVerify := fnSafeResolveAndStat(szDocFilePath)
	if errVerify != nil {
		return errVerify
	} // end:if errVerify != nil

	fnLogInfo(fmt.Sprintf("%sFile: %s", gstUi.szSearchIcon, szVerifiedDocPath))

	pZipArchiveReader, errOpenZip := zip.OpenReader(szVerifiedDocPath)
	if errOpenZip != nil {
		return fmt.Errorf("failed to open ZIP document: %w", errOpenZip)
	} // end:if errOpenZip != nil

	mapbTargetXmlNames := map[string]bool{
		"content.xml":  true,
		"styles.xml":   true,
		"meta.xml":     true,
		"settings.xml": true,
	}

	mapbDocFontsAll := make(map[string]bool)
	mapabXmlContents := make(map[string][]byte)
	mapFontsPerXml := make(map[string]map[string]bool)
	var abManifestRaw []byte
	bHasManifestXml := false
	var arrszEmbeddedFontFiles []string

	// PNG sanitizer working maps (populated only when gbPngCleanMode is active)
	var stDocPngStats stPngSanitizeStats
	mapabSanitizedPngs := make(map[string][]byte)
	mapbDropMediaPaths := make(map[string]bool)

	for iZipIdx, pArchiveEntry := range pZipArchiveReader.File {
		_ = iZipIdx
		if strings.Contains(pArchiveEntry.Name, "..") || strings.HasPrefix(pArchiveEntry.Name, "/") || strings.HasPrefix(pArchiveEntry.Name, "\\") {
			_ = pZipArchiveReader.Close()
			return fmt.Errorf("%w: unsafe ZIP entry path '%s'", gerrUntrustedSymlink, pArchiveEntry.Name)
		} // end:if unsafe ZIP entry path

		if fnIsEmbeddedFontEntry(pArchiveEntry.Name) && !pArchiveEntry.FileInfo().IsDir() {
			arrszEmbeddedFontFiles = append(arrszEmbeddedFontFiles, pArchiveEntry.Name)
		} // end:if embedded font binary

		if pArchiveEntry.Name == "META-INF/manifest.xml" {
			abReadManifest, errManifest := fnReadBoundedZipEntry(pArchiveEntry)
			if errManifest != nil {
				_ = pZipArchiveReader.Close()
				return errManifest
			} // end:if errManifest != nil
			abManifestRaw = abReadManifest
			bHasManifestXml = true
			continue
		} // end:if META-INF/manifest.xml

		if mapbTargetXmlNames[pArchiveEntry.Name] {
			abXmlBytes, errBoundedRead := fnReadBoundedZipEntry(pArchiveEntry)
			if errBoundedRead != nil {
				_ = pZipArchiveReader.Close()
				return errBoundedRead
			} // end:if errBoundedRead != nil

			mapabXmlContents[pArchiveEntry.Name] = abXmlBytes
			mapbLocalXmlFonts := make(map[string]bool)
			fnExtractFontsFromXml(abXmlBytes, mapbLocalXmlFonts)
			mapFontsPerXml[pArchiveEntry.Name] = mapbLocalXmlFonts

			for szDetectedFont := range mapbLocalXmlFonts {
				mapbDocFontsAll[szDetectedFont] = true
			} // end:for mapbLocalXmlFonts
			continue
		} // end:if mapbTargetXmlNames

		// Inspect embedded media streams when --png / --png-only is enabled
		if gbPngCleanMode && !pArchiveEntry.FileInfo().IsDir() && !strings.HasSuffix(pArchiveEntry.Name, "/") && fnIsCandidateMediaEntry(pArchiveEntry.Name) {
			abMediaBytes, errMediaRead := fnReadBoundedZipEntryWithCap(pArchiveEntry, giMaxMediaEntrySizeBytes, "PNG")
			if errMediaRead != nil {
				_ = pZipArchiveReader.Close()
				return errMediaRead
			} // end:if errMediaRead != nil

			if len(abMediaBytes) == 0 {
				mapbDropMediaPaths[pArchiveEntry.Name] = true
				stDocPngStats.iZeroByteStreamsDrop++
				stDocPngStats.arrszDroppedZeroPics = append(stDocPngStats.arrszDroppedZeroPics, pArchiveEntry.Name)
				if gbVerboseMode {
					fnLogVerbose(fmt.Sprintf("Detected 0-byte media stream: %s", pArchiveEntry.Name))
				} // end:if gbVerboseMode
				continue
			} // end:if 0-byte media stream

			abCleanedPng, stSinglePng, bWasPngRepaired := fnSanitizeSinglePngStream(abMediaBytes)
			if bWasPngRepaired {
				stSinglePng.arrszRepairedPngs = []string{pArchiveEntry.Name}
				fnMergePngSanitizeStats(&stDocPngStats, stSinglePng)
				if gbFixMode {
					mapabSanitizedPngs[pArchiveEntry.Name] = abCleanedPng
				} // end:if keep repaired bytes only in fix mode
				if gbVerboseMode {
					fnLogVerbose(fmt.Sprintf("Sanitized PNG stream '%s' (missingIEND=%d, strippedICCP=%d)",
						pArchiveEntry.Name, stSinglePng.iMissingIendFixed, stSinglePng.iIccpChunksStripped))
				} // end:if gbVerboseMode
			} // end:if bWasPngRepaired
		} // end:if gbPngCleanMode media inspection
	} // end:for pZipArchiveReader.File

	var arrszSortedDocFonts []string
	for szFontItem := range mapbDocFontsAll {
		arrszSortedDocFonts = append(arrszSortedDocFonts, szFontItem)
	} // end:for mapbDocFontsAll
	sort.Strings(arrszSortedDocFonts)
	sort.Strings(arrszEmbeddedFontFiles)

	// Mode 1: Default Mode (List Embedded Fonts + Optional PNG Audit)
	if !gbDryRunMode && !gbFixMode {
		_ = pZipArchiveReader.Close()
		if !gbPngOnlyMode {
			if len(arrszSortedDocFonts) == 0 {
				fmt.Printf("   %s [!] No embedded font declarations found.\n", gstUi.szTreeLast)
			} else {
				fmt.Printf("   %s Detected Embedded/Referenced Fonts:\n", gstUi.szTreeBranch)
				for iListIdx, szListedFont := range arrszSortedDocFonts {
					_ = iListIdx
					fmt.Printf("   %s  %s %s\n", gstUi.szTreePipe, gstUi.szBullet, szListedFont)
				} // end:for arrszSortedDocFonts
			} // end:if len(arrszSortedDocFonts) == 0
		} // end:if !gbPngOnlyMode
		if gbPngCleanMode {
			fnPrintPngSanitizeReport(stDocPngStats, true)
		} // end:if gbPngCleanMode
		return nil
	} // end:if Default Mode

	// Mode 2: Dry Run Mode
	if gbDryRunMode {
		_ = pZipArchiveReader.Close()
		if !gbPngOnlyMode {
			fmt.Printf("   %s [DRY-RUN] Projected Font Replacements:\n", gstUi.szTreeBranch)
			if len(arrszSortedDocFonts) == 0 {
				fmt.Printf("   %s  %s [!] No fonts detected.\n", gstUi.szTreePipe, gstUi.szTreeLast)
			} else {
				for iDryIdx, szDryFont := range arrszSortedDocFonts {
					_ = iDryIdx
					if szMappedReplacement, bRuleExists := fnLookupReplacement(szDryFont, gmapszReplacements); bRuleExists {
						fmt.Printf("   %s  %s %-25s %s  %s\n", gstUi.szTreePipe, gstUi.szBullet, szDryFont, gstUi.szArrow, szMappedReplacement)
					} else {
						fmt.Printf("   %s  %s %-25s %s  (No replacement rule)\n", gstUi.szTreePipe, gstUi.szBullet, szDryFont, gstUi.szArrow)
					} // end:if bRuleExists
				} // end:for arrszSortedDocFonts
			} // end:if len(arrszSortedDocFonts) == 0
		} // end:if !gbPngOnlyMode

		if gbMsFormatMode {
			var stDryMsStats stMsPurgeStats
			var arrszXmlKeys []string
			for szXmlKey := range mapabXmlContents {
				arrszXmlKeys = append(arrszXmlKeys, szXmlKey)
			} // end:for mapabXmlContents keys
			sort.Strings(arrszXmlKeys)

			for iDryXmlIdx, szDryXmlName := range arrszXmlKeys {
				_ = iDryXmlIdx
				_, _, stSingleXmlStats := fnPurgeMsXmlFormatting(mapabXmlContents[szDryXmlName])
				fnMergeMsPurgeStats(&stDryMsStats, stSingleXmlStats)
			} // end:for arrszXmlKeys

			if len(arrszEmbeddedFontFiles) > 0 {
				stDryMsStats.arrszStrippedFonts = append(stDryMsStats.arrszStrippedFonts, arrszEmbeddedFontFiles...)
			} // end:if embedded font files detected
			if bHasManifestXml {
				_, iManifestRefs, _ := fnCleanManifestFontEntries(abManifestRaw)
				stDryMsStats.iManifestEntries += iManifestRefs
			} // end:if bHasManifestXml

			fnPrintMsPurgeReport(stDryMsStats, true)
		} // end:if gbMsFormatMode

		if gbPngCleanMode {
			if len(mapbDropMediaPaths) > 0 {
				if bHasManifestXml {
					_, iDeadManPics, _ := fnCleanSpecificManifestPaths(abManifestRaw, mapbDropMediaPaths)
					stDocPngStats.iManifestPicsCleaned += iDeadManPics
				} // end:if bHasManifestXml
				for szCheckXmlName, abCheckXml := range mapabXmlContents {
					_ = szCheckXmlName
					_, iDeadDrawRefs, _ := fnCleanDeadImageHrefsInXml(abCheckXml, mapbDropMediaPaths)
					stDocPngStats.iXmlEmptyDrawCleaned += iDeadDrawRefs
				} // end:for mapabXmlContents
			} // end:if 0-byte pics detected
			fnPrintPngSanitizeReport(stDocPngStats, true)
		} // end:if gbPngCleanMode
		return nil
	} // end:if gbDryRunMode

	// Mode 3: Fix Mode (Perform actual XML edits, MS purges & PNG repairs safely)
	if gbFixMode {
		bAnyArchiveModified := false
		mapabUpdatedEntries := make(map[string][]byte)
		var stFixMsStats stMsPurgeStats

		if !gbPngOnlyMode {
			for iFixFontIdx, szFixDocFont := range arrszSortedDocFonts {
				_ = iFixFontIdx
				if szTargetFont, bWillReplace := fnLookupReplacement(szFixDocFont, gmapszReplacements); bWillReplace && szTargetFont != szFixDocFont {
					stFixMsStats.arrszReplacedFonts = append(stFixMsStats.arrszReplacedFonts,
						fmt.Sprintf("%s %s %s", szFixDocFont, gstUi.szArrow, szTargetFont))
				} // end:if bWillReplace
			} // end:for arrszSortedDocFonts
		} // end:if !gbPngOnlyMode

		for szXmlEntryName, abOriginalXml := range mapabXmlContents {
			abWorkingXml := abOriginalXml
			bXmlChanged := false

			if gbMsFormatMode && !gbPngOnlyMode {
				abPurgedXml, bPurgedChanged, stXmlMsStats := fnPurgeMsXmlFormatting(abWorkingXml)
				fnMergeMsPurgeStats(&stFixMsStats, stXmlMsStats)
				if bPurgedChanged {
					abWorkingXml = abPurgedXml
					bXmlChanged = true
					if gbVerboseMode {
						fnLogVerbose(fmt.Sprintf("Purged MS formatting artifacts in %s", szXmlEntryName))
					} // end:if gbVerboseMode
				} // end:if bPurgedChanged
			} // end:if gbMsFormatMode

			if !gbPngOnlyMode {
				mapbScopedFonts := mapFontsPerXml[szXmlEntryName]
				abReplacedXml, bFontsChanged := fnReplaceFontsInXmlData(abWorkingXml, mapbScopedFonts, gmapszReplacements)
				if bFontsChanged {
					abWorkingXml = abReplacedXml
					bXmlChanged = true
					if gbVerboseMode {
						fnLogVerbose(fmt.Sprintf("Modified font references in %s", szXmlEntryName))
					} // end:if gbVerboseMode
				} // end:if bFontsChanged
			} // end:if !gbPngOnlyMode

			if gbPngCleanMode && len(mapbDropMediaPaths) > 0 {
				abDeadCleanedXml, iDeadDraws, bDeadChanged := fnCleanDeadImageHrefsInXml(abWorkingXml, mapbDropMediaPaths)
				if bDeadChanged {
					abWorkingXml = abDeadCleanedXml
					stDocPngStats.iXmlEmptyDrawCleaned += iDeadDraws
					bXmlChanged = true
				} // end:if bDeadChanged
			} // end:if gbPngCleanMode dead href cleanup

			if bXmlChanged {
				mapabUpdatedEntries[szXmlEntryName] = abWorkingXml
				bAnyArchiveModified = true
			} // end:if bXmlChanged
		} // end:for mapabXmlContents

		abWorkingManifest := abManifestRaw
		bManifestModified := false

		bDropEmbeddedFontBlobs := false
		if gbMsFormatMode && !gbPngOnlyMode {
			if len(arrszEmbeddedFontFiles) > 0 {
				bDropEmbeddedFontBlobs = true
				bAnyArchiveModified = true
				stFixMsStats.arrszStrippedFonts = append(stFixMsStats.arrszStrippedFonts, arrszEmbeddedFontFiles...)
			} // end:if embedded font blobs exist

			if bHasManifestXml {
				abCleanedManifest, iCleanedRefs, bFontManChanged := fnCleanManifestFontEntries(abWorkingManifest)
				if bFontManChanged {
					abWorkingManifest = abCleanedManifest
					stFixMsStats.iManifestEntries += iCleanedRefs
					bManifestModified = true
				} // end:if bFontManChanged
			} // end:if bHasManifestXml
		} // end:if gbMsFormatMode

		if gbPngCleanMode {
			if len(mapabSanitizedPngs) > 0 {
				for szPngEntryName, abPngCleanBytes := range mapabSanitizedPngs {
					mapabUpdatedEntries[szPngEntryName] = abPngCleanBytes
				} // end:for mapabSanitizedPngs
				bAnyArchiveModified = true
			} // end:if sanitized PNGs exist

			if len(mapbDropMediaPaths) > 0 {
				bAnyArchiveModified = true
				if bHasManifestXml {
					abPicCleanedMan, iDeadPicRefs, bPicManChanged := fnCleanSpecificManifestPaths(abWorkingManifest, mapbDropMediaPaths)
					if bPicManChanged {
						abWorkingManifest = abPicCleanedMan
						stDocPngStats.iManifestPicsCleaned += iDeadPicRefs
						bManifestModified = true
					} // end:if bPicManChanged
				} // end:if bHasManifestXml
			} // end:if dropped 0-byte media entries
		} // end:if gbPngCleanMode

		if bManifestModified {
			mapabUpdatedEntries["META-INF/manifest.xml"] = abWorkingManifest
			bAnyArchiveModified = true
		} // end:if bManifestModified

		if !bAnyArchiveModified {
			_ = pZipArchiveReader.Close()
			fmt.Printf("   %s %sNo changes required for this file.\n", gstUi.szTreeLast, gstUi.szNoteIcon)
			return nil
		} // end:if !bAnyArchiveModified

		if !gbNoBackupMode {
			szBackupFilePath := szVerifiedDocPath + ".bak"
			errBackup := fnCopyFile(szVerifiedDocPath, szBackupFilePath)
			if errBackup != nil {
				_ = pZipArchiveReader.Close()
				return fmt.Errorf("failed to create backup file '%s': %w", szBackupFilePath, errBackup)
			} // end:if errBackup != nil
			fmt.Printf("   %s %sCreated backup: %s\n", gstUi.szTreeBranch, gstUi.szPackageIcon, szBackupFilePath)
		} // end:if !gbNoBackupMode

		errRebuild := fnRebuildZipArchive(szVerifiedDocPath, pZipArchiveReader, mapabUpdatedEntries, bDropEmbeddedFontBlobs, mapbDropMediaPaths)
		if errRebuild != nil {
			return fmt.Errorf("failed during archive rebuild: %w", errRebuild)
		} // end:if errRebuild != nil

		if gbMsFormatMode && !gbPngOnlyMode {
			fnPrintMsPurgeReport(stFixMsStats, false)
		} // end:if gbMsFormatMode

		if gbPngCleanMode {
			fnPrintPngSanitizeReport(stDocPngStats, false)
		} // end:if gbPngCleanMode

		fmt.Printf("   %s %sSuccessfully updated ODF archive!\n", gstUi.szTreeLast, gstUi.szCheckIcon)
	} // end:if gbFixMode

	return nil
} // end:fnProcessDocument

// ---------------------------------------------------------------------------
// fnCopyFile creates a byte-for-byte duplicate of a file while preserving
// source file permissions and refusing untrusted destination symlinks.
// ---------------------------------------------------------------------------
func fnCopyFile(szSourcePath string, szDestPath string) error {
	if pExistingDst, errDstLstat := os.Lstat(szDestPath); errDstLstat == nil {
		if pExistingDst.Mode()&os.ModeSymlink != 0 {
			bTrustedDst, errCheckDst := fnCheckPlatformSymlinkOwner(szDestPath, pExistingDst)
			if errCheckDst != nil || !bTrustedDst {
				fnRecordUntrustedSymlinkRefusal(szDestPath)
				return gerrUntrustedSymlink
			} // end:if untrusted destination symlink
		} // end:if destination is symlink
	} // end:if destination exists

	pSrcHandle, errOpenSrc := os.Open(szSourcePath)
	if errOpenSrc != nil {
		return errOpenSrc
	} // end:if errOpenSrc != nil
	defer pSrcHandle.Close()

	fmPerm := os.FileMode(0644)
	if pSrcStat, errStatSrc := pSrcHandle.Stat(); errStatSrc == nil {
		fmPerm = pSrcStat.Mode().Perm()
	} // end:if errStatSrc == nil

	pDstHandle, errCreateDst := os.OpenFile(szDestPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, fmPerm)
	if errCreateDst != nil {
		return errCreateDst
	} // end:if errCreateDst != nil

	_, errCopyBytes := io.Copy(pDstHandle, pSrcHandle)
	errCloseDst := pDstHandle.Close()
	if errCopyBytes != nil {
		return errCopyBytes
	} // end:if errCopyBytes != nil
	return errCloseDst
} // end:fnCopyFile

// ---------------------------------------------------------------------------
// fnEscapeXmlAttr escapes XML special characters so custom INI font names
// cannot break or inject XML attributes when written into content/styles.xml.
// ---------------------------------------------------------------------------
func fnEscapeXmlAttr(szRawValue string) string {
	szEscaped := strings.ReplaceAll(szRawValue, "&", "&amp;")
	szEscaped = strings.ReplaceAll(szEscaped, "\"", "&quot;")
	szEscaped = strings.ReplaceAll(szEscaped, "<", "&lt;")
	szEscaped = strings.ReplaceAll(szEscaped, ">", "&gt;")
	return szEscaped
} // end:fnEscapeXmlAttr

// ---------------------------------------------------------------------------
// fnCleanFontName strips HTML entities like &apos;, &quot;, quote characters,
// surrounding whitespace, and PDF subset prefixes (e.g. EAAAAD+FreeMono).
// ---------------------------------------------------------------------------
func fnCleanFontName(szRawFontInput string) string {
	szCleanedFont := szRawFontInput
	szCleanedFont = strings.ReplaceAll(szCleanedFont, "&apos;", "'")
	szCleanedFont = strings.ReplaceAll(szCleanedFont, "&quot;", "\"")
	szCleanedFont = strings.ReplaceAll(szCleanedFont, "&amp;", "&")
	szCleanedFont = strings.ReplaceAll(szCleanedFont, "&#39;", "'")
	szCleanedFont = strings.ReplaceAll(szCleanedFont, "&#34;", "\"")
	szCleanedFont = strings.Trim(szCleanedFont, " '\"\t\r\n")

	if arrszSubsetMatches := gpRegexPdfSubset.FindStringSubmatch(szCleanedFont); len(arrszSubsetMatches) > 1 {
		szCleanedFont = strings.TrimSpace(arrszSubsetMatches[1])
	} // end:if gpRegexPdfSubset match

	return szCleanedFont
} // end:fnCleanFontName

// ---------------------------------------------------------------------------
// fnGetBaseFontName strips trailing numbers appended by LibreOffice (e.g.,
// Arial1 -> Arial, ＭＳ Ｐゴシック1 -> ＭＳ Ｐゴシック).
// ---------------------------------------------------------------------------
func fnGetBaseFontName(szFontWithSuffix string) string {
	szCleanedBase := fnCleanFontName(szFontWithSuffix)
	if arrszDigitMatches := gpRegexTrailingDigits.FindStringSubmatch(szCleanedBase); len(arrszDigitMatches) > 1 {
		return strings.TrimSpace(arrszDigitMatches[1])
	} // end:if gpRegexTrailingDigits match
	return szCleanedBase
} // end:fnGetBaseFontName

// ---------------------------------------------------------------------------
// fnLookupReplacement performs case-insensitive map lookups and optional
// dynamic MS Office font fallback checks when --ms (-m) or --suse (-s) is set.
// ---------------------------------------------------------------------------
func fnLookupReplacement(szQueryFont string, mapszRules map[string]string) (string, bool) {
	szCleanedQuery := fnCleanFontName(szQueryFont)
	szCleanedLower := strings.ToLower(szCleanedQuery)

	if szDirectRepl, bDirectFound := mapszRules[szCleanedLower]; bDirectFound {
		return szDirectRepl, true
	} // end:if bDirectFound

	szBaseLower := strings.ToLower(fnGetBaseFontName(szCleanedQuery))
	if szBaseRepl, bBaseFound := mapszRules[szBaseLower]; bBaseFound {
		return szBaseRepl, true
	} // end:if bBaseFound

	if gbMsFormatMode {
		if szMsRepl, bMsFound := fnGetMsFontFallback(szBaseLower); bMsFound {
			return szMsRepl, true
		} // end:if bMsFound
	} // end:if gbMsFormatMode

	return "", false
} // end:fnLookupReplacement

// ---------------------------------------------------------------------------
// fnGetMsFontFallback dynamically detects MS Office 365, ClearType, CJK, icon
// families, legacy Windows aliases (Helv, Tms Rmn, Courrier New), and theme
// tokens (+mn-*, +mj-*) and maps them to configured Master fonts.
// ---------------------------------------------------------------------------
func fnGetMsFontFallback(szLowerFontName string) (string, bool) {
	if strings.HasPrefix(szLowerFontName, "+mn-") || strings.HasPrefix(szLowerFontName, "+mj-") {
		return gszMasterProp, true
	} // end:if MS theme token

	if szLowerFontName == "helv" || szLowerFontName == "tms rmn" {
		return gszMasterProp, true
	} // end:if exact legacy alias

	if strings.Contains(szLowerFontName, "wingdings") ||
		strings.Contains(szLowerFontName, "webdings") ||
		strings.Contains(szLowerFontName, "segoe fluent") ||
		strings.Contains(szLowerFontName, "segoe mdl2") ||
		strings.Contains(szLowerFontName, "segoe ui emoji") ||
		strings.Contains(szLowerFontName, "segoe ui symbol") ||
		strings.Contains(szLowerFontName, "bookshelf symbol") ||
		strings.Contains(szLowerFontName, "ms reference specialty") ||
		szLowerFontName == "mt extra" {
		return gszMasterEmoji, true
	} // end:if symbol MS family

	if strings.Contains(szLowerFontName, "consolas") ||
		strings.Contains(szLowerFontName, "cascadia") ||
		strings.Contains(szLowerFontName, "aptos mono") ||
		strings.Contains(szLowerFontName, "courrier") ||
		strings.Contains(szLowerFontName, "lucida console") {
		return gszMasterNonProp, true
	} // end:if monospace MS family

	arrszMsPropSubstrings := []string{
		"aptos", "bierstadt", "grandview", "seaford", "skeena", "tenorite",
		"sitka", "candara", "constantia", "corbel", "bahnschrift",
		"calibri", "segoe", "tahoma", "trebuchet", "verdana",
		"yahei", "jhenghei", "malgun", "meiryo", "yu gothic", "yu mincho",
		"gothic", "cambria", "georgia", "palatino", "garamond", "futura",
		"franklin gothic", "century gothic", "comic sans",
		"ms sans", "ms serif", "impact",
	}
	for iTokenIdx, szSubToken := range arrszMsPropSubstrings {
		_ = iTokenIdx
		if strings.Contains(szLowerFontName, szSubToken) {
			return gszMasterProp, true
		} // end:if strings.Contains
	} // end:for arrszMsPropSubstrings

	return "", false
} // end:fnGetMsFontFallback

// ---------------------------------------------------------------------------
// fnExtractFontsFromXml searches XML content for <style:font-face> tags and
// font-family / font-name attribute references.
// ---------------------------------------------------------------------------
func fnExtractFontsFromXml(abXmlData []byte, mapbTargetFontSet map[string]bool) {
	arrabMatchesFace := gpRegexFontFace.FindAllSubmatch(abXmlData, -1)
	for iFaceIdx, arrabSingleFace := range arrabMatchesFace {
		_ = iFaceIdx
		if len(arrabSingleFace) > 1 {
			fnAddFontToMap(string(arrabSingleFace[1]), mapbTargetFontSet)
		} // end:if len(arrabSingleFace) > 1
	} // end:for arrabMatchesFace

	arrabMatchesFamily := gpRegexFontFamily.FindAllSubmatch(abXmlData, -1)
	for iFamIdx, arrabSingleFamily := range arrabMatchesFamily {
		_ = iFamIdx
		if len(arrabSingleFamily) > 1 {
			fnAddFontToMap(string(arrabSingleFamily[1]), mapbTargetFontSet)
		} // end:if len(arrabSingleFamily) > 1
	} // end:for arrabMatchesFamily
} // end:fnExtractFontsFromXml

// ---------------------------------------------------------------------------
// fnAddFontToMap splits multi-font fallback stacks (comma-separated), cleans
// HTML entities/quotes, and normalizes numbered aliases into mapbFontSet.
// ---------------------------------------------------------------------------
func fnAddFontToMap(szRawFontStack string, mapbFontSet map[string]bool) {
	arrszFontStackParts := strings.Split(szRawFontStack, ",")
	for iStackPartIdx, szStackToken := range arrszFontStackParts {
		_ = iStackPartIdx
		szCleanToken := fnCleanFontName(szStackToken)
		szBaseToken := fnGetBaseFontName(szCleanToken)
		if szBaseToken != "" {
			mapbFontSet[szBaseToken] = true
		} // end:if szBaseToken != ""
	} // end:for arrszFontStackParts
} // end:fnAddFontToMap

// ---------------------------------------------------------------------------
// fnReplaceFontsInXmlData substitutes mapped font names strictly across ODF
// font-specific attributes and deduplicates <office:font-face-decls>.
// ---------------------------------------------------------------------------
func fnReplaceFontsInXmlData(abXmlInput []byte, mapbExtractedFonts map[string]bool, mapszRules map[string]string) ([]byte, bool) {
	szXmlContent := string(abXmlInput)
	bAnyReplacementDone := false

	arrszFontAttributes := []string{
		"style:font-name",
		"style:font-name-asian",
		"style:font-name-complex",
		"fo:font-family",
		"fo:font-family-asian",
		"fo:font-family-complex",
		"svg:font-family",
	}

	szXmlContent = gpRegexNumberedAttr.ReplaceAllStringFunc(szXmlContent, func(szFullAttrMatch string) string {
		arrszSub := gpRegexNumberedAttr.FindStringSubmatch(szFullAttrMatch)
		if len(arrszSub) < 3 {
			return szFullAttrMatch
		} // end:if len(arrszSub) < 3

		szAttrKey := arrszSub[1]
		szAttrRawVal := arrszSub[2]

		arrszStackItems := strings.Split(szAttrRawVal, ",")
		arrszUpdatedStack := make([]string, 0, len(arrszStackItems))
		mapbSeenInStack := make(map[string]bool)

		for iItemIdx, szSingleStackItem := range arrszStackItems {
			_ = iItemIdx
			szCleanItem := fnCleanFontName(szSingleStackItem)
			szBaseItem := fnGetBaseFontName(szCleanItem)
			szFinalItem := szBaseItem

			if szReplItem, bHasRepl := fnLookupReplacement(szBaseItem, mapszRules); bHasRepl {
				szFinalItem = szReplItem
			} // end:if bHasRepl

			szEscapedItem := fnEscapeXmlAttr(szFinalItem)
			if szEscapedItem != "" && !mapbSeenInStack[szEscapedItem] {
				mapbSeenInStack[szEscapedItem] = true
				arrszUpdatedStack = append(arrszUpdatedStack, szEscapedItem)
			} // end:if non-empty and unique
		} // end:for arrszStackItems

		if len(arrszUpdatedStack) == 0 {
			return szFullAttrMatch
		} // end:if len(arrszUpdatedStack) == 0

		szJoinedVal := strings.Join(arrszUpdatedStack, ", ")
		if szJoinedVal != szAttrRawVal {
			bAnyReplacementDone = true
			return fmt.Sprintf(`%s="%s"`, szAttrKey, szJoinedVal)
		} // end:if szJoinedVal != szAttrRawVal

		return szFullAttrMatch
	})

	for szSourceFont := range mapbExtractedFonts {
		szTargetRepl, bHasRule := fnLookupReplacement(szSourceFont, mapszRules)
		if !bHasRule || szSourceFont == szTargetRepl {
			continue
		} // end:if !bHasRule

		szSafeRepl := fnEscapeXmlAttr(szTargetRepl)
		arrszFontVariants := []string{
			szSourceFont,
			strings.ToLower(szSourceFont),
			strings.ToUpper(szSourceFont),
			fmt.Sprintf("&apos;%s&apos;", szSourceFont),
			fmt.Sprintf("'%s'", szSourceFont),
			fmt.Sprintf("&quot;%s&quot;", szSourceFont),
			fmt.Sprintf("\"%s\"", szSourceFont),
		}

		for iAttrIdx, szTargetAttrName := range arrszFontAttributes {
			_ = iAttrIdx
			for iVarIdx, szSourceVariant := range arrszFontVariants {
				_ = iVarIdx
				szOldAttrPair := fmt.Sprintf(`%s="%s"`, szTargetAttrName, szSourceVariant)
				szNewAttrPair := fmt.Sprintf(`%s="%s"`, szTargetAttrName, szSafeRepl)

				if strings.Contains(szXmlContent, szOldAttrPair) {
					szXmlContent = strings.ReplaceAll(szXmlContent, szOldAttrPair, szNewAttrPair)
					bAnyReplacementDone = true
				} // end:if strings.Contains
			} // end:for arrszFontVariants
		} // end:for arrszFontAttributes
	} // end:for mapbExtractedFonts

	abRebuiltDecls, bDeclsChanged := fnDeduplicateFontFaceDecls([]byte(szXmlContent), mapbExtractedFonts, mapszRules)
	if bDeclsChanged {
		szXmlContent = string(abRebuiltDecls)
		bAnyReplacementDone = true
	} // end:if bDeclsChanged

	return []byte(szXmlContent), bAnyReplacementDone
} // end:fnReplaceFontsInXmlData

// ---------------------------------------------------------------------------
// fnDeduplicateFontFaceDecls cleans and rebuilds <office:font-face-decls> to
// prevent LibreOffice numbered alias suffixes (e.g. SUSE1, SUSE2).
// ---------------------------------------------------------------------------
func fnDeduplicateFontFaceDecls(abXmlBytes []byte, mapbScopedFonts map[string]bool, mapszRules map[string]string) ([]byte, bool) {
	szXmlStr := string(abXmlBytes)
	if !gpRegexFontFaceDecls.MatchString(szXmlStr) {
		return abXmlBytes, false
	} // end:if no font-face-decls block

	mapbActiveDeclFonts := make(map[string]bool)
	for szScopedFont := range mapbScopedFonts {
		szBaseScoped := fnGetBaseFontName(szScopedFont)
		if szMappedRepl, bHasRepl := fnLookupReplacement(szBaseScoped, mapszRules); bHasRepl {
			mapbActiveDeclFonts[szMappedRepl] = true
		} else {
			mapbActiveDeclFonts[szBaseScoped] = true
		} // end:if bHasRepl
	} // end:for mapbScopedFonts

	var arrszSortedDeclFonts []string
	for szActiveFont := range mapbActiveDeclFonts {
		if szActiveFont != "" {
			arrszSortedDeclFonts = append(arrszSortedDeclFonts, szActiveFont)
		} // end:if szActiveFont != ""
	} // end:for mapbActiveDeclFonts
	sort.Strings(arrszSortedDeclFonts)

	var sbDeclsBuilder strings.Builder
	sbDeclsBuilder.WriteString("<office:font-face-decls>\n")
	for iDeclIdx, szDeclFont := range arrszSortedDeclFonts {
		_ = iDeclIdx
		szEscapedDeclFont := fnEscapeXmlAttr(szDeclFont)
		sbDeclsBuilder.WriteString(fmt.Sprintf(`    <style:font-face style:name="%s" svg:font-family="%s"/>`+"\n", szEscapedDeclFont, szEscapedDeclFont))
	} // end:for arrszSortedDeclFonts
	sbDeclsBuilder.WriteString("  </office:font-face-decls>")

	szUpdatedXmlStr := gpRegexFontFaceDecls.ReplaceAllString(szXmlStr, sbDeclsBuilder.String())
	if szUpdatedXmlStr != szXmlStr {
		return []byte(szUpdatedXmlStr), true
	} // end:if szUpdatedXmlStr != szXmlStr

	return abXmlBytes, false
} // end:fnDeduplicateFontFaceDecls

// ---------------------------------------------------------------------------
// fnTranslateSinglePuaRune converts a single MS Private Use Area rune in the
// U+F000..U+F0FF range into its standard Unicode glyph (defaulting to '•').
// ---------------------------------------------------------------------------
func fnTranslateSinglePuaRune(rCandidate rune) (rune, bool) {
	if rCandidate < 0xF000 || rCandidate > 0xF0FF {
		return rCandidate, false
	} // end:if outside MS PUA range

	if rMappedGlyph, bKnown := gmaprMsPuaToUnicode[rCandidate]; bKnown {
		return rMappedGlyph, true
	} // end:if bKnown

	return '•', true
} // end:fnTranslateSinglePuaRune

// ---------------------------------------------------------------------------
// fnRemapMsPuaCharacters converts literal UTF-8 runes and XML hex/decimal
// character entities in U+F000..U+F0FF to standard Unicode glyphs.
// ---------------------------------------------------------------------------
func fnRemapMsPuaCharacters(szXmlInput string) (string, int) {
	iRemappedCount := 0

	szAfterHex := gpRegexPuaHexEntity.ReplaceAllStringFunc(szXmlInput, func(szHexEntity string) string {
		arrszHexParts := gpRegexPuaHexEntity.FindStringSubmatch(szHexEntity)
		if len(arrszHexParts) < 2 {
			return szHexEntity
		} // end:if len(arrszHexParts) < 2
		u64Code, errParseHex := strconv.ParseUint(arrszHexParts[1], 16, 32)
		if errParseHex != nil {
			return szHexEntity
		} // end:if errParseHex != nil
		if rMappedHex, bConvertedHex := fnTranslateSinglePuaRune(rune(u64Code)); bConvertedHex {
			iRemappedCount++
			return string(rMappedHex)
		} // end:if bConvertedHex
		return szHexEntity
	})

	szAfterDec := gpRegexPuaDecEntity.ReplaceAllStringFunc(szAfterHex, func(szDecEntity string) string {
		arrszDecParts := gpRegexPuaDecEntity.FindStringSubmatch(szDecEntity)
		if len(arrszDecParts) < 2 {
			return szDecEntity
		} // end:if len(arrszDecParts) < 2
		u64Dec, errParseDec := strconv.ParseUint(arrszDecParts[1], 10, 32)
		if errParseDec != nil || u64Dec < 0xF000 || u64Dec > 0xF0FF {
			return szDecEntity
		} // end:if outside range
		if rMappedDec, bConvertedDec := fnTranslateSinglePuaRune(rune(u64Dec)); bConvertedDec {
			iRemappedCount++
			return string(rMappedDec)
		} // end:if bConvertedDec
		return szDecEntity
	})

	var sbOut strings.Builder
	sbOut.Grow(len(szAfterDec))
	for iRuneBytePos, rCurrent := range szAfterDec {
		_ = iRuneBytePos
		if rReplacement, bWasPua := fnTranslateSinglePuaRune(rCurrent); bWasPua {
			iRemappedCount++
			sbOut.WriteRune(rReplacement)
		} else {
			sbOut.WriteRune(rCurrent)
		} // end:if bWasPua
	} // end:for szAfterDec

	return sbOut.String(), iRemappedCount
} // end:fnRemapMsPuaCharacters

// ---------------------------------------------------------------------------
// fnPurgeMsXmlFormatting safely removes mso-* CSS styles, MS leaf metadata,
// Word RSIDs, single _GoBack bookmarks, Normal.dotm/.potx/.xltx template links,
// MS <meta:generator> tags, <svg:font-face-src> blocks, resets EmbedFonts* to
// false in settings.xml, and remaps MS PUA symbols without breaking XML trees.
// ---------------------------------------------------------------------------
func fnPurgeMsXmlFormatting(abXmlBytes []byte) ([]byte, bool, stMsPurgeStats) {
	szXmlBody := string(abXmlBytes)
	bPurgeModified := false
	var stStats stMsPurgeStats

	if arrszMsoMatches := gpRegexMsoStyleProperties.FindAllString(szXmlBody, -1); len(arrszMsoMatches) > 0 {
		stStats.iMsoStyleProps = len(arrszMsoMatches)
		szXmlBody = gpRegexMsoStyleProperties.ReplaceAllString(szXmlBody, "")
		bPurgeModified = true
	} // end:if gpRegexMsoStyleProperties

	if arrszMetaSelf := gpRegexMsoUserMetaSelf.FindAllString(szXmlBody, -1); len(arrszMetaSelf) > 0 {
		stStats.iMsoUserMetaTags += len(arrszMetaSelf)
		szXmlBody = gpRegexMsoUserMetaSelf.ReplaceAllString(szXmlBody, "")
		bPurgeModified = true
	} // end:if gpRegexMsoUserMetaSelf

	if arrszMetaPair := gpRegexMsoUserMetaPair.FindAllString(szXmlBody, -1); len(arrszMetaPair) > 0 {
		stStats.iMsoUserMetaTags += len(arrszMetaPair)
		szXmlBody = gpRegexMsoUserMetaPair.ReplaceAllString(szXmlBody, "")
		bPurgeModified = true
	} // end:if gpRegexMsoUserMetaPair

	if arrszRsidMatches := gpRegexWordRsid.FindAllString(szXmlBody, -1); len(arrszRsidMatches) > 0 {
		stStats.iWordRsidAttrs = len(arrszRsidMatches)
		szXmlBody = gpRegexWordRsid.ReplaceAllString(szXmlBody, "")
		bPurgeModified = true
	} // end:if gpRegexWordRsid

	if arrszGoBackMatches := gpRegexWordGoBackSingle.FindAllString(szXmlBody, -1); len(arrszGoBackMatches) > 0 {
		stStats.iWordGoBackTags = len(arrszGoBackMatches)
		szXmlBody = gpRegexWordGoBackSingle.ReplaceAllString(szXmlBody, "")
		bPurgeModified = true
	} // end:if gpRegexWordGoBackSingle

	if arrszTemplateMatches := gpRegexMsTemplateMeta.FindAllString(szXmlBody, -1); len(arrszTemplateMatches) > 0 {
		stStats.iMsTemplateLinks = len(arrszTemplateMatches)
		szXmlBody = gpRegexMsTemplateMeta.ReplaceAllString(szXmlBody, "")
		bPurgeModified = true
	} // end:if gpRegexMsTemplateMeta

	if arrszGeneratorMatches := gpRegexMsGeneratorMeta.FindAllString(szXmlBody, -1); len(arrszGeneratorMatches) > 0 {
		stStats.iMsGeneratorTags = len(arrszGeneratorMatches)
		szXmlBody = gpRegexMsGeneratorMeta.ReplaceAllString(szXmlBody, "")
		bPurgeModified = true
	} // end:if gpRegexMsGeneratorMeta

	if arrszFontSrcSelf := gpRegexFontFaceSrcSelf.FindAllString(szXmlBody, -1); len(arrszFontSrcSelf) > 0 {
		stStats.iFontFaceSrcBlocks += len(arrszFontSrcSelf)
		szXmlBody = gpRegexFontFaceSrcSelf.ReplaceAllString(szXmlBody, "")
		bPurgeModified = true
	} // end:if gpRegexFontFaceSrcSelf

	if arrszFontSrcMatches := gpRegexFontFaceSrc.FindAllString(szXmlBody, -1); len(arrszFontSrcMatches) > 0 {
		stStats.iFontFaceSrcBlocks += len(arrszFontSrcMatches)
		szXmlBody = gpRegexFontFaceSrc.ReplaceAllString(szXmlBody, "")
		bPurgeModified = true
	} // end:if gpRegexFontFaceSrc

	if arrszEmbedMatches := gpRegexEmbedFontsTrue.FindAllString(szXmlBody, -1); len(arrszEmbedMatches) > 0 {
		stStats.iEmbedFontFlags = len(arrszEmbedMatches)
		szXmlBody = gpRegexEmbedFontsTrue.ReplaceAllString(szXmlBody, "${1}false${2}")
		bPurgeModified = true
	} // end:if gpRegexEmbedFontsTrue

	szRemappedXml, iPuaCount := fnRemapMsPuaCharacters(szXmlBody)
	if iPuaCount > 0 {
		stStats.iPuaCharsRemapped = iPuaCount
		szXmlBody = szRemappedXml
		bPurgeModified = true
	} // end:if iPuaCount > 0

	return []byte(szXmlBody), bPurgeModified, stStats
} // end:fnPurgeMsXmlFormatting

// ---------------------------------------------------------------------------
// fnWriteSingleZipEntry writes one entry into pNewZipWriter while honoring
// strict LibreOffice 26.8 / OASIS ODF 1.2/1.3 package rules:
// - 'mimetype' uses CreateRaw with Flags=0 (NO 0x08 Data Descriptor!),
//   Method=Store, Extra=nil, and precomputed CRC32 + Size in the local header!
// - Zero-byte directory entries ('.../') also use CreateRaw with Flags=0.
// - Repaired PNG streams use CreateRaw with Method=Store and exact CRC32 (since
//   PNG IDAT payloads are already zlib-compressed, Store avoids double-Deflate!).
// ---------------------------------------------------------------------------
func fnWriteSingleZipEntry(pNewZipWriter *zip.Writer, pOldEntry *zip.File, mapabUpdatedEntries map[string][]byte) error {
	if pOldEntry.Name == "mimetype" {
		pMimeStream, errOpenMime := pOldEntry.Open()
		if errOpenMime != nil {
			return errOpenMime
		} // end:if errOpenMime != nil
		abMimeBytes, errReadMime := io.ReadAll(pMimeStream)
		_ = pMimeStream.Close()
		if errReadMime != nil {
			return errReadMime
		} // end:if errReadMime != nil

		u32MimeCrc := crc32.ChecksumIEEE(abMimeBytes)
		u64MimeLen := uint64(len(abMimeBytes))

		// CRITICAL FOR LIBREOFFICE 26.8: CreateRaw writes Flags=0x0000 (NO Bit 3
		// Data Descriptor!), ExtraFieldLength=0, and exact CRC32 + Sizes directly
		// into the local header at bytes 14..25!
		pRawMimeHeader := &zip.FileHeader{
			Name:               "mimetype",
			Method:             zip.Store,
			Flags:              0,
			CRC32:              u32MimeCrc,
			CompressedSize64:   u64MimeLen,
			UncompressedSize64: u64MimeLen,
		}
		pRawWriter, errRaw := pNewZipWriter.CreateRaw(pRawMimeHeader)
		if errRaw != nil {
			return errRaw
		} // end:if errRaw != nil
		_, errWriteMime := pRawWriter.Write(abMimeBytes)
		return errWriteMime
	} // end:if pOldEntry.Name == "mimetype"

	// Directory entries (e.g. 'Configurations2/popupmenu/') -> Store, Flags=0, 0 bytes
	if strings.HasSuffix(pOldEntry.Name, "/") || pOldEntry.FileInfo().IsDir() {
		pDirHeader := &zip.FileHeader{
			Name:               pOldEntry.Name,
			Method:             zip.Store,
			Flags:              0,
			CRC32:              0,
			CompressedSize64:   0,
			UncompressedSize64: 0,
			ExternalAttrs:      pOldEntry.ExternalAttrs,
		}
		_, errDirRaw := pNewZipWriter.CreateRaw(pDirHeader)
		return errDirRaw
	} // end:if directory entry

	// Modified XML or sanitized PNG entries
	if abModifiedPayload, bHasUpdate := mapabUpdatedEntries[pOldEntry.Name]; bHasUpdate {
		// Sanitized PNG streams are already zlib-compressed inside IDAT chunks;
		// storing them via CreateRaw with Flags=0 & precomputed CRC32 matches
		// LibreOffice's native Pictures/*.png storage and maximizes speed!
		if bytes.HasPrefix(abModifiedPayload, gabPngMagicSignature) {
			u32PngCrc := crc32.ChecksumIEEE(abModifiedPayload)
			u64PngLen := uint64(len(abModifiedPayload))
			pPngHeader := &zip.FileHeader{
				Name:               pOldEntry.Name,
				Method:             zip.Store,
				Flags:              0,
				Modified:           pOldEntry.Modified,
				CRC32:              u32PngCrc,
				CompressedSize64:   u64PngLen,
				UncompressedSize64: u64PngLen,
			}
			pPngRawWriter, errPngRaw := pNewZipWriter.CreateRaw(pPngHeader)
			if errPngRaw != nil {
				return errPngRaw
			} // end:if errPngRaw != nil
			_, errWritePng := pPngRawWriter.Write(abModifiedPayload)
			return errWritePng
		} // end:if updated binary is PNG

		pXmlHeader := &zip.FileHeader{
			Name:     pOldEntry.Name,
			Method:   zip.Deflate,
			Modified: pOldEntry.Modified,
		}
		pEntryWriter, errCreateXml := pNewZipWriter.CreateHeader(pXmlHeader)
		if errCreateXml != nil {
			return errCreateXml
		} // end:if errCreateXml != nil
		_, errWriteUpdated := pEntryWriter.Write(abModifiedPayload)
		return errWriteUpdated
	} // end:if bHasUpdate

	// Unmodified entries (Thumbnails, Pictures, Configurations2/accelerator/current.xml,
	// layout-cache, manifest.rdf) -> copy raw compressed stream byte-for-byte via
	// pOldEntry.OpenRaw() + CreateRaw() so original headers/streams are 100% untouched!
	pRawOldReader, errOpenRaw := pOldEntry.OpenRaw()
	if errOpenRaw != nil {
		return errOpenRaw
	} // end:if errOpenRaw != nil

	stCopiedHeader := pOldEntry.FileHeader
	pRawNewWriter, errCreateRaw := pNewZipWriter.CreateRaw(&stCopiedHeader)
	if errCreateRaw != nil {
		return errCreateRaw
	} // end:if errCreateRaw != nil

	_, errCopyRaw := io.Copy(pRawNewWriter, pRawOldReader)
	return errCopyRaw
} // end:fnWriteSingleZipEntry

// ---------------------------------------------------------------------------
// fnRebuildZipArchive writes the updated ODF archive to an unpredictable temp
// file, guarantees 'mimetype' is written first via CreateRaw without 0x08 data
// descriptors, strips Fonts/* and 0-byte media blobs when requested, and
// replaces the target document atomically.
// ---------------------------------------------------------------------------
func fnRebuildZipArchive(
	szTargetDocPath string,
	pOldZipReader *zip.ReadCloser,
	mapabUpdatedEntries map[string][]byte,
	bStripEmbeddedFonts bool,
	mapbDroppedMedia map[string]bool,
) error {
	szTargetDir := filepath.Dir(szTargetDocPath)
	szTargetBase := filepath.Base(szTargetDocPath)

	fmTargetPerm := os.FileMode(0644)
	if pOrigStat, errOrigStat := os.Stat(szTargetDocPath); errOrigStat == nil {
		fmTargetPerm = pOrigStat.Mode().Perm()
	} // end:if errOrigStat == nil

	pTempZipFile, errCreateTemp := os.CreateTemp(szTargetDir, "."+szTargetBase+".lofr-*.tmp")
	if errCreateTemp != nil {
		return errCreateTemp
	} // end:if errCreateTemp != nil
	szTempZipPath := pTempZipFile.Name()

	fnCleanupTemp := func() {
		_ = pTempZipFile.Close()
		_ = os.Remove(szTempZipPath)
	} // end:fnCleanupTemp

	pNewZipWriter := zip.NewWriter(pTempZipFile)

	// Pass 1: OASIS ODF requires 'mimetype' to be the very first entry in the ZIP
	for iPass1Idx, pFirstPassEntry := range pOldZipReader.File {
		_ = iPass1Idx
		if pFirstPassEntry.Name == "mimetype" {
			if errMime := fnWriteSingleZipEntry(pNewZipWriter, pFirstPassEntry, mapabUpdatedEntries); errMime != nil {
				fnCleanupTemp()
				return errMime
			} // end:if errMime != nil
			break
		} // end:if mimetype
	} // end:for Pass 1

	// Pass 2: Write all remaining ODF entries (excluding 'mimetype', stripped Fonts/*, and 0-byte media)
	for iPass2Idx, pOldEntry := range pOldZipReader.File {
		_ = iPass2Idx
		if pOldEntry.Name == "mimetype" {
			continue
		} // end:if already written in Pass 1

		if bStripEmbeddedFonts && fnIsEmbeddedFontEntry(pOldEntry.Name) {
			continue
		} // end:if bStripEmbeddedFonts

		if len(mapbDroppedMedia) > 0 && mapbDroppedMedia[pOldEntry.Name] {
			continue
		} // end:if dropped 0-byte media stream

		if errWriteEntry := fnWriteSingleZipEntry(pNewZipWriter, pOldEntry, mapabUpdatedEntries); errWriteEntry != nil {
			fnCleanupTemp()
			return errWriteEntry
		} // end:if errWriteEntry != nil
	} // end:for Pass 2

	if errCloseZipWriter := pNewZipWriter.Close(); errCloseZipWriter != nil {
		fnCleanupTemp()
		return errCloseZipWriter
	} // end:if errCloseZipWriter != nil

	if errSyncTemp := pTempZipFile.Sync(); errSyncTemp != nil {
		fnCleanupTemp()
		return errSyncTemp
	} // end:if errSyncTemp != nil

	if errCloseTempFile := pTempZipFile.Close(); errCloseTempFile != nil {
		_ = os.Remove(szTempZipPath)
		return errCloseTempFile
	} // end:if errCloseTempFile != nil

	_ = os.Chmod(szTempZipPath, fmTargetPerm)

	// CRITICAL FOR WINDOWS 11: Release open handle lock on szTargetDocPath prior to renaming
	if pOldZipReader != nil {
		_ = pOldZipReader.Close()
	} // end:if pOldZipReader != nil

	errAtomicRename := os.Rename(szTempZipPath, szTargetDocPath)
	if errAtomicRename != nil {
		szRollbackPath := szTempZipPath + ".orig"
		if errMoveOrig := os.Rename(szTargetDocPath, szRollbackPath); errMoveOrig != nil {
			_ = os.Remove(szTempZipPath)
			return errAtomicRename
		} // end:if errMoveOrig != nil

		if errSecondRename := os.Rename(szTempZipPath, szTargetDocPath); errSecondRename != nil {
			_ = os.Rename(szRollbackPath, szTargetDocPath)
			_ = os.Remove(szTempZipPath)
			return errSecondRename
		} // end:if errSecondRename != nil

		_ = os.Remove(szRollbackPath)
	} // end:if errAtomicRename != nil

	return nil
} // end:fnRebuildZipArchive

// ---------------------------------------------------------------------------
// fnLogInfo prints formatted informational messages (Emoji on TTY, ASCII piped).
// ---------------------------------------------------------------------------
func fnLogInfo(szInfoMessage string) {
	fmt.Printf("%s%s\n", gstUi.szInfoPrefix, szInfoMessage)
} // end:fnLogInfo

// ---------------------------------------------------------------------------
// fnLogError prints formatted error messages to stderr.
// ---------------------------------------------------------------------------
func fnLogError(szErrorMessage string) {
	fmt.Fprintf(os.Stderr, "%s%s\n", gstUi.szErrorPrefix, szErrorMessage)
} // end:fnLogError

// ---------------------------------------------------------------------------
// fnLogVerbose prints verbose diagnostic output when gbVerboseMode is active.
// ---------------------------------------------------------------------------
func fnLogVerbose(szVerboseMessage string) {
	if gbVerboseMode {
		fmt.Printf("%s%s\n", gstUi.szVerbosePrefix, szVerboseMessage)
	} // end:if gbVerboseMode
} // end:fnLogVerbose

// ---------------------------------------------------------------------------
// fnFormatVersionInfo formats the Build target and CVS Build ID block.
// ---------------------------------------------------------------------------
func fnFormatVersionInfo() string {
	return fmt.Sprintf("\nBuild target:    [%s.%s (%s.%s)]\nBuild ID:        [%s]\nGithub Version:  [%s]\n",
		runtime.GOOS, runtime.GOARCH, runtime.Compiler, runtime.Version(),
		gszAppVersion,
		"2.0.2", // _VERSIONSNUMBER_   for verinc & Makefile
	)
} // end:fnFormatVersionInfo

// ---------------------------------------------------------------------------
// fnPrintVersion outputs Build target architecture/compiler and CVS Build ID.
// ---------------------------------------------------------------------------
func fnPrintVersion() {
	fmt.Print(fnFormatVersionInfo())
} // end:fnPrintVersion

// ---------------------------------------------------------------------------
// fnPrintHelp prints detailed usage documentation, flags, security behavior,
// INI search hierarchy, examples, and all unique exit codes.
// ---------------------------------------------------------------------------
func fnPrintHelp() {
	szHelpDocument := fmt.Sprintf(`
[!] %sLibreOffice Font Replacement Tool

PURPOSE:
  Scans, inspects, and performs direct batch font replacements, MS Office remnant
  purging, and lossless PNG stream repairs across LibreOffice documents
  (.odt, .ods, .odp, .odg, .ott, .ots, .otp). Modifications are made permanently
  inside ODF archives while preserving strict OASIS ODF 1.2/1.3 'mimetype' headers.

USAGE:
  lofr [OPTIONS] [DIRECTORY_OR_FILE_PATH...]

OPTIONS:
  -?, -h, --help, --usage   Show this detailed help message and exit.
  -V, --version             Display Build target (OS/Arch/Compiler) and Build ID.
  -v, --verbose             Enable verbose output during processing.
  -w, --writeini            Write initial default 'lofr.ini' configuration file.
  -i, --ini <path>          Specify custom INI file path (overrides default search order).
  -m, --ms                  Purge Microsoft Office fonts, theme tokens (+mn-*), mso-* CSS,
                            PUA symbols, Word RSIDs/_GoBack, Normal.dotm/.potx/.xltx links,
                            disable EmbedFonts flags, and strip embedded Fonts/* blobs.
  -s, --suse                Use 'suse.ini' (searched in ~/src/go/lofr/suse.ini and in
                            the lofr executable directory) and enable MS purge mode.
  --png                     Losslessly repair embedded PNG streams in Pictures/* and
                            Thumbnails/*: append missing 12-byte IEND trailers (fixes
                            'libpng error: Stream read: no data read from the stream.'),
                            strip corrupt/duplicate Photoshop iCCP sRGB chunks, and drop
                            0-byte dead media streams.
  --png-only                Run '--png' lossless PNG stream repairs WITHOUT modifying
                            any document font declarations.
  -p, --plain, --ascii      Force plain 7-bit ASCII output (automatic when piped to less).
  --emoji                   Force Unicode emojis & box-drawing even when piped.
  -n, --nobackup, --no-backup
                            Skip creation of .bak backup files before modifying documents.
  -l, --logfile <path>      Write audit events and symlink refusal notices to <path>.
  --dry                     Dry-run mode: Scan fonts ( plus -m / --png items) without
                            modifying any files.
  --fix                     Fix mode: Apply font replacements (and -m / --png repairs)
                            permanently in document files.

SECURITY & SYMLINK POLICY:
  Symbolic links are followed ONLY when owned by root (or Administrators/SYSTEM on
  Windows) or by the user running the program. Any symlink owned by another user is
  refused silently / in the log file with:
  "refusing to follow a symlink owned by an untrusted user".

EXIT CODES (Unique OS Return Codes):
   0 : giExitSuccess     - Process completed successfully.
   1 : giExitErrGeneral  - General operational failure or one/more files failed processing.
   2 : giExitErrArgs     - Invalid, missing, or conflicting command-line arguments.
   3 : giExitErrIni      - Configuration / INI file missing or parsing error.
   4 : giExitErrIO       - File system scan, read/write, or ZIP archive I/O error.
   5 : giExitErrNoFiles  - No matching LibreOffice documents found.
   6 : giExitErrWriteIni - Failed writing default 'lofr.ini' configuration file.
   7 : giExitErrHomeDir  - Failed determining user home directory.
   8 : giExitErrSecurity - Security violation (untrusted symlink, ZIP bomb, path traversal).
   9 : giExitErrLogFile  - Failed opening or writing specified audit log file.
  10 : giExitErrPng      - Embedded PNG media stream exceeded safety cap (128 MiB).
`, gstUi.szBulbIcon) //, gszAppVersion)

	fmt.Println(szHelpDocument)
} // end:fnPrintHelp
