/*
 * $Header: /home/cvs/src/go/lofr/lofr_test.go,v 1.5 2026/12/03 16:27:11 ralph Exp $
 * -----------------------------------------------------------------------------
 * Regression, unit, and security test suite for LibreOffice Font Replacer (lofr).
 * Includes:
 * - Strict ODF 1.3 binary header offset checks (LibreOffice 26.8) and
 *   self-closing XML tag regression tests.
 * - INI [MasterReplacements] parsing, PDF subset stripping, CJK trailing digits.
 * - MS Office 365 Purge Mode (-m / -s), PUA bullet remapping, Fonts/* removal,
 *   and piped 7-bit ASCII pager safety.
 * - Trusted symlink ownership policy, refusal audit logging, XML attribute
 *   injection escaping, and ZIP-Slip path traversal rejection.
 * - Lossless PNG Sanitizer (--png & --png-only) regression tests covering:
 *   1) Truncated PNGs missing their 12-byte IEND trailer (ReaR / SLES4SAPApps),
 *   2) Legacy PNGs containing 5 consecutive Photoshop iCCP chunks,
 *   3) Zero-byte dead Pictures/* streams + manifest.xml + <draw:image> cleanup,
 *   4) Full decoding validation via Go's strict standard library image/png.
 * -----------------------------------------------------------------------------
 */

package main

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"hash/crc32"
	"image"
	"image/color"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// fnResetGlobalStateForTests restores all global configuration variables to
// clean defaults before and after each unit test execution.
// ---------------------------------------------------------------------------
func fnResetGlobalStateForTests() {
	gbVerboseMode = false
	gbDryRunMode = false
	gbFixMode = false
	gbMsFormatMode = false
	gbPngCleanMode = false
	gbPngOnlyMode = false
	gbNoBackupMode = false
	gbWriteIniMode = false
	gbSuseMode = false
	gbPlainAsciiMode = false
	gbForceEmojiMode = false
	gbShowHelp = false
	gbShowVersion = false
	gszCustomIniPath = ""
	gszLogFilePath = ""
	gszMasterProp = "SUSE"
	gszMasterNonProp = "Fira Code"
	gszMasterEmoji = "Noto Sans Symbols"
	garrszInputPaths = nil
	gmapszReplacements = nil
	garrszRefusedLog = nil
	gstUi = fnBuildUiGlyphs(true)
} // end:fnResetGlobalStateForTests

// ---------------------------------------------------------------------------
// fnCaptureStdout executes fnAction while capturing everything written to
// os.Stdout and returns the captured text string.
// ---------------------------------------------------------------------------
func fnCaptureStdout(pTest *testing.T, fnAction func()) string {
	pTest.Helper()

	pOrigStdout := os.Stdout
	pReadPipe, pWritePipe, errPipe := os.Pipe()
	if errPipe != nil {
		pTest.Fatalf("os.Pipe() failed: %v", errPipe)
	} // end:if errPipe != nil

	os.Stdout = pWritePipe
	fnAction()
	_ = pWritePipe.Close()
	os.Stdout = pOrigStdout

	abCaptured, errRead := io.ReadAll(pReadPipe)
	_ = pReadPipe.Close()
	if errRead != nil {
		pTest.Fatalf("reading captured stdout failed: %v", errRead)
	} // end:if errRead != nil

	return string(abCaptured)
} // end:fnCaptureStdout

// ---------------------------------------------------------------------------
// fnValidateXmlWellFormed parses abXml with Go's strict encoding/xml decoder
// to guarantee no regex accidentally broke or unbalanced XML tags.
// ---------------------------------------------------------------------------
func fnValidateXmlWellFormed(pTest *testing.T, szFileName string, abXml []byte) {
	pTest.Helper()
	pDecoder := xml.NewDecoder(bytes.NewReader(abXml))
	for {
		_, errTok := pDecoder.Token()
		if errTok == io.EOF {
			return
		} // end:if io.EOF
		if errTok != nil {
			pTest.Fatalf("XML corruption detected in %s: %v\nXML:\n%s", szFileName, errTok, string(abXml))
		} // end:if errTok != nil
	} // end:for XML tokens
} // end:fnValidateXmlWellFormed

// ---------------------------------------------------------------------------
// fnCreateMockOdtFile builds a valid minimal OpenDocument (.odt) ZIP archive
// with an uncompressed mimetype entry (zip.Store) and custom XML entries.
// ---------------------------------------------------------------------------
func fnCreateMockOdtFile(pTest *testing.T, szTargetOdtPath string, szContentXml string, szStylesXml string) {
	pTest.Helper()
	fnCreateMockOdtWithExtras(pTest, szTargetOdtPath, map[string][]byte{
		"content.xml": []byte(szContentXml),
		"styles.xml":  []byte(szStylesXml),
	})
} // end:fnCreateMockOdtFile

// ---------------------------------------------------------------------------
// fnCreateMockOdtWithExtras builds an ODF archive where input entries carry a
// non-zero Modified timestamp (simulating real LibreOffice files on disk).
// Note: nil slices are skipped, while non-nil empty []byte{} slices write a
// genuine 0-byte entry so 0-byte Pictures/* stream cleanup can be tested!
// ---------------------------------------------------------------------------
func fnCreateMockOdtWithExtras(pTest *testing.T, szTargetOdtPath string, mapabEntries map[string][]byte) {
	pTest.Helper()

	pOutFile, errCreate := os.Create(szTargetOdtPath)
	if errCreate != nil {
		pTest.Fatalf("failed to create mock ODT file: %v", errCreate)
	} // end:if errCreate != nil

	pZipWriter := zip.NewWriter(pOutFile)
	tmNonZero := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	// Simulate an archive that even has Modified set on mimetype before rebuild
	pMimeHeader := &zip.FileHeader{
		Name:     "mimetype",
		Method:   zip.Store,
		Modified: tmNonZero,
	}
	pMimeWriter, errMime := pZipWriter.CreateHeader(pMimeHeader)
	if errMime != nil {
		_ = pOutFile.Close()
		pTest.Fatalf("failed to create mimetype header: %v", errMime)
	} // end:if errMime != nil
	_, _ = pMimeWriter.Write([]byte("application/vnd.oasis.opendocument.text"))

	for szEntryName, abPayload := range mapabEntries {
		if abPayload == nil || (len(abPayload) == 0 && strings.HasSuffix(szEntryName, ".xml")) {
			continue
		} // end:if nil or empty XML placeholder
		pEntryHeader := &zip.FileHeader{
			Name:     szEntryName,
			Method:   zip.Deflate,
			Modified: tmNonZero,
		}
		pEntryWriter, errEntry := pZipWriter.CreateHeader(pEntryHeader)
		if errEntry != nil {
			_ = pOutFile.Close()
			pTest.Fatalf("failed to create %s header: %v", szEntryName, errEntry)
		} // end:if errEntry != nil
		if len(abPayload) > 0 {
			_, _ = pEntryWriter.Write(abPayload)
		} // end:if non-empty payload
	} // end:for mapabEntries

	if errCloseZip := pZipWriter.Close(); errCloseZip != nil {
		_ = pOutFile.Close()
		pTest.Fatalf("failed to close zip writer: %v", errCloseZip)
	} // end:if errCloseZip != nil

	if errCloseFile := pOutFile.Close(); errCloseFile != nil {
		pTest.Fatalf("failed to close mock ODT file: %v", errCloseFile)
	} // end:if errCloseFile != nil
} // end:fnCreateMockOdtWithExtras

// ---------------------------------------------------------------------------
// fnBuildRawPngChunk constructs a valid PNG binary chunk [4-byte big-endian
// length][4-byte ASCII tag][payload][4-byte IEEE CRC32] for PNG unit tests.
// ---------------------------------------------------------------------------
func fnBuildRawPngChunk(szChunkTag string, abChunkData []byte) []byte {
	var bufChunk bytes.Buffer
	var abLenBuf [4]byte
	var abCrcBuf [4]byte

	binary.BigEndian.PutUint32(abLenBuf[:], uint32(len(abChunkData)))
	bufChunk.Write(abLenBuf[:])
	bufChunk.WriteString(szChunkTag)
	bufChunk.Write(abChunkData)

	hCrc := crc32.NewIEEE()
	_, _ = hCrc.Write([]byte(szChunkTag))
	_, _ = hCrc.Write(abChunkData)
	binary.BigEndian.PutUint32(abCrcBuf[:], hCrc.Sum32())
	bufChunk.Write(abCrcBuf[:])

	return bufChunk.Bytes()
} // end:fnBuildRawPngChunk

// ---------------------------------------------------------------------------
// fnBuildSyntheticValidPng encodes a genuine 2x2 RGBA PNG image using Go's
// standard image/png encoder so chunk surgery tests start from real IDAT data.
// ---------------------------------------------------------------------------
func fnBuildSyntheticValidPng(pTest *testing.T) []byte {
	pTest.Helper()
	pImg := image.NewRGBA(image.Rect(0, 0, 2, 2))
	pImg.Set(0, 0, color.RGBA{R: 48, G: 186, B: 120, A: 255})
	pImg.Set(1, 1, color.RGBA{R: 12, G: 50, B: 44, A: 255})

	var bufPng bytes.Buffer
	if errEnc := png.Encode(&bufPng, pImg); errEnc != nil {
		pTest.Fatalf("png.Encode failed: %v", errEnc)
	} // end:if errEnc != nil
	return bufPng.Bytes()
} // end:fnBuildSyntheticValidPng

// ---------------------------------------------------------------------------
// Test_fnPrintVersion preserves original test coverage and verifies the
// Build target [GOOS.GOARCH (Compiler.Version)], Build ID, and Github Version.
// ---------------------------------------------------------------------------
func Test_fnPrintVersion(pTest *testing.T) {
	pRegexGithubVer := regexp.MustCompile(`Github Version:\s+\[\d+\.\d+\.\d+\]`)

	arrstTests := []struct {
		szName string // description of this test case
	}{
		{szName: "default_version_output"},
	}
	for iCaseIdx, stTestCase := range arrstTests {
		_ = iCaseIdx
		pTest.Run(stTestCase.szName, func(pSubTest *testing.T) {
			szCapturedVer := fnCaptureStdout(pSubTest, func() {
				fnPrintVersion()
			})
			szExpectedTarget := "Build target:    [" + runtime.GOOS + "." + runtime.GOARCH + " (" + runtime.Compiler + "." + runtime.Version() + ")]"
			szExpectedId := "Build ID:        [" + gszAppVersion + "]"

			if !strings.Contains(szCapturedVer, szExpectedTarget) {
				pSubTest.Errorf("version output %q missing %q", szCapturedVer, szExpectedTarget)
			} // end:if missing Build target
			if !strings.Contains(szCapturedVer, szExpectedId) {
				pSubTest.Errorf("version output %q missing %q", szCapturedVer, szExpectedId)
			} // end:if missing Build ID
			if !pRegexGithubVer.MatchString(szCapturedVer) {
				pSubTest.Errorf("version output %q missing valid Github Version [X.Y.Z] line", szCapturedVer)
			} // end:if missing Github Version
		})
	} // end:for arrstTests
} // end:Test_fnPrintVersion

// ---------------------------------------------------------------------------
// Test_fnParseCommandLineArgsSuse preserves and extends the original --suse
// CLI parsing regression test, covering --suse, -s, --png, and conflicts.
// ---------------------------------------------------------------------------
func Test_fnParseCommandLineArgsSuse(pTest *testing.T) {
	arrszOriginalArgs := os.Args
	pTest.Cleanup(func() {
		os.Args = arrszOriginalArgs
		fnResetGlobalStateForTests()
	})

	arrszFlagVariants := []string{"--suse", "-s"}
	for iFlagIdx, szFlagUnderTest := range arrszFlagVariants {
		_ = iFlagIdx
		pTest.Run("flag_"+szFlagUnderTest, func(pSubTest *testing.T) {
			fnResetGlobalStateForTests()
			os.Args = []string{"lofr", szFlagUnderTest, "--png", "document.odt"}

			iParseExitCode := fnParseCommandLineArgs()
			if iParseExitCode != giExitSuccess {
				pSubTest.Fatalf("fnParseCommandLineArgs() returned exit code %d, want %d", iParseExitCode, giExitSuccess)
			} // end:if iParseExitCode != giExitSuccess

			if !gbSuseMode {
				pSubTest.Errorf("%s did not enable gbSuseMode", szFlagUnderTest)
			} // end:if !gbSuseMode

			if !gbMsFormatMode {
				pSubTest.Errorf("%s did not enable MS purge mode (gbMsFormatMode)", szFlagUnderTest)
			} // end:if !gbMsFormatMode

			if !gbPngCleanMode {
				pSubTest.Errorf("--png did not enable gbPngCleanMode")
			} // end:if !gbPngCleanMode

			if len(garrszInputPaths) != 1 || garrszInputPaths[0] != "document.odt" {
				pSubTest.Errorf("input paths = %v, want [document.odt]", garrszInputPaths)
			} // end:if len(garrszInputPaths)
		})
	} // end:for arrszFlagVariants

	pTest.Run("conflicting_flags_exit_codes", func(pSubConflict *testing.T) {
		fnResetGlobalStateForTests()
		os.Args = []string{"lofr", "--dry", "--fix"}
		if iConflictCode := fnParseCommandLineArgs(); iConflictCode != giExitErrArgs {
			pSubConflict.Errorf("expected giExitErrArgs (%d) for --dry + --fix, got %d", giExitErrArgs, iConflictCode)
		} // end:if conflict not caught

		fnResetGlobalStateForTests()
		os.Args = []string{"lofr", "--png-only", "-s"}
		if iPngOnlyConflict := fnParseCommandLineArgs(); iPngOnlyConflict != giExitErrArgs {
			pSubConflict.Errorf("expected giExitErrArgs (%d) for --png-only + -s, got %d", giExitErrArgs, iPngOnlyConflict)
		} // end:if --png-only conflict not caught
	})
} // end:Test_fnParseCommandLineArgsSuse

// ---------------------------------------------------------------------------
// Test_fnFontNormalizationAndIniMacros verifies PDF subset stripping
// (EAAAAD+FreeMono), CJK trailing digit collapsing, and [MasterReplacements].
// ---------------------------------------------------------------------------
func Test_fnFontNormalizationAndIniMacros(pTest *testing.T) {
	fnResetGlobalStateForTests()
	pTest.Cleanup(fnResetGlobalStateForTests)

	if szSubsetClean := fnCleanFontName("EAAAAD+FreeMono"); szSubsetClean != "FreeMono" {
		pTest.Errorf("expected 'FreeMono', got %q", szSubsetClean)
	} // end:if PDF subset failed

	if szCjkClean := fnGetBaseFontName("ＭＳ Ｐゴシック1"); szCjkClean != "ＭＳ Ｐゴシック" {
		pTest.Errorf("expected 'ＭＳ Ｐゴシック', got %q", szCjkClean)
	} // end:if CJK digit suffix failed

	szCustomIni := "[MasterReplacements]\nMasterProp = SUSE Sans\nMasterNonProp = SUSE Mono\nMasterEmoji = Noto Emoji\n[FontReplacements]\nArial = $MasterProp\nConsolas = $MasterNonProp\nWingdings = $MasterEmoji\n"
	mapszParsed, errIni := fnParseIniData(szCustomIni)
	if errIni != nil {
		pTest.Fatalf("fnParseIniData failed: %v", errIni)
	} // end:if errIni != nil
	if mapszParsed["arial"] != "SUSE Sans" || mapszParsed["consolas"] != "SUSE Mono" || mapszParsed["wingdings"] != "Noto Emoji" {
		pTest.Errorf("unexpected macro expansion map: %v", mapszParsed)
	} // end:if macro expansion mismatch
} // end:Test_fnFontNormalizationAndIniMacros

// ---------------------------------------------------------------------------
// Test_fnResolveSuseIniExecutableDirFallback verifies that -s / --suse checks
// for suse.ini in ~/src/go/lofr/suse.ini AND in the executable directory.
// ---------------------------------------------------------------------------
func Test_fnResolveSuseIniExecutableDirFallback(pTest *testing.T) {
	fnResetGlobalStateForTests()
	pTest.Cleanup(fnResetGlobalStateForTests)

	szFakeHomeDir := pTest.TempDir()
	szFakeExeDir := pTest.TempDir()

	szExeSuseIniPath := filepath.Join(szFakeExeDir, gszSuseIniFilename)
	szCustomSuseIniContent := "[MasterReplacements]\nMasterProp = SUSEExecFont\n[FontReplacements]\nArial = $MasterProp\n"
	if errWrite := os.WriteFile(szExeSuseIniPath, []byte(szCustomSuseIniContent), 0600); errWrite != nil {
		pTest.Fatalf("failed writing executable dir suse.ini: %v", errWrite)
	} // end:if errWrite != nil

	szResolvedExeIni, errResolveExe := fnResolveSuseIniPathWithDirs(szFakeHomeDir, szFakeExeDir)
	if errResolveExe != nil {
		pTest.Fatalf("unexpected error resolving suse.ini in exe dir: %v", errResolveExe)
	} // end:if errResolveExe != nil

	if szResolvedExeIni != szExeSuseIniPath {
		pTest.Errorf("resolved path = %q, want %q", szResolvedExeIni, szExeSuseIniPath)
	} // end:if szResolvedExeIni != szExeSuseIniPath

	szHomeSuseDir := filepath.Join(szFakeHomeDir, "src", "go", "lofr")
	if errMkdir := os.MkdirAll(szHomeSuseDir, 0700); errMkdir != nil {
		pTest.Fatalf("failed creating fake home suse dir: %v", errMkdir)
	} // end:if errMkdir != nil

	szHomeSuseIniPath := filepath.Join(szHomeSuseDir, gszSuseIniFilename)
	if errWriteHome := os.WriteFile(szHomeSuseIniPath, []byte(szCustomSuseIniContent), 0600); errWriteHome != nil {
		pTest.Fatalf("failed writing home suse.ini: %v", errWriteHome)
	} // end:if errWriteHome != nil

	szResolvedHomeIni, errResolveHome := fnResolveSuseIniPathWithDirs(szFakeHomeDir, szFakeExeDir)
	if errResolveHome != nil {
		pTest.Fatalf("unexpected error resolving suse.ini in home dir: %v", errResolveHome)
	} // end:if errResolveHome != nil

	if szResolvedHomeIni != szHomeSuseIniPath {
		pTest.Errorf("resolved path = %q, want %q", szResolvedHomeIni, szHomeSuseIniPath)
	} // end:if szResolvedHomeIni != szHomeSuseIniPath
} // end:Test_fnResolveSuseIniExecutableDirFallback

// ---------------------------------------------------------------------------
// Test_fnLibreOffice268StrictOdfCompliance verifies:
// 1. Raw byte offset 30..37 is 'mimetype' with ZERO Extra bytes (offset 38 is
//    immediately 'application/vnd.oasis.opendocument.text').
// 2. Self-closing <meta:user-defined .../> tags do NOT eat sibling XML tags!
// 3. Paired <text:bookmark-start text:name="_GoBack"/> + <text:bookmark-end/>
//    stays balanced and well-formed XML.
// 4. EmbedFonts=true in settings.xml is flipped to false so files don't grow!
// ---------------------------------------------------------------------------
func Test_fnLibreOffice268StrictOdfCompliance(pTest *testing.T) {
	fnResetGlobalStateForTests()
	pTest.Cleanup(fnResetGlobalStateForTests)

	gbFixMode = true
	gbMsFormatMode = true
	gbNoBackupMode = true

	var errParse error
	gmapszReplacements, errParse = fnParseIniData(gszDefaultIniContent)
	if errParse != nil {
		pTest.Fatalf("fnParseIniData failed: %v", errParse)
	} // end:if errParse != nil

	szTempDir := pTest.TempDir()
	szVorlageOdt := filepath.Join(szTempDir, "Geschaefts+IT-Ziele+CSF-Vorlage.odt")

	// Self-closing Custom1 followed by non-MS Info1 and paired Custom2:
	// Previously, gpRegexMsoUserMeta ate everything from Custom1/> through Custom2!
	szMetaXml := `<?xml version="1.0" encoding="UTF-8"?>
<office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:meta="urn:oasis:names:tc:opendocument:xmlns:meta:1.0" xmlns:xlink="http://www.w3.org/1999/xlink">
  <office:meta>
    <meta:generator>Microsoft Office Word</meta:generator>
    <meta:user-defined meta:name="CustomEmpty" meta:value-type="string"/>
    <meta:initial-creator>Ralph Roth</meta:initial-creator>
    <meta:user-defined meta:name="ImportantKeep">Must Survive</meta:user-defined>
    <meta:user-defined meta:name="mso_Author">Remove Me</meta:user-defined>
    <meta:template xlink:href="../Templates/Normal.dotm" xlink:type="simple"/>
    <meta:template xlink:href="file:///C:/Templates/CorpDeck.potx" xlink:type="simple"/>
  </office:meta>
</office:document-meta>`

	// Paired _GoBack bookmark-start / bookmark-end in content.xml
	szContentXml := `<?xml version="1.0" encoding="UTF-8"?>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0" xmlns:officeooo="http://openoffice.org/2009/office">
  <office:font-face-decls>
    <style:font-face style:name="Calibri" svg:font-family="Calibri"/>
  </office:font-face-decls>
  <office:automatic-styles>
    <style:style style:name="P1"><style:text-properties style:font-name="Calibri" officeooo:rsid="001a2b"/></style:style>
  </office:automatic-styles>
  <office:body>
    <office:text>
      <text:p text:style-name="P1"><text:bookmark-start text:name="_GoBack"/>Hello<text:bookmark-end text:name="_GoBack"/><text:bookmark text:name="_GoBack"/></text:p>
    </office:text>
  </office:body>
</office:document-content>`

	szSettingsXml := `<?xml version="1.0" encoding="UTF-8"?>
<office:document-settings xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:config="urn:oasis:names:tc:opendocument:xmlns:config:1.0">
  <office:settings>
    <config:config-item-set config:name="ooo:configuration-settings">
      <config:config-item config:name="EmbedFonts" config:type="boolean">true</config:config-item>
      <config:config-item config:name="EmbedOnlyUsedFonts" config:type="boolean">true</config:config-item>
    </config:config-item-set>
  </office:settings>
</office:document-settings>`

	szManifestXml := `<?xml version="1.0" encoding="UTF-8"?>
<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.3">
  <manifest:file-entry manifest:full-path="/" manifest:version="1.3" manifest:media-type="application/vnd.oasis.opendocument.text"/>
  <manifest:file-entry manifest:full-path="Fonts/Font_Calibri_1.ttf" manifest:media-type="application/octet-stream"/>
  <manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/>
  <manifest:file-entry manifest:full-path="meta.xml" manifest:media-type="text/xml"/>
  <manifest:file-entry manifest:full-path="settings.xml" manifest:media-type="text/xml"/>
</manifest:manifest>`

	fnCreateMockOdtWithExtras(pTest, szVorlageOdt, map[string][]byte{
		"content.xml":            []byte(szContentXml),
		"meta.xml":               []byte(szMetaXml),
		"settings.xml":           []byte(szSettingsXml),
		"META-INF/manifest.xml":  []byte(szManifestXml),
		"Fonts/Font_Calibri.ttf": []byte("DUMMY_TTF"),
	})

	if errFix := fnProcessDocument(szVorlageOdt); errFix != nil {
		pTest.Fatalf("fnProcessDocument failed: %v", errFix)
	} // end:if errFix != nil

	// Check 1: Raw binary ODF magic bytes at offset 30..77 (LibreOffice 26.8 requirement!)
	abRawZipBytes, errReadRaw := os.ReadFile(szVorlageOdt)
	if errReadRaw != nil {
		pTest.Fatalf("failed reading rebuilt ODT bytes: %v", errReadRaw)
	} // end:if errReadRaw != nil

	// Local header General Purpose Flags at bytes 6..7 MUST be 0x0000 (no Data Descriptor)
	if binary.LittleEndian.Uint16(abRawZipBytes[6:8]) != 0 {
		pTest.Fatalf("ODF corruption: mimetype Flags = 0x%04x, want 0x0000", binary.LittleEndian.Uint16(abRawZipBytes[6:8]))
	} // end:if Flags != 0

	// Local header extra field length at bytes 28..29 MUST be 0x0000
	if abRawZipBytes[28] != 0 || abRawZipBytes[29] != 0 {
		pTest.Fatalf("ODF corruption: mimetype ExtraFieldLength = (%d, %d), want (0, 0)",
			abRawZipBytes[28], abRawZipBytes[29])
	} // end:if ExtraFieldLength != 0

	szMagicAtOffset30 := string(abRawZipBytes[30 : 30+len("mimetypeapplication/vnd.oasis.opendocument.text")])
	if szMagicAtOffset30 != "mimetypeapplication/vnd.oasis.opendocument.text" {
		pTest.Fatalf("ODF corruption at byte 30: got %q, want %q",
			szMagicAtOffset30, "mimetypeapplication/vnd.oasis.opendocument.text")
	} // end:if magic mismatch

	// Check 2: Parse EVERY XML file in the rebuilt ODT with strict encoding/xml
	pVerifyZip, errOpen := zip.OpenReader(szVorlageOdt)
	if errOpen != nil {
		pTest.Fatalf("failed reopening rebuilt ODT: %v", errOpen)
	} // end:if errOpen != nil
	defer pVerifyZip.Close()

	for iVerIdx, pEntry := range pVerifyZip.File {
		_ = iVerIdx
		pRc, _ := pEntry.Open()
		abEntryData, _ := io.ReadAll(pRc)
		_ = pRc.Close()

		if strings.HasSuffix(pEntry.Name, ".xml") {
			fnValidateXmlWellFormed(pTest, pEntry.Name, abEntryData)
		} // end:if XML file

		szText := string(abEntryData)
		if pEntry.Name == "meta.xml" {
			if !strings.Contains(szText, "Ralph Roth") || !strings.Contains(szText, "Must Survive") {
				pTest.Errorf("regression: self-closing meta tag ate neighboring tags in meta.xml:\n%s", szText)
			} // end:if neighbor tags eaten
			if strings.Contains(szText, "CorpDeck.potx") {
				pTest.Errorf("expected .potx template link purged from meta.xml:\n%s", szText)
			} // end:if .potx not purged
		} // end:if meta.xml

		if pEntry.Name == "settings.xml" {
			if strings.Contains(szText, ">true<") {
				pTest.Errorf("expected EmbedFonts flags to be set to false in settings.xml:\n%s", szText)
			} // end:if EmbedFonts still true
		} // end:if settings.xml

		if pEntry.Name == "META-INF/manifest.xml" {
			if !strings.Contains(szText, `manifest:full-path="content.xml"`) {
				pTest.Errorf("manifest.xml lost content.xml entry:\n%s", szText)
			} // end:if content.xml lost
		} // end:if manifest.xml
	} // end:for pVerifyZip.File
} // end:Test_fnLibreOffice268StrictOdfCompliance

// ---------------------------------------------------------------------------
// Test_fnExtendedMsCleanupEnhancements verifies Office 365 fonts, PUA bullet
// remapping, RSID/_GoBack/Normal.dotm/generator purging, and Fonts/* removal.
// ---------------------------------------------------------------------------
func Test_fnExtendedMsCleanupEnhancements(pTest *testing.T) {
	fnResetGlobalStateForTests()
	pTest.Cleanup(fnResetGlobalStateForTests)

	gbFixMode = true
	gbMsFormatMode = true
	gbNoBackupMode = true

	var errParse error
	gmapszReplacements, errParse = fnParseIniData(gszDefaultIniContent)
	if errParse != nil {
		pTest.Fatalf("fnParseIniData failed: %v", errParse)
	} // end:if errParse != nil

	szTempDir := pTest.TempDir()
	szOdtPath := filepath.Join(szTempDir, "office365_import.odt")

	szContentXml := "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
		"<office:document-content>\n" +
		"  <office:font-face-decls>\n" +
		"    <style:font-face style:name=\"Aptos Display\" svg:font-family=\"Aptos Display\"><svg:font-face-src><svg:font-face-uri xlink:href=\"Fonts/Font_Aptos_1.ttf\"/></svg:font-face-src></style:font-face>\n" +
		"    <style:font-face style:name=\"Cascadia Code\" svg:font-family=\"Cascadia Code\"/>\n" +
		"    <style:font-face style:name=\"Segoe Fluent Icons\" svg:font-family=\"Segoe Fluent Icons\"/>\n" +
		"  </office:font-face-decls>\n" +
		"  <office:automatic-styles>\n" +
		"    <style:style style:name=\"T1\"><style:text-properties style:font-name=\"Aptos Display\" officeooo:rsid=\"00a12b\" officeooo:paragraph-rsid=\"00a12b\"/></style:style>\n" +
		"    <style:style style:name=\"T2\"><style:text-properties style:font-name=\"Cascadia Code\"/></style:style>\n" +
		"    <style:style style:name=\"T3\"><style:text-properties style:font-name=\"Segoe Fluent Icons\"/></style:style>\n" +
		"  </office:automatic-styles>\n" +
		"  <office:body><office:text>\n" +
		"    <text:p>\uF0B7 Bullet item &#xf0fc;<text:bookmark text:name=\"_GoBack\"/></text:p>\n" +
		"  </office:text></office:body>\n" +
		"</office:document-content>"

	szMetaXml := `<?xml version="1.0" encoding="UTF-8"?>
<office:document-meta>
  <office:meta>
    <meta:generator>Microsoft Office Word 365</meta:generator>
    <meta:template xlink:href="file:///C:/Users/demo/AppData/Roaming/Microsoft/Templates/Normal.dotm"/>
    <meta:user-defined meta:name="mso_status">draft</meta:user-defined>
  </office:meta>
</office:document-meta>`

	szManifestXml := `<?xml version="1.0" encoding="UTF-8"?>
<manifest:manifest>
  <manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.text"/>
  <manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/>
  <manifest:file-entry manifest:full-path="Fonts/Font_Aptos_1.ttf" manifest:media-type="application/x-font-truetype"/>
</manifest:manifest>`

	fnCreateMockOdtWithExtras(pTest, szOdtPath, map[string][]byte{
		"content.xml":            []byte(szContentXml),
		"meta.xml":               []byte(szMetaXml),
		"META-INF/manifest.xml":  []byte(szManifestXml),
		"Fonts/Font_Aptos_1.ttf": []byte("FAKE_TTF_BINARY_BLOB"),
	})

	if errProc := fnProcessDocument(szOdtPath); errProc != nil {
		pTest.Fatalf("fnProcessDocument failed: %v", errProc)
	} // end:if errProc != nil

	pVerifyZip, errOpen := zip.OpenReader(szOdtPath)
	if errOpen != nil {
		pTest.Fatalf("failed reopening ODT: %v", errOpen)
	} // end:if errOpen != nil
	defer pVerifyZip.Close()

	for iEntryIdx, pEntry := range pVerifyZip.File {
		_ = iEntryIdx
		if strings.HasPrefix(pEntry.Name, "Fonts/") {
			pTest.Errorf("expected embedded font binary %q to be stripped", pEntry.Name)
		} // end:if Fonts/ still present

		pRc, _ := pEntry.Open()
		abBody, _ := io.ReadAll(pRc)
		_ = pRc.Close()
		szBody := string(abBody)

		if pEntry.Name == "content.xml" {
			if !strings.Contains(szBody, `style:font-name="SUSE"`) {
				pTest.Errorf("Aptos Display was not replaced by SUSE:\n%s", szBody)
			} // end:if Aptos missing
			if !strings.Contains(szBody, `style:font-name="Fira Code"`) {
				pTest.Errorf("Cascadia Code was not replaced by Fira Code:\n%s", szBody)
			} // end:if Cascadia missing
			if !strings.Contains(szBody, `style:font-name="Noto Sans Symbols"`) {
				pTest.Errorf("Segoe Fluent Icons was not replaced by Noto Sans Symbols:\n%s", szBody)
			} // end:if Segoe Fluent missing
			if strings.Contains(szBody, "officeooo:rsid") || strings.Contains(szBody, "_GoBack") {
				pTest.Errorf("expected RSID and _GoBack to be purged:\n%s", szBody)
			} // end:if RSID or _GoBack left
			if !strings.Contains(szBody, "• Bullet item ✓") {
				pTest.Errorf("expected PUA bullets to remap to '• Bullet item ✓', got:\n%s", szBody)
			} // end:if PUA bullets not remapped
		} // end:if content.xml

		if pEntry.Name == "meta.xml" {
			if strings.Contains(szBody, "Normal.dotm") || strings.Contains(szBody, "Microsoft Office") {
				pTest.Errorf("expected Normal.dotm and Microsoft generator purged from meta.xml, got:\n%s", szBody)
			} // end:if Normal.dotm or Microsoft generator left
		} // end:if meta.xml

		if pEntry.Name == "META-INF/manifest.xml" && strings.Contains(szBody, "Fonts/Font_Aptos_1.ttf") {
			pTest.Errorf("expected Fonts/Font_Aptos_1.ttf entry to be purged from manifest.xml:\n%s", szBody)
		} // end:if META-INF/manifest.xml
	} // end:for pVerifyZip.File
} // end:Test_fnExtendedMsCleanupEnhancements

// ---------------------------------------------------------------------------
// Test_fnMsReportAndPipedAsciiOutput verifies itemized -m reporting in --dry
// and --fix modes AND verifies piped/plain output contains zero non-ASCII
// bytes (so piping to 'less' never displays <E2><84><B9> hex escapes).
// ---------------------------------------------------------------------------
func Test_fnMsReportAndPipedAsciiOutput(pTest *testing.T) {
	fnResetGlobalStateForTests()
	pTest.Cleanup(fnResetGlobalStateForTests)

	var errParse error
	gmapszReplacements, errParse = fnParseIniData(gszDefaultIniContent)
	if errParse != nil {
		pTest.Fatalf("fnParseIniData failed: %v", errParse)
	} // end:if errParse != nil

	szTempDir := pTest.TempDir()
	szReportOdt := filepath.Join(szTempDir, "ms_report.odt")

	szContentXml := "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
		"<office:document-content>\n" +
		"  <office:font-face-decls><style:font-face style:name=\"Aptos\" svg:font-family=\"Aptos\"/></office:font-face-decls>\n" +
		"  <office:automatic-styles><style:style style:name=\"P1\"><style:text-properties style:font-name=\"Aptos\" officeooo:rsid=\"001122\" style:writing-mode=\"mso-bidi:yes;\"/></style:style></office:automatic-styles>\n" +
		"  <office:body><office:text><text:p>\uF0B7 Item<text:bookmark text:name=\"_GoBack\"/></text:p></office:text></office:body>\n" +
		"</office:document-content>"

	fnCreateMockOdtWithExtras(pTest, szReportOdt, map[string][]byte{
		"content.xml":          []byte(szContentXml),
		"Fonts/Font_Aptos.ttf": []byte("DUMMY_FONT"),
	})

	gbMsFormatMode = true
	gbDryRunMode = true
	gbFixMode = false

	szPipedDryOut := fnCaptureStdout(pTest, func() {
		fnConfigureOutputGlyphs()
		if errDry := fnProcessDocument(szReportOdt); errDry != nil {
			pTest.Fatalf("dry run failed: %v", errDry)
		} // end:if errDry != nil
	})

	for iBytePos := 0; iBytePos < len(szPipedDryOut); iBytePos++ {
		if szPipedDryOut[iBytePos] > 127 {
			pTest.Fatalf("piped output contained non-ASCII byte 0x%X at pos %d:\n%s",
				szPipedDryOut[iBytePos], iBytePos, szPipedDryOut)
		} // end:if non-ASCII byte found
	} // end:for check pure 7-bit ASCII

	gbDryRunMode = false
	gbFixMode = true
	gbNoBackupMode = true
	gbForceEmojiMode = true
	fnConfigureOutputGlyphs()

	szFixOut := fnCaptureStdout(pTest, func() {
		if errFix := fnProcessDocument(szReportOdt); errFix != nil {
			pTest.Fatalf("fix run failed: %v", errFix)
		} // end:if errFix != nil
	})

	if !strings.Contains(szFixOut, "Font replaced:               Aptos ➡️ SUSE") {
		pTest.Errorf("fix-mode MS report missing replaced font line:\n%s", szFixOut)
	} // end:if missing replaced font
} // end:Test_fnMsReportAndPipedAsciiOutput

// ---------------------------------------------------------------------------
// Test_fnSymlinkOwnershipAndZipSlipSecurity verifies trusted vs untrusted
// symlink policy, audit log file refusal output, XML escaping, and ZIP-Slip.
// ---------------------------------------------------------------------------
func Test_fnSymlinkOwnershipAndZipSlipSecurity(pTest *testing.T) {
	fnResetGlobalStateForTests()
	pTest.Cleanup(fnResetGlobalStateForTests)

	if !fnIsUidTrusted(0, 1000) || !fnIsUidTrusted(1000, 1000) || fnIsUidTrusted(9999, 1000) {
		pTest.Error("UID trust matrix failed")
	} // end:if UID matrix failed

	if szEsc := fnEscapeXmlAttr(`Evil"Font<>&`); szEsc != `Evil&quot;Font&lt;&gt;&amp;` {
		pTest.Errorf("XML attribute escaping failed: %s", szEsc)
	} // end:if XML escaping failed

	// Verify ZIP-Slip path traversal rejection
	var bufSlipZip bytes.Buffer
	pSlipWriter := zip.NewWriter(&bufSlipZip)
	pSlipEntry, _ := pSlipWriter.Create("../../etc/shadow")
	_, _ = pSlipEntry.Write([]byte("bad"))
	_ = pSlipWriter.Close()

	szSlipOdt := filepath.Join(pTest.TempDir(), "slip.odt")
	_ = os.WriteFile(szSlipOdt, bufSlipZip.Bytes(), 0600)
	if errSlip := fnProcessDocument(szSlipOdt); errSlip == nil || !errors.Is(errSlip, gerrUntrustedSymlink) {
		pTest.Errorf("expected gerrUntrustedSymlink on ZIP-Slip entry, got: %v", errSlip)
	} // end:if ZIP-Slip not rejected

	if runtime.GOOS == "windows" {
		pTest.Skip("skipping POSIX symlink creation test on Windows without elevation")
	} // end:if windows

	szTempDir := pTest.TempDir()
	szRealOdt := filepath.Join(szTempDir, "real.odt")
	fnCreateMockOdtFile(pTest, szRealOdt, `<office:document-content/>`, "")

	szValidLink := filepath.Join(szTempDir, "trusted_link.odt")
	if errSymlink := os.Symlink(szRealOdt, szValidLink); errSymlink != nil {
		pTest.Fatalf("failed creating symlink: %v", errSymlink)
	} // end:if errSymlink != nil

	arrszFoundDocs, errFind := fnFindLibreOfficeDocuments([]string{szValidLink})
	if errFind != nil || len(arrszFoundDocs) != 1 {
		pTest.Fatalf("expected 1 trusted symlink doc, got %d (err=%v)", len(arrszFoundDocs), errFind)
	} // end:if symlink resolution failed

	szAuditLog := filepath.Join(szTempDir, "security.log")
	gszLogFilePath = szAuditLog
	fnRecordUntrustedSymlinkRefusal(szValidLink)
	if len(garrszRefusedLog) == 0 || !strings.Contains(garrszRefusedLog[0], gszUntrustedSymlinkMsg) {
		pTest.Errorf("expected refusal log containing %q, got %v", gszUntrustedSymlinkMsg, garrszRefusedLog)
	} // end:if refusal log missing

	abLogFileBytes, errLogRead := os.ReadFile(szAuditLog)
	if errLogRead != nil || !strings.Contains(string(abLogFileBytes), gszUntrustedSymlinkMsg) {
		pTest.Errorf("expected refusal logged to file %s, got %q (err=%v)", szAuditLog, string(abLogFileBytes), errLogRead)
	} // end:if log file missing refusal message
} // end:Test_fnSymlinkOwnershipAndZipSlipSecurity

// ---------------------------------------------------------------------------
// Test_fnPngStreamSanitizer reproduces the exact legacy ODF PNG anomalies
// discovered in ReaR.odp, SLES4SAPApps.odp, and systemd.odp:
// 1. Valid PNG missing its 12-byte IEND trailer -> Go's png.Decode fails with
//    unexpected EOF before '--png --fix' and succeeds cleanly afterwards!
// 2. PNG containing 5 consecutive 'iCCP' ('Photoshop ICC profile') chunks ->
//    all 5 iCCP chunks are stripped losslessly without altering pixels!
// 3. 0-byte dead Pictures/empty.png stream -> stripped from ZIP, manifest.xml,
//    and self-closing <draw:image xlink:href="Pictures/empty.png"/>.
// 4. '--png-only' leaves Arial untouched while repairing all PNG streams!
// ---------------------------------------------------------------------------
func Test_fnPngStreamSanitizer(pTest *testing.T) {
	fnResetGlobalStateForTests()
	pTest.Cleanup(fnResetGlobalStateForTests)

	abBaseValidPng := fnBuildSyntheticValidPng(pTest)

	// 1. Construct truncated PNG missing its final 12-byte IEND chunk (like ReaR.odp!)
	abMissingIendPng := append([]byte(nil), abBaseValidPng[:len(abBaseValidPng)-12]...)
	if _, errPreDecode := png.Decode(bytes.NewReader(abMissingIendPng)); errPreDecode == nil {
		pTest.Fatalf("expected standard png.Decode to fail on PNG missing IEND chunk")
	} // end:if broken PNG unexpectedly decoded

	// 2. Construct PNG with 5 consecutive Photoshop iCCP chunks injected right after IHDR (offset 33)
	abFakeIccpChunk := fnBuildRawPngChunk("iCCP", append([]byte("Photoshop ICC profile\x00\x00"), []byte{0x78, 0x9C, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01}...))
	var bufFiveIccpPng bytes.Buffer
	bufFiveIccpPng.Write(abBaseValidPng[:33]) // 8-byte sig + 25-byte IHDR chunk
	for iIccpIdx := 0; iIccpIdx < 5; iIccpIdx++ {
		bufFiveIccpPng.Write(abFakeIccpChunk)
	} // end:for 5 consecutive iCCP chunks
	bufFiveIccpPng.Write(abBaseValidPng[33:]) // IDAT + IEND

	szTempDir := pTest.TempDir()
	szLegacyOdp := filepath.Join(szTempDir, "ReaR_legacy.odp")

	szContentXml := `<?xml version="1.0" encoding="UTF-8"?>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" xmlns:xlink="http://www.w3.org/1999/xlink" xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0">
  <office:font-face-decls>
    <style:font-face style:name="Arial" svg:font-family="Arial"/>
  </office:font-face-decls>
  <office:body>
    <draw:frame><draw:image xlink:href="Pictures/missing_iend.png"/></draw:frame>
    <draw:frame><draw:image xlink:href="Pictures/five_iccp.png"/></draw:frame>
    <draw:frame><draw:image xlink:href="Pictures/zero_dead.png"/></draw:frame>
  </office:body>
</office:document-content>`

	szManifestXml := `<?xml version="1.0" encoding="UTF-8"?>
<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">
  <manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.presentation"/>
  <manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/>
  <manifest:file-entry manifest:full-path="Pictures/missing_iend.png" manifest:media-type="image/png"/>
  <manifest:file-entry manifest:full-path="Pictures/five_iccp.png" manifest:media-type="image/png"/>
  <manifest:file-entry manifest:full-path="Pictures/zero_dead.png" manifest:media-type="image/png"/>
</manifest:manifest>`

	fnCreateMockOdtWithExtras(pTest, szLegacyOdp, map[string][]byte{
		"content.xml":               []byte(szContentXml),
		"META-INF/manifest.xml":     []byte(szManifestXml),
		"Pictures/missing_iend.png": abMissingIendPng,
		"Pictures/five_iccp.png":    bufFiveIccpPng.Bytes(),
		"Pictures/zero_dead.png":    {},
	})

	// Run --png-only --fix so PNGs are repaired while 'Arial' remains untouched!
	gbFixMode = true
	gbPngCleanMode = true
	gbPngOnlyMode = true
	gbNoBackupMode = true
	gmapszReplacements = make(map[string]string)

	if errRunPng := fnProcessDocument(szLegacyOdp); errRunPng != nil {
		pTest.Fatalf("fnProcessDocument(--png-only --fix) failed: %v", errRunPng)
	} // end:if errRunPng != nil

	pRebuiltZip, errOpen := zip.OpenReader(szLegacyOdp)
	if errOpen != nil {
		pTest.Fatalf("failed opening rebuilt ODP: %v", errOpen)
	} // end:if errOpen != nil
	defer pRebuiltZip.Close()

	bFoundMissingIendFixed := false
	bFoundFiveIccpFixed := false

	for iRebIdx, pRebEntry := range pRebuiltZip.File {
		_ = iRebIdx
		if pRebEntry.Name == "Pictures/zero_dead.png" {
			pTest.Errorf("expected 0-byte Pictures/zero_dead.png to be removed from ZIP")
		} // end:if 0-byte stream left behind

		pRc, _ := pRebEntry.Open()
		abEntryPayload, _ := io.ReadAll(pRc)
		_ = pRc.Close()

		switch pRebEntry.Name {
		case "Pictures/missing_iend.png":
			bFoundMissingIendFixed = true
			if _, errDec1 := png.Decode(bytes.NewReader(abEntryPayload)); errDec1 != nil {
				pTest.Errorf("repaired missing_iend.png failed png.Decode: %v", errDec1)
			} // end:if png.Decode failed after IEND fix
		case "Pictures/five_iccp.png":
			bFoundFiveIccpFixed = true
			if bytes.Contains(abEntryPayload, []byte("iCCP")) {
				pTest.Errorf("expected all 5 iCCP chunks stripped from five_iccp.png")
			} // end:if iCCP chunk survived
			if _, errDec2 := png.Decode(bytes.NewReader(abEntryPayload)); errDec2 != nil {
				pTest.Errorf("repaired five_iccp.png failed png.Decode: %v", errDec2)
			} // end:if png.Decode failed after iCCP strip
		case "content.xml":
			fnValidateXmlWellFormed(pTest, "content.xml", abEntryPayload)
			szContentAfter := string(abEntryPayload)
			if !strings.Contains(szContentAfter, `style:name="Arial"`) {
				pTest.Errorf("expected --png-only to leave Arial untouched in content.xml:\n%s", szContentAfter)
			} // end:if Arial modified under --png-only
			if strings.Contains(szContentAfter, "zero_dead.png") {
				pTest.Errorf("expected dead <draw:image> href removed from content.xml:\n%s", szContentAfter)
			} // end:if dead draw:image survived
		case "META-INF/manifest.xml":
			fnValidateXmlWellFormed(pTest, "META-INF/manifest.xml", abEntryPayload)
			if strings.Contains(string(abEntryPayload), "zero_dead.png") {
				pTest.Errorf("expected zero_dead.png removed from manifest.xml:\n%s", string(abEntryPayload))
			} // end:if zero_dead.png still in manifest
		} // end:switch pRebEntry.Name
	} // end:for pRebuiltZip.File

	if !bFoundMissingIendFixed || !bFoundFiveIccpFixed {
		pTest.Errorf("expected both valid PNG entries preserved in ZIP (iend=%v, iccp=%v)", bFoundMissingIendFixed, bFoundFiveIccpFixed)
	} // end:if valid PNGs missing
} // end:Test_fnPngStreamSanitizer

