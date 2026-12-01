/*
 * $Header: /home/cvs/src/go/lofr/lofr_test.go,v 1.4 2026/12/01 12:05:06 ralph Exp $
 * -----------------------------------------------------------------------------
 * Regression, unit, and security test suite for LibreOffice Font Replacer (lofr).
 * Includes strict ODF 1.3 binary header offset checks (LibreOffice 26.8) and
 * self-closing XML tag regression tests.
 * -----------------------------------------------------------------------------
 */

package main

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"regexp"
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
func fnCaptureStdout(tTest *testing.T, fnAction func()) string {
	tTest.Helper()

	pOrigStdout := os.Stdout
	pReadPipe, pWritePipe, errPipe := os.Pipe()
	if errPipe != nil {
		tTest.Fatalf("os.Pipe() failed: %v", errPipe)
	} // end:if errPipe != nil

	os.Stdout = pWritePipe
	fnAction()
	_ = pWritePipe.Close()
	os.Stdout = pOrigStdout

	abCaptured, errRead := io.ReadAll(pReadPipe)
	_ = pReadPipe.Close()
	if errRead != nil {
		tTest.Fatalf("reading captured stdout failed: %v", errRead)
	} // end:if errRead != nil

	return string(abCaptured)
} // end:fnCaptureStdout

// ---------------------------------------------------------------------------
// fnValidateXmlWellFormed parses abXml with Go's strict encoding/xml decoder
// to guarantee no regex accidentally broke or unbalanced XML tags.
// ---------------------------------------------------------------------------
func fnValidateXmlWellFormed(tTest *testing.T, szFileName string, abXml []byte) {
	tTest.Helper()
	pDecoder := xml.NewDecoder(bytes.NewReader(abXml))
	for {
		_, errTok := pDecoder.Token()
		if errTok == io.EOF {
			return
		} // end:if io.EOF
		if errTok != nil {
			tTest.Fatalf("XML corruption detected in %s: %v\nXML:\n%s", szFileName, errTok, string(abXml))
		} // end:if errTok != nil
	} // end:for XML tokens
} // end:fnValidateXmlWellFormed

// ---------------------------------------------------------------------------
// fnCreateMockOdtFile builds a valid minimal OpenDocument (.odt) ZIP archive
// with an uncompressed mimetype entry (zip.Store) and custom XML entries.
// ---------------------------------------------------------------------------
func fnCreateMockOdtFile(tTest *testing.T, szTargetOdtPath string, szContentXml string, szStylesXml string) {
	tTest.Helper()
	fnCreateMockOdtWithExtras(tTest, szTargetOdtPath, map[string][]byte{
		"content.xml": []byte(szContentXml),
		"styles.xml":  []byte(szStylesXml),
	})
} // end:fnCreateMockOdtFile

// ---------------------------------------------------------------------------
// fnCreateMockOdtWithExtras builds an ODF archive where input entries carry a
// non-zero Modified timestamp (simulating real LibreOffice files on disk).
// ---------------------------------------------------------------------------
func fnCreateMockOdtWithExtras(tTest *testing.T, szTargetOdtPath string, mapabEntries map[string][]byte) {
	tTest.Helper()

	pOutFile, errCreate := os.Create(szTargetOdtPath)
	if errCreate != nil {
		tTest.Fatalf("failed to create mock ODT file: %v", errCreate)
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
		tTest.Fatalf("failed to create mimetype header: %v", errMime)
	} // end:if errMime != nil
	_, _ = pMimeWriter.Write([]byte("application/vnd.oasis.opendocument.text"))

	for szEntryName, abPayload := range mapabEntries {
		if len(abPayload) == 0 {
			continue
		} // end:if empty payload
		pEntryHeader := &zip.FileHeader{
			Name:     szEntryName,
			Method:   zip.Deflate,
			Modified: tmNonZero,
		}
		pEntryWriter, errEntry := pZipWriter.CreateHeader(pEntryHeader)
		if errEntry != nil {
			_ = pOutFile.Close()
			tTest.Fatalf("failed to create %s header: %v", szEntryName, errEntry)
		} // end:if errEntry != nil
		_, _ = pEntryWriter.Write(abPayload)
	} // end:for mapabEntries

	if errCloseZip := pZipWriter.Close(); errCloseZip != nil {
		_ = pOutFile.Close()
		tTest.Fatalf("failed to close zip writer: %v", errCloseZip)
	} // end:if errCloseZip != nil

	if errCloseFile := pOutFile.Close(); errCloseFile != nil {
		tTest.Fatalf("failed to close mock ODT file: %v", errCloseFile)
	} // end:if errCloseFile != nil
} // end:fnCreateMockOdtWithExtras

// ---------------------------------------------------------------------------
// Test_fnPrintVersion preserves original test coverage and verifies the
// Build target [GOOS.GOARCH (Compiler.Version)], Build ID, and Github Version.
// ---------------------------------------------------------------------------
func Test_fnPrintVersion(t *testing.T) {
	pRegexGithubVer := regexp.MustCompile(`Github Version:\s+\[\d+\.\d+\.\d+\]`)

	arrTests := []struct {
		szName string // description of this test case
	}{
		{szName: "default_version_output"},
	}
	for _, stTestCase := range arrTests {
		t.Run(stTestCase.szName, func(tSub *testing.T) {
			szCapturedVer := fnCaptureStdout(tSub, func() {
				fnPrintVersion()
			})
			szExpectedTarget := "Build target:    [" + runtime.GOOS + "." + runtime.GOARCH + " (" + runtime.Compiler + "." + runtime.Version() + ")]"
			szExpectedId := "Build ID:        [" + gszAppVersion + "]"

			if !strings.Contains(szCapturedVer, szExpectedTarget) {
				tSub.Errorf("version output %q missing %q", szCapturedVer, szExpectedTarget)
			} // end:if missing Build target
			if !strings.Contains(szCapturedVer, szExpectedId) {
				tSub.Errorf("version output %q missing %q", szCapturedVer, szExpectedId)
			} // end:if missing Build ID
			if !pRegexGithubVer.MatchString(szCapturedVer) {
				tSub.Errorf("version output %q missing valid Github Version [X.Y.Z] line", szCapturedVer)
			} // end:if missing Github Version
		})
	} // end:for arrTests
} // end:Test_fnPrintVersion
// ---------------------------------------------------------------------------
// Test_fnParseCommandLineArgsSuse preserves and extends the original --suse
// CLI parsing regression test, covering both --suse and the -s short flag.
// ---------------------------------------------------------------------------
func Test_fnParseCommandLineArgsSuse(t *testing.T) {
	arrszOriginalArgs := os.Args
	t.Cleanup(func() {
		os.Args = arrszOriginalArgs
		fnResetGlobalStateForTests()
	})

	arrszFlagVariants := []string{"--suse", "-s"}
	for _, szFlagUnderTest := range arrszFlagVariants {
		t.Run("flag_"+szFlagUnderTest, func(tSub *testing.T) {
			fnResetGlobalStateForTests()
			os.Args = []string{"lofr", szFlagUnderTest, "document.odt"}

			iParseExitCode := fnParseCommandLineArgs()
			if iParseExitCode != giExitSuccess {
				tSub.Fatalf("fnParseCommandLineArgs() returned exit code %d, want %d", iParseExitCode, giExitSuccess)
			} // end:if iParseExitCode != giExitSuccess

			if !gbSuseMode {
				tSub.Errorf("%s did not enable gbSuseMode", szFlagUnderTest)
			} // end:if !gbSuseMode

			if !gbMsFormatMode {
				tSub.Errorf("%s did not enable MS purge mode (gbMsFormatMode)", szFlagUnderTest)
			} // end:if !gbMsFormatMode

			if len(garrszInputPaths) != 1 || garrszInputPaths[0] != "document.odt" {
				tSub.Errorf("input paths = %v, want [document.odt]", garrszInputPaths)
			} // end:if len(garrszInputPaths)
		})
	} // end:for arrszFlagVariants
} // end:Test_fnParseCommandLineArgsSuse

// ---------------------------------------------------------------------------
// Test_fnResolveSuseIniExecutableDirFallback verifies that -s / --suse checks
// for suse.ini in ~/src/go/lofr/suse.ini AND in the executable directory.
// ---------------------------------------------------------------------------
func Test_fnResolveSuseIniExecutableDirFallback(t *testing.T) {
	fnResetGlobalStateForTests()
	t.Cleanup(fnResetGlobalStateForTests)

	szFakeHomeDir := t.TempDir()
	szFakeExeDir := t.TempDir()

	szExeSuseIniPath := filepath.Join(szFakeExeDir, gszSuseIniFilename)
	szCustomSuseIniContent := "[MasterReplacements]\nMasterProp = SUSEExecFont\n[FontReplacements]\nArial = $MasterProp\n"
	if errWrite := os.WriteFile(szExeSuseIniPath, []byte(szCustomSuseIniContent), 0600); errWrite != nil {
		t.Fatalf("failed writing executable dir suse.ini: %v", errWrite)
	} // end:if errWrite != nil

	szResolvedExeIni, errResolveExe := fnResolveSuseIniPathWithDirs(szFakeHomeDir, szFakeExeDir)
	if errResolveExe != nil {
		t.Fatalf("unexpected error resolving suse.ini in exe dir: %v", errResolveExe)
	} // end:if errResolveExe != nil

	if szResolvedExeIni != szExeSuseIniPath {
		t.Errorf("resolved path = %q, want %q", szResolvedExeIni, szExeSuseIniPath)
	} // end:if szResolvedExeIni != szExeSuseIniPath

	szHomeSuseDir := filepath.Join(szFakeHomeDir, "src", "go", "lofr")
	if errMkdir := os.MkdirAll(szHomeSuseDir, 0700); errMkdir != nil {
		t.Fatalf("failed creating fake home suse dir: %v", errMkdir)
	} // end:if errMkdir != nil

	szHomeSuseIniPath := filepath.Join(szHomeSuseDir, gszSuseIniFilename)
	if errWriteHome := os.WriteFile(szHomeSuseIniPath, []byte(szCustomSuseIniContent), 0600); errWriteHome != nil {
		t.Fatalf("failed writing home suse.ini: %v", errWriteHome)
	} // end:if errWriteHome != nil

	szResolvedHomeIni, errResolveHome := fnResolveSuseIniPathWithDirs(szFakeHomeDir, szFakeExeDir)
	if errResolveHome != nil {
		t.Fatalf("unexpected error resolving suse.ini in home dir: %v", errResolveHome)
	} // end:if errResolveHome != nil

	if szResolvedHomeIni != szHomeSuseIniPath {
		t.Errorf("resolved path = %q, want %q", szResolvedHomeIni, szHomeSuseIniPath)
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
func Test_fnLibreOffice268StrictOdfCompliance(t *testing.T) {
	fnResetGlobalStateForTests()
	t.Cleanup(fnResetGlobalStateForTests)

	gbFixMode = true
	gbMsFormatMode = true
	gbNoBackupMode = true

	var errParse error
	gmapszReplacements, errParse = fnParseIniData(gszDefaultIniContent)
	if errParse != nil {
		t.Fatalf("fnParseIniData failed: %v", errParse)
	} // end:if errParse != nil

	szTempDir := t.TempDir()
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

	fnCreateMockOdtWithExtras(t, szVorlageOdt, map[string][]byte{
		"content.xml":            []byte(szContentXml),
		"meta.xml":               []byte(szMetaXml),
		"settings.xml":           []byte(szSettingsXml),
		"META-INF/manifest.xml":  []byte(szManifestXml),
		"Fonts/Font_Calibri.ttf": []byte("DUMMY_TTF"),
	})

	if errFix := fnProcessDocument(szVorlageOdt); errFix != nil {
		t.Fatalf("fnProcessDocument failed: %v", errFix)
	} // end:if errFix != nil

	// Check 1: Raw binary ODF magic bytes at offset 30..77 (LibreOffice 26.8 requirement!)
	abRawZipBytes, errReadRaw := os.ReadFile(szVorlageOdt)
	if errReadRaw != nil {
		t.Fatalf("failed reading rebuilt ODT bytes: %v", errReadRaw)
	} // end:if errReadRaw != nil

	// Local header extra field length at bytes 28..29 MUST be 0x0000
	if abRawZipBytes[28] != 0 || abRawZipBytes[29] != 0 {
		t.Fatalf("ODF corruption: mimetype ExtraFieldLength = (%d, %d), want (0, 0)",
			abRawZipBytes[28], abRawZipBytes[29])
	} // end:if ExtraFieldLength != 0

	szMagicAtOffset30 := string(abRawZipBytes[30 : 30+len("mimetypeapplication/vnd.oasis.opendocument.text")])
	if szMagicAtOffset30 != "mimetypeapplication/vnd.oasis.opendocument.text" {
		t.Fatalf("ODF corruption at byte 30: got %q, want %q",
			szMagicAtOffset30, "mimetypeapplication/vnd.oasis.opendocument.text")
	} // end:if magic mismatch

	// Check 2: Parse EVERY XML file in the rebuilt ODT with strict encoding/xml
	pVerifyZip, errOpen := zip.OpenReader(szVorlageOdt)
	if errOpen != nil {
		t.Fatalf("failed reopening rebuilt ODT: %v", errOpen)
	} // end:if errOpen != nil
	defer pVerifyZip.Close()

	for _, pEntry := range pVerifyZip.File {
		pRc, _ := pEntry.Open()
		abEntryData, _ := io.ReadAll(pRc)
		_ = pRc.Close()

		if strings.HasSuffix(pEntry.Name, ".xml") {
			fnValidateXmlWellFormed(t, pEntry.Name, abEntryData)
		} // end:if XML file

		szText := string(abEntryData)
		if pEntry.Name == "meta.xml" {
			if !strings.Contains(szText, "Ralph Roth") || !strings.Contains(szText, "Must Survive") {
				t.Errorf("regression: self-closing meta tag ate neighboring tags in meta.xml:\n%s", szText)
			} // end:if neighbor tags eaten
		} // end:if meta.xml

		if pEntry.Name == "settings.xml" {
			if strings.Contains(szText, ">true<") {
				t.Errorf("expected EmbedFonts flags to be set to false in settings.xml:\n%s", szText)
			} // end:if EmbedFonts still true
		} // end:if settings.xml

		if pEntry.Name == "META-INF/manifest.xml" {
			if !strings.Contains(szText, `manifest:full-path="content.xml"`) {
				t.Errorf("manifest.xml lost content.xml entry:\n%s", szText)
			} // end:if content.xml lost
		} // end:if manifest.xml
	} // end:for pVerifyZip.File
} // end:Test_fnLibreOffice268StrictOdfCompliance

// ---------------------------------------------------------------------------
// Test_fnExtendedMsCleanupEnhancements verifies Office 365 fonts, PUA bullet
// remapping, RSID/_GoBack/Normal.dotm/generator purging, and Fonts/* removal.
// ---------------------------------------------------------------------------
func Test_fnExtendedMsCleanupEnhancements(t *testing.T) {
	fnResetGlobalStateForTests()
	t.Cleanup(fnResetGlobalStateForTests)

	gbFixMode = true
	gbMsFormatMode = true
	gbNoBackupMode = true

	var errParse error
	gmapszReplacements, errParse = fnParseIniData(gszDefaultIniContent)
	if errParse != nil {
		t.Fatalf("fnParseIniData failed: %v", errParse)
	} // end:if errParse != nil

	szTempDir := t.TempDir()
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

	fnCreateMockOdtWithExtras(t, szOdtPath, map[string][]byte{
		"content.xml":            []byte(szContentXml),
		"meta.xml":               []byte(szMetaXml),
		"META-INF/manifest.xml":  []byte(szManifestXml),
		"Fonts/Font_Aptos_1.ttf": []byte("FAKE_TTF_BINARY_BLOB"),
	})

	if errProc := fnProcessDocument(szOdtPath); errProc != nil {
		t.Fatalf("fnProcessDocument failed: %v", errProc)
	} // end:if errProc != nil

	pVerifyZip, errOpen := zip.OpenReader(szOdtPath)
	if errOpen != nil {
		t.Fatalf("failed reopening ODT: %v", errOpen)
	} // end:if errOpen != nil
	defer pVerifyZip.Close()

	for _, pEntry := range pVerifyZip.File {
		if strings.HasPrefix(pEntry.Name, "Fonts/") {
			t.Errorf("expected embedded font binary %q to be stripped", pEntry.Name)
		} // end:if Fonts/ still present

		pRc, _ := pEntry.Open()
		abBody, _ := io.ReadAll(pRc)
		_ = pRc.Close()
		szBody := string(abBody)

		if pEntry.Name == "content.xml" {
			if !strings.Contains(szBody, `style:font-name="SUSE"`) {
				t.Errorf("Aptos Display was not replaced by SUSE:\n%s", szBody)
			} // end:if Aptos missing
			if !strings.Contains(szBody, `style:font-name="Fira Code"`) {
				t.Errorf("Cascadia Code was not replaced by Fira Code:\n%s", szBody)
			} // end:if Cascadia missing
			if !strings.Contains(szBody, `style:font-name="Noto Sans Symbols"`) {
				t.Errorf("Segoe Fluent Icons was not replaced by Noto Sans Symbols:\n%s", szBody)
			} // end:if Segoe Fluent missing
			if strings.Contains(szBody, "officeooo:rsid") || strings.Contains(szBody, "_GoBack") {
				t.Errorf("expected RSID and _GoBack to be purged:\n%s", szBody)
			} // end:if RSID or _GoBack left
			if !strings.Contains(szBody, "• Bullet item ✓") {
				t.Errorf("expected PUA bullets to remap to '• Bullet item ✓', got:\n%s", szBody)
			} // end:if PUA bullets not remapped
		} // end:if content.xml

		if pEntry.Name == "meta.xml" {
			if strings.Contains(szBody, "Normal.dotm") || strings.Contains(szBody, "Microsoft Office") {
				t.Errorf("expected Normal.dotm and Microsoft generator purged from meta.xml, got:\n%s", szBody)
			} // end:if Normal.dotm or Microsoft generator left
		} // end:if meta.xml

		if pEntry.Name == "META-INF/manifest.xml" && strings.Contains(szBody, "Fonts/Font_Aptos_1.ttf") {
			t.Errorf("expected Fonts/Font_Aptos_1.ttf entry to be purged from manifest.xml:\n%s", szBody)
		} // end:if META-INF/manifest.xml
	} // end:for pVerifyZip.File
} // end:Test_fnExtendedMsCleanupEnhancements

// ---------------------------------------------------------------------------
// Test_fnMsReportAndPipedAsciiOutput verifies itemized -m reporting in --dry
// and --fix modes AND verifies piped/plain output contains zero non-ASCII
// bytes (so piping to 'less' never displays <E2><84><B9> hex escapes).
// ---------------------------------------------------------------------------
func Test_fnMsReportAndPipedAsciiOutput(t *testing.T) {
	fnResetGlobalStateForTests()
	t.Cleanup(fnResetGlobalStateForTests)

	var errParse error
	gmapszReplacements, errParse = fnParseIniData(gszDefaultIniContent)
	if errParse != nil {
		t.Fatalf("fnParseIniData failed: %v", errParse)
	} // end:if errParse != nil

	szTempDir := t.TempDir()
	szReportOdt := filepath.Join(szTempDir, "ms_report.odt")

	szContentXml := "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
		"<office:document-content>\n" +
		"  <office:font-face-decls><style:font-face style:name=\"Aptos\" svg:font-family=\"Aptos\"/></office:font-face-decls>\n" +
		"  <office:automatic-styles><style:style style:name=\"P1\"><style:text-properties style:font-name=\"Aptos\" officeooo:rsid=\"001122\" style:writing-mode=\"mso-bidi:yes;\"/></style:style></office:automatic-styles>\n" +
		"  <office:body><office:text><text:p>\uF0B7 Item<text:bookmark text:name=\"_GoBack\"/></text:p></office:text></office:body>\n" +
		"</office:document-content>"

	fnCreateMockOdtWithExtras(t, szReportOdt, map[string][]byte{
		"content.xml":          []byte(szContentXml),
		"Fonts/Font_Aptos.ttf": []byte("DUMMY_FONT"),
	})

	gbMsFormatMode = true
	gbDryRunMode = true
	gbFixMode = false

	szPipedDryOut := fnCaptureStdout(t, func() {
		fnConfigureOutputGlyphs()
		if errDry := fnProcessDocument(szReportOdt); errDry != nil {
			t.Fatalf("dry run failed: %v", errDry)
		} // end:if errDry != nil
	})

	for iBytePos := 0; iBytePos < len(szPipedDryOut); iBytePos++ {
		if szPipedDryOut[iBytePos] > 127 {
			t.Fatalf("piped output contained non-ASCII byte 0x%X at pos %d:\n%s",
				szPipedDryOut[iBytePos], iBytePos, szPipedDryOut)
		} // end:if non-ASCII byte found
	} // end:for check pure 7-bit ASCII

	gbDryRunMode = false
	gbFixMode = true
	gbNoBackupMode = true
	gbForceEmojiMode = true
	fnConfigureOutputGlyphs()

	szFixOut := fnCaptureStdout(t, func() {
		if errFix := fnProcessDocument(szReportOdt); errFix != nil {
			t.Fatalf("fix run failed: %v", errFix)
		} // end:if errFix != nil
	})

	if !strings.Contains(szFixOut, "Font replaced:               Aptos ➡️ SUSE") {
		t.Errorf("fix-mode MS report missing replaced font line:\n%s", szFixOut)
	} // end:if missing replaced font
} // end:Test_fnMsReportAndPipedAsciiOutput

// ---------------------------------------------------------------------------
// Test_fnSymlinkOwnershipPolicy verifies trusted vs untrusted symlink policy.
// ---------------------------------------------------------------------------
func Test_fnSymlinkOwnershipPolicy(t *testing.T) {
	fnResetGlobalStateForTests()
	t.Cleanup(fnResetGlobalStateForTests)

	if !fnIsUidTrusted(0, 1000) || !fnIsUidTrusted(1000, 1000) || fnIsUidTrusted(9999, 1000) {
		t.Error("UID trust matrix failed")
	} // end:if UID matrix failed

	if runtime.GOOS == "windows" {
		t.Skip("skipping POSIX symlink creation test on Windows without elevation")
	} // end:if windows

	szTempDir := t.TempDir()
	szRealOdt := filepath.Join(szTempDir, "real.odt")
	fnCreateMockOdtFile(t, szRealOdt, `<office:document-content/>`, "")

	szValidLink := filepath.Join(szTempDir, "trusted_link.odt")
	if errSymlink := os.Symlink(szRealOdt, szValidLink); errSymlink != nil {
		t.Fatalf("failed creating symlink: %v", errSymlink)
	} // end:if errSymlink != nil

	arrszFoundDocs, errFind := fnFindLibreOfficeDocuments([]string{szValidLink})
	if errFind != nil || len(arrszFoundDocs) != 1 {
		t.Fatalf("expected 1 trusted symlink doc, got %d (err=%v)", len(arrszFoundDocs), errFind)
	} // end:if symlink resolution failed

	fnRecordUntrustedSymlinkRefusal(szValidLink)
	if len(garrszRefusedLog) == 0 || !strings.Contains(garrszRefusedLog[0], gszUntrustedSymlinkMsg) {
		t.Errorf("expected refusal log containing %q, got %v", gszUntrustedSymlinkMsg, garrszRefusedLog)
	} // end:if refusal log missing
} // end:Test_fnSymlinkOwnershipPolicy