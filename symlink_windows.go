//go:build windows

/*
 * $Header: /home/cvs/src/go/lofr/symlink_windows.go,v 1.1 2026/11/30 14:11:16 ralph Exp $
 * -----------------------------------------------------------------------------
 * Windows 32/64-bit symlink/reparse-point ownership verification.
 * Verifies via Win32 Advapi32 GetNamedSecurityInfoW (pure Go syscall, no CGO)
 * that a symlink is owned by the current process user SID, LocalSystem, or
 * Builtin Administrators (Windows equivalents of root).
 * -----------------------------------------------------------------------------
 */

package main

import (
	"os"
	"syscall"
	"unsafe"
)

const (
	u32SeFileObject             uint32 = 1
	u32OwnerSecurityInformation uint32 = 0x00000001
)

var (
	gpModAdvapi32                 = syscall.NewLazyDLL("advapi32.dll")
	gpModKernel32                 = syscall.NewLazyDLL("kernel32.dll")
	gpProcGetNamedSecurityInfoW   = gpModAdvapi32.NewProc("GetNamedSecurityInfoW")
	gpProcEqualSid                = gpModAdvapi32.NewProc("EqualSid")
	gpProcIsWellKnownSid          = gpModAdvapi32.NewProc("IsWellKnownSid")
	gpProcLocalFree               = gpModKernel32.NewProc("LocalFree")
)

// Well-known Windows root-equivalent SID types (WinLocalSystemSid=22, WinBuiltinAdministratorsSid=26)
const (
	iWinLocalSystemSid           uintptr = 22
	iWinBuiltinAdministratorsSid uintptr = 26
)

// -----------------------------------------------------------------------------
// fnCheckPlatformSymlinkOwner checks Windows NTFS symlink owner SID against
// the current process token user SID and Builtin Administrators / LocalSystem.
// -----------------------------------------------------------------------------
func fnCheckPlatformSymlinkOwner(szSymlinkPath string, _ os.FileInfo) (bool, error) {
	pUtf16Path, errPtr := syscall.UTF16PtrFromString(szSymlinkPath)
	if errPtr != nil {
		return false, errPtr
	} // end:if errPtr != nil

	var pOwnerSid *syscall.SID
	var pSecDesc uintptr

	uRet, _, _ := gpProcGetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(pUtf16Path)),
		uintptr(u32SeFileObject),
		uintptr(u32OwnerSecurityInformation),
		uintptr(unsafe.Pointer(&pOwnerSid)),
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&pSecDesc)),
	)
	if uRet != 0 {
		return false, syscall.Errno(uRet)
	} // end:if uRet != 0
	defer func() {
		if pSecDesc != 0 {
			_, _, _ = gpProcLocalFree.Call(pSecDesc)
		} // end:if pSecDesc != 0
	}()

	if pOwnerSid == nil {
		return false, nil
	} // end:if pOwnerSid == nil

	// Check Windows root equivalents: LocalSystem or Builtin Administrators
	uIsSystem, _, _ := gpProcIsWellKnownSid.Call(uintptr(unsafe.Pointer(pOwnerSid)), iWinLocalSystemSid)
	if uIsSystem != 0 {
		return true, nil
	} // end:if uIsSystem != 0

	uIsAdmin, _, _ := gpProcIsWellKnownSid.Call(uintptr(unsafe.Pointer(pOwnerSid)), iWinBuiltinAdministratorsSid)
	if uIsAdmin != 0 {
		return true, nil
	} // end:if uIsAdmin != 0

	// Compare against current running user's process token SID
	hToken, errToken := syscall.OpenCurrentProcessToken()
	if errToken != nil {
		return false, errToken
	} // end:if errToken != nil
	defer hToken.Close()

	pTokenUser, errUser := hToken.GetTokenUser()
	if errUser != nil {
		return false, errUser
	} // end:if errUser != nil

	uEqual, _, _ := gpProcEqualSid.Call(
		uintptr(unsafe.Pointer(pOwnerSid)),
		uintptr(unsafe.Pointer(pTokenUser.User.Sid)),
	)
	return uEqual != 0, nil
} // end:fnCheckPlatformSymlinkOwner

