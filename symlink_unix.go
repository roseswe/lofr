//go:build !windows

/*
 * $Header: /home/cvs/src/go/lofr/symlink_unix.go,v 1.1 2026/11/30 14:11:16 ralph Exp $
 * -----------------------------------------------------------------------------
 * POSIX (Linux 32/64-bit, macOS, BSD) symlink ownership verification.
 * Follows a symlink ONLY if the link itself is owned by root (UID 0) or by
 * the effective/real user running the program. Pure Go, zero CGO dependencies.
 * -----------------------------------------------------------------------------
 */

package main

import (
	"os"
	"syscall"
)

// -----------------------------------------------------------------------------
// fnCheckPlatformSymlinkOwner inspects the lstat metadata of a symlink without
// following it and returns true only if owned by root (UID 0) or current user.
// -----------------------------------------------------------------------------
func fnCheckPlatformSymlinkOwner(szSymlinkPath string, pLinkInfo os.FileInfo) (bool, error) {
	pSysStat, bOk := pLinkInfo.Sys().(*syscall.Stat_t)
	if !bOk || pSysStat == nil {
		var stRawStat syscall.Stat_t
		if errLstat := syscall.Lstat(szSymlinkPath, &stRawStat); errLstat != nil {
			return false, errLstat
		} // end:if errLstat != nil
		pSysStat = &stRawStat
	} // end:if !bOk || pSysStat == nil

	iLinkOwnerUid := int(pSysStat.Uid)
	iCurrentUserUid := os.Getuid()
	iEffectiveUserUid := os.Geteuid()

	if fnIsUidTrusted(iLinkOwnerUid, iCurrentUserUid) || fnIsUidTrusted(iLinkOwnerUid, iEffectiveUserUid) {
		return true, nil
	} // end:if fnIsUidTrusted

	return false, nil
} // end:fnCheckPlatformSymlinkOwner

