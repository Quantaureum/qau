// Quantaureum Node source, version 1.0.0.
// Package cmd provides CLI commands for the qauctl management tool.
package cmd

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
)

func newRestoreCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "restore",
		Short: "Restore node data",
		// R7-02 (2026-10-21 seventh-round audit): restoring a block-height state
		// snapshot is not a capability this node has (evm_revert refuses since
		// R6-01, see the rationale in rpc/api.go), so the subcommand that called it
		// was removed rather than shipped as a guaranteed failure.
		Long: "Restore node data from a backup archive.",
	}

	cmd.AddCommand(newRestoreBackupCmd())
	cmd.AddCommand(newRestoreVerifyCmd())

	return cmd
}

func newRestoreBackupCmd() *cobra.Command {
	var force bool
	var skipKeystore bool
	cmd := &cobra.Command{
		Use:   "backup <backup-file>",
		Short: "Restore from a backup file",
		Long:  "Restore node data from a backup archive.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return restoreBackup(args[0], force, skipKeystore)
		},
	}
	cmd.Flags().BoolVarP(&force, "force", "f", false, "Overwrite existing data without confirmation")
	cmd.Flags().BoolVar(&skipKeystore, "skip-keystore", false, "Skip restoring keystore")
	return cmd
}

func newRestoreVerifyCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "verify <backup-file>",
		Short: "Verify a backup file",
		Long:  "Verify the integrity of a backup archive without restoring.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return verifyBackup(args[0])
		},
	}
}

// R123-GHSA-22x9: extraction limits for qauctl restore. The archive is
// untrusted input (report GHSA-22x9-ww2m-h9vj): every entry is normalized and
// confined to dataDir, --skip-keystore is evaluated on the canonical path,
// symlinks are never followed, header-supplied permission bits are ignored
// (files always 0600, directories 0700) and the total extracted bytes are
// capped. restoreMaxTotalBytes is a variable so tests can lower it.
var restoreMaxTotalBytes int64 = 64 << 30 // 64 GiB

const (
	restoreMaxSingleFileBytes int64 = 1 << 30 // 1 GiB per file
	restoreFileMode                 = 0o600
	restoreDirMode                  = 0o700
)

// restorePathIsKeystore reports whether a cleaned archive path (already
// normalized and slash-separated) lives under the keystore directory.
func restorePathIsKeystore(cleanSlash string) bool {
	lower := strings.ToLower(cleanSlash)
	return lower == "keystore" || strings.HasPrefix(lower, "keystore/")
}

// restorePathAliasFree rejects archive entry paths that rely on platform path
// aliasing: Win32 trims trailing spaces/dots from each component and resolves
// names case-insensitively, so lexical Clean/prefix checks cannot confine such
// entries. Any component with a trailing space/dot is refused outright.
func restorePathAliasFree(cleanName string) bool {
	for _, part := range strings.FieldsFunc(cleanName, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == "" || part == "." || part == ".." {
			continue
		}
		if strings.TrimRight(part, " .") != part {
			return false
		}
	}
	return true
}

// ensureRestorePathSafe rejects a restore target when any existing component
// of the path below root is a symlink, or when an existing non-directory or
// directory conflicts with the entry type. Missing components are fine (they
// are created under root by the caller).
func ensureRestorePathSafe(root, target string, wantDir bool) error {
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("illegal tar entry path escapes data directory: %s", target)
	}
	cur := root
	parts := strings.Split(rel, string(filepath.Separator))
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		info, lerr := os.Lstat(cur)
		if lerr != nil {
			if os.IsNotExist(lerr) {
				return nil // remaining components will be created by MkdirAll/OpenFile
			}
			return fmt.Errorf("failed to inspect restore path %s: %w", cur, lerr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to follow existing symlink in restore path: %s", cur)
		}
		last := i == len(parts)-1
		if !last && !info.IsDir() {
			return fmt.Errorf("restore path component is not a directory: %s", cur)
		}
		if last && !wantDir && info.IsDir() {
			return fmt.Errorf("refusing to overwrite directory with regular file: %s", cur)
		}
	}
	return nil
}

func restoreBackup(backupPath string, force, skipKeystore bool) error {
	// Check if backup file exists
	if _, err := os.Stat(backupPath); os.IsNotExist(err) {
		return fmt.Errorf("backup file not found: %s", backupPath)
	}

	// Check if data directory has existing data
	if !force {
		hasData := false
		for _, dir := range []string{"chaindata", "state"} {
			dirPath := filepath.Join(dataDir, dir)
			if _, err := os.Stat(dirPath); err == nil {
				hasData = true
				break
			}
		}

		if hasData {
			fmt.Println("Warning: Data directory contains existing data.")
			fmt.Print("Do you want to overwrite? [y/N]: ")
			var response string
			fmt.Scanln(&response) // #nosec G104 -- error intentionally ignored: non-critical operation //nolint:errcheck
			if strings.ToLower(response) != "y" && strings.ToLower(response) != "yes" {
				fmt.Println("Restore canceled.")
				return nil
			}
		}
	}

	// Open backup file
	file, err := os.Open(backupPath) // #nosec G304 -- file path from trusted source: CLI arg / config / internal constant
	if err != nil {
		return fmt.Errorf("failed to open backup file: %w", err)
	}
	defer file.Close()

	// Create gzip reader
	gzReader, err := gzip.NewReader(file)
	if err != nil {
		return fmt.Errorf("failed to create gzip reader: %w", err)
	}
	defer gzReader.Close()

	// Create tar reader
	tarReader := tar.NewReader(gzReader)

	fmt.Println("Restoring from backup...")
	restoredFiles := 0
	var totalExtracted int64

	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("failed to read tar entry: %w", err)
		}

		// #nosec audit-remediation R12-2: Tar Slip path traversal defense
		// Layer 1: Clean the path and reject absolute paths or parent references
		// R123-GHSA-22x9: canonicalize BEFORE the skip-keystore check so an
		// alias such as ./keystore/x or chaindata/../keystore/x cannot bypass
		// --skip-keystore and overwrite the keystore.
		if filepath.IsAbs(header.Name) {
			return fmt.Errorf("illegal tar entry path (absolute): %s", header.Name)
		}
		cleanName := filepath.Clean(header.Name)
		if cleanName == "." || cleanName == ".." || strings.HasPrefix(cleanName, ".."+string(filepath.Separator)) || strings.HasPrefix(cleanName, string(filepath.Separator)) || filepath.IsAbs(cleanName) {
			return fmt.Errorf("illegal tar entry path (traversal attempt): %s", header.Name)
		}
		if !restorePathAliasFree(cleanName) {
			return fmt.Errorf("illegal tar entry path (platform path alias): %s", header.Name)
		}
		cleanSlash := filepath.ToSlash(cleanName)
		if skipKeystore && restorePathIsKeystore(cleanSlash) {
			if verbose {
				fmt.Printf("  Skipping %s\n", header.Name)
			}
			continue
		}

		// Layer 2: Create target path and verify it stays within dataDir
		targetPath := filepath.Join(dataDir, cleanName)
		absTarget, err := filepath.Abs(targetPath)
		if err != nil {
			return fmt.Errorf("failed to resolve target path: %w", err)
		}
		absDataDir, err := filepath.Abs(dataDir)
		if err != nil {
			return fmt.Errorf("failed to resolve data directory: %w", err)
		}
		if !strings.HasPrefix(absTarget, absDataDir+string(filepath.Separator)) && absTarget != absDataDir {
			return fmt.Errorf("illegal tar entry path escapes data directory: %s", header.Name)
		}

		switch header.Typeflag {
		case tar.TypeDir:
			// R123-GHSA-22x9: never follow symlinks and ignore header mode bits.
			if err := ensureRestorePathSafe(dataDir, targetPath, true); err != nil {
				return err
			}
			if err := os.MkdirAll(targetPath, restoreDirMode); err != nil {
				return fmt.Errorf("failed to create directory %s: %w", targetPath, err)
			}

		case tar.TypeReg:
			// R123-GHSA-22x9: reject symlink paths, header sizes beyond the
			// per-file or remaining total budget, and write with a fixed 0600
			// mode (header.Mode is untrusted, could be 0777/setuid).
			if err := ensureRestorePathSafe(dataDir, targetPath, false); err != nil {
				return err
			}
			if header.Size < 0 || header.Size > restoreMaxSingleFileBytes {
				return fmt.Errorf("tar entry %s size %d exceeds restore limit %d", header.Name, header.Size, restoreMaxSingleFileBytes)
			}
			if totalExtracted > restoreMaxTotalBytes-header.Size {
				return fmt.Errorf("restore archive exceeds total extraction limit of %d bytes", restoreMaxTotalBytes)
			}
			// Ensure parent directory exists
			if err := os.MkdirAll(filepath.Dir(targetPath), restoreDirMode); err != nil {
				return fmt.Errorf("failed to create parent directory: %w", err)
			}

			outFile, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, restoreFileMode)
			if err != nil {
				return fmt.Errorf("failed to create file %s: %w", targetPath, err)
			}

			written, copyErr := io.Copy(outFile, io.LimitReader(tarReader, header.Size)) // #nosec G110
			closeErr := outFile.Close()
			if copyErr != nil {
				_ = os.Remove(targetPath)
				return fmt.Errorf("failed to write file %s: %w", targetPath, copyErr)
			}
			if written != header.Size {
				_ = os.Remove(targetPath)
				return fmt.Errorf("tar entry %s truncated: wrote %d of %d bytes", header.Name, written, header.Size)
			}
			if closeErr != nil {
				return fmt.Errorf("failed to close file %s: %w", targetPath, closeErr)
			}
			// Enforce the mode on pre-existing files too (OpenFile keeps the old mode).
			if err := os.Chmod(targetPath, restoreFileMode); err != nil {
				return fmt.Errorf("failed to set permissions on %s: %w", targetPath, err)
			}
			totalExtracted += written
			restoredFiles++

			if verbose {
				fmt.Printf("  Restored %s\n", header.Name)
			}

		case tar.TypeSymlink, tar.TypeLink:
			// R123-GHSA-22x9: never materialize links from an untrusted backup.
			return fmt.Errorf("refusing tar link entry %s (symlink/hardlink entries are not allowed)", header.Name)

		default:
			// Other in-band metadata entries carry no filesystem object.
		}
	}

	fmt.Printf("\nRestore completed successfully!\n")
	fmt.Printf("  Files restored: %d\n", restoredFiles)
	fmt.Printf("  Data directory: %s\n", dataDir)

	return nil
}

func verifyBackup(backupPath string) error {
	// Check if backup file exists
	if _, err := os.Stat(backupPath); os.IsNotExist(err) {
		return fmt.Errorf("backup file not found: %s", backupPath)
	}

	// Open backup file
	file, err := os.Open(backupPath) // #nosec G304 -- file path from trusted source: CLI arg / config / internal constant
	if err != nil {
		return fmt.Errorf("failed to open backup file: %w", err)
	}
	defer file.Close()

	// Create gzip reader
	gzReader, err := gzip.NewReader(file)
	if err != nil {
		return fmt.Errorf("invalid gzip format: %w", err)
	}
	defer gzReader.Close()

	// Create tar reader
	tarReader := tar.NewReader(gzReader)

	fmt.Println("Verifying backup...")
	fileCount := 0
	totalSize := int64(0)
	directories := make(map[string]bool)

	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("backup corrupted: %w", err)
		}

		switch header.Typeflag {
		case tar.TypeDir:
			directories[header.Name] = true
		case tar.TypeReg:
			fileCount++
			totalSize += header.Size

			// R59-G110 [HIGH] FIX: Add per-file decompressed size limit to prevent
			// decompression bomb attacks. A malicious tar could contain highly compressed
			// data (e.g. 10MB compressed → 10TB decompressed) to exhaust disk/memory.
			// We use a conservative 1GB per-file limit — reasonable for any legitimate
			// backup artifact while blocking decompression bombs.
			// LimitReader returns EOF after limit bytes are read, causing io.Copy to succeed.
			// We also validate header.Size is non-negative and capped to prevent int64 overflow.
			const maxDecompressedSize = 1 << 30 // 1 GB
			if header.Size < 0 || header.Size > maxDecompressedSize {
				return fmt.Errorf("file %s has invalid or excessive size %d: maximum allowed is %d",
					header.Name, header.Size, maxDecompressedSize)
			}
			if _, err := io.Copy(io.Discard, io.LimitReader(tarReader, maxDecompressedSize)); err != nil {
				return fmt.Errorf("failed to read file %s: %w", header.Name, err)
			}
		}

		if verbose {
			fmt.Printf("  Verified %s\n", header.Name)
		}
	}

	fmt.Printf("\nBackup verification successful!\n")
	fmt.Printf("  File:        %s\n", backupPath)
	fmt.Printf("  Directories: %d\n", len(directories))
	fmt.Printf("  Files:       %d\n", fileCount)
	fmt.Printf("  Total size:  %s\n", formatSize(totalSize))

	// List top-level directories
	fmt.Println("\nContents:")
	for dir := range directories {
		parts := strings.Split(dir, string(filepath.Separator))
		if len(parts) == 1 || (len(parts) == 2 && parts[1] == "") {
			fmt.Printf("  - %s\n", parts[0])
		}
	}

	return nil
}
