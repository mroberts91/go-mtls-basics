// Package files provides small helpers for checking whether paths exist and
// a FileInfo type that, unlike os.FileInfo, knows its absolute path.
package files

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// Exists reports whether path exists (file, directory, or anything else).
// Symlinks are followed, so a dangling symlink reports false.
// Any error (including permission errors) is reported as false; use
// ExistsErr when that distinction matters.
func Exists(path string) bool {
	ok, _ := ExistsErr(path)
	return ok
}

// ExistsErr reports whether path exists. It returns (false, nil) only when
// the path definitely does not exist, and a non-nil error when existence
// could not be determined (for example, permission denied on a parent).
func ExistsErr(path string) (bool, error) {
	_, err := os.Stat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return false, err
}

// Ensure returns nil if path exists, and an error otherwise. A missing path
// yields an error satisfying errors.Is(err, fs.ErrNotExist).
func Ensure(path string) error {
	_, err := os.Stat(path)
	return err
}

// IsFile reports whether path exists and is a regular file.
func IsFile(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}

// IsDir reports whether path exists and is a directory.
func IsDir(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}

// Info is fs.FileInfo plus path information, modelled on .NET's
// System.IO.FileInfo.
type Info interface {
	fs.FileInfo

	// Path returns the path exactly as it was given to New or Stat.
	Path() string
	// FullName returns the absolute, cleaned path. It is computed once at
	// construction, so it stays correct if the working directory changes.
	FullName() string
	// ResolvedName returns FullName with all symlinks evaluated. If the
	// path does not exist it is the same as FullName.
	ResolvedName() string
	// DirectoryName returns the absolute path of the parent directory.
	DirectoryName() string
	// Extension returns the file name extension including the dot, or "".
	Extension() string
	// Exists reports whether the path existed at the last Refresh.
	Exists() bool
	// Refresh re-reads the file's state from disk.
	Refresh() error
}

// FileInfo implements Info. Like its .NET counterpart it may describe a
// path that does not exist: Exists returns false and the fs.FileInfo
// methods return zero values (Name still returns the base name).
//
// The stat data is a snapshot; call Refresh to update it.
type FileInfo struct {
	path     string
	fullName string
	resolved string
	fi       fs.FileInfo // nil when the path does not exist
}

var _ Info = (*FileInfo)(nil)

// New returns a FileInfo for path. A missing file is not an error: the
// result has Exists() == false. An error is returned only if the absolute
// path cannot be determined or the file's state cannot be read for a reason
// other than not existing.
func New(path string) (*FileInfo, error) {
	full, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	f := &FileInfo{path: path, fullName: full, resolved: full}
	if err := f.Refresh(); err != nil {
		return nil, err
	}
	return f, nil
}

// Stat is like os.Stat but returns a *FileInfo. Unlike New, it returns an
// error satisfying errors.Is(err, fs.ErrNotExist) when the path is missing.
func Stat(path string) (*FileInfo, error) {
	f, err := New(path)
	if err != nil {
		return nil, err
	}
	if !f.Exists() {
		return nil, &fs.PathError{Op: "stat", Path: path, Err: fs.ErrNotExist}
	}
	return f, nil
}

// Refresh re-reads the file's state from disk. A file that has disappeared
// is not an error; Exists simply returns false afterwards.
func (f *FileInfo) Refresh() error {
	fi, err := os.Stat(f.fullName)
	if err != nil {
		f.fi = nil
		f.resolved = f.fullName
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	f.fi = fi
	if r, err := filepath.EvalSymlinks(f.fullName); err == nil {
		f.resolved = r
	} else {
		f.resolved = f.fullName
	}
	return nil
}

// Path returns the path as originally supplied.
func (f *FileInfo) Path() string { return f.path }

// FullName returns the absolute, cleaned path.
func (f *FileInfo) FullName() string { return f.fullName }

// ResolvedName returns the absolute path with symlinks evaluated.
func (f *FileInfo) ResolvedName() string { return f.resolved }

// DirectoryName returns the absolute path of the parent directory.
func (f *FileInfo) DirectoryName() string { return filepath.Dir(f.fullName) }

// Directory returns a FileInfo for the parent directory.
func (f *FileInfo) Directory() (*FileInfo, error) { return New(f.DirectoryName()) }

// Extension returns the extension including the leading dot, or "".
func (f *FileInfo) Extension() string { return filepath.Ext(f.fullName) }

// Exists reports whether the path existed at the last Refresh.
func (f *FileInfo) Exists() bool { return f.fi != nil }

// IsReadOnly reports whether the file exists and has no write permission
// bits set.
func (f *FileInfo) IsReadOnly() bool {
	return f.fi != nil && f.fi.Mode().Perm()&0o222 == 0
}

// String returns the full name.
func (f *FileInfo) String() string { return f.fullName }

// --- fs.FileInfo ---

// Name returns the base name of the file. It works for missing files too.
func (f *FileInfo) Name() string { return filepath.Base(f.fullName) }

// Size returns the length in bytes, or 0 if the file does not exist.
func (f *FileInfo) Size() int64 {
	if f.fi == nil {
		return 0
	}
	return f.fi.Size()
}

// Mode returns the file mode bits, or 0 if the file does not exist.
func (f *FileInfo) Mode() fs.FileMode {
	if f.fi == nil {
		return 0
	}
	return f.fi.Mode()
}

// ModTime returns the modification time, or the zero time if the file does
// not exist.
func (f *FileInfo) ModTime() time.Time {
	if f.fi == nil {
		return time.Time{}
	}
	return f.fi.ModTime()
}

// IsDir reports whether the path exists and is a directory.
func (f *FileInfo) IsDir() bool { return f.fi != nil && f.fi.IsDir() }

// Sys returns the underlying data source, or nil.
func (f *FileInfo) Sys() any {
	if f.fi == nil {
		return nil
	}
	return f.fi.Sys()
}
