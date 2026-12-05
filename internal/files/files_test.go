package files

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestExistsHelpers(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(file, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "nope")

	if !Exists(file) || !Exists(dir) || Exists(missing) {
		t.Error("Exists wrong")
	}
	if !IsFile(file) || IsFile(dir) || IsFile(missing) {
		t.Error("IsFile wrong")
	}
	if !IsDir(dir) || IsDir(file) || IsDir(missing) {
		t.Error("IsDir wrong")
	}
	if ok, err := ExistsErr(missing); ok || err != nil {
		t.Errorf("ExistsErr(missing) = %v, %v", ok, err)
	}
}

func TestFileInfo(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)

	f, err := Stat("a.txt")
	if err != nil {
		t.Fatal(err)
	}
	wd, _ := os.Getwd()
	want := filepath.Join(wd, "a.txt")
	if f.FullName() != want {
		t.Errorf("FullName = %q, want %q", f.FullName(), want)
	}
	if !filepath.IsAbs(f.ResolvedName()) {
		t.Errorf("ResolvedName not absolute: %q", f.ResolvedName())
	}
	if f.Path() != "a.txt" || f.Name() != "a.txt" || f.Extension() != ".txt" {
		t.Errorf("names wrong: %q %q %q", f.Path(), f.Name(), f.Extension())
	}
	if f.DirectoryName() != wd || f.Size() != 5 || f.IsDir() || !f.Exists() {
		t.Error("metadata wrong")
	}

	// FullName survives a chdir.
	t.Chdir(os.TempDir())
	if f.FullName() != want {
		t.Error("FullName changed after chdir")
	}

	// Refresh notices deletion.
	if err := os.Remove(want); err != nil {
		t.Fatal(err)
	}
	if err := f.Refresh(); err != nil || f.Exists() || f.Size() != 0 {
		t.Errorf("after delete: err=%v exists=%v", err, f.Exists())
	}
}

func TestMissing(t *testing.T) {
	p := filepath.Join(t.TempDir(), "gone.log")
	f, err := New(p)
	if err != nil {
		t.Fatal(err)
	}
	if f.Exists() || f.Name() != "gone.log" || f.FullName() != p {
		t.Error("missing file info wrong")
	}
	if _, err := Stat(p); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Stat(missing) err = %v", err)
	}
}

func TestSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "target.txt")
	link := filepath.Join(dir, "link.txt")
	if err := os.WriteFile(target, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	f, err := Stat(link)
	if err != nil {
		t.Fatal(err)
	}
	if f.FullName() != link || f.ResolvedName() != target {
		t.Errorf("FullName=%q ResolvedName=%q", f.FullName(), f.ResolvedName())
	}
}
