package parent

import (
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ahmetozer/gosamba/internal/vfs"
)

// Tests own their folders, so they can work with plain paths.

func birthTime(path string) (time.Time, bool) { return birthTimeAt(unix.AT_FDCWD, path) }

func readStreamXattr(path, stream string) ([]byte, error) {
	return fileRef{path: path}.readStream(stream)
}

func writeStreamXattr(path, stream string, data []byte) error {
	return fileRef{path: path}.writeStream(stream, data)
}

func removeStreamXattr(path, stream string) error {
	return fileRef{path: path}.removeStream(stream)
}

func streamExists(path, stream string) (bool, error) {
	_, exists, err := fileRef{path: path}.findStream(stream)
	return exists, err
}

func entryOf(t *testing.T, path string) vfs.Entry {
	t.Helper()
	e, err := vfs.OpenEntry(os.TempDir(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	return e
}
