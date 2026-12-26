//go:build linux

package inotify

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const inotifyEventBaseSize = 16

type systemInotifyEvent struct {
	Wd     int32
	Mask   uint32
	Cookie uint32
	Len    uint32
}

func (w *Watcher) parseEvents(buf []byte) error {
	var offset int
	for offset < len(buf) {
		if offset+inotifyEventBaseSize > len(buf) {
			return fmt.Errorf("insufficient buffer size")
		}
		var event systemInotifyEvent
		if err := binary.Read(bytes.NewReader(buf[offset:offset+inotifyEventBaseSize]), binary.LittleEndian, &event); err != nil {
			return fmt.Errorf("read event: %w", err)
		}
		name := ""
		if event.Len > 0 {
			nameBytes := buf[offset+inotifyEventBaseSize : offset+inotifyEventBaseSize+int(event.Len)]
			name = string(bytes.TrimRight(nameBytes, "\x00"))
		}
		w.mu.RLock()
		dirPath, ok := w.watchMap[int(event.Wd)]
		w.mu.RUnlock()
		if !ok {
			offset += inotifyEventBaseSize + int(event.Len)
			continue
		}
		fullPath := filepath.Join(dirPath, name)
		w.handleEvent(event, fullPath)
		offset += inotifyEventBaseSize + int(event.Len)
	}
	return nil
}

func (w *Watcher) handleEvent(ev systemInotifyEvent, fullPath string) {
	switch {
	case ev.Mask&unix.IN_CREATE != 0:
		isDir := false
		look := func() {
			fi, err := os.Stat(fullPath)
			isDir = err == nil && fi.IsDir()
			// Only a recursive watcher follows the new directory; a
			// non-recursive one reports the create and stops there.
			if isDir && w.recursive {
				_ = w.watchDir(fullPath)
			}
		}
		if w.Do == nil {
			look()
		} else if err := w.Do(look); err != nil {
			slog.Warn("cannot look at a new file for a watch", "err", err)
		}
		if isDir {
			w.send(InotifyEvent{Path: fullPath, Event: FolderCreate})
		} else {
			w.send(InotifyEvent{Path: fullPath, Event: FileCreate})
		}
	case ev.Mask&unix.IN_DELETE != 0:
		w.send(InotifyEvent{Path: fullPath, Event: Delete})
	case ev.Mask&unix.IN_MODIFY != 0:
		w.send(InotifyEvent{Path: fullPath, Event: Modified})
	case ev.Mask&unix.IN_MOVED_FROM != 0:
		w.send(InotifyEvent{Path: fullPath, Event: MovedFrom})
	case ev.Mask&unix.IN_MOVED_TO != 0:
		w.send(InotifyEvent{Path: fullPath, Event: MovedTo})
	}
}

func (w *Watcher) send(ev InotifyEvent) {
	select {
	case w.Events <- ev:
	default:
		// Drop if buffer full; client will reconcile via re-listing.
	}
}
