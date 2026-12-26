package parent

import (
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ahmetozer/gosamba/internal/smb2"
	"github.com/ahmetozer/gosamba/internal/vfs"
)

// streamFileInfo is the os.FileInfo we return for a synthetic named-stream Open.
// Size is that of the stored stream; everything else is constant.
type streamFileInfo struct {
	name string
	size int64
}

func (s streamFileInfo) Name() string       { return s.name }
func (s streamFileInfo) Size() int64        { return s.size }
func (s streamFileInfo) Mode() fs.FileMode  { return 0 }
func (s streamFileInfo) ModTime() time.Time { return time.Now() }
func (s streamFileInfo) IsDir() bool        { return false }
func (s streamFileInfo) Sys() any           { return nil }

// afpInfoSize is the fixed size of the NT "AFP_AfpInfo" metadata stream
// (MS/Apple AFP_INFO_SIZE = 0x3c). macOS reads this stream during a copy and
// requires a well-formed blob — a short/empty read makes Finder abort the copy
// before writing file data. See Samba source3/include/MacExtensions.h.
const afpInfoSize = 60

// isAFPInfoStream reports whether a stream name is Apple's metadata stream.
func isAFPInfoStream(name string) bool { return strings.EqualFold(name, "AFP_AfpInfo") }

// synthAFPInfo builds an empty-but-valid 60-byte AFP_AfpInfo blob: signature
// "AFP\0", version 0x00000100 (big-endian), zeroed FinderInfo. Mirrors Samba's
// afpinfo_new + afpinfo_pack (vfs_fruit) for a freshly-created, not-yet-written
// metadata stream.
func synthAFPInfo() []byte {
	b := make([]byte, afpInfoSize)
	b[0], b[1], b[2], b[3] = 'A', 'F', 'P', 0x00    // afpi_Signature
	b[4], b[5], b[6], b[7] = 0x00, 0x00, 0x01, 0x00 // afpi_Version 0x00000100 (BE)
	return b
}

// A named stream is kept in an extended attribute of its file and nowhere else.
// READ and WRITE on a stream handle go to the attribute at once, so what a client
// was told is written survives any end of the handle, every handle sees what the
// others wrote, and an open handle costs no memory for the contents.

// streamLocks make the read and the write of a change to a stream one step. They
// are chosen by inode number. A stream is in memory only under its lock, so their
// number times maxStreamSize bounds what all streams of the server take; both
// depend on the system. Each is held for a few system calls and nothing else is
// locked under it.
var streamLocks [streamLockCount]sync.Mutex

// withStream runs fn like withPath, and alone among those that use this stream.
func (o *Open) withStream(fn func(fileRef) error) error {
	return o.withPath(func(e vfs.Entry, info os.FileInfo) error {
		_, ino := unixModeAndInode(info)
		mu := &streamLocks[ino%streamLockCount]
		mu.Lock()
		defer mu.Unlock()
		return withEntryRef(e, fn)
	})
}

// streamContents returns what a client sees in a stream. A filesystem without
// extended attributes has only empty ones.
func streamContents(r fileRef, stream string) ([]byte, error) {
	data, err := r.readStream(stream)
	if err != nil && !errors.Is(err, errXattrUnsupported) {
		return nil, err
	}
	return validStream(stream, data), nil
}

// validStream returns data, or an empty blob if data is too short for the stream
// AFP_AfpInfo. macOS reads that stream during a copy, and Finder gives up before
// it writes the file's data if there is no valid blob. A read does not store the
// blob, so that it does not litter the file with metadata.
func validStream(stream string, data []byte) []byte {
	if isAFPInfoStream(stream) && len(data) < afpInfoSize {
		return synthAFPInfo()
	}
	return data
}

// streamSize is the length of streamContents.
func (o *Open) streamSize() (size int, err error) {
	err = o.withRef(func(r fileRef) (err error) {
		if size, _, err = r.findStream(o.StreamName); errors.Is(err, errXattrUnsupported) {
			return nil
		}
		return err
	})
	return validStreamSize(o.StreamName, size), err
}

// validStreamSize is the length of what validStream returns for size bytes.
func validStreamSize(stream string, size int) int {
	if isAFPInfoStream(stream) {
		return max(size, afpInfoSize)
	}
	return size
}

// readStreamAt returns a copy of at most length bytes from offset, or io.EOF.
func (o *Open) readStreamAt(offset uint64, length uint32) (part []byte, err error) {
	err = o.withStream(func(r fileRef) error {
		data, err := streamContents(r, o.StreamName)
		if err != nil {
			return err
		}
		// Compare before narrowing to int: a wire offset past 2^63 would become
		// negative.
		if offset >= uint64(len(data)) {
			return io.EOF
		}
		data = data[offset:]
		part = append(part, data[:min(uint64(length), uint64(len(data)))]...)
		return nil
	})
	return part, err
}

// writeStreamAt stores data at offset. The caller has checked maxStreamSize.
func (o *Open) writeStreamAt(data []byte, offset int) error {
	return o.changeStream(func(old []byte) []byte {
		old = resizeStream(old, max(len(old), offset+len(data)))
		copy(old[offset:], data)
		return old
	})
}

// changeStream stores what change makes of the stream's contents. A filesystem
// without extended attributes drops them without an error, because Finder would
// not copy a file to it at all otherwise.
func (o *Open) changeStream(change func([]byte) []byte) error {
	return o.withStream(func(r fileRef) error {
		data, err := streamContents(r, o.StreamName)
		if err != nil {
			return err
		}
		err = r.writeStream(o.StreamName, validStream(o.StreamName, change(data)))
		if errors.Is(err, errXattrUnsupported) {
			return nil
		}
		return err
	})
}

// resizeStream cuts data to size or fills it up with zeros.
func resizeStream(data []byte, size int) []byte {
	if size <= len(data) {
		return data[:size]
	}
	return append(data, make([]byte, size-len(data))...)
}

// openStreamBase opens the file or directory that the stream belongs to, to sync
// it. O_NONBLOCK is for a FIFO, which must not hold up the name lock.
func (o *Open) openStreamBase() (f *os.File, err error) {
	err = o.withPath(func(e vfs.Entry, _ os.FileInfo) (err error) {
		f, err = e.Open(os.O_RDONLY|syscall.O_NONBLOCK, 0)
		return err
	})
	return f, err
}

// splitStreamName parses an SMB CREATE name that may carry NTFS alternate-
// data-stream syntax `path[:streamname[:type]]` and returns the base path,
// the stream name (empty for the default $DATA stream), and ok=false if the
// stream type is something other than $DATA.
//
// macOS writes extended attributes via stream syntax such as
// `foo.txt:com.apple.metadata:_kMDItemUserTags:$DATA`. The stream name itself
// can contain colons, so the split is "first colon separates basename from
// stream-component, last colon (if present and the suffix is `$DATA`)
// separates stream-name from stream-type".
func splitStreamName(name string) (base, stream string, ok bool) {
	i := strings.IndexByte(name, ':')
	if i < 0 {
		return name, "", true
	}
	base = name[:i]
	rest := name[i+1:]
	if j := strings.LastIndexByte(rest, ':'); j >= 0 {
		if !strings.EqualFold(rest[j+1:], "$DATA") {
			return "", "", false
		}
		stream = rest[:j]
		return base, stream, true
	}
	return base, rest, true
}

// handleCreateNamedStream services a CREATE on `path:streamname[:$DATA]`. The
// base file must exist; stream contents are persisted as a Linux user xattr
// (user.gosamba.ads.<stream>), which READ/WRITE/SET_INFO use directly. A new
// stream is created, and a replaced one emptied, before the response.
func (d *Dispatcher) handleCreateNamedStream(rw io.ReadWriter, hdr smb2.Header, sess *Session, tree *Tree, req smb2.CreateRequest, baseName, streamName string) bool {
	// Named-stream writes are mutations; deny them on read-only shares.
	// Reads of existing streams on a read-only share are allowed: a plain
	// Open disposition with no write-access bits is still served below.
	if tree.Share.ReadOnly {
		const writeMask = smb2.AccessFileWriteData | smb2.AccessFileAppendData |
			smb2.AccessGenericWrite | smb2.AccessGenericAll |
			0x00000100 | // FILE_WRITE_ATTRIBUTES
			0x00010000 // DELETE
		if req.CreateDisposition != smb2.CreateDispositionOpen || req.DesiredAccess&writeMask != 0 {
			d.respondError(rw, hdr, smb2.StatusAccessDenied, sess)
			return true
		}
	}
	// Use normalization-insensitive resolution, like every other CREATE path.
	// Plain ResolveSecure misses a base file stored NFD-encoded (the norm on
	// macOS) when the client addresses it in NFC, so a stream on such a file
	// looked like "base does not exist" and the whole open failed.
	base, baseInfo, err := vfs.Lookup(tree.Share.Path, baseName, shareFoldsCase(tree))
	if errors.Is(err, vfs.ErrTraversal) || errors.Is(err, vfs.ErrDanglingLink) {
		d.respondError(rw, hdr, smb2.StatusAccessDenied, sess)
		return true
	}
	if err == nil && baseInfo != nil && baseInfo.Mode()&os.ModeSymlink != 0 {
		link := base
		base, baseInfo, err = vfs.FollowLink(tree.Share.Path, link.Path)
		link.Close()
	}
	defer base.Close()
	// The base object must exist — but it may be a DIRECTORY. macOS opens named
	// streams on directories to carry Finder metadata (tags, labels, custom
	// icons): smb2fs_smb_get_create_options() in Apple's smbfs deliberately
	// omits FILE_DIRECTORY_FILE when a stream name is present, and
	// smbfs_vnop_setxattr() has no vnode-type guard at all — it only requires
	// that the share advertise named streams, which this server does. Answering
	// FILE_IS_A_DIRECTORY here made `xattr -w` (and so every Finder folder tag)
	// fail with EIO on any folder in the share.
	//
	// Nothing downstream needs a file handle: this function never opens the base
	// object for data, the stream helpers in xattr.go work on a directory as well,
	// and CLOSE's delete-on-close for a stream removes only the backing xattr — it
	// returns before the unlink that serves ordinary handles.
	if err != nil || baseInfo == nil {
		// Map missing/permission/traversal to OBJECT_NAME_NOT_FOUND so the
		// client doesn't retry.
		d.respondError(rw, hdr, smb2.StatusObjectNameNotFound, sess)
		return true
	}

	// Honour CreateDisposition (MS-SMB2 §3.3.5.9 / MS-FSCC): a named stream is
	// an object in its own right, so FILE_OPEN of a stream that was never
	// written must fail with STATUS_OBJECT_NAME_NOT_FOUND and FILE_CREATE of
	// one that already exists must fail with STATUS_OBJECT_NAME_COLLISION.
	// Accepting every disposition silently materialised an empty stream on any
	// probe, so clients could never tell "no such stream" from "empty stream".
	osPath := base.Path
	size, exists := 0, false
	existErr := withEntryRef(base, func(r fileRef) (err error) {
		size, exists, err = r.findStream(streamName)
		return err
	})
	switch {
	case errors.Is(existErr, errXattrUnsupported):
		// The filesystem cannot store streams at all (FAT/exFAT, some network
		// mounts). Reporting NOT_FOUND for every open would break clients that
		// merely probe; stay permissive and drop what they write.
		exists = true
	case existErr != nil:
		d.Log.Warn("stream existence check failed", "path", osPath, "stream", streamName, "err", existErr)
		d.respondError(rw, hdr, statusFromErr(existErr), sess)
		return true
	}
	// AFP_AfpInfo is always presented: macOS reads it during a copy and aborts
	// the copy on a failed/empty read, so validStream makes up a valid blob
	// rather than reporting the stream missing.
	if isAFPInfoStream(streamName) {
		exists = true
	}

	// truncatesStream reports whether a disposition replaces the stream's
	// contents rather than opening them (MS-FSCC: SUPERSEDE, OVERWRITE and
	// OVERWRITE_IF all start from an empty file).
	truncatesStream := func(disp uint32) bool {
		switch disp {
		case smb2.CreateDispositionSupersede,
			smb2.CreateDispositionOverwrite,
			smb2.CreateDispositionOverwriteIf:
			return true
		}
		return false
	}

	createAction := uint32(smb2.CreateActionOpened)
	if truncatesStream(req.CreateDisposition) && exists {
		createAction = smb2.CreateActionOverwritten
	}
	switch req.CreateDisposition {
	case smb2.CreateDispositionOpen, smb2.CreateDispositionOverwrite:
		if !exists {
			d.respondError(rw, hdr, smb2.StatusObjectNameNotFound, sess)
			return true
		}
	case smb2.CreateDispositionCreate:
		if exists {
			d.respondError(rw, hdr, smb2.StatusObjectNameCollision, sess)
			return true
		}
		createAction = smb2.CreateActionCreated
	case smb2.CreateDispositionOpenIf, smb2.CreateDispositionOverwriteIf, smb2.CreateDispositionSupersede:
		if !exists {
			createAction = smb2.CreateActionCreated
		}
	default:
		d.respondError(rw, hdr, smb2.StatusInvalidParameter, sess)
		return true
	}

	maxAccess := uint32(0x001F01FF) // FILE_ALL_ACCESS
	if tree.Share.ReadOnly {
		maxAccess = 0x001200A9 // FILE_GENERIC_READ | FILE_GENERIC_EXECUTE
	}
	open := &Open{
		Path:          osPath,
		Tree:          tree,
		IsStream:      true,
		StreamName:    streamName,
		GrantedAccess: maxAccess,
		access:        requestedAccess(req.DesiredAccess, maxAccess),
		nameInfo:      baseInfo,
	}
	trackName(open)
	added := false
	defer giveBack(open, &added)
	open.nameBirth, _ = birthTimeAt(base.Dir, base.Name)
	switch {
	case truncatesStream(req.CreateDisposition):
		size, err = 0, open.changeStream(func([]byte) []byte { return nil })
	case createAction == smb2.CreateActionCreated:
		err = open.withStream(func(r fileRef) error { return r.createStream(streamName) })
		if errors.Is(err, unix.EEXIST) && req.CreateDisposition == smb2.CreateDispositionOpenIf {
			// Another handle was faster, and may have written to it by now.
			createAction = smb2.CreateActionOpened
			size, err = open.streamSize()
		}
	}
	size = validStreamSize(streamName, size)
	if err != nil {
		d.Log.Warn("stream open failed", "path", osPath, "stream", streamName, "err", err)
		d.respondError(rw, hdr, statusFromErr(err), sess)
		return true
	}
	if _, err := rand.Read(open.FileID[:]); err != nil {
		d.respondError(rw, hdr, smb2.StatusInternalError, sess)
		return true
	}
	// Held from before publication until the response is built; see the
	// equivalent comment in handleCreate. A stream handle's response uses
	// nothing that a teardown touches — but the handle still has to be
	// unreachable-or-held, never reachable-and-unheld, or the rule stops being
	// checkable.
	open.mu.Lock()
	defer open.mu.Unlock()
	if !sess.AddOpen(open) {
		// Torn down under this CREATE. A stream handle comes with no
		// descriptor and no share-mode reservation (shareModeApplies excludes
		// streams), so nothing has to be given back.
		d.respondError(rw, hdr, smb2.StatusUserSessionDeleted, sess)
		return true
	}
	added = true
	d.LastCreatedFileID = open.FileID
	d.HasLastCreated = true

	now := filetimeFromTime(time.Now())
	resp := smb2.EncodeCreateResponse(smb2.CreateResponse{
		CreateAction:   createAction,
		CreationTime:   now,
		LastAccessTime: now,
		LastWriteTime:  now,
		ChangeTime:     now,
		FileAttributes: smb2.FileAttrNormal,
		AllocationSize: uint64(size),
		EndOfFile:      uint64(size),
		FileID:         open.FileID,
		// Named-stream handles have no inode of their own, so pass a zero
		// disk-file-id: buildCreateResponseContexts then omits QFid entirely
		// instead of reporting an id of zero, which would make macOS drop
		// File-ID support for the rest of the session.
		CreateContexts: buildCreateResponseContexts(req.CreateContexts, d.Conn, tree, maxAccess, 0, 0),
	})
	d.respondSuccess(rw, hdr, sess, resp)
	return true
}
