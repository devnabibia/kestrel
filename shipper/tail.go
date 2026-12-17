package main

import (
	"io"
	"os"
)

// Line is one complete log line plus where the file stands after it. The sender commits
// End to the state file only after the line's batch was accepted, so a crash re-sends
// instead of losing events (at-least-once delivery).
type Line struct {
	Path string
	ID   uint64 // file identity (inode) when the platform provides one
	End  int64  // offset just after this line's newline
	Text string
}

const maxLine = 1 << 20

// Tailer follows one file through appends, rotation (rename + new file) and truncation.
type Tailer struct {
	Path      string
	FromStart bool // when there is no saved position: read existing content instead of only new lines

	saved   fileState // committed position from a previous run
	hasSave bool

	f       *os.File
	id      uint64
	pos     int64 // read head
	pending []byte
	buf     []byte
}

func NewTailer(path string, fromStart bool, saved fileState, hasSaved bool) *Tailer {
	return &Tailer{Path: path, FromStart: fromStart, saved: saved, hasSave: hasSaved, buf: make([]byte, 64<<10)}
}

func (t *Tailer) end() int64 { return t.pos - int64(len(t.pending)) }

func (t *Tailer) open(rotated bool) error {
	f, err := os.Open(t.Path)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	t.f, t.id, t.pending = f, fileID(fi), nil
	var start int64
	switch {
	case rotated:
		start = 0 // a replacement file: every line in it is new
	case t.hasSave && fi.Size() >= t.saved.Offset && (t.saved.ID == 0 || t.saved.ID == t.id):
		start = t.saved.Offset // resume exactly where the last run committed
	case t.hasSave:
		start = 0 // the file was replaced while we were down
	case t.FromStart:
		start = 0
	default:
		start = fi.Size() // first run: only watch new lines
	}
	t.hasSave = false
	t.pos = start
	_, err = f.Seek(start, io.SeekStart)
	return err
}

// drain reads to EOF, emitting each complete line.
func (t *Tailer) drain(emit func(Line)) error {
	for {
		n, err := t.f.Read(t.buf)
		t.pos += int64(n)
		t.pending = append(t.pending, t.buf[:n]...)
		start := 0
		for i := 0; i < len(t.pending); i++ {
			if t.pending[i] != '\n' {
				continue
			}
			text := string(t.pending[start:i])
			start = i + 1
			consumed := t.pos - int64(len(t.pending)-start)
			emit(Line{t.Path, t.id, consumed, trimCR(text)})
		}
		t.pending = append(t.pending[:0], t.pending[start:]...)
		if len(t.pending) > maxLine { // a "line" with no newline in a megabyte: emit it rather than grow forever
			emit(Line{t.Path, t.id, t.pos, string(t.pending)})
			t.pending = t.pending[:0]
		}
		if err == io.EOF || n == 0 && err == nil {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func trimCR(s string) string {
	if len(s) > 0 && s[len(s)-1] == '\r' {
		return s[:len(s)-1]
	}
	return s
}

// Poll reads whatever is new. It is cheap enough to call twice a second.
func (t *Tailer) Poll(emit func(Line)) error {
	if t.f == nil {
		if err := t.open(false); err != nil {
			if os.IsNotExist(err) {
				return nil // not created yet: keep waiting
			}
			return err
		}
	}
	if err := t.drain(emit); err != nil {
		return err
	}
	cur, err := t.f.Stat()
	if err != nil {
		return err
	}
	at, err := os.Stat(t.Path)
	if err != nil {
		return nil // path vanished mid-rotation; keep the handle until the new file appears
	}
	if !os.SameFile(cur, at) {
		// Rotated. Lines written between our last read and the rename are still in the old
		// file, so drain it once more before letting go.
		if err := t.drain(emit); err != nil {
			return err
		}
		t.f.Close()
		t.f = nil
		return t.open2(emit)
	}
	if at.Size() < t.pos { // copytruncate-style rotation
		if _, err := t.f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		t.pos, t.pending = 0, nil
		return t.drain(emit)
	}
	return nil
}

// open2 starts on the replacement file straight away instead of waiting for the next poll.
func (t *Tailer) open2(emit func(Line)) error {
	if err := t.open(true); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	return t.drain(emit)
}

func (t *Tailer) Close() {
	if t.f != nil {
		t.f.Close()
	}
}
