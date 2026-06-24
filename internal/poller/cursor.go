package poller

import (
	"context"
	"os"
	"strconv"
	"strings"
)

// CursorStore persists the last-processed TransID across restarts.
type CursorStore interface {
	Load(ctx context.Context) (int64, error)
	Save(ctx context.Context, v int64) error
}

// FileCursor persists the cursor as a plain text file (default, no DB required).
type FileCursor struct {
	Path string
}

func (f *FileCursor) Load(_ context.Context) (int64, error) {
	b, err := os.ReadFile(f.Path)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0, nil
	}
	return v, nil
}

func (f *FileCursor) Save(_ context.Context, v int64) error {
	return os.WriteFile(f.Path, []byte(strconv.FormatInt(v, 10)), 0o644)
}
