//go:build !unix

package edgeproto

import (
	"errors"
	"fmt"
	"os"
)

func rejectWALSymlink(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("edgeproto: refusing WAL symlink %q", path)
	}
	return nil
}

func openWALReadNoFollow(path string) (*os.File, error) {
	if err := rejectWALSymlink(path); err != nil {
		return nil, err
	}
	return os.Open(path)
}

func openWALWriteNoFollow(path string) (*os.File, error) {
	if err := rejectWALSymlink(path); err != nil {
		return nil, err
	}
	return os.OpenFile(path, os.O_WRONLY, 0o600)
}

func openWALAppendNoFollow(path string) (*os.File, error) {
	if err := rejectWALSymlink(path); err != nil {
		return nil, err
	}
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
}

func openWALAppendExistingNoFollow(path string) (*os.File, error) {
	if err := rejectWALSymlink(path); err != nil {
		return nil, err
	}
	return os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
}

func openWALTempNoFollow(path string) (*os.File, error) {
	if err := rejectWALSymlink(path); err != nil {
		return nil, err
	}
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
}
