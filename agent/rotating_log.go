package main

import (
	"os"
)

// The standard logger serializes calls to Write. Keep one previous log for
// status troubleshooting so persistent collector errors cannot grow forever.
type rotatingAgentLog struct {
	file  *os.File
	path  string
	limit int64
}

func (w *rotatingAgentLog) Write(p []byte) (int, error) {
	if w.file == nil {
		if err := w.open(); err != nil {
			return 0, err
		}
	}
	info, err := w.file.Stat()
	if err != nil {
		return 0, err
	}
	if info.Size()+int64(len(p)) > w.limit && info.Size() > 0 {
		err = w.file.Close()
		w.file = nil
		if err != nil {
			return 0, err
		}
		if err := os.Rename(w.path, w.path+".previous"); err != nil {
			return 0, err
		}
		if err := w.open(); err != nil {
			return 0, err
		}
	}
	return w.file.Write(p)
}

func (w *rotatingAgentLog) open() error {
	file, err := os.OpenFile(w.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err := restrictPathAccess(w.path, false); err != nil {
		file.Close()
		return err
	}
	w.file = file
	return nil
}
