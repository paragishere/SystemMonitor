package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type collectorLaunch struct {
	pid, parent     uint64
	path            string
	started, exited time.Time
}

const trackedCollectorCommands = 1024

var commandHistory struct {
	sync.Mutex
	next     int
	launches [trackedCollectorCommands]collectorLaunch
}

// Only calls from the collector subprocess launch paths enter this history.
// PID, parent PID, exact OS-resolved image path and time distinguish them
// from ordinary PowerShell and wevtutil processes.
func runCollectorCommand(cmd *exec.Cmd) error {
	started := time.Now()
	if err := cmd.Start(); err != nil {
		return err
	}
	launch := collectorLaunch{pid: uint64(cmd.Process.Pid), parent: uint64(os.Getpid()), path: filepath.Clean(cmd.Path), started: started}
	commandHistory.Lock()
	slot := commandHistory.next
	commandHistory.next = (slot + 1) % len(commandHistory.launches)
	commandHistory.launches[slot] = launch
	commandHistory.Unlock()
	err := cmd.Wait()
	commandHistory.Lock()
	if commandHistory.launches[slot] == launch {
		commandHistory.launches[slot].exited = time.Now()
	}
	commandHistory.Unlock()
	return err
}

func knownCollectorProcess(pid, parent uint64, path string, at time.Time) bool {
	if pid == 0 || parent == 0 || path == "" {
		return false
	}
	commandHistory.Lock()
	defer commandHistory.Unlock()
	return matchesCollectorLaunch(commandHistory.launches[:], pid, parent, filepath.Clean(path), at)
}

func matchesCollectorLaunch(launches []collectorLaunch, pid, parent uint64, path string, at time.Time) bool {
	for _, launch := range launches {
		if launch.pid == pid && launch.parent == parent && strings.EqualFold(launch.path, path) &&
			!at.Before(launch.started) && (launch.exited.IsZero() || !at.After(launch.exited)) {
			return true
		}
	}
	return false
}
