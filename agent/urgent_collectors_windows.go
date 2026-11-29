//go:build windows

package main

import (
	"log"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	subscribeEventLog = windowsEventAPI.NewProc("EvtSubscribe")
	urgentTargets     sync.Map
	nextUrgentTarget  atomic.Uintptr
	urgentCallback    = windows.NewCallback(onUrgentEvent)
)

type urgentTarget struct {
	channel string
	wake    chan string
}

func onUrgentEvent(action uint32, token uintptr, _ uintptr) uintptr {
	if action != 1 { // EvtSubscribeActionDeliver
		return 0
	}
	value, ok := urgentTargets.Load(token)
	if !ok {
		return 0
	}
	target := value.(urgentTarget)
	select {
	case target.wake <- target.channel:
	default: // The next collection queries from the acknowledged checkpoint.
	}
	return 0
}

func subscribeUrgentCollectors(config map[string]CollectorConfig) (<-chan string, func()) {
	if len(config) == 0 || subscribeEventLog.Find() != nil || closeEventLog.Find() != nil {
		return nil, func() {}
	}
	wake := make(chan string, 16)
	var subscriptions []struct{ token, handle uintptr }
	important := map[string][]int{
		securityEventChannel: {4625, 1102},
		defenderChannel:      {1116, 1118},
	}
	for channel, ids := range important {
		var terms []string
		for _, id := range ids {
			if slices.Contains(config[channel].EventIDs, id) {
				terms = append(terms, "EventID="+strconv.Itoa(id))
			}
		}
		if len(terms) == 0 {
			continue
		}
		name, _ := windows.UTF16PtrFromString(channel)
		query, _ := windows.UTF16PtrFromString("*[System[" + strings.Join(terms, " or ") + "]]")
		token := nextUrgentTarget.Add(1)
		urgentTargets.Store(token, urgentTarget{channel: channel, wake: wake})
		const futureEvents = 1
		handle, _, _ := subscribeEventLog.Call(0, 0, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(query)),
			0, token, urgentCallback, futureEvents)
		runtime.KeepAlive(name)
		runtime.KeepAlive(query)
		if handle == 0 {
			urgentTargets.Delete(token)
			log.Printf("Fast collector wake unavailable for %s; using scheduled collection", channel)
			continue
		}
		subscriptions = append(subscriptions, struct{ token, handle uintptr }{token, handle})
	}
	return wake, func() {
		for _, sub := range subscriptions {
			urgentTargets.Delete(sub.token)
			_, _, _ = closeEventLog.Call(sub.handle)
		}
	}
}
