package main

import (
	"context"
	"log"
	"sync"
	"time"

	"golang.org/x/sys/windows/svc"
)

const serviceName = "SystemMonitorAgent"

type systemMonitorService struct{}

// runAgentOnce sends one accepted heartbeat, then runs a single collection
// cycle. Retries apply only to the heartbeat request; event upload retries are
// handled by the normal batch processor.
func runAgentOnce(
	ctx context.Context,
	sendHeartbeat func(context.Context) error,
	collect func(context.Context) error,
) error {
	heartbeatCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := retryWithBackoff(heartbeatCtx, sendHeartbeat); err != nil {
		return err
	}
	log.Println("[+] Secrust heartbeat accepted")
	return collect(ctx)
}

func (s *systemMonitorService) Execute(
	args []string,
	r <-chan svc.ChangeRequest,
	status chan<- svc.Status,
) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}

	log.Println("[+] System Monitor Service starting...")

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup

	status <- svc.Status{
		State:   svc.Running,
		Accepts: svc.AcceptStop | svc.AcceptShutdown,
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		if cfg, err := LoadAgentConfig(); err == nil {
			if client, err := NewSecrustClient(cfg); err == nil {
				collectorCtx, done := startUSBWorker(ctx, cfg, client)
				wake, stop := subscribeUrgentCollectors(cfg.Collectors)
				defer stop()
				runCollectionLoopWithWake(collectorCtx, CollectionInterval, wake, runAgentCycleContext)
				<-done
				return
			}
		}

		ticker := time.NewTicker(CollectionInterval)
		defer ticker.Stop()

		if err := runAgentCycleContext(ctx); err != nil && ctx.Err() == nil {
			log.Printf("[!] Initial agent cycle failed: %v", err)
		}

		for {
			select {
			case <-ticker.C:
				if err := runAgentCycleContext(ctx); err != nil && ctx.Err() == nil {
					log.Printf("[!] Scheduled agent cycle failed: %v", err)
				}
			case <-ctx.Done():
				log.Println("[*] Collection loop stopped.")
				return
			}
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()

		cfg, err := LoadAgentConfig()
		if err != nil {
			log.Printf("[!] Heartbeat config error: %v", err)
			return
		}

		client, err := NewSecrustClient(cfg)
		if err != nil {
			log.Printf("[!] Heartbeat client error: %v", err)
			return
		}

		runHeartbeatLoop(ctx, client, cfg.HeartbeatInterval())
	}()

	for {
		change, ok := <-r
		if !ok {
			cancel()
			wg.Wait()
			return false, 0
		}

		switch change.Cmd {
		case svc.Stop, svc.Shutdown:
			log.Println("[*] Stop request received.")
			status <- svc.Status{State: svc.StopPending}
			cancel()
			wg.Wait()
			log.Println("[+] System Monitor Service stopped.")
			status <- svc.Status{State: svc.Stopped}
			return false, 0

		case svc.Interrogate:
			status <- change.CurrentStatus
		}
	}
}

func runHeartbeatLoop(ctx context.Context, client *SecrustClient, interval time.Duration) {
	if interval <= 0 {
		interval = time.Minute
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	send := func() {
		heartbeatCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		err := retryWithBackoff(heartbeatCtx, func(requestCtx context.Context) error {
			return client.SendHeartbeat(requestCtx)
		})
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("[!] Heartbeat failed: %v", err)
			}
			return
		}
		log.Println("[+] Secrust heartbeat accepted")
	}

	send()
	for {
		select {
		case <-ctx.Done():
			log.Println("[*] Heartbeat loop stopped.")
			return
		case <-ticker.C:
			send()
		}
	}
}

func runService() error {
	log.Println("[*] Starting Windows Service:", serviceName)
	return svc.Run(serviceName, &systemMonitorService{})
}
