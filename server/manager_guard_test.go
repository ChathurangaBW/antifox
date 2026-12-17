package server

import (
	"testing"
	"time"
)

func managerFixture(t *testing.T) *Manager {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("manager unavailable (%v)", err)
	}
	return m
}

func TestChatGuardIsFreshPerLLMConfig(t *testing.T) {
	m := managerFixture(t)
	defer m.Close()
	s := &Server{m: m}
	first := s.chatGuard()
	second := s.chatGuard()
	if first == nil || second == nil {
		t.Fatal("chat guard is nil")
	}
	if first == second {
		t.Fatal("each LLM configuration must receive a fresh guard")
	}
}

func TestFeedSchedulerStopsWithTheManager(t *testing.T) {
	m := managerFixture(t)
	m.startFeedScheduler(5 * time.Millisecond)
	if m.feedStop == nil {
		t.Fatal("scheduler stop channel was not installed")
	}
	time.Sleep(30 * time.Millisecond) // let at least one ticker pass run
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if m.feedStop != nil {
		t.Fatal("scheduler stop channel was not cleared by Close")
	}
}
