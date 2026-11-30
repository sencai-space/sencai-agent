package shell

import (
	"sync"
	"testing"
	"time"
)

func TestCreditTakeBlocksAtZeroAndResumesOnAdd(t *testing.T) {
	c := NewCredit()
	n, err := c.Take(InitialCredit + 1000)
	if err != nil || n != InitialCredit {
		t.Fatalf("first take %d %v", n, err)
	}
	got := make(chan int, 1)
	go func() { n, _ := c.Take(100); got <- n }()
	select {
	case <-got:
		t.Fatal("Take returned with no credit")
	case <-time.After(100 * time.Millisecond):
	}
	if err := c.Add(40); err != nil {
		t.Fatal(err)
	}
	select {
	case n := <-got:
		if n != 40 {
			t.Fatalf("took %d, want the 40 that exist", n)
		}
	case <-time.After(time.Second):
		t.Fatal("Take did not resume")
	}
}

func TestCreditLimits(t *testing.T) {
	c := NewCredit()
	if err := c.Add(1); err == nil {
		t.Fatal("credit above the limit accepted")
	}
	if _, err := c.Take(1000); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []int{0, -1, InitialCredit + 1} {
		if err := c.Add(bad); err == nil {
			t.Errorf("Add(%d) accepted", bad)
		}
	}
	if err := c.Add(1000); err != nil {
		t.Fatal(err)
	}
	if err := c.Add(1); err == nil {
		t.Fatal("credit above the limit accepted after a full return")
	}
}

func TestCreditCloseWakesWaiters(t *testing.T) {
	c := NewCredit()
	_, _ = c.Take(InitialCredit)
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, err := c.Take(1); errs <- err }()
	}
	time.Sleep(50 * time.Millisecond)
	c.Close()
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != ErrCreditClosed {
			t.Fatalf("%v", err)
		}
	}
}

func TestWindowReturnsCreditInSteps(t *testing.T) {
	var w Window
	if !w.Received(100000) || !w.Received(100000) {
		t.Fatal("received within credit refused")
	}
	if g := w.Consumed(100000); g != 0 {
		t.Fatalf("returned %d before a step", g)
	}
	if g := w.Consumed(40000); g != 140000 {
		t.Fatalf("returned %d, want 140000", g)
	}
	// 200000 received, 140000 returned: 60000 outstanding, so 196144 more fit and one byte over does not
	if !w.Received(InitialCredit - 60000) {
		t.Fatal("the credit that was returned must be usable again")
	}
	if w.Received(1) {
		t.Fatal("a byte over the credit accepted")
	}
}
