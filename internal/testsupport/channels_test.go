/*
 * © 2026 Snyk Limited
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package testsupport

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recordingT struct {
	mu            sync.Mutex
	failed        bool
	failNowCalled bool
	messages      []string
}

func (r *recordingT) Helper() {}

func (r *recordingT) Errorf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failed = true
	r.messages = append(r.messages, fmt.Sprintf(format, args...))
}

func (r *recordingT) FailNow() {
	r.mu.Lock()
	r.failed = true
	r.failNowCalled = true
	r.mu.Unlock()
	runtime.Goexit()
}

type failResult struct {
	failed        bool
	failNowCalled bool
	msg           string
}

func captureFail(fn func(rt testingHelperT)) failResult {
	rt := &recordingT{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn(rt)
	}()
	<-done

	rt.mu.Lock()
	defer rt.mu.Unlock()
	return failResult{
		failed:        rt.failed,
		failNowCalled: rt.failNowCalled,
		msg:           strings.Join(rt.messages, "\n"),
	}
}

func runExpectFail(t *testing.T, fn func(rt testingHelperT)) string {
	t.Helper()

	res := captureFail(fn)
	require.True(t, res.failed, "expected assertion to fail")
	require.True(t, res.failNowCalled, "expected FailNow to be called")
	return res.msg
}

func TestRequireNeverReceive_DoesNotStealSubsequentValue(t *testing.T) {
	for i := range 200 {
		ch := make(chan int, 1)
		RequireNeverReceive(t, ch, time.Millisecond, 50*time.Microsecond, "unexpected value on iteration %d", i)
		ch <- i
		got := RequireEventuallyReceive(t, ch, 100*time.Millisecond, time.Millisecond, "subsequent value was stolen on iteration %d", i)
		require.Equal(t, i, got)
	}
}

func TestRequireNeverReceive(t *testing.T) {
	t.Run("passes when no value arrives within waitFor", func(t *testing.T) {
		ch := make(chan int, 1)
		waitFor := 20 * time.Millisecond
		start := time.Now()
		RequireNeverReceive(t, ch, waitFor, time.Millisecond)
		assert.GreaterOrEqual(t, time.Since(start), waitFor/2, "must wait during waitFor before succeeding")
	})

	t.Run("fails immediately on buffered value even when waitFor <= 0", func(t *testing.T) {
		for _, waitFor := range []time.Duration{0, -time.Millisecond, 50 * time.Millisecond} {
			ch := make(chan int, 1)
			ch <- 7
			msg := runExpectFail(t, func(rt testingHelperT) {
				requireNeverReceive(rt, ch, waitFor, "buffered for %v", waitFor)
			})
			assert.Contains(t, msg, "Condition satisfied")
			assert.Contains(t, msg, fmt.Sprintf("buffered for %v", waitFor))
		}
	})

	t.Run("fails when value arrives during waitFor", func(t *testing.T) {
		ch := make(chan int, 1)
		go func() {
			time.Sleep(5 * time.Millisecond)
			ch <- 99
		}()
		start := time.Now()
		msg := runExpectFail(t, func(rt testingHelperT) {
			requireNeverReceive(rt, ch, time.Second, "unexpected value %d", 99)
		})
		assert.Contains(t, msg, "Condition satisfied")
		assert.Contains(t, msg, "unexpected value 99")
		assert.Less(t, time.Since(start), 500*time.Millisecond)
	})

	t.Run("returns promptly without failing when channel is already closed", func(t *testing.T) {
		ch := make(chan int)
		close(ch)
		start := time.Now()
		RequireNeverReceive(t, ch, 5*time.Second, time.Millisecond)
		assert.Less(t, time.Since(start), time.Second, "already-closed channel should return immediately")
	})

	t.Run("returns promptly without failing when channel closes during waitFor", func(t *testing.T) {
		ch := make(chan int)
		go func() {
			time.Sleep(5 * time.Millisecond)
			close(ch)
		}()
		start := time.Now()
		RequireNeverReceive(t, ch, 5*time.Second, time.Millisecond)
		assert.Less(t, time.Since(start), time.Second, "closed channel during wait should return promptly")
	})

	t.Run("passes immediately when waitFor <= 0 and channel is empty", func(t *testing.T) {
		for _, waitFor := range []time.Duration{0, -time.Millisecond} {
			ch := make(chan int, 1)
			RequireNeverReceive(t, ch, waitFor, time.Millisecond)
		}
	})

	t.Run("fails immediately on closed buffered channel with unread value", func(t *testing.T) {
		ch := make(chan int, 1)
		ch <- 42
		close(ch)
		start := time.Now()
		msg := runExpectFail(t, func(rt testingHelperT) {
			requireNeverReceive(rt, ch, time.Second, "closed with buffered value")
		})
		assert.Contains(t, msg, "Condition satisfied")
		assert.Contains(t, msg, "closed with buffered value")
		assert.Less(t, time.Since(start), 500*time.Millisecond)
	})
}

func TestRequireEventuallyReceive(t *testing.T) {
	t.Run("returns already buffered value even when waitFor <= 0", func(t *testing.T) {
		for _, waitFor := range []time.Duration{0, -time.Millisecond, 50 * time.Millisecond} {
			ch := make(chan string, 1)
			ch <- "hello"
			got := RequireEventuallyReceive(t, ch, waitFor, time.Millisecond)
			assert.Equal(t, "hello", got, "waitFor=%v", waitFor)
		}
	})

	t.Run("returns value sent asynchronously within waitFor", func(t *testing.T) {
		ch := make(chan int, 1)
		go func() {
			time.Sleep(5 * time.Millisecond)
			ch <- 42
		}()
		got := RequireEventuallyReceive(t, ch, time.Second, time.Millisecond)
		assert.Equal(t, 42, got)
	})

	t.Run("returns buffered value from closed channel", func(t *testing.T) {
		ch := make(chan int, 1)
		ch <- 13
		close(ch)
		got := RequireEventuallyReceive(t, ch, 0, time.Millisecond)
		assert.Equal(t, 13, got)
	})

	t.Run("fails when channel is already closed", func(t *testing.T) {
		for _, waitFor := range []time.Duration{0, -time.Millisecond, 50 * time.Millisecond} {
			ch := make(chan int)
			close(ch)
			msg := runExpectFail(t, func(rt testingHelperT) {
				requireEventuallyReceive(rt, ch, waitFor, "already closed %v", waitFor)
			})
			assert.Contains(t, msg, "Channel was closed before receiving a value")
			assert.Contains(t, msg, fmt.Sprintf("already closed %v", waitFor))
		}
	})

	t.Run("fails when channel closes while waiting", func(t *testing.T) {
		ch := make(chan int)
		go func() {
			time.Sleep(5 * time.Millisecond)
			close(ch)
		}()
		start := time.Now()
		msg := runExpectFail(t, func(rt testingHelperT) {
			requireEventuallyReceive(rt, ch, time.Second, "closed mid-wait")
		})
		assert.Contains(t, msg, "Channel was closed before receiving a value")
		assert.Contains(t, msg, "closed mid-wait")
		assert.Less(t, time.Since(start), 500*time.Millisecond)
	})

	t.Run("fails on timeout when no value arrives", func(t *testing.T) {
		ch := make(chan int)
		msg := runExpectFail(t, func(rt testingHelperT) {
			requireEventuallyReceive(rt, ch, 10*time.Millisecond, "timed out %s", "receive")
		})
		assert.Contains(t, msg, "Condition never satisfied")
		assert.Contains(t, msg, "timed out receive")
	})

	t.Run("fails immediately when waitFor <= 0 and channel is empty", func(t *testing.T) {
		for _, waitFor := range []time.Duration{0, -time.Millisecond} {
			ch := make(chan int)
			msg := runExpectFail(t, func(rt testingHelperT) {
				requireEventuallyReceive(rt, ch, waitFor, "empty %v", waitFor)
			})
			assert.Contains(t, msg, "Condition never satisfied")
			assert.Contains(t, msg, fmt.Sprintf("empty %v", waitFor))
		}
	})
}

func startContinuousProducers(ch chan<- int, count int) (stop func(), sent *atomic.Int64) {
	stopCh := make(chan struct{})
	ready := make(chan struct{}, count)
	sent = &atomic.Int64{}
	var wg sync.WaitGroup
	for range count {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ready <- struct{}{}
			for {
				select {
				case ch <- 1:
					sent.Add(1)
				case <-stopCh:
					return
				}
			}
		}()
	}
	for range count {
		<-ready
	}
	time.Sleep(5 * time.Millisecond)

	var once sync.Once
	return func() {
		once.Do(func() {
			close(stopCh)
			wg.Wait()
		})
	}, sent
}

func TestRequireEventuallyClosed(t *testing.T) {
	t.Run("passes when channel is already closed even when waitFor <= 0", func(t *testing.T) {
		for _, waitFor := range []time.Duration{0, -time.Millisecond, 50 * time.Millisecond} {
			ch := make(chan struct{})
			close(ch)
			RequireEventuallyClosed(t, ch, waitFor, time.Millisecond)
		}
	})

	t.Run("drains buffered values before close even when waitFor <= 0", func(t *testing.T) {
		for _, waitFor := range []time.Duration{0, -time.Millisecond} {
			ch := make(chan int, 2)
			ch <- 1
			ch <- 2
			close(ch)
			RequireEventuallyClosed(t, ch, waitFor, time.Millisecond)
		}
	})

	t.Run("drains values sent before close within waitFor", func(t *testing.T) {
		ch := make(chan int, 2)
		go func() {
			ch <- 1
			time.Sleep(5 * time.Millisecond)
			ch <- 2
			close(ch)
		}()
		RequireEventuallyClosed(t, ch, time.Second, time.Millisecond)
	})

	t.Run("passes when channel closes asynchronously within waitFor", func(t *testing.T) {
		ch := make(chan struct{})
		go func() {
			time.Sleep(5 * time.Millisecond)
			close(ch)
		}()
		RequireEventuallyClosed(t, ch, time.Second, time.Millisecond)
	})

	t.Run("fails on timeout when channel remains open", func(t *testing.T) {
		ch := make(chan struct{})
		msg := runExpectFail(t, func(rt testingHelperT) {
			requireEventuallyClosed(rt, ch, 10*time.Millisecond, "still open")
		})
		assert.Contains(t, msg, "Condition never satisfied")
		assert.Contains(t, msg, "still open")
	})

	t.Run("fails immediately when waitFor <= 0 and channel is open", func(t *testing.T) {
		for _, waitFor := range []time.Duration{0, -time.Millisecond} {
			ch := make(chan int, 1)
			ch <- 1
			msg := runExpectFail(t, func(rt testingHelperT) {
				requireEventuallyClosed(rt, ch, waitFor, "open %v", waitFor)
			})
			assert.Contains(t, msg, "Condition never satisfied")
			assert.Contains(t, msg, fmt.Sprintf("open %v", waitFor))
		}
	})

	t.Run("fails promptly with continuous producer when waitFor <= 0", func(t *testing.T) {
		for _, waitFor := range []time.Duration{0, -time.Millisecond} {
			func() {
				ch := make(chan int, 2)
				ch <- 1
				ch <- 2
				stopProducers, extraSent := startContinuousProducers(ch, 16)
				defer stopProducers()

				done := make(chan failResult, 1)
				go func() {
					done <- captureFail(func(rt testingHelperT) {
						requireEventuallyClosed(rt, ch, waitFor, "continuous %v", waitFor)
					})
				}()

				select {
				case res := <-done:
					stopProducers()
					require.True(t, res.failed, "expected assertion to fail for waitFor=%v", waitFor)
					require.True(t, res.failNowCalled, "expected FailNow to be called for waitFor=%v", waitFor)
					assert.Contains(t, res.msg, "Condition never satisfied")
					assert.Contains(t, res.msg, fmt.Sprintf("continuous %v", waitFor))
					assert.LessOrEqual(t, extraSent.Load(), int64(cap(ch)+1),
						"pre-timer drain must be bounded to cap(ch)+1 iterations for waitFor=%v", waitFor)
				case <-time.After(time.Second):
					stopProducers()
					close(ch)
					<-done
					t.Fatalf("requireEventuallyClosed hung with continuous producer for waitFor=%v", waitFor)
				}
			}()
		}
	})

	t.Run("fails on timeout with continuous producer when waitFor > 0", func(t *testing.T) {
		ch := make(chan int, 2)
		ch <- 1
		ch <- 2
		stopProducers, extraSent := startContinuousProducers(ch, 16)
		defer stopProducers()

		done := make(chan failResult, 1)
		go func() {
			done <- captureFail(func(rt testingHelperT) {
				requireEventuallyClosed(rt, ch, 10*time.Millisecond, "continuous timeout")
			})
		}()

		select {
		case res := <-done:
			stopProducers()
			require.True(t, res.failed, "expected assertion to fail")
			require.True(t, res.failNowCalled, "expected FailNow to be called")
			assert.Contains(t, res.msg, "Condition never satisfied")
			assert.Contains(t, res.msg, "continuous timeout")
			require.Greater(t, extraSent.Load(), int64(0), "producers must actively send during waitFor")
		case <-time.After(time.Second):
			stopProducers()
			close(ch)
			<-done
			t.Fatal("requireEventuallyClosed hung with continuous producer for waitFor=10ms")
		}
	})
}
