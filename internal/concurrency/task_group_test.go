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

package concurrency

import (
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/snyk-ls/internal/testsupport"
)

func TestTaskGroup_StopAndWait_DrainsRunningTasks(t *testing.T) {
	var group TaskGroup

	started := make(chan struct{}, 2)
	release := make(chan struct{})
	var completed atomic.Int32

	for range 2 {
		require.True(t, group.Go(func() {
			started <- struct{}{}
			<-release
			completed.Add(1)
		}))
	}

	for range 2 {
		testsupport.RequireEventuallyReceive(t, started, 5*time.Second, time.Millisecond, "task did not start")
	}

	waitResult := make(chan bool, 1)
	go func() {
		waitResult <- group.StopAndWait(5 * time.Second)
	}()

	testsupport.RequireNeverReceive(t, waitResult, 20*time.Millisecond, time.Millisecond, "StopAndWait returned while tasks were still running")
	assert.Equal(t, int32(0), completed.Load())

	close(release)

	got := testsupport.RequireEventuallyReceive(t, waitResult, 5*time.Second, time.Millisecond, "StopAndWait did not return after tasks completed")
	require.True(t, got)
	assert.Equal(t, int32(2), completed.Load())
}

func TestTaskGroup_StopAndWait_ReturnsFalseOnTimeout(t *testing.T) {
	var group TaskGroup

	started := make(chan struct{})
	release := make(chan struct{})
	defer func() {
		close(release)
		require.True(t, group.StopAndWait(5*time.Second))
	}()

	require.True(t, group.Go(func() {
		close(started)
		<-release
	}))
	testsupport.RequireEventuallyClosed(t, started, 5*time.Second, time.Millisecond, "blocked task did not start")

	require.False(t, group.StopAndWait(20*time.Millisecond))
}

func TestTaskGroup_Go_ReturnsFalseAfterStopAndWait(t *testing.T) {
	var group TaskGroup
	require.True(t, group.StopAndWait(time.Second))

	ran := make(chan struct{}, 1)
	require.False(t, group.Go(func() {
		ran <- struct{}{}
	}))

	testsupport.RequireNeverReceive(t, ran, 50*time.Millisecond, time.Millisecond, "Go must not run fn after StopAndWait")
}

func TestTaskGroup_StopAndWait_Idempotent(t *testing.T) {
	tests := []struct {
		name    string
		runTask bool
	}{
		{
			name:    "zero value without tasks",
			runTask: false,
		},
		{
			name:    "after task completes",
			runTask: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var group TaskGroup
			if tt.runTask {
				done := make(chan struct{})
				require.True(t, group.Go(func() {
					close(done)
				}))
				testsupport.RequireEventuallyClosed(t, done, 5*time.Second, time.Millisecond, "task did not complete")
			}

			for range 3 {
				require.True(t, group.StopAndWait(time.Second))
			}
		})
	}
}

func TestTaskGroup_ConcurrentGoAndStopAndWait(t *testing.T) {
	for range 20 {
		var group TaskGroup
		var accepted atomic.Int32
		var completed atomic.Int32

		var start sync.WaitGroup
		start.Add(1)

		const workers = 32
		var callers sync.WaitGroup
		callers.Add(workers)
		for range workers {
			go func() {
				defer callers.Done()
				start.Wait()
				if group.Go(func() {
					time.Sleep(time.Millisecond)
					completed.Add(1)
				}) {
					accepted.Add(1)
				}
			}()
		}

		stopResult := make(chan bool, 1)
		go func() {
			start.Wait()
			time.Sleep(time.Millisecond)
			stopResult <- group.StopAndWait(5 * time.Second)
		}()

		start.Done()
		callers.Wait()

		got := testsupport.RequireEventuallyReceive(t, stopResult, 5*time.Second, time.Millisecond, "StopAndWait did not return")
		require.True(t, got)
		assert.Equal(t, accepted.Load(), completed.Load(), "every accepted task must finish before StopAndWait returns")
	}
}

func TestTaskGroup_StopAndWait_ZeroAndNegativeTimeout(t *testing.T) {
	t.Run("drained returns true immediately", func(t *testing.T) {
		var group TaskGroup
		require.True(t, group.StopAndWait(0))
		require.True(t, group.StopAndWait(-time.Second))
	})

	t.Run("running returns false immediately", func(t *testing.T) {
		var group TaskGroup
		started := make(chan struct{})
		release := make(chan struct{})
		defer func() {
			close(release)
			require.True(t, group.StopAndWait(5*time.Second))
		}()

		require.True(t, group.Go(func() {
			close(started)
			<-release
		}))
		testsupport.RequireEventuallyClosed(t, started, 5*time.Second, time.Millisecond, "task did not start")

		require.False(t, group.StopAndWait(0))
		require.False(t, group.StopAndWait(-time.Second))
	})
}

func TestTaskGroup_StopAndWait_RepeatedTimeoutsDoNotLeakGoroutines(t *testing.T) {
	var group TaskGroup
	started := make(chan struct{})
	release := make(chan struct{})
	defer func() {
		close(release)
		require.True(t, group.StopAndWait(5*time.Second))
	}()

	require.True(t, group.Go(func() {
		close(started)
		<-release
	}))
	testsupport.RequireEventuallyClosed(t, started, 5*time.Second, time.Millisecond, "task did not start")

	const calls = 50
	before := runtime.NumGoroutine()
	for range calls {
		require.False(t, group.StopAndWait(time.Millisecond))
	}
	after := runtime.NumGoroutine()
	assert.Less(t, after-before, 10, "repeated timed-out StopAndWait calls must not spawn leaked waiter goroutines")
}

func TestTaskGroup_Start_BeforeLaunchSynchronouslyAndSkipsAfterStop(t *testing.T) {
	t.Run("runs beforeLaunch synchronously while tracked before spawning fn", func(t *testing.T) {
		var group TaskGroup
		beforeRan := false
		fnRelease := make(chan struct{})
		fnDone := make(chan struct{})

		started := group.Start(func() {
			beforeRan = true
			assert.False(t, group.StopAndWait(0), "StopAndWait(0) must observe task as running during beforeLaunch")
		}, func() {
			<-fnRelease
			close(fnDone)
		})
		require.True(t, started)
		require.True(t, beforeRan, "beforeLaunch must complete before Start returns")

		require.False(t, group.StopAndWait(0), "StopAndWait(0) must return false while fn is running")
		close(fnRelease)
		require.True(t, group.StopAndWait(5*time.Second))
		testsupport.RequireEventuallyClosed(t, fnDone, 5*time.Second, time.Millisecond, "fn did not complete")
	})

	t.Run("skips beforeLaunch and fn once stopped", func(t *testing.T) {
		var group TaskGroup
		require.True(t, group.StopAndWait(0))

		beforeRan := false
		fnRan := make(chan struct{}, 1)
		started := group.Start(func() {
			beforeRan = true
		}, func() {
			fnRan <- struct{}{}
		})
		require.False(t, started)
		assert.False(t, beforeRan, "beforeLaunch must not run after StopAndWait")
		testsupport.RequireNeverReceive(t, fnRan, 50*time.Millisecond, time.Millisecond, "fn must not run after StopAndWait")
	})

	t.Run("releases running count if beforeLaunch panics", func(t *testing.T) {
		var group TaskGroup
		fnRan := make(chan struct{}, 1)

		require.PanicsWithValue(t, "boom", func() {
			group.Start(func() {
				panic("boom")
			}, func() {
				fnRan <- struct{}{}
			})
		})

		require.True(t, group.StopAndWait(0), "panic in beforeLaunch must not leak running count")
		testsupport.RequireNeverReceive(t, fnRan, 50*time.Millisecond, time.Millisecond, "fn must not run when beforeLaunch panics")
	})
}

func TestTaskGroup_NilGuards(t *testing.T) {
	t.Run("nil receiver", func(t *testing.T) {
		var group *TaskGroup
		beforeRan := false
		fnRan := false

		require.NotPanics(t, func() {
			assert.False(t, group.Start(func() { beforeRan = true }, func() { fnRan = true }))
			assert.False(t, group.Go(func() { fnRan = true }))
			assert.True(t, group.StopAndWait(time.Second))
			assert.True(t, group.StopAndWait(0))
		})
		assert.False(t, beforeRan, "beforeLaunch must not run on nil TaskGroup")
		assert.False(t, fnRan, "fn must not run on nil TaskGroup")
	})

	t.Run("nil fn", func(t *testing.T) {
		var group TaskGroup
		beforeRan := false

		require.NotPanics(t, func() {
			assert.False(t, group.Start(func() { beforeRan = true }, nil))
			assert.False(t, group.Go(nil))
		})
		assert.False(t, beforeRan, "beforeLaunch must not run when fn is nil")
		require.True(t, group.StopAndWait(0), "nil fn must not leave TaskGroup running count non-zero")
	})
}
