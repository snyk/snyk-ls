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
	"sync"
	"time"
)

// TaskGroup tracks background goroutines and supports a bounded drain on shutdown.
// The zero value is ready for concurrent use.
type TaskGroup struct {
	mu      sync.Mutex
	stopped bool
	running int
	done    chan struct{}
}

// Start runs beforeLaunch synchronously (if non-nil) and spawns fn in a tracked
// goroutine unless StopAndWait has already been called.
func (g *TaskGroup) Start(beforeLaunch func(), fn func()) bool {
	if g == nil || fn == nil {
		return false
	}
	g.mu.Lock()
	if g.stopped {
		g.mu.Unlock()
		return false
	}
	g.running++
	g.mu.Unlock()

	launched := false
	defer func() {
		if !launched {
			g.finish()
		}
	}()
	if beforeLaunch != nil {
		beforeLaunch()
	}
	launched = true
	go func() {
		defer g.finish()
		fn()
	}()
	return true
}

// Go launches fn in a tracked goroutine unless StopAndWait has already been called.
func (g *TaskGroup) Go(fn func()) bool {
	return g.Start(nil, fn)
}

func (g *TaskGroup) finish() {
	g.mu.Lock()
	g.running--
	if g.stopped && g.running == 0 && g.done != nil {
		close(g.done)
		g.done = nil
	}
	g.mu.Unlock()
}

// StopAndWait rejects future Start/Go calls and waits up to timeout for running tasks to finish.
func (g *TaskGroup) StopAndWait(timeout time.Duration) bool {
	if g == nil {
		return true
	}
	g.mu.Lock()
	g.stopped = true
	if g.running == 0 {
		g.mu.Unlock()
		return true
	}
	if g.done == nil {
		g.done = make(chan struct{})
	}
	done := g.done
	g.mu.Unlock()

	if timeout <= 0 {
		return false
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}
