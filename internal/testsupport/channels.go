/*
 * © 2025 Snyk Limited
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
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// These helpers use direct select + time.NewTimer instead of require.Eventually /
// require.Never because testify spawns unjoined per-tick goroutines that can
// outlive waitFor and steal subsequent channel values.

type testingHelperT interface {
	require.TestingT
	Helper()
}

// RequireEventuallyReceive waits up to waitFor for ch to yield a value, failing
// if ch is closed first or the timeout expires. The tick parameter is unused
// and kept for signature compatibility.
func RequireEventuallyReceive[T any](t *testing.T, ch <-chan T, waitFor, _ time.Duration, msgAndArgs ...any) T {
	t.Helper()
	return requireEventuallyReceive(t, ch, waitFor, msgAndArgs...)
}

func requireEventuallyReceive[T any](t testingHelperT, ch <-chan T, waitFor time.Duration, msgAndArgs ...any) T {
	t.Helper()

	select {
	case v, ok := <-ch:
		if !ok {
			require.Fail(t, "Channel was closed before receiving a value", msgAndArgs...)
		}
		return v
	default:
	}

	if waitFor <= 0 {
		require.Fail(t, "Condition never satisfied", msgAndArgs...)
		var zero T
		return zero
	}

	timer := time.NewTimer(waitFor)
	defer timer.Stop()

	select {
	case v, ok := <-ch:
		if !ok {
			require.Fail(t, "Channel was closed before receiving a value", msgAndArgs...)
		}
		return v
	case <-timer.C:
		require.Fail(t, "Condition never satisfied", msgAndArgs...)
		var zero T
		return zero
	}
}

// RequireEventuallyClosed asserts that ch is closed within waitFor, draining
// any buffered or in-flight values until close. The tick parameter is unused
// and kept for signature compatibility.
func RequireEventuallyClosed[T any](t *testing.T, ch <-chan T, waitFor, _ time.Duration, msgAndArgs ...any) {
	t.Helper()
	requireEventuallyClosed(t, ch, waitFor, msgAndArgs...)
}

func requireEventuallyClosed[T any](t testingHelperT, ch <-chan T, waitFor time.Duration, msgAndArgs ...any) {
	t.Helper()

	// Bound the pre-timer drain so a continuous producer refilling ch faster than it drains cannot loop forever.
drain:
	for range cap(ch) + 1 {
		select {
		case _, ok := <-ch:
			if !ok {
				return
			}
		default:
			break drain
		}
	}

	if waitFor <= 0 {
		require.Fail(t, "Condition never satisfied", msgAndArgs...)
		return
	}

	timer := time.NewTimer(waitFor)
	defer timer.Stop()

	for {
		select {
		case <-timer.C:
			require.Fail(t, "Condition never satisfied", msgAndArgs...)
			return
		default:
		}

		select {
		case _, ok := <-ch:
			if !ok {
				return
			}
		case <-timer.C:
			require.Fail(t, "Condition never satisfied", msgAndArgs...)
			return
		}
	}
}

// RequireNeverReceive asserts that ch does not receive a value within waitFor.
// Returns immediately without failing if ch is closed. The tick parameter is
// unused and kept for signature compatibility.
func RequireNeverReceive[T any](t *testing.T, ch <-chan T, waitFor, _ time.Duration, msgAndArgs ...any) {
	t.Helper()
	requireNeverReceive(t, ch, waitFor, msgAndArgs...)
}

func requireNeverReceive[T any](t testingHelperT, ch <-chan T, waitFor time.Duration, msgAndArgs ...any) {
	t.Helper()

	select {
	case _, ok := <-ch:
		if ok {
			require.Fail(t, "Condition satisfied", msgAndArgs...)
		}
		return
	default:
	}

	if waitFor <= 0 {
		return
	}

	timer := time.NewTimer(waitFor)
	defer timer.Stop()

	select {
	case _, ok := <-ch:
		if ok {
			require.Fail(t, "Condition satisfied", msgAndArgs...)
		}
	case <-timer.C:
	}
}
