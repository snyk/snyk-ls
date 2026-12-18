/*
 * © 2023-2024 Snyk Limited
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

package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/snyk-ls/internal/testsupport"
)

func Test_StorageCallsRegisterCallbacksForKeys(t *testing.T) {
	called := make(chan bool, 1)
	callbacks := map[string]StorageCallbackFunc{}
	file := filepath.Join(t.TempDir(), testsupport.PathSafeTestName(t))
	myCallback := func(_ string, _ any) { called <- true }

	key := "test"
	value := "test"
	callbacks[key] = myCallback
	s, err := NewStorageWithCallbacks(WithCallbacks(callbacks), WithStorageFile(file))
	require.NoError(t, err)

	err = s.Set(key, value)

	require.NoError(t, err)
	require.Eventuallyf(t, func() bool {
		return <-called
	}, 5*time.Second, time.Millisecond, "callback was not called")
}

func Test_StorageCallsEmptyValueShouldCleanValueFromFile(t *testing.T) {
	called := make(chan bool, 1)
	callbacks := map[string]StorageCallbackFunc{}
	file := filepath.Join(t.TempDir(), testsupport.PathSafeTestName(t))
	myCallback := func(_ string, _ any) { called <- true }

	key := "test"
	value := "test"
	callbacks[key] = myCallback
	s, err := NewStorageWithCallbacks(WithCallbacks(callbacks), WithStorageFile(file))
	require.NoError(t, err)

	err = s.Set(key, value)

	require.NoError(t, err)
	require.Eventuallyf(t, func() bool {
		return <-called
	}, 5*time.Second, time.Millisecond, "callback was not called")

	content, err := os.ReadFile(file)
	require.NoError(t, err)
	require.Equal(t, "{\"test\":\"test\"}", string(content))

	err = s.Set(key, "")

	require.NoError(t, err)
	require.Eventuallyf(t, func() bool {
		return <-called
	}, 5*time.Second, time.Millisecond, "callback was not called")

	content, err = os.ReadFile(file)
	require.NoError(t, err)
	require.Equal(t, "{\"test\":\"\"}", string(content))
}

func Test_StorageCallsRegisterCallbacks_InvalidJsonContent_ShouldClean(t *testing.T) {
	called := make(chan bool, 1)
	callbacks := map[string]StorageCallbackFunc{}
	file := filepath.Join(t.TempDir(), testsupport.PathSafeTestName(t))
	err := os.WriteFile(file, []byte("{\"INTERNAL_OAUTH_TOKEN_STORAGE\":\"{\\\"access_token\\\":\\\"mytoken\\\",\\\"token_type\\\":\\\"bearer\\\",\\\"refresh_token\\\":\\\"myrefreshtoken\\\",\\\"expiry\\\":\\\"2024-10-01T21:43:26.209852+02:00\\\"}\"}\"snyk_token\":\"\"}"), 0644)
	assert.NoError(t, err)
	myCallback := func(_ string, _ any) { called <- true }

	key := "testKey"
	value := "testValue"
	callbacks[key] = myCallback
	s, err := NewStorageWithCallbacks(WithCallbacks(callbacks), WithStorageFile(file))
	require.NoError(t, err)

	err = s.Set(key, value)
	require.NoError(t, err)
	content, err := os.ReadFile(file)
	assert.NoError(t, err)
	assert.Equal(t, "{\"testKey\":\"testValue\"}", string(content))
	require.Eventuallyf(t, func() bool {
		return <-called
	}, 5*time.Second, time.Millisecond, "callback was not called")
}

func Test_WatchFileForWritesByOtherProcesses_FiresCallbackForValuesWrittenByAnotherStorage(t *testing.T) {
	file := filepath.Join(t.TempDir(), testsupport.PathSafeTestName(t))
	key := "token"
	received := make(chan any, 10)

	watcher, err := NewStorageWithCallbacks(WithStorageFile(file))
	require.NoError(t, err)
	watcher.RegisterCallback(key, func(_ string, value any) { received <- value })
	require.NoError(t, watcher.Set(key, "own"))
	testsupport.RequireEventuallyReceive(t, received, 5*time.Second, time.Millisecond, "callback was not called for the own write")

	other, err := NewStorageWithCallbacks(WithStorageFile(file))
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(t.Context())
	done := watcher.WatchFileForWritesByOtherProcesses(ctx, 10*time.Millisecond)
	t.Cleanup(func() {
		cancel()
		testsupport.RequireEventuallyClosed(t, done, 5*time.Second, time.Millisecond, "watcher goroutine did not exit")
	})

	require.NoError(t, other.Set(key, "external"))

	value := testsupport.RequireEventuallyReceive(t, received, 5*time.Second, time.Millisecond, "callback was not called for the external change")
	assert.Equal(t, "external", value)

	require.NoError(t, other.Set("unrelated", "value"))
	require.NoError(t, watcher.Set(key, "own again"))
	assert.Equal(t, "own again", testsupport.RequireEventuallyReceive(t, received, 5*time.Second, time.Millisecond, "callback was not called for the second own write"))

	select {
	case value := <-received:
		t.Fatalf("unexpected callback with value %v", value)
	case <-time.After(100 * time.Millisecond):
	}

	select {
	case <-done:
		t.Fatal("watcher goroutine exited before context cancellation")
	default:
	}

	cancel()
	testsupport.RequireEventuallyClosed(t, done, 5*time.Second, time.Millisecond, "watcher goroutine did not exit after context cancellation")
}

func Test_WatchFileForWritesByOtherProcesses_DoesNotFireForValuesPresentAtStart(t *testing.T) {
	file := filepath.Join(t.TempDir(), testsupport.PathSafeTestName(t))
	key := "token"
	require.NoError(t, os.WriteFile(file, []byte(`{"token":"existing"}`), 0644))

	received := make(chan any, 10)
	watcher, err := NewStorageWithCallbacks(WithStorageFile(file))
	require.NoError(t, err)
	watcher.RegisterCallback(key, func(_ string, value any) { received <- value })

	ctx, cancel := context.WithCancel(t.Context())
	done := watcher.WatchFileForWritesByOtherProcesses(ctx, 10*time.Millisecond)
	t.Cleanup(func() {
		cancel()
		testsupport.RequireEventuallyClosed(t, done, 5*time.Second, time.Millisecond, "watcher goroutine did not exit")
	})

	select {
	case value := <-received:
		t.Fatalf("unexpected callback with value %v", value)
	case <-time.After(100 * time.Millisecond):
	}

	other, err := NewStorageWithCallbacks(WithStorageFile(file))
	require.NoError(t, err)
	require.NoError(t, other.Set(key, "external"))

	value := testsupport.RequireEventuallyReceive(t, received, 5*time.Second, time.Millisecond, "callback was not called for the external change")
	assert.Equal(t, "external", value)
}

func Test_WatchFileForWritesByOtherProcesses_CanceledContextReturnsClosedChannel(t *testing.T) {
	file := filepath.Join(t.TempDir(), testsupport.PathSafeTestName(t))
	require.NoError(t, os.WriteFile(file, []byte(`{"token":"existing"}`), 0o644))

	watcher, err := NewStorageWithCallbacks(WithStorageFile(file))
	require.NoError(t, err)
	watcher.RegisterCallback("token", func(_ string, _ any) {})

	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()

	done := watcher.WatchFileForWritesByOtherProcesses(canceledCtx, 10*time.Millisecond)

	select {
	case _, ok := <-done:
		require.False(t, ok, "done channel must be closed immediately for a canceled context")
	default:
		t.Fatal("expected done channel to be closed immediately for a canceled context")
	}

	s := watcher.(*storage)
	s.mutex.RLock()
	_, remembered := s.valuesKnownToThisProcess["token"]
	s.mutex.RUnlock()
	assert.False(t, remembered, "rememberCurrentValues must not run when context is already canceled")
}

func Test_ParallelFileLocking(t *testing.T) {
	if !flockEnforced(t) {
		t.Skip("Skipping: filesystem does not enforce exclusive file locks (overlay fs)")
	}
	t.Run("should respect locking order", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), testsupport.PathSafeTestName(t))
		err := os.MkdirAll(filepath.Dir(file), 0755)
		require.NoError(t, err)
		err = os.WriteFile(file, []byte("{}"), 0644)
		require.NoError(t, err)

		// we should not get concurrent writes to the backing map here
		var parallelism = 100
		for i := 0; i < parallelism; i++ {
			go func(count int) {
				cut, _ := NewStorageWithCallbacks(WithStorageFile(file))

				lockErr := cut.Lock(t.Context(), time.Millisecond)
				require.NoError(t, lockErr)
				defer func() {
					unlockErr := cut.Unlock()
					require.NoError(t, unlockErr)
				}()

				err = cut.Set(fmt.Sprintf("test-%d", count), count)
				require.NoError(t, err)
			}(i)
		}

		assert.Eventually(t, func() bool {
			bytes, readErr := os.ReadFile(file)
			if readErr != nil {
				return false
			}
			var result map[string]any
			unmarshalErr := json.Unmarshal(bytes, &result)
			if unmarshalErr != nil {
				return false
			}

			return parallelism == len(result)
		}, time.Second*time.Duration(parallelism), time.Millisecond)
	})
}
