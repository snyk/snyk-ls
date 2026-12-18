/*
 * © 2022-2026 Snyk Limited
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

package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/creachadair/jrpc2"
	"github.com/creachadair/jrpc2/channel"
	"github.com/creachadair/jrpc2/handler"
	"github.com/rs/zerolog"
	"github.com/shirou/gopsutil/process"
	sglsp "github.com/sourcegraph/go-lsp"

	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/ui"
	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/snyk-ls/application/codeaction"
	"github.com/snyk/snyk-ls/application/config"
	"github.com/snyk/snyk-ls/application/di"
	"github.com/snyk/snyk-ls/application/watcher"
	"github.com/snyk/snyk-ls/domain/ide/codelens"
	"github.com/snyk/snyk-ls/domain/ide/command"
	"github.com/snyk/snyk-ls/domain/ide/converter"
	"github.com/snyk/snyk-ls/domain/ide/hover"
	"github.com/snyk/snyk-ls/domain/ide/treeview"
	"github.com/snyk/snyk-ls/domain/ide/workspace"
	"github.com/snyk/snyk-ls/domain/scanstates"
	"github.com/snyk/snyk-ls/domain/snyk"
	"github.com/snyk/snyk-ls/domain/snyk/persistence"
	scanner2 "github.com/snyk/snyk-ls/domain/snyk/scanner"
	"github.com/snyk/snyk-ls/infrastructure/authentication"
	"github.com/snyk/snyk-ls/infrastructure/cli/cli_constants"
	"github.com/snyk/snyk-ls/infrastructure/cli/install"
	"github.com/snyk/snyk-ls/infrastructure/featureflag"
	"github.com/snyk/snyk-ls/infrastructure/learn"
	ctx2 "github.com/snyk/snyk-ls/internal/context"
	"github.com/snyk/snyk-ls/internal/data_structure"
	"github.com/snyk/snyk-ls/internal/folderconfig"
	noti "github.com/snyk/snyk-ls/internal/notification"
	er "github.com/snyk/snyk-ls/internal/observability/error_reporting"
	"github.com/snyk/snyk-ls/internal/progress"
	storage2 "github.com/snyk/snyk-ls/internal/storage"
	"github.com/snyk/snyk-ls/internal/types"
	"github.com/snyk/snyk-ls/internal/uri"
	"github.com/snyk/snyk-ls/internal/user_interface"
	"github.com/snyk/snyk-ls/internal/util"
)

// backgroundInit hands the background scanner-init lifecycle (IDE-2181) from
// initializedHandler, which launches the heavy init in a goroutine, to
// shutdownHandler, which must cancel and await it before disposing the notifier/
// tree-emitter/timers it uses. It is per-server, so parallel servers in one process
// cannot cancel each other's init goroutine.
type backgroundInit struct {
	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
}

func (b *backgroundInit) setInit(cancel context.CancelFunc, done chan struct{}) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.cancel, b.done = cancel, done
}

func (b *backgroundInit) get() (cancel context.CancelFunc, done chan struct{}) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.cancel, b.done
}

type scanWaiter interface {
	WaitForScans(timeout time.Duration) bool
}

type backgroundTasks struct {
	mu      sync.Mutex
	stopped bool
	wg      sync.WaitGroup
	dones   []<-chan struct{}
}

func (t *backgroundTasks) goTask(fn func()) {
	t.mu.Lock()
	if t.stopped {
		t.mu.Unlock()
		return
	}
	t.wg.Add(1)
	t.mu.Unlock()
	go func() {
		defer t.wg.Done()
		fn()
	}()
}

func (t *backgroundTasks) startWatched(start func() <-chan struct{}) {
	t.mu.Lock()
	if t.stopped {
		t.mu.Unlock()
		return
	}
	t.wg.Add(1)
	t.mu.Unlock()
	defer t.wg.Done()

	done := start()
	if done == nil {
		return
	}
	t.mu.Lock()
	t.dones = append(t.dones, done)
	t.mu.Unlock()
}

func (t *backgroundTasks) wait(timeout time.Duration) bool {
	t.mu.Lock()
	t.stopped = true
	t.mu.Unlock()

	allDone := make(chan struct{})
	go func() {
		t.wg.Wait()
		t.mu.Lock()
		dones := t.dones
		t.mu.Unlock()
		for _, ch := range dones {
			<-ch
		}
		close(allDone)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-allDone:
		return true
	case <-timer.C:
		return false
	}
}

// backgroundInitShutdownTimeout bounds how long shutdown waits for the background
// scanner-init goroutine to observe cancellation and finish before it disposes shared
// state anyway. Canceling the init context should make Init unwind promptly; the bound
// only guards against an init path that does not honor cancellation.
const backgroundInitShutdownTimeout = 5 * time.Second

func Start(engine workflow.Engine, tokenService *config.TokenServiceImpl) {
	var srv *jrpc2.Server
	conf := engine.GetConfiguration()

	handlers := handler.Map{}
	srv = jrpc2.NewServer(handlers, &jrpc2.ServerOptions{
		Logger: func(text string) {
			engine.GetLogger().Trace().Str("method", "jrpc-server").Msg(text)
		},
		RPCLog:      RPCLogger{engine.GetLogger()},
		AllowPush:   true,
		Concurrency: 0, // set concurrency to < 1 causes initialization with number of cores
	})

	config.SetupLogging(engine, tokenService, srv)
	logger := engine.GetLogger()
	startLogger := logger.With().Str("method", "server.Start").Logger()
	deps := di.Init(engine, tokenService)

	// Bars must come from the server-scoped Tracker, whose channel
	// createProgressListener drains; an undrained channel fills up and then
	// blocks the reporting workflow forever.
	engine.SetUserInterface(user_interface.NewLsUserInterface(
		user_interface.WithLogger(logger),
		user_interface.WithProgressBarFactory(func() ui.ProgressBar { return deps.ProgressTracker.New(false) })))

	initHandlers(srv, handlers, conf, engine, logger, deps)

	startLogger.Info().Msg("Starting up Language Server...")
	srv = srv.Start(channel.LSP(os.Stdin, os.Stdout))
	status := srv.WaitStatus()
	if status.Err != nil {
		startLogger.Err(status.Err).Msg("server stopped because of error")
	} else {
		startLogger.Debug().Msgf("server stopped gracefully stopped=%v closed=%v", status.Stopped, status.Closed)
	}
}

// validateMandatoryDeps returns an error if any mandatory DI dependency is nil.
// All deps in this list are always created by di.Init and di.TestInit; a nil value
// means the server was started with broken wiring and cannot function correctly.
// Nil-ness is evaluated here, at the call site, on the statically typed field —
// never on a value boxed into an `any`, where a nil concrete pointer yields a
// non-nil interface and slips through the check.
func validateMandatoryDeps(deps di.Dependencies) error {
	checks := []struct {
		name    string
		present bool
	}{
		{"ConfigResolver", deps.ConfigResolver != nil},
		{"AuthenticationService", deps.AuthenticationService != nil},
		{"LdxSyncService", deps.LdxSyncService != nil},
		{"Notifier", deps.Notifier != nil},
		{"FeatureFlagService", deps.FeatureFlagService != nil},
		{"ErrorReporter", deps.ErrorReporter != nil},
		{"LearnService", deps.LearnService != nil},
		{"Scanner", deps.Scanner != nil},
		{"HoverService", deps.HoverService != nil},
		{"ScanNotifier", deps.ScanNotifier != nil},
		{"ScanPersister", deps.ScanPersister != nil},
		{"ScanStateAggregator", deps.ScanStateAggregator != nil},
		{"FileWatcher", deps.FileWatcher != nil},
		{"CodeActionService", deps.CodeActionService != nil},
		{"CommandService", deps.CommandService != nil},
		{"ProgressTracker", deps.ProgressTracker != nil},
		{"ScanCancel", deps.ScanCancel != nil},
	}
	for _, c := range checks {
		if !c.present {
			return fmt.Errorf("snyk-ls: mandatory DI dependency missing: %s", c.name)
		}
	}
	return nil
}

// withContext wraps a jrpc2.Handler to inject logger, configuration, engine,
// and all handler dependencies into the context so that handlers can read them
// from ctx rather than reaching for package-level di.* globals.
// If any mandatory dependency is nil, it returns a jrpc2 error to the client
// and stops the server — a server with broken DI wiring cannot function correctly.
func withContext(
	h jrpc2.Handler,
	logger *zerolog.Logger,
	conf configuration.Configuration,
	engine workflow.Engine,
	deps di.Dependencies,
	srv *jrpc2.Server,
) jrpc2.Handler {
	var stopOnce sync.Once
	// stop closes over logger, stopOnce, and srv — no parameters needed.
	stop := func(reason string) {
		logger.Error().Str("reason", reason).Msg("stopping server")
		if srv != nil {
			// stopOnce ensures only one Stop() goroutine per handler registration.
			// The 100ms delay gives jrpc2 time to transmit the error response before
			// the channel closes; best-effort on a fast local transport.
			stopOnce.Do(func() {
				go func() {
					time.Sleep(100 * time.Millisecond)
					srv.Stop()
				}()
			})
		}
	}
	return func(ctx context.Context, req *jrpc2.Request) (res any, rerr error) {
		// Single enforcement point for all failure modes: both explicit dep
		// validation and synchronous panics in h's call stack are caught here,
		// converted to a jrpc2 error (returned to the LSP client) and trigger
		// server stop. Panics in goroutines launched by h are not covered.
		defer func() {
			if r := recover(); r != nil {
				rerr = fmt.Errorf("snyk-ls: internal server error: %v", r)
				logger.Error().Str("stack", string(debug.Stack())).Msg(rerr.Error())
				stop(rerr.Error())
			}
		}()
		if err := validateMandatoryDeps(deps); err != nil {
			stop(err.Error())
			return nil, err
		}
		ctx = ctx2.NewContextWithLogger(ctx, logger)
		ctxDeps := make(map[string]any)
		ctxDeps[ctx2.DepConfiguration] = conf
		ctxDeps[ctx2.DepEngine] = engine
		injectCoreServicesIntoMap(ctxDeps, deps)
		injectScanServicesIntoMap(ctxDeps, deps)
		ctx = ctx2.NewContextWithDependencies(ctx, ctxDeps)
		res, rerr = h(ctx, req)
		return
	}
}

// injectCoreServicesIntoMap and injectScanServicesIntoMap together inject all
// di.Dependencies fields into the context dep map. The split is purely to keep
// each function's cyclomatic complexity below the gocyclo limit (15); it does
// not reflect a semantic boundary between the services.
func injectCoreServicesIntoMap(m map[string]any, deps di.Dependencies) {
	if deps.ConfigResolver != nil {
		m[ctx2.DepConfigResolver] = deps.ConfigResolver
	}
	if deps.AuthenticationService != nil {
		m[ctx2.DepAuthService] = deps.AuthenticationService
	}
	if deps.LdxSyncService != nil {
		m[ctx2.DepLdxSyncService] = deps.LdxSyncService
	}
	if deps.Notifier != nil {
		m[ctx2.DepNotifier] = deps.Notifier
	}
	if deps.InlineValueProvider != nil {
		m[ctx2.DepInlineValueProvider] = deps.InlineValueProvider
	}
	if deps.ErrorReporter != nil {
		m[ctx2.DepErrorReporter] = deps.ErrorReporter
	}
	m[ctx2.DepCodeActionService] = deps.CodeActionService
	if deps.FeatureFlagService != nil {
		m[ctx2.DepFeatureFlagService] = deps.FeatureFlagService
	}
	if deps.LearnService != nil {
		m[ctx2.DepLearnService] = deps.LearnService
	}
	if deps.FileWatcher != nil {
		m[ctx2.DepFileWatcher] = deps.FileWatcher
	}
	if deps.TreeEmitter != nil {
		m[ctx2.DepTreeEmitter] = deps.TreeEmitter
	}
	if deps.CommandService != nil {
		m[ctx2.DepCommandService] = deps.CommandService
	}
	if deps.ProgressTracker != nil {
		m[ctx2.DepProgressTracker] = deps.ProgressTracker
	}
}

func injectScanServicesIntoMap(m map[string]any, deps di.Dependencies) {
	if deps.Scanner != nil {
		m[ctx2.DepScanners] = deps.Scanner
	}
	if deps.HoverService != nil {
		m[ctx2.DepHoverService] = deps.HoverService
	}
	if deps.ScanPersister != nil {
		m[ctx2.DepScanPersister] = deps.ScanPersister
	}
	if deps.ScanNotifier != nil {
		m[ctx2.DepScanNotifier] = deps.ScanNotifier
	}
	if deps.ScanStateAggregator != nil {
		m[ctx2.DepScanStateAggregator] = deps.ScanStateAggregator
	}
}

const textDocumentDidOpenOperation = "textDocument/didOpen"

const textDocumentDidSaveOperation = "textDocument/didSave"

func initHandlers(srv *jrpc2.Server, handlers handler.Map, conf configuration.Configuration, engine workflow.Engine, logger *zerolog.Logger, deps di.Dependencies) {
	enrich := func(h jrpc2.Handler) jrpc2.Handler {
		return withContext(h, logger, conf, engine, deps, srv)
	}
	// progressStopChan is per-server: only this server's shutdown handler can stop
	// this server's progress listener, preventing cross-test signal interference.
	progressStopChan := make(chan bool, 1)
	// scanCtx/scanCancel are owned by the DI Dependencies so the same server-lifetime
	// context is shared by initHandlers, initializedHandler, and shutdownHandler
	// without passing it through multiple closures [IDE-2036 Decision D1].
	scanCtx := deps.ScanCtx
	scanCancel := deps.ScanCancel
	bgInit := &backgroundInit{}
	bgTasks := &backgroundTasks{}
	handlers["initialize"] = enrich(initializeHandler(conf, engine, srv, progressStopChan, scanCtx, bgTasks))
	handlers["initialized"] = enrich(initializedHandler(conf, engine, srv, scanCtx, bgInit, bgTasks))
	var onFileChange func(types.FilePath)
	if deps.RemediationNotifier != nil {
		onFileChange = deps.RemediationNotifier.InvalidateFile
	}
	handlers["textDocument/didChange"] = enrich(textDocumentDidChangeHandler(conf, onFileChange))
	handlers["textDocument/didClose"] = enrich(noOpHandler())
	handlers[textDocumentDidOpenOperation] = enrich(textDocumentDidOpenHandler(conf))
	handlers[textDocumentDidSaveOperation] = enrich(textDocumentDidSaveHandler(conf, onFileChange, scanCtx, bgTasks))
	handlers["textDocument/hover"] = enrich(textDocumentHover())
	handlers["textDocument/codeAction"] = enrich(textDocumentCodeActionHandler(logger, deps.CodeActionService))
	handlers["textDocument/codeLens"] = enrich(codeLensHandler())
	handlers["textDocument/inlineValue"] = enrich(textDocumentInlineValueHandler())
	handlers["textDocument/willSave"] = enrich(noOpHandler())
	handlers["textDocument/willSaveWaitUntil"] = enrich(noOpHandler())
	handlers["codeAction/resolve"] = enrich(codeActionResolveHandler(logger, deps.CodeActionService, srv))
	handlers["shutdown"] = enrich(shutdownHandler(conf, progressStopChan, scanCancel, deps.TreeEmitter, bgInit, bgTasks))
	handlers["exit"] = enrich(exitHandler(srv))
	handlers["workspace/didChangeWorkspaceFolders"] = enrich(workspaceDidChangeWorkspaceFoldersHandler(conf, engine, srv, scanCtx, bgTasks))
	handlers["workspace/willDeleteFiles"] = enrich(workspaceWillDeleteFilesHandler(conf))
	handlers["workspace/didChangeConfiguration"] = enrich(workspaceDidChangeConfiguration(conf, srv))
	handlers["window/workDoneProgress/cancel"] = enrich(windowWorkDoneProgressCancelHandler(conf))
	handlers["workspace/executeCommand"] = enrich(executeCommandHandler(srv))
	handlers["$/cancelRequest"] = cancelRequestHandler(srv)
	handlers["textDocument/diagnostic"] = enrich(textDocumentDiagnosticHandler(conf))
	handlers["workspace/diagnostic"] = enrich(workspaceDiagnosticHandler(conf))
}

func authenticationServiceFromContext(ctx context.Context) (authentication.AuthenticationService, bool) {
	deps, ok := ctx2.DependenciesFromContext(ctx)
	if !ok {
		return nil, false
	}
	authService, ok := deps[ctx2.DepAuthService].(authentication.AuthenticationService)
	return authService, ok
}

func mustAuthenticationServiceFromContext(ctx context.Context) authentication.AuthenticationService {
	svc, ok := authenticationServiceFromContext(ctx)
	if !ok {
		panic("AuthenticationService missing from context")
	}
	return svc
}

func ldxSyncServiceFromContext(ctx context.Context) (command.LdxSyncService, bool) {
	deps, ok := ctx2.DependenciesFromContext(ctx)
	if !ok {
		return nil, false
	}
	ldxSyncService, ok := deps[ctx2.DepLdxSyncService].(command.LdxSyncService)
	return ldxSyncService, ok
}

func mustLdxSyncServiceFromContext(ctx context.Context) command.LdxSyncService {
	ldxSyncService, ok := ldxSyncServiceFromContext(ctx)
	if !ok {
		panic("LDX-Sync service missing from context")
	}
	return ldxSyncService
}

func notifierFromContext(ctx context.Context) (noti.Notifier, bool) {
	deps, ok := ctx2.DependenciesFromContext(ctx)
	if !ok {
		return nil, false
	}
	notifier, ok := deps[ctx2.DepNotifier].(noti.Notifier)
	return notifier, ok
}

func mustNotifierFromContext(ctx context.Context) noti.Notifier {
	notifier, ok := notifierFromContext(ctx)
	if !ok {
		panic("Notifier missing from context")
	}
	return notifier
}

func inlineValueProviderFromContext(ctx context.Context) (snyk.InlineValueProvider, bool) {
	deps, ok := ctx2.DependenciesFromContext(ctx)
	if !ok {
		return nil, false
	}
	p, ok := deps[ctx2.DepInlineValueProvider].(snyk.InlineValueProvider)
	return p, ok
}

func fileWatcherFromContext(ctx context.Context) (*watcher.FileWatcher, bool) {
	deps, ok := ctx2.DependenciesFromContext(ctx)
	if !ok {
		return nil, false
	}
	fw, ok := deps[ctx2.DepFileWatcher].(*watcher.FileWatcher)
	return fw, ok
}

func mustFileWatcherFromContext(ctx context.Context) *watcher.FileWatcher {
	fw, ok := fileWatcherFromContext(ctx)
	if !ok {
		panic("FileWatcher missing from context")
	}
	return fw
}

func errorReporterFromContext(ctx context.Context) (er.ErrorReporter, bool) {
	deps, ok := ctx2.DependenciesFromContext(ctx)
	if !ok {
		return nil, false
	}
	reporter, ok := deps[ctx2.DepErrorReporter].(er.ErrorReporter)
	return reporter, ok
}

func mustErrorReporterFromContext(ctx context.Context) er.ErrorReporter {
	reporter, ok := errorReporterFromContext(ctx)
	if !ok {
		panic("ErrorReporter missing from context")
	}
	return reporter
}

func hoverServiceFromContext(ctx context.Context) (hover.Service, bool) {
	deps, ok := ctx2.DependenciesFromContext(ctx)
	if !ok {
		return nil, false
	}
	svc, ok := deps[ctx2.DepHoverService].(hover.Service)
	return svc, ok
}

func mustHoverServiceFromContext(ctx context.Context) hover.Service {
	svc, ok := hoverServiceFromContext(ctx)
	if !ok {
		panic("HoverService missing from context")
	}
	return svc
}

func scannerFromContext(ctx context.Context) (scanner2.Scanner, bool) {
	deps, ok := ctx2.DependenciesFromContext(ctx)
	if !ok {
		return nil, false
	}
	s, ok := deps[ctx2.DepScanners].(scanner2.Scanner)
	return s, ok
}

func mustScannerFromContext(ctx context.Context) scanner2.Scanner {
	s, ok := scannerFromContext(ctx)
	if !ok {
		panic("Scanner missing from context")
	}
	return s
}

func scanPersisterFromContext(ctx context.Context) (persistence.ScanSnapshotPersister, bool) {
	deps, ok := ctx2.DependenciesFromContext(ctx)
	if !ok {
		return nil, false
	}
	sp, ok := deps[ctx2.DepScanPersister].(persistence.ScanSnapshotPersister)
	return sp, ok
}

func mustScanPersisterFromContext(ctx context.Context) persistence.ScanSnapshotPersister {
	sp, ok := scanPersisterFromContext(ctx)
	if !ok {
		panic("ScanPersister missing from context")
	}
	return sp
}

func scanNotifierFromContext(ctx context.Context) (scanner2.ScanNotifier, bool) {
	deps, ok := ctx2.DependenciesFromContext(ctx)
	if !ok {
		return nil, false
	}
	sn, ok := deps[ctx2.DepScanNotifier].(scanner2.ScanNotifier)
	return sn, ok
}

func featureFlagServiceFromContext(ctx context.Context) (featureflag.Service, bool) {
	deps, ok := ctx2.DependenciesFromContext(ctx)
	if !ok {
		return nil, false
	}
	svc, ok := deps[ctx2.DepFeatureFlagService].(featureflag.Service)
	return svc, ok
}

func mustFeatureFlagServiceFromContext(ctx context.Context) featureflag.Service {
	svc, ok := featureFlagServiceFromContext(ctx)
	if !ok {
		panic("FeatureFlagService missing from context")
	}
	return svc
}

func learnServiceFromContext(ctx context.Context) (learn.Service, bool) {
	deps, ok := ctx2.DependenciesFromContext(ctx)
	if !ok {
		return nil, false
	}
	svc, ok := deps[ctx2.DepLearnService].(learn.Service)
	return svc, ok
}

func mustLearnServiceFromContext(ctx context.Context) learn.Service {
	svc, ok := learnServiceFromContext(ctx)
	if !ok {
		panic("LearnService missing from context")
	}
	return svc
}

func scanStateAggregatorFromContext(ctx context.Context) (scanstates.Aggregator, bool) {
	deps, ok := ctx2.DependenciesFromContext(ctx)
	if !ok {
		return nil, false
	}
	agg, ok := deps[ctx2.DepScanStateAggregator].(scanstates.Aggregator)
	return agg, ok
}

func mustScanStateAggregatorFromContext(ctx context.Context) scanstates.Aggregator {
	agg, ok := scanStateAggregatorFromContext(ctx)
	if !ok {
		panic("ScanStateAggregator missing from context")
	}
	return agg
}

func configResolverFromContext(ctx context.Context) (types.ConfigResolverInterface, bool) {
	return ctx2.ConfigResolverFromContext(ctx)
}

func mustConfigResolverFromContext(ctx context.Context) types.ConfigResolverInterface {
	cr, ok := configResolverFromContext(ctx)
	if !ok {
		panic("ConfigResolver missing from context")
	}
	return cr
}

func commandServiceFromContext(ctx context.Context) (types.CommandService, bool) {
	deps, ok := ctx2.DependenciesFromContext(ctx)
	if !ok {
		return nil, false
	}
	svc, ok := deps[ctx2.DepCommandService].(types.CommandService)
	return svc, ok
}

func mustCommandServiceFromContext(ctx context.Context) types.CommandService {
	svc, ok := commandServiceFromContext(ctx)
	if !ok {
		panic("CommandService missing from context")
	}
	return svc
}

func progressTrackerFromContext(ctx context.Context) (*progress.Tracker, bool) {
	deps, ok := ctx2.DependenciesFromContext(ctx)
	if !ok {
		return nil, false
	}
	tracker, ok := deps[ctx2.DepProgressTracker].(*progress.Tracker)
	return tracker, ok
}

func mustProgressTrackerFromContext(ctx context.Context) *progress.Tracker {
	tracker, ok := progressTrackerFromContext(ctx)
	if !ok {
		panic("ProgressTracker missing from context")
	}
	return tracker
}

func textDocumentDidChangeHandler(conf configuration.Configuration, onFileChange func(types.FilePath)) jrpc2.Handler {
	return handler.New(func(ctx context.Context, params sglsp.DidChangeTextDocumentParams) (any, error) {
		logger := ctx2.LoggerFromContext(ctx).With().Str("method", "TextDocumentDidChangeHandler").Logger()
		pathFromUri := uri.PathFromUri(params.TextDocument.URI)
		logger.Trace().Msgf("RECEIVING for %s", pathFromUri)

		folder := config.GetWorkspace(conf).GetFolderContaining(pathFromUri)
		if folder == nil {
			logger.Warn().Msg(string("No folder found for file " + pathFromUri))
			return nil, nil
		}

		if !folder.IsTrusted() {
			logger.Warn().Msg(string("folder not trusted for file " + pathFromUri))
			return nil, nil
		}

		mustFileWatcherFromContext(ctx).SetFileAsChanged(params.TextDocument.URI)
		if onFileChange != nil {
			onFileChange(pathFromUri)
		}

		return nil, nil
	})
}

// WorkspaceWillDeleteFilesHandler handles the workspace/willDeleteFiles message that's raised by the client
// when files are deleted
func workspaceWillDeleteFilesHandler(conf configuration.Configuration) jrpc2.Handler {
	return handler.New(func(ctx context.Context, params types.DeleteFilesParams) (any, error) {
		w := config.GetWorkspace(conf)
		for _, file := range params.Files {
			pathFromUri := types.PathKey(uri.PathFromUri(file.Uri))

			// Instead of branching whether it's a file or a folder, we'll attempt to remove both and the redundant case
			// will be a no-op
			w.RemoveFolder(pathFromUri)
			w.DeleteFile(pathFromUri)
		}
		return nil, nil
	})
}

func codeLensHandler() jrpc2.Handler {
	return handler.New(func(ctx context.Context, params sglsp.CodeLensParams) ([]sglsp.CodeLens, error) {
		logger := ctx2.LoggerFromContext(ctx)
		logger.Debug().Str("method", "CodeLensHandler").Msg("RECEIVING")

		conf, ok := ctx2.ConfigurationFromContext(ctx)
		if !ok {
			return []sglsp.CodeLens{}, nil
		}
		lenses := codelens.GetFor(conf, logger, uri.PathFromUri(params.TextDocument.URI))

		isDirtyFile := mustFileWatcherFromContext(ctx).IsDirty(params.TextDocument.URI)

		defer logger.Debug().Str("method", "CodeLensHandler").
			Bool("isDirtyFile", isDirtyFile).
			Int("lensCount", len(lenses)).
			Msg("SENDING")

		if !isDirtyFile {
			return lenses, nil
		}
		return nil, nil
	})
}

func workspaceDidChangeWorkspaceFoldersHandler(conf configuration.Configuration, engine workflow.Engine, srv *jrpc2.Server, scanCtx context.Context, bgTasks *backgroundTasks) jrpc2.Handler { //nolint:revive // scanCtx follows stdlib convention for context parameters passed by value
	return handler.New(func(ctx context.Context, params types.DidChangeWorkspaceFoldersParams) (any, error) {
		// The context provided by the JSON-RPC server is canceled once a new message is being processed,
		// so we don't want to propagate it to functions that start background operations.
		// Use the server-lifetime scanCtx instead of context.Background() so that all
		// background work started here (config refresh, folder init, and scans) respects
		// the shutdown cancel signal and does not leak goroutines or file handles [IDE-2036].
		logger := ctx2.LoggerFromContext(ctx).With().Str("method", "WorkspaceDidChangeWorkspaceFoldersHandler").Logger()

		logger.Info().Msg("RECEIVING")
		defer logger.Info().Msg("SENDING")
		changedFolders := config.GetWorkspace(conf).ChangeWorkspaceFolders(params)

		authService := mustAuthenticationServiceFromContext(ctx)
		notifier := mustNotifierFromContext(ctx)
		ldxSyncSvc := mustLdxSyncServiceFromContext(ctx)
		scanPersister := mustScanPersisterFromContext(ctx)
		scanStateAgg := mustScanStateAggregatorFromContext(ctx)
		featureFlags := mustFeatureFlagServiceFromContext(ctx)
		configResolver := mustConfigResolverFromContext(ctx)

		if authService.IsAuthenticated() {
			ldxSyncSvc.RefreshConfigFromLdxSync(scanCtx, conf, engine, &logger, changedFolders, notifier)
		}

		command.HandleFolders(conf, engine, &logger, notifier, scanPersister, scanStateAgg, featureFlags, configResolver)
		for _, f := range changedFolders {
			if f.IsAutoScanEnabled() {
				bgTasks.goTask(func() { f.ScanFolder(scanCtx) })
			}
		}
		return nil, nil
	})
}

func initNetworkAccessHeaders(engine workflow.Engine) {
	engineConfig := engine.GetConfiguration()
	ua := util.GetUserAgent(engineConfig, config.Version)
	engine.GetNetworkAccess().AddHeaderField("x-snyk-ide", "snyk-ls-"+ua.AppVersion)
	engine.GetNetworkAccess().AddHeaderField("User-Agent", ua.String())
}

const storageWatchInterval = 2 * time.Second

func initializeHandler(conf configuration.Configuration, engine workflow.Engine, srv *jrpc2.Server, progressStopChan <-chan bool, scanCtx context.Context, bgTasks *backgroundTasks) handler.Func { //nolint:revive // scanCtx follows stdlib convention for context parameters passed by value
	return handler.New(func(ctx context.Context, params types.InitializeParams) (any, error) {
		method := "initializeHandler"
		logger := ctx2.LoggerFromContext(ctx).With().Str("method", method).Logger()

		conf.Set(types.SettingClientCapabilities, params.Capabilities)
		setClientInformation(conf, engine, params)
		applyConfigFileFromInitializationOptions(conf, params.InitializationOptions)
		file, err := folderconfig.ConfigFileFromConfig(conf)
		if err != nil {
			return nil, err
		}

		storage, err := storage2.NewStorageWithCallbacks(
			storage2.WithStorageFile(file),
			storage2.WithLogger(&logger),
		)
		if err != nil {
			return nil, err
		}

		config.SetupStorage(conf, storage, &logger)

		// Register the OAuth storage bridge before any pre-initialization API
		// call so a rotated refresh token is reliably propagated to the IDE
		// (queued until SettingIsLspInitialized turns true).
		// withContext guarantees AuthenticationService is non-nil before any handler runs.
		authentication.RegisterOAuthStorageBridge(storage, mustAuthenticationServiceFromContext(ctx))
		bgTasks.startWatched(func() <-chan struct{} {
			return storage.WatchFileForWritesByOtherProcesses(scanCtx, storageWatchInterval)
		})

		if err := addWorkspaceFolders(ctx, conf, &logger, engine, params); err != nil {
			return nil, err
		}

		// Prime ORGANIZATION for hot-path GlobalOrg(); see GetGlobalOrganization.
		// Must run before RefreshConfigFromLdxSync and HandleFolders, which rely
		// on the resolver's global-org fallback for folders without a preferred org.
		_ = types.GetGlobalOrganization(conf)

		if err := InitializeSettings(ctx, conf, engine, &logger, params.InitializationOptions); err != nil {
			return nil, err
		}

		// withContext guarantees LdxSyncService is non-nil before any handler runs.
		mustLdxSyncServiceFromContext(ctx).RefreshConfigFromLdxSync(ctx, conf, engine, &logger, config.GetWorkspace(conf).Folders(), nil)

		startClientMonitor(params, logger)

		// NewLspInitializedChannel must precede registerNotifier: the notifier
		// goroutine reads this channel on its first message.
		types.NewLspInitializedChannel(conf)
		// This server's own progress channel, so events from its scanners are never
		// misrouted to another server's listener. Read from context rather than
		// dereferenced when the handlers are registered: withContext validates the
		// tracker first, so broken wiring is a named error, not a nil dereference
		// before any handler runs.
		go createProgressListener(mustProgressTrackerFromContext(ctx).Channel(), progressStopChan, srv, &logger)
		registerNotifier(conf, engine, mustConfigResolverFromContext(ctx), &logger, srv, mustNotifierFromContext(ctx), mustCommandServiceFromContext(ctx))

		result := types.InitializeResult{
			ServerInfo: types.ServerInfo{
				Name:    config.LsServerName,
				Version: config.LsProtocolVersion,
			},
			Capabilities: types.ServerCapabilities{
				TextDocumentSync: &sglsp.TextDocumentSyncOptionsOrKind{
					Options: &sglsp.TextDocumentSyncOptions{
						OpenClose:         true,
						Change:            sglsp.TDSKFull,
						WillSave:          true,
						WillSaveWaitUntil: true,
						Save:              &sglsp.SaveOptions{IncludeText: true},
					},
				},
				Workspace: &types.WorkspaceCapabilities{
					WorkspaceFolders: &types.WorkspaceFoldersServerCapabilities{
						Supported:           true,
						ChangeNotifications: "snyk-ls",
					},
					FileOperations: &types.FileOperationsServerCapabilities{
						WillDelete: types.FileOperationRegistrationOptions{
							Filters: []types.FileOperationFilter{
								{
									Pattern: types.FileOperationPattern{
										Glob: "**",
									},
								},
							},
						},
					},
				},
				HoverProvider:       true,
				CodeActionProvider:  &types.CodeActionOptions{ResolveProvider: true},
				CodeLensProvider:    &sglsp.CodeLensOptions{ResolveProvider: false},
				InlineValueProvider: true,
				ExecuteCommandProvider: &sglsp.ExecuteCommandOptions{
					Commands: commands(conf),
				},
				DiagnosticProvider: &types.DiagnosticOptions{
					InterFileDependencies: false,
					WorkspaceDiagnostics:  true,
				},
			},
		}
		// we can only log, after we add the token to the list of forbidden outputs
		logger.Debug().Any("params", params).Msg("RECEIVING")
		logger.Debug().Str("method", method).Any("result", result).Msg("SENDING")
		return result, nil
	})
}

func commands(conf configuration.Configuration) []string {
	cmds := []string{
		types.NavigateToRangeCommand,
		types.WorkspaceScanCommand,
		types.WorkspaceFolderScanCommand,
		types.OpenBrowserCommand,
		types.LoginCommand,
		types.CopyAuthLinkCommand,
		types.LogoutCommand,
		types.TrustWorkspaceFoldersCommand,
		types.OpenLearnLesson,
		types.GetLearnLesson,
		types.SubmitIgnoreRequest,
		types.GetSettingsSastEnabled,
		types.GetFeatureFlagStatus,
		types.GetActiveUserCommand,
		types.CodeFixCommand,
		types.CodeSubmitFixFeedback,
		types.CodeFixDiffsCommand,
		types.CodeFixApplyEditCommand,
		types.ExecuteCLICommand,
		types.ConnectivityCheckCommand,
		types.DirectoryDiagnosticsCommand,
		types.ClearCacheCommand,
		types.GenerateIssueDescriptionCommand,
		types.ReportAnalyticsCommand,
		types.WorkspaceConfigurationCommand,
		types.GetTreeView,
		types.ToggleTreeFilter,
		types.SetNodeExpanded,
		types.ShowScanErrorDetails,
		types.UpdateFolderConfig,
		types.DismissFeedbackBanner,
		types.FeedbackBannerInteracted,
	}
	if conf.GetBool("remediation_agent_enabled") {
		cmds = append(cmds, types.RemediationAgentFixFolderCommand)
	}
	return cmds
}

func startClientMonitor(params types.InitializeParams, logger zerolog.Logger) {
	go func() {
		if params.ProcessID == 0 {
			// if started on its own, no need to exit or to monitor
			return
		}

		monitorClientProcess(params.ProcessID)
		logger.Info().Msgf("Shutting down as client pid %d not running anymore.", params.ProcessID)
		os.Exit(0)
	}()
}

func handleProtocolVersion(conf configuration.Configuration, engine workflow.Engine, n noti.Notifier, logger *zerolog.Logger, ourProtocolVersion string, clientProtocolVersion string) {
	l := logger.With().Str("method", "handleProtocolVersion").Logger()
	if clientProtocolVersion == "" {
		l.Debug().Msg("no client protocol version specified")
		return
	}

	if clientProtocolVersion == ourProtocolVersion || ourProtocolVersion == "development" {
		l.Debug().Msg("protocol version is the same")
		return
	}

	if clientProtocolVersion != ourProtocolVersion {
		m := fmt.Sprintf(
			"Your Snyk plugin requires a different binary. The client-side required protocol version does not match "+
				"the running language server protocol version. Required: %s, Actual: %s. "+
				"You can update to the necessary version by enabling automatic management of binaries in the settings. "+
				"Alternatively, you can manually download the correct binary by clicking the button.",
			clientProtocolVersion,
			ourProtocolVersion,
		)
		l.Error().Msg(m)
		actions := data_structure.NewOrderedMap[types.MessageAction, types.CommandData]()

		openBrowserCommandData := types.CommandData{
			Title:     "Download manually in browser",
			CommandId: types.OpenBrowserCommand,
			Arguments: []any{getDownloadURL(conf, engine, clientProtocolVersion)},
		}

		actions.Add(types.MessageAction(openBrowserCommandData.Title), openBrowserCommandData)
		doNothingKey := "Cancel"
		actions.Add(types.MessageAction(doNothingKey), types.CommandData{Title: doNothingKey})

		msg := types.ShowMessageRequest{
			Message: m,
			Type:    types.Error,
			Actions: actions,
		}
		n.Send(msg)
	}
}

func applyConfigFileFromInitializationOptions(conf configuration.Configuration, opts types.InitializationOptions) {
	for _, key := range []string{types.SettingConfigFileLegacy, types.SettingConfigFile} {
		setting, ok := opts.Settings[key]
		if !ok || setting == nil {
			continue
		}
		configFile, ok := setting.Value.(string)
		configFile = strings.TrimSpace(configFile)
		if ok && configFile != "" {
			types.SetGlobalSystemDefault(conf, types.SettingConfigFile, configFile)
			conf.Set(types.SettingConfigFileLegacy, configFile)
			return
		}
	}
}

func getDownloadURL(conf configuration.Configuration, engine workflow.Engine, protocolVersion string) (u string) {
	runsEmbeddedFromCLI := conf.Get(cli_constants.EXECUTION_MODE_KEY) == cli_constants.EXECUTION_MODE_VALUE_EXTENSION

	if runsEmbeddedFromCLI {
		return install.GetCLIDownloadURLForProtocol(engine, install.DefaultBaseURL, engine.GetNetworkAccess().GetUnauthorizedHttpClient(), protocolVersion)
	} else {
		return install.GetLSDownloadURLForProtocol(engine, engine.GetNetworkAccess().GetUnauthorizedHttpClient(), protocolVersion)
	}
}

func initializedHandler(conf configuration.Configuration, engine workflow.Engine, srv *jrpc2.Server, scanCtx context.Context, bgInit *backgroundInit, bgTasks *backgroundTasks) handler.Func { //nolint:revive // scanCtx follows stdlib convention for context parameters passed by value
	return handler.New(func(ctx context.Context, params types.InitializedParams) (any, error) {
		// Readiness-signal safety net. The normal signal fires at the END of the
		// background scanner-init goroutine launched below (scanner-readiness waiters
		// must not be released before real init completes). But every dependency
		// resolution before that launch (mustConfigResolverFromContext, …,
		// mustScannerFromContext, etc.) panics on a missing dep; jrpc2/withContext
		// recover such a panic and keep the server alive, but the goroutine would never
		// start, stranding any goroutine parked in WaitForLspInitialized (e.g.
		// outbound-notification dispatch) forever. Registering this defer before the
		// resolutions ensures the signal always fires on handler exit when the background
		// goroutine never took ownership — so the normal path (goroutine owns the late
		// signal) is unchanged and the signal is never moved earlier.
		goroutineLaunched := false
		defer func() {
			if !goroutineLaunched {
				conf.Set(types.SettingIsLspInitialized, true)
				types.SignalLspInitialized(conf)
			}
		}()

		initialLogger := ctx2.LoggerFromContext(ctx)
		configRes := mustConfigResolverFromContext(ctx)
		notifier := mustNotifierFromContext(ctx)

		initialLogger.Info().Msg("snyk-ls: " + config.Version + " (" + util.Result(os.Executable()) + ")")
		cliPath := configRes.GetString(types.SettingCliPath, nil)
		if cliPath != "" {
			cliPath = filepath.Clean(cliPath)
		}
		initialLogger.Info().Msgf("CLI Path: %s", cliPath)
		initialLogger.Info().Msgf("CLI Installed? %t", config.CliInstalled(conf))
		initialLogger.Info().Msg("platform: " + runtime.GOOS + "/" + runtime.GOARCH)
		initialLogger.Info().Msg("https_proxy: " + os.Getenv("HTTPS_PROXY"))
		initialLogger.Info().Msg("http_proxy: " + os.Getenv("HTTP_PROXY"))
		initialLogger.Info().Msg("no_proxy: " + os.Getenv("NO_PROXY"))
		initialLogger.Info().Msg("IDE: " + conf.GetString(configuration.INTEGRATION_ENVIRONMENT) + "/" + conf.GetString(configuration.INTEGRATION_ENVIRONMENT_VERSION))
		initialLogger.Info().Msg("snyk-plugin: " + conf.GetString(configuration.INTEGRATION_NAME) + "/" + conf.GetString(configuration.INTEGRATION_VERSION))
		if token, err := config.ParseOAuthToken(config.GetToken(conf), initialLogger); err == nil && len(token.RefreshToken) > 10 && config.GetAuthenticationMethodFromConfig(conf) == types.OAuthAuthentication {
			initialLogger.Info().Msgf("Truncated token: %s", token.RefreshToken[len(token.RefreshToken)-8:])
		}

		if conf.GetBool(configuration.CONFIG_CACHE_DISABLED) {
			initialLogger.Info().Msg("config cache: disabled")
		} else {
			initialLogger.Info().Msgf("config cache: %v", conf.GetDuration(configuration.CONFIG_CACHE_TTL))
		}

		logger := initialLogger.With().Str("method", "initializedHandler").Logger()

		handleProtocolVersion(conf, engine, notifier, &logger, config.LsProtocolVersion, configRes.GetString(types.SettingClientProtocolVersion, nil))

		// Capture context-scoped dependencies now, while the request context is alive.
		// The heavy initialization below runs in a background goroutine after this
		// handler returns, so it must not read from the (soon-canceled) request context.
		learnService := mustLearnServiceFromContext(ctx)
		scannerInstance := mustScannerFromContext(ctx)
		scanPersister := mustScanPersisterFromContext(ctx)
		scanStateAgg := mustScanStateAggregatorFromContext(ctx)
		ffService := mustFeatureFlagServiceFromContext(ctx)

		go func() {
			_, err := learnService.GetAllLessons()
			if err != nil {
				logger.Err(err).Msg("Error initializing lessons cache")
			}
			go learnService.MaintainCacheFunc()
		}()

		deleteExpiredCache(conf)
		bgTasks.goTask(func() { periodicallyCheckForExpiredCache(scanCtx, conf) })

		// Run scanner init, folder handling and the first workspace scan in the
		// background. A failing/slow startup token refresh runs inside scanner Init;
		// keeping it off the handler's goroutine stops it from occupying a jrpc2 dispatch
		// worker and starving later requests such as the settings-configuration HTML
		// command (IDE-2181). The initialized signal fires at the END of this work
		// (SettingIsLspInitialized ⇒ scanner init has completed) for both the success
		// and Init-error paths, so consumers waiting on WaitForLspInitialized never hang.
		// A background context is used because the request context is canceled once this
		// handler returns.
		//
		// From here the background goroutine owns the readiness signal, so the
		// handler-level safety net above stands down (it fires only when the goroutine
		// never launched).
		goroutineLaunched = true
		// A cancellable, tracked context (not context.Background()) so shutdownHandler can
		// cancel this work and wait for it to finish before disposing the notifier/
		// tree-emitter/timers it uses. Without this, closing the IDE during the (up to
		// ~60s) failing-refresh init window would dispose that shared state while the
		// goroutine is still mid-init, and the goroutine would then run HandleFolders/
		// ScanWorkspace against disposed state → use-after-dispose (IDE-2181).
		initCtx, initCancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		bgInit.setInit(initCancel, done)
		go func() {
			// close(done) is registered first so it runs LAST: shutdown, which waits on
			// this channel, only observes completion after the readiness signal below has
			// fired.
			defer close(done)
			// Recover any panic from the init path (e.g. a nil-deref on the failing-token
			// refresh cold path). This work runs in a raw goroutine; an unrecovered panic
			// would terminate the whole language server. Recovering it and still firing
			// the readiness signal ensures WaitForLspInitialized waiters are never stranded.
			defer func() {
				if r := recover(); r != nil {
					logger.Error().Str("stack", string(debug.Stack())).Msgf("snyk-ls: recovered panic in background initialization: %v", r)
				}
				conf.Set(types.SettingIsLspInitialized, true)
				types.SignalLspInitialized(conf)
			}()

			if err := scannerInstance.Init(initCtx); err != nil {
				logger.Error().Err(err).Msg("Scan initialization error, canceling scan")
				return
			}
			// If shutdown canceled us during Init, stop before touching the notifier/
			// workspace that shutdown is about to (or has already begun to) dispose.
			if initCtx.Err() != nil {
				logger.Info().Msg("initialization canceled during scanner Init; skipping folder handling and workspace scan")
				return
			}
			command.HandleFolders(conf, engine, &logger, notifier, scanPersister, scanStateAgg, ffService, configRes)

			autoScanEnabled := configRes.GetBool(types.SettingScanAutomatic, nil)
			if autoScanEnabled {
				logger.Info().Msg("triggering workspace scan after successful initialization")
				config.GetWorkspace(conf).ScanWorkspace(initCtx)
			} else {
				msg := fmt.Sprintf(
					"No automatic workspace scan on initialization: autoScanEnabled=%v",
					autoScanEnabled,
				)
				logger.Info().Msg(msg)
			}
		}()

		// Acknowledge the handshake synchronously, before returning. Config-change safety
		// side-effects (e.g. the endpoint-switch credential clear in ApplyEndpointChange)
		// gate on this early signal so they still run while the background scanner init is
		// in flight. SettingIsLspInitialized (scanner readiness) still flips only at the
		// end of that background init above (IDE-2181).
		conf.Set(types.SettingIsLspHandshakeAcknowledged, true)

		return nil, nil
	})
}

func startOfflineDetection(conf configuration.Configuration, engine workflow.Engine, logger *zerolog.Logger, configRes types.ConfigResolverInterface, notifier noti.Notifier) { //nolint:unused // this is gonna be used soon
	go func() {
		timeout := time.Second * 10
		client := engine.GetNetworkAccess().GetUnauthorizedHttpClient()
		client.Timeout = timeout - 1
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}

		type logLevelConfigurable interface {
			SetLogLevel(level zerolog.Level)
		}

		if loggingRoundTripper, ok := client.Transport.(logLevelConfigurable); ok {
			loggingRoundTripper.SetLogLevel(zerolog.ErrorLevel)
		}

		for {
			u := "https://downloads.snyk.io/cli/stable/version" // FIXME: which URL to use?
			response, err := client.Get(u)
			if err != nil {
				if !configRes.GetBool(types.SettingOffline, nil) {
					msg := fmt.Sprintf("Cannot connect to %s. You need to fix your networking for Snyk to work.", u)
					reportedErr := errors.Join(err, errors.New(msg))
					logger.Err(reportedErr).Send()
					notifier.SendShowMessage(sglsp.Warning, msg)
				}
				types.SetGlobalSystemDefault(conf, types.SettingOffline, true)
			} else {
				if configRes.GetBool(types.SettingOffline, nil) {
					msg := fmt.Sprintf("Snyk is active again. We were able to reach %s", u)
					notifier.SendShowMessage(sglsp.Info, msg)
					logger.Info().Msg(msg)
				}
				types.SetGlobalSystemDefault(conf, types.SettingOffline, false)
			}
			if response != nil {
				_ = response.Body.Close()
			}
			time.Sleep(timeout)
		}
	}()
}

func deleteExpiredCache(conf configuration.Configuration) {
	w := config.GetWorkspace(conf)
	var folderList []types.FilePath
	for _, f := range w.Folders() {
		folderList = append(folderList, f.Path())
	}
	w.GetScanSnapshotClearerExister().Clear(folderList, true)
}

func periodicallyCheckForExpiredCache(ctx context.Context, conf configuration.Configuration) {
	ticker := time.NewTicker(time.Duration(persistence.ExpirationInSeconds) * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			deleteExpiredCache(conf)
		}
	}
}

func addWorkspaceFolders(ctx context.Context, conf configuration.Configuration, logger *zerolog.Logger, engine workflow.Engine, params types.InitializeParams) error {
	const method = "addWorkspaceFolders"
	w := config.GetWorkspace(conf)

	scn, scnOk := scannerFromContext(ctx)
	hs, hsOk := hoverServiceFromContext(ctx)
	scanNotifier, snOk := scanNotifierFromContext(ctx)
	notifier, nOk := notifierFromContext(ctx)
	scanPersister, spOk := scanPersisterFromContext(ctx)
	scanStateAgg, ssaOk := scanStateAggregatorFromContext(ctx)
	featureFlags, ffOk := featureFlagServiceFromContext(ctx)
	configResolver, crOk := ctx2.ConfigResolverFromContext(ctx)
	if !scnOk || !hsOk || !snOk || !nOk || !spOk || !ssaOk || !ffOk || !crOk {
		logger.Error().Str("method", method).
			Bool("scanner", scnOk).
			Bool("hoverService", hsOk).
			Bool("scanNotifier", snOk).
			Bool("notifier", nOk).
			Bool("scanPersister", spOk).
			Bool("scanStateAggregator", ssaOk).
			Bool("featureFlagService", ffOk).
			Bool("configResolver", crOk).
			Msg("missing mandatory dependency in context; LSP initialize will fail")
		return errors.New("snyk-ls: missing mandatory DI dependency at initialize")
	}

	newFolder := func(path types.FilePath, name string) *workspace.Folder {
		return workspace.NewFolder(conf, logger, path, name, scn, hs, scanNotifier, notifier, scanPersister, scanStateAgg, featureFlags, configResolver, engine)
	}

	if len(params.WorkspaceFolders) > 0 {
		for _, workspaceFolder := range params.WorkspaceFolders {
			logger.Info().Str("method", method).Msgf("Adding workspaceFolder %v", workspaceFolder)
			w.AddFolder(newFolder(types.PathKey(uri.PathFromUri(workspaceFolder.Uri)), workspaceFolder.Name))
		}
	} else {
		if params.RootURI != "" {
			w.AddFolder(newFolder(types.PathKey(uri.PathFromUri(params.RootURI)), params.ClientInfo.Name))
		} else if params.RootPath != "" {
			w.AddFolder(newFolder(types.FilePath(params.RootPath), params.ClientInfo.Name))
		}
	}
	return nil
}

// setClientInformation sets the integration name and version from the client information.
// The integration version refers to the plugin version, not the IDE version.
// The function attempts to pull the values from the initialization options, then the client info, and finally
// from the configuration, which resolves SNYK_INTEGRATION_NAME/_VERSION from the environment itself.
func setClientInformation(conf configuration.Configuration, engine workflow.Engine, initParams types.InitializeParams) {
	var integrationName, integrationVersion string
	clientInfoName := initParams.ClientInfo.Name
	clientInfoVersion := initParams.ClientInfo.Version

	if initParams.InitializationOptions.IntegrationName != "" {
		integrationName = initParams.InitializationOptions.IntegrationName
		integrationVersion = initParams.InitializationOptions.IntegrationVersion
	} else if clientInfoName != "" {
		integrationName = strings.ToUpper(strings.ReplaceAll(clientInfoName, " ", "_"))
	} else if configuredName := conf.GetString(configuration.INTEGRATION_NAME); configuredName != "" {
		integrationName = configuredName
		integrationVersion = conf.GetString(configuration.INTEGRATION_VERSION)
	} else {
		return
	}

	// Fallback because Visual Studio doesn't send initParams.ClientInfo
	if clientInfoName == "" && clientInfoVersion == "" && strings.Contains(integrationName, "@@") && strings.Contains(integrationVersion, "@@") {
		clientInfoName = strings.Split(integrationName, "@@")[0]
		integrationName = strings.Split(integrationName, "@@")[1]
		clientInfoVersion = strings.Split(integrationVersion, "@@")[0]
		integrationVersion = strings.Split(integrationVersion, "@@")[1]
	}

	conf.Set(configuration.INTEGRATION_NAME, integrationName)
	conf.Set(configuration.INTEGRATION_VERSION, integrationVersion)
	conf.Set(configuration.INTEGRATION_ENVIRONMENT, clientInfoName)
	conf.Set(configuration.INTEGRATION_ENVIRONMENT_VERSION, clientInfoVersion)

	initNetworkAccessHeaders(engine)
}

func monitorClientProcess(pid int) time.Duration {
	start := time.Now()
	for {
		exists, err := process.PidExists(int32(pid))
		if !exists || err != nil {
			break
		}
		time.Sleep(time.Millisecond * 1000)
	}
	return time.Since(start)
}

func shutdownHandler(conf configuration.Configuration, progressStopChan chan<- bool, scanCancel context.CancelFunc, treeEmitter *treeview.TreeScanStateEmitter, bgInit *backgroundInit, bgTasks *backgroundTasks) jrpc2.Handler {
	return handler.New(func(ctx context.Context) (any, error) {
		return nil, shutdown(ctx, conf, progressStopChan, scanCancel, treeEmitter, bgInit, bgTasks)
	})
}

func shutdown(ctx context.Context, conf configuration.Configuration, progressStopChan chan<- bool, scanCancel context.CancelFunc, treeEmitter *treeview.TreeScanStateEmitter, bgInit *backgroundInit, bgTasks *backgroundTasks) error {
	logger := ctx2.LoggerFromContext(ctx).With().Str("method", "Shutdown").Logger()
	logger.Info().Msg("ENTERING")
	defer logger.Info().Msg("RETURNING")
	mustErrorReporterFromContext(ctx).FlushErrorReporting()

	// Cancel and await the background scanner-init goroutine BEFORE disposing the
	// notifier/tree-emitter/timers it uses. If the IDE closes while init is still in
	// flight (e.g. a failing startup token refresh), canceling lets Init unwind and
	// awaiting guarantees the goroutine cannot run HandleFolders/ScanWorkspace against
	// disposed state (IDE-2181). The wait is bounded so a non-cooperative init path
	// cannot hang shutdown.
	initCancel, initDone := bgInit.get()
	if initCancel != nil {
		initCancel()
	}
	if initDone != nil {
		select {
		case <-initDone:
		case <-time.After(backgroundInitShutdownTimeout):
			logger.Warn().Msg("timed out waiting for background initialization to finish during shutdown; disposing anyway")
		}
	}

	treeEmitter.Dispose()
	// Cancel the server-lifetime scan context so that any in-flight workspace scan
	// goroutines exit cleanly. This happens BEFORE the progress listener is stopped:
	// scanners write to the progress channel unguarded, so a live scan whose reader
	// has already gone away blocks as soon as the channel buffer fills. Cancel funcs
	// are idempotent, so a second shutdown call is safe.
	scanCancel()
	if !bgTasks.wait(backgroundInitShutdownTimeout) {
		logger.Warn().Msg("timed out waiting for background tasks to finish during shutdown; disposing anyway")
	}
	if conf != nil {
		if ws, ok := config.GetWorkspace(conf).(scanWaiter); ok {
			if !ws.WaitForScans(backgroundInitShutdownTimeout) {
				logger.Warn().Msg("timed out waiting for workspace scans to finish during shutdown; disposing anyway")
			}
		}
	}
	// Non-blocking: if initialize was never called the listener goroutine was
	// never started, so no one reads the channel. A second shutdown call (e.g.
	// from t.Cleanup after an explicit shutdown in the test body) must not block.
	select {
	case progressStopChan <- true:
	default:
	}
	mustNotifierFromContext(ctx).DisposeListener()
	command.StopPendingRescanTimers()
	return nil
}

func exitHandler(srv *jrpc2.Server) jrpc2.Handler {
	return handler.New(func(ctx context.Context) (any, error) {
		logger := ctx2.LoggerFromContext(ctx).With().Str("method", "Exit").Logger()
		logger.Info().Msg("ENTERING")
		logger.Info().Msg("Flushing error reporting...")
		mustErrorReporterFromContext(ctx).FlushErrorReporting()
		logger.Info().Msg("Stopping server...")
		srv.Stop()
		return nil, nil
	})
}

func logError(logger *zerolog.Logger, reporter er.ErrorReporter, err error, method string) {
	if err != nil {
		logger.Err(err).Str("method", method)
		if reporter != nil {
			reporter.CaptureError(err)
		}
	}
}

func textDocumentDidOpenHandler(conf configuration.Configuration) jrpc2.Handler {
	return handler.New(func(ctx context.Context, params sglsp.DidOpenTextDocumentParams) (any, error) {
		filePath := uri.PathFromUri(params.TextDocument.URI)
		filePathString := string(filePath)
		logger := ctx2.LoggerFromContext(ctx).With().Str("method", "TextDocumentDidOpenHandler").Str("documentURI", filePathString).Logger()
		logger.Info().Msg("Receiving")

		folder := config.GetWorkspace(conf).GetFolderContaining(filePath)
		if folder == nil {
			logger.Warn().Msg("No folder found for file " + filePathString)
			return nil, nil
		}

		if !folder.IsTrusted() {
			logger.Warn().Msg("folder not trusted for file " + filePathString)
			return nil, nil
		}

		fip, ok := folder.(snyk.FilteringIssueProvider)
		if !ok {
			logger.Warn().Msg("folder is not a filtering issue provider")
			return nil, nil
		}

		filteredIssues := fip.FilterIssues(fip.Issues(), folder.DisplayableIssueTypes())

		if len(filteredIssues) > 0 {
			logger.Debug().Msg("Sending cached issues")
			diagnosticParams := types.PublishDiagnosticsParams{
				URI:         params.TextDocument.URI,
				Diagnostics: converter.ToDiagnosticsForFolder(filteredIssues[filePath], folder.Path(), &logger),
			}
			mustNotifierFromContext(ctx).Send(diagnosticParams)
		}

		return nil, nil
	})
}

func textDocumentDidSaveHandler(conf configuration.Configuration, onFileChange func(types.FilePath), scanCtx context.Context, bgTasks *backgroundTasks) jrpc2.Handler { //nolint:revive // scanCtx follows stdlib convention for context parameters passed by value
	return handler.New(func(ctx context.Context, params sglsp.DidSaveTextDocumentParams) (any, error) {
		logger := ctx2.LoggerFromContext(ctx).With().Str("method", "TextDocumentDidSaveHandler").Logger()
		logger.Debug().Interface("params", params).Msg("Receiving")

		mustFileWatcherFromContext(ctx).SetFileAsSaved(params.TextDocument.URI)
		filePath := uri.PathFromUri(params.TextDocument.URI)

		folder := config.GetWorkspace(conf).GetFolderContaining(filePath)
		if folder == nil {
			logger.Warn().Msg(string("No folder found for file " + filePath))
			return nil, nil
		}

		if !folder.IsTrusted() {
			logger.Warn().Msg(string("folder not trusted for file " + filePath))
			return nil, nil
		}

		if onFileChange != nil {
			onFileChange(filePath)
		}

		if folder.IsAutoScanEnabled() && uri.IsDotSnykFile(params.TextDocument.URI) {
			bgTasks.goTask(func() { folder.ScanFolder(scanCtx) })
			return nil, nil
		}

		if folder.IsAutoScanEnabled() {
			bgTasks.goTask(func() { folder.ScanFile(scanCtx, filePath) })
		} else {
			logger.Warn().Msg("Not scanning, auto-scan is disabled")
		}
		return nil, nil
	})
}

func textDocumentHover() jrpc2.Handler {
	return handler.New(func(ctx context.Context, params hover.Params) (hover.Result, error) {
		ctx2.LoggerFromContext(ctx).Debug().Str("method", "TextDocumentHover").Interface("params", params).Msg("RECEIVING")

		pathFromUri := uri.PathFromUri(params.TextDocument.URI)
		hoverResult := mustHoverServiceFromContext(ctx).GetHover(pathFromUri, converter.FromPosition(params.Position))
		return hoverResult, nil
	})
}

func windowWorkDoneProgressCancelHandler(conf configuration.Configuration) jrpc2.Handler {
	return handler.New(func(ctx context.Context, params types.WorkdoneProgressCancelParams) (any, error) {
		return handleWindowWorkDoneProgressCancel(ctx, params)
	})
}

// handleWindowWorkDoneProgressCancel is the testable body of
// windowWorkDoneProgressCancelHandler. Kept as a free function so integration
// tests can drive it without going through jrpc2.Handler indirection.
func handleWindowWorkDoneProgressCancel(ctx context.Context, params types.WorkdoneProgressCancelParams) (any, error) {
	logger := ctx2.LoggerFromContext(ctx)
	logger.Debug().Str("method", "WindowWorkDoneProgressCancelHandler").Interface("params", params).Msg("RECEIVING")

	// Cancel through the per-server tracker: tokens are server-scoped, so a
	// cancel from this server cannot affect another server's tasks [IDE-2036].
	tracker, ok := progressTrackerFromContext(ctx)
	if !ok {
		logger.Warn().Str("token", string(params.Token)).
			Msg("WindowWorkDoneProgressCancelHandler: no per-server tracker in context, ignoring cancel")
		return nil, nil
	}

	// Only reset the summary panel for scan cancellations. Generic progress
	// tokens (e.g. CLI download/install) must not wipe valid scan results.
	isScan := tracker.IsScanToken(params.Token)

	// Defer the cancel so any RegisterCancelCallback below is in place
	// before scan goroutines observe cancellation and drain through
	// consumeCancelCallback (scanner.go). Otherwise the reset can be
	// silently dropped, and a stale callback fires on the folder's
	// next scan (IDE-1035 register-vs-consume race).
	defer tracker.Cancel(params.Token)

	if !isScan {
		return nil, nil
	}

	scanAgg, ok := scanStateAggregatorFromContext(ctx)
	if !ok || scanAgg == nil {
		logger.Warn().Str("method", "WindowWorkDoneProgressCancelHandler").
			Msg("scan state aggregator not found in context; summary panel will not be reset")
		return nil, nil
	}
	// Scope the reset to the folder the canceled token actually belongs to.
	// Canceling folder A's scan must never arm a pending reset on folder B
	// or C.
	folderPath, folderOk := tracker.FolderForScanToken(params.Token)
	if !folderOk {
		logger.Debug().Str("method", "WindowWorkDoneProgressCancelHandler").
			Msg("scan token's folder not found; summary panel will not be reset")
		return nil, nil
	}

	// Register the reset callback on the scanner so it fires AFTER all
	// per-product goroutines have finished their SetScanDone writes
	// (IDE-1035). The reset is keyed to the canceled token's own workspace
	// folder so that concurrent folder scans reset independently.
	sc, scOk := scannerFromContext(ctx)
	if !scOk {
		logger.Debug().Str("method", "WindowWorkDoneProgressCancelHandler").
			Msg("scanner not in context; summary panel will not be reset")
		return nil, nil
	}
	sc.RegisterCancelCallback(folderPath, func() {
		resetSummaryPanel(scanAgg, []types.FilePath{folderPath})
	})
	return nil, nil
}

func codeActionResolveHandler(logger *zerolog.Logger, svc *codeaction.CodeActionsService, server types.Server) handler.Func {
	return handler.New(ResolveCodeActionHandler(logger, svc, server))
}

func textDocumentCodeActionHandler(logger *zerolog.Logger, svc *codeaction.CodeActionsService) handler.Func {
	return handler.New(GetCodeActionHandler(logger, svc))
}

func cancelRequestHandler(srv *jrpc2.Server) jrpc2.Handler {
	return handler.New(func(_ context.Context, params sglsp.CancelParams) (any, error) {
		srv.CancelRequest(params.ID.String())
		return nil, nil
	})
}

func noOpHandler() jrpc2.Handler {
	return handler.New(func(ctx context.Context, params sglsp.DidCloseTextDocumentParams) (any, error) {
		ctx2.LoggerFromContext(ctx).Debug().Str("method", "NoOpHandler").Interface("params", params).Msg("RECEIVING")
		return nil, nil
	})
}

func workspaceDiagnosticHandler(conf configuration.Configuration) jrpc2.Handler {
	// Always returns full results; previousResultIds is not used.
	return handler.New(func(ctx context.Context, _ types.WorkspaceDiagnosticParams) (any, error) {
		logger := ctx2.LoggerFromContext(ctx)
		reports := []types.WorkspaceDocumentDiagnosticReport{}
		for _, folder := range config.GetWorkspace(conf).Folders() {
			if !folder.IsTrusted() {
				continue
			}
			fip, ok := folder.(snyk.FilteringIssueProvider)
			if !ok {
				continue
			}
			filtered := fip.FilterIssues(fip.Issues(), folder.DisplayableIssueTypes())
			for filePath, issues := range filtered {
				reports = append(reports, types.WorkspaceDocumentDiagnosticReport{
					Kind:    "full",
					URI:     uri.PathToUri(filePath),
					Version: nil,
					Items:   converter.ToDiagnosticsForFolder(issues, folder.Path(), logger),
				})
			}
		}
		return types.WorkspaceDiagnosticReport{Items: reports}, nil
	})
}

func textDocumentDiagnosticHandler(conf configuration.Configuration) jrpc2.Handler {
	return handler.New(func(ctx context.Context, params types.DocumentDiagnosticParams) (any, error) {
		logger := ctx2.LoggerFromContext(ctx)
		report := types.RelatedFullDocumentDiagnosticReport{Kind: "full", Items: []types.Diagnostic{}}
		filePath := uri.PathFromUri(params.TextDocument.URI)
		folder := config.GetWorkspace(conf).GetFolderContaining(filePath)
		if folder == nil || !folder.IsTrusted() {
			return report, nil
		}
		fip, ok := folder.(snyk.FilteringIssueProvider)
		if !ok {
			return report, nil
		}
		filtered := fip.FilterIssues(fip.Issues(), folder.DisplayableIssueTypes())
		report.Items = converter.ToDiagnosticsForFolder(filtered[filePath], folder.Path(), logger)
		return report, nil
	})
}

type RPCLogger struct {
	logger *zerolog.Logger
}

func (r RPCLogger) LogRequest(_ context.Context, req *jrpc2.Request) {
	r.logger.Debug().Msgf("Incoming JSON-RPC request. Method=%s. ID=%s. Is notification=%v.",
		req.Method(),
		req.ID(),
		req.IsNotification())
}

func (r RPCLogger) LogResponse(_ context.Context, rsp *jrpc2.Response) {
	if rsp.Error() != nil {
		r.logger.Err(rsp.Error()).
			Str("rsp.ID", rsp.ID()).
			Interface("rsp.Error", rsp.Error()).
			Msg("Outgoing JSON-RPC response error")
	}
	r.logger.Debug().Msgf("Outgoing JSON-RPC response. ID=%s", rsp.ID())
}
