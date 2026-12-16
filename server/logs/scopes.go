package logs

import (
	log "log"
	os "os"
	sync "sync"

	config "ipb/server/config"
)

// One log per scope (spec INST-29). The Logger main.go makes is the control
// log, at <app_dir>/logs: the server's own events, the owner's control
// session, and every request that names no instance. Each instance keeps its
// own at <app_dir>/instances/<iid>/logs, sealed under that instance's root,
// so its admins read it whole and nothing in it says another instance
// exists: no line, line number, day, byte count or live nudge of another
// instance's reaches it. Entry.Scope says which log an entry goes to.

// ControlScope is the control log's scope, as in a credential.
const ControlScope = "c"

// ScopeFinder tells the control log where each instance's log lives.
type ScopeFinder struct {
	// Find is an instance's log directory and the key its lines are sealed
	// under (the instance's root). ok is false for a scope with no live
	// directory: unknown, or deleted for good.
	Find func( scope string ) ( dir string , key string , ok bool )
	// List is every instance with a directory, for pruning.
	List func() ( scopes []string )
}

// scopeSet is the control log's instance logs, each made on first use.
type scopeSet struct {
	finder   ScopeFinder
	lock     sync.Mutex
	children map[string]*Logger
	closed   bool
}

// Scoped gives the control log its instance logs. Call it before Start.
func ( logger *Logger ) Scoped( finder ScopeFinder ) {
	if logger == nil { return }
	logger.scopes = &scopeSet{ finder: finder , children: map[string]*Logger{} }
}

// Scope is this log's scope: ControlScope, or an instance's id.
func ( logger *Logger ) Scope() ( scope string ) {
	scope = ControlScope
	if logger != nil && logger.scope != "" { scope = logger.scope }
	return
}

// For is the log of one scope: the control log itself for ControlScope or
// "", an instance's own otherwise. Nil when that instance has no log: it is
// unknown, deleted, or this log has no instance logs.
func ( logger *Logger ) For( scope string ) ( scoped *Logger ) {
	if logger == nil { return }
	if scope == "" || scope == logger.Scope() {
		scoped = logger
		return
	}
	if logger.scopes == nil { return }
	set := logger.scopes
	set.lock.Lock()
	defer set.lock.Unlock()
	if set.closed { return }
	if found , ok := set.children[ scope ]; ok {
		scoped = found
		return
	}
	dir , key , ok := set.finder.Find( scope )
	if ok == false { return }
	if err := os.MkdirAll( dir , 0o700 ); err != nil {
		log.Printf( "[logs] could not make %s: %v" , dir , err )
		return
	}
	settings := logger.Settings()
	settings.Dir = dir
	scoped = New( settings , key , logger.encrypt )
	scoped.scope = scope
	scoped.onFlushed = logger.onFlushed
	scoped.now = logger.now
	if logger.started { scoped.Start() }
	set.children[ scope ] = scoped
	return
}

// Drop closes an instance's log, before its directory is deleted or put
// back from a backup. A later entry for it opens it again, if the
// directory is still there.
func ( logger *Logger ) Drop( scope string ) {
	if logger == nil || logger.scopes == nil { return }
	set := logger.scopes
	set.lock.Lock()
	child , ok := set.children[ scope ]
	delete( set.children , scope )
	set.lock.Unlock()
	if ok { child.Close() }
}

// children is a snapshot of the instance logs open now.
func ( logger *Logger ) children() ( open []*Logger ) {
	if logger == nil || logger.scopes == nil { return }
	logger.scopes.lock.Lock()
	defer logger.scopes.lock.Unlock()
	for _ , child := range logger.scopes.children { open = append( open , child ) }
	return
}

// startChildren starts the instance logs made before Start.
func ( logger *Logger ) startChildren() {
	for _ , child := range logger.children() { child.Start() }
}

// closeChildren closes every instance log for good.
func ( logger *Logger ) closeChildren() {
	if logger.scopes == nil { return }
	logger.scopes.lock.Lock()
	logger.scopes.closed = true
	open := logger.scopes.children
	logger.scopes.children = map[string]*Logger{}
	logger.scopes.lock.Unlock()
	for _ , child := range open { child.Close() }
}

// applyChildren gives every instance log new settings, keeping its own
// directory.
func ( logger *Logger ) applyChildren( next config.LogsConfig ) {
	for _ , child := range logger.children() { child.Apply( next ) }
}

// PruneAll prunes the control log and every instance's (Prune), which the
// hourly job runs. One instance's failure does not stop the others; the
// first is returned.
func ( logger *Logger ) PruneAll() ( result PruneResult , err error ) {
	result , err = logger.Prune()
	if logger.scopes == nil { return }
	for _ , scope := range logger.scopes.finder.List() {
		child := logger.For( scope )
		if child == nil || child == logger { continue }
		pruned , prune_err := child.Prune()
		if prune_err != nil {
			if err == nil { err = prune_err }
			continue
		}
		result.Deleted += pruned.Deleted
		result.Compressed += pruned.Compressed
		result.BytesBefore += pruned.BytesBefore
		result.BytesAfter += pruned.BytesAfter
	}
	return
}

// DroppedAll is Dropped across the control log and every open instance log.
func ( logger *Logger ) DroppedAll() ( count int64 ) {
	if logger == nil { return }
	count = logger.Dropped()
	for _ , child := range logger.children() { count += child.Dropped() }
	return
}
