package instances

import (
	os "os"
	filepath "path/filepath"

	config "ipb/server/config"
	logs "ipb/server/logs"
)

// LogScopes is where each instance's activity log lives, for the control log
// (logs.Logger.Scoped): <instance dir>/logs, sealed under the instance's root. An instance that is unknown, deleted for good, or whose
// directory is gone has none, so nothing ever makes its directory again.
func ( manager *Manager ) LogScopes() ( finder logs.ScopeFinder ) {
	live := func( iid string ) ( dir string , ok bool ) {
		if ValidIID( iid ) == false { return }
		manager.mu.Lock()
		instance , known := manager.registry[ iid ]
		manager.mu.Unlock()
		if known == false || instance.Status == StatusPurged { return }
		home := Dir( manager.appDir , iid )
		if info , err := os.Stat( home ); err != nil || info.IsDir() == false { return }
		dir , ok = filepath.Join( home , config.LogsDirName ) , true
		return
	}
	finder.Find = func( scope string ) ( dir string , key string , ok bool ) {
		if dir , ok = live( scope ); ok { key = Root( manager.secretKey , scope ) }
		return
	}
	finder.List = func() ( scopes []string ) {
		for _ , instance := range manager.List() {
			if _ , ok := live( instance.IID ); ok { scopes = append( scopes , instance.IID ) }
		}
		return
	}
	return
}
