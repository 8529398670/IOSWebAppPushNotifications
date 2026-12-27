// Package instances is the one place that knows a server can host several
// instances of the app, each a closed world with its own accounts and data
// that cannot tell any other exists (spec 14-instances.md).
//
// The isolation is the layout, not a rule every query has to keep. Each
// instance is its own database file, under its own root key, with its own
// storage beside it:
//
//	<app dir>/control.db               the owner, the registry, control keys
//	<app dir>/instances/<iid>/app.db   one instance: today's database, unchanged
//	<app dir>/instances/<iid>/storage  its files
//
// A request is bound to exactly one of these, chosen by its credential
// (server/security), and the handler only ever holds that one database. A
// forgotten filter cannot leak, because nothing else is in the file; a
// database handle mixed up with another fails to decrypt, because every
// instance seals under its own root key (Root).
//
// Manager holds control.db, the registry, and a pool of open instance
// databases. Code borrows an instance's database with Acquire and gives it
// back with the release function, so an idle one can be closed and an
// archived one closes once nothing holds it.
package instances

import (
	errors "errors"
	fmt "fmt"
	log "log"
	os "os"
	filepath "path/filepath"
	sort "sort"
	strings "strings"
	sync "sync"
	time "time"
	utf8 "unicode/utf8"

	config "ipb/server/config"
	db "ipb/server/db"
	encryption "ipb/server/encryption"
	models "ipb/server/models"
)

const (
	// ControlScope names control.db in a credential: "c.<id>.<secret>".
	ControlScope = models.ControlScope
	// ControlFileName is control.db, in the app dir.
	ControlFileName = "control.db"
	// DirName holds one directory per instance, in the app dir.
	DirName = "instances"

	StatusActive   = "active"
	StatusArchived = "archived"
	StatusOffline  = "offline"
	// StatusPurged is an archived instance whose files are gone. Its row
	// stays, so its id is never reused and a restore answers instance_purged.
	StatusPurged = "purged"

	// iidBytes is the randomness in an instance id: 9 bytes, 12 base64url
	// characters, 72 bits. Never sequential and never derived from a name, so
	// one instance's id says nothing about any other (spec INST-4).
	iidBytes  = 9
	iidLength = 12

	nameMax = 80

	metaLegacyInstance    = "legacy_instance"
	metaLegacyCredentials = "legacy_credentials"
	// metaLegacyUses is when each two-part credential was last used, by day:
	// "session:<id>", "key:<id>" or "link:<id>" -> "2006-01-02" (UTC).
	metaLegacyUses = "legacy_uses"

	// LegacyWindowDays is how far back the Instances screen counts legacy use
	// (spec INST-16).
	LegacyWindowDays = 30
	legacyDay        = "2006-01-02"
)

// legacyClock is time.Now, swapped by tests.
var legacyClock = time.Now

var (
	// ErrUnknown is an instance id that is not in the registry, or not
	// active. Credential lookups turn it into the same answer as a wrong
	// secret (spec INST-15); only the owner's own routes tell them apart.
	ErrUnknown = errors.New( "instances: no such instance" )
	// ErrOffline is an instance being restored (spec INST-38).
	ErrOffline = errors.New( "instances: this instance is being restored" )
	// ErrPurged is an archived instance whose files are already deleted.
	ErrPurged = errors.New( "instances: this instance was deleted for good" )
	// ErrBadName is an instance name that is empty or too long.
	ErrBadName = errors.New( "instances: a name is 1-80 characters" )
	// ErrNotArchived refuses restoring an instance that is not archived.
	ErrNotArchived = errors.New( "instances: this instance is not archived" )
	// ErrNotActive refuses taking an instance offline that is not active.
	ErrNotActive = errors.New( "instances: this instance is not active" )
	// ErrBusy is an instance whose database is still borrowed when a
	// restore stops waiting for it.
	ErrBusy = errors.New( "instances: this instance is still busy; try again" )
)

// Limits are one instance's own caps. Zero means the server's default
// (config.yaml instances.default_*), which zero in turn means no limit.
type Limits struct {
	MaxAccounts       int   `json:"max_accounts" jsonschema:"minimum=0" jsonschema_description:"Accounts allowed. 0 uses the server's default."`
	StorageBytes      int64 `json:"storage_bytes" jsonschema:"minimum=0" jsonschema_description:"File bytes allowed. 0 uses the server's default."`
	RequestsPerMinute int   `json:"requests_per_minute" jsonschema:"minimum=0" jsonschema_description:"Requests per minute. 0 uses the server's default."`
}

// AuthOverrides tighten config.yaml for one instance and never loosen it
// (spec INST-32): each one only switches something off, or asks for more.
type AuthOverrides struct {
	PasswordsOff      bool `json:"passwords_off,omitempty"`
	InviteLinksOff    bool `json:"invite_links_off,omitempty"`
	APIKeysOff        bool `json:"api_keys_off,omitempty"`
}

// Instance is one registry row.
type Instance struct {
	IID           string        `json:"iid"`
	Name          string        `json:"name"`
	Status        string        `json:"status"`
	CreatedAt     time.Time     `json:"created_at"`
	ArchivedAt    *time.Time    `json:"archived_at"`
	Limits        Limits        `json:"limits"`
	AuthOverrides AuthOverrides `json:"auth_overrides"`
}

// Effective is the instance's limits with each zero filled from the
// container's defaults (instances.default_*). Zero there too is no limit.
func ( instance Instance ) Effective( defaults config.InstancesConfig ) ( limits Limits ) {
	limits = instance.Limits
	if limits.MaxAccounts == 0 { limits.MaxAccounts = defaults.DefaultMaxAccounts }
	if limits.StorageBytes == 0 { limits.StorageBytes = defaults.DefaultStorageBytes }
	if limits.RequestsPerMinute == 0 { limits.RequestsPerMinute = defaults.DefaultRequestsPerMinute }
	return
}

// Active is true for an instance people can use.
func ( instance Instance ) Active() ( result bool ) {
	result = instance.Status == StatusActive
	return
}

// Root is an instance's root key: a subkey of secret.key that is itself a
// key, from which everything the instance seals derives (spec INST-11).
func Root( secret_key string , iid string ) ( root string ) {
	root = encryption.SubKey( secret_key , "instance:" + iid )
	return
}

// NewIID makes a fresh instance id.
func NewIID() ( iid string ) {
	iid = encryption.GenerateURLToken( iidBytes )
	return
}

// ValidIID is true for something shaped like an instance id. It says nothing
// about whether that instance exists.
func ValidIID( value string ) ( result bool ) {
	if len( value ) != iidLength { return }
	for _ , char := range value {
		ok := ( char >= 'a' && char <= 'z' ) || ( char >= 'A' && char <= 'Z' ) || ( char >= '0' && char <= '9' ) || char == '-' || char == '_'
		if ok == false { return }
	}
	result = true
	return
}

// Dir is an instance's directory.
func Dir( app_dir string , iid string ) ( dir string ) {
	dir = filepath.Join( app_dir , DirName , iid )
	return
}

// DatabasePath is an instance's app.db.
func DatabasePath( app_dir string , iid string ) ( path string ) {
	path = filepath.Join( Dir( app_dir , iid ) , config.DatabaseFileName )
	return
}

// ControlPath is control.db.
func ControlPath( app_dir string ) ( path string ) {
	path = filepath.Join( app_dir , ControlFileName )
	return
}

type openStore struct {
	store *db.Store
	refs  int
	used  time.Time
}

// Manager is control.db, the registry, and the open instance databases.
type Manager struct {
	appDir    string
	secretKey string
	encrypt   bool
	maxOpen   int

	control *db.Store

	mu        sync.Mutex
	registry  map[string]Instance
	open      map[string]*openStore
	legacyIID string
	legacyOn  bool
	closed    bool

	// legacyUses is metaLegacyUses in memory. usesMu keeps its writes to
	// control.db in order, so an older copy never lands over a newer one.
	legacyUses map[string]string
	usesMu     sync.Mutex
}

// Open opens control.db and loads the registry. A server from before
// instances -- an app.db and no control.db -- is moved first (MoveLegacy).
// A server with neither starts empty: bootstrap makes the owner and the
// first instance.
func Open( cfg *config.Config ) ( manager *Manager , err error ) {
	control_path := ControlPath( cfg.AppDir )
	if exists( control_path ) == false && exists( cfg.DatabasePath ) {
		if err = MoveLegacy( cfg , false ); err != nil { return }
	}
	control , err := db.OpenPath( control_path , cfg.SecretKey , cfg.EncryptAtRest )
	if err != nil { return }
	control.SetScope( ControlScope )
	manager = &Manager{
		appDir:    cfg.AppDir,
		secretKey: cfg.SecretKey,
		encrypt:   cfg.EncryptAtRest,
		maxOpen:   max( cfg.Instances.MaxOpen , 1 ),
		control:   control,
		registry:  map[string]Instance{},
		open:      map[string]*openStore{},
		legacyUses: map[string]string{},
	}
	if err = manager.load(); err != nil {
		control.Close()
		manager = nil
	}
	return
}

func ( manager *Manager ) load() ( err error ) {
	err = manager.control.ForEach( db.BucketInstances , func() any { return &Instance{} } , func( key []byte , item any ) bool {
		instance := *item.( *Instance )
		manager.registry[ instance.IID ] = instance
		return true
	} )
	if err != nil { return }
	var legacy_iid string
	if get_err := manager.control.Get( db.BucketMeta , []byte( metaLegacyInstance ) , &legacy_iid ); get_err != nil && errors.Is( get_err , db.ErrNotFound ) == false {
		err = get_err
		return
	}
	var legacy_on bool
	if get_err := manager.control.Get( db.BucketMeta , []byte( metaLegacyCredentials ) , &legacy_on ); get_err != nil && errors.Is( get_err , db.ErrNotFound ) == false {
		err = get_err
		return
	}
	manager.legacyIID , manager.legacyOn = legacy_iid , legacy_on && legacy_iid != ""
	uses := map[string]string{}
	if get_err := manager.control.Get( db.BucketMeta , []byte( metaLegacyUses ) , &uses ); get_err != nil && errors.Is( get_err , db.ErrNotFound ) == false {
		err = get_err
		return
	}
	if manager.legacyOn { manager.legacyUses = uses }
	return
}

// Control is control.db.
func ( manager *Manager ) Control() ( store *db.Store ) {
	store = manager.control
	return
}

// AppDir is the app dir the instances live under.
func ( manager *Manager ) AppDir() ( result string ) {
	result = manager.appDir
	return
}

// Get is one registry row, of any status.
func ( manager *Manager ) Get( iid string ) ( instance Instance , ok bool ) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	instance , ok = manager.registry[ iid ]
	return
}

// List is every registry row, oldest first.
func ( manager *Manager ) List() ( result []Instance ) {
	manager.mu.Lock()
	for _ , instance := range manager.registry {
		result = append( result , instance )
	}
	manager.mu.Unlock()
	sort.Slice( result , func( a , b int ) bool {
		if result[ a ].CreatedAt.Equal( result[ b ].CreatedAt ) { return result[ a ].IID < result[ b ].IID }
		return result[ a ].CreatedAt.Before( result[ b ].CreatedAt )
	} )
	return
}

// Active is every active instance, oldest first.
func ( manager *Manager ) Active() ( result []Instance ) {
	for _ , instance := range manager.List() {
		if instance.Active() { result = append( result , instance ) }
	}
	return
}

// Only is the one active instance when there is exactly one, for the places
// a server with a single instance behaves as it did before instances.
func ( manager *Manager ) Only() ( iid string , ok bool ) {
	active := manager.Active()
	if len( active ) == 1 { iid , ok = active[ 0 ].IID , true }
	return
}

// Legacy is the instance two-part credentials resolve in, and whether they
// still do (spec INST-16).
func ( manager *Manager ) Legacy() ( iid string , on bool ) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	iid , on = manager.legacyIID , manager.legacyOn
	return
}

// EndLegacy stops two-part credentials resolving, for good: there is no way
// to turn them back on.
func ( manager *Manager ) EndLegacy() ( err error ) {
	if err = manager.control.Put( db.BucketMeta , []byte( metaLegacyCredentials ) , false ); err != nil { return }
	manager.mu.Lock()
	manager.legacyOn = false
	manager.legacyUses = map[string]string{}
	if open , ok := manager.open[ manager.legacyIID ]; ok { open.store.SetLegacy( false ) }
	manager.mu.Unlock()
	if delete_err := manager.control.Delete( db.BucketMeta , []byte( metaLegacyUses ) ); delete_err != nil && errors.Is( delete_err , db.ErrNotFound ) == false {
		err = delete_err
	}
	return
}

// NoteLegacyUse records that a two-part credential just resolved: kind is
// "session", "key" or "link", id its record id. control.db is written at most
// once per credential per day, and drops days past the window as it goes.
// A failed write only loses the count, never the request, so it is not
// returned.
func ( manager *Manager ) NoteLegacyUse( kind string , id string ) {
	today := legacyClock().UTC().Format( legacyDay )
	key := kind + ":" + id
	manager.mu.Lock()
	if manager.legacyOn == false || manager.legacyUses[ key ] == today {
		manager.mu.Unlock()
		return
	}
	manager.legacyUses[ key ] = today
	manager.mu.Unlock()

	manager.usesMu.Lock()
	defer manager.usesMu.Unlock()
	cutoff := legacyClock().UTC().AddDate( 0 , 0 , -LegacyWindowDays ).Format( legacyDay )
	manager.mu.Lock()
	snapshot := make( map[string]string , len( manager.legacyUses ) )
	for use_key , day := range manager.legacyUses {
		if day < cutoff {
			delete( manager.legacyUses , use_key )
			continue
		}
		snapshot[ use_key ] = day
	}
	on := manager.legacyOn
	manager.mu.Unlock()
	if on == false { return }
	_ = manager.control.Put( db.BucketMeta , []byte( metaLegacyUses ) , snapshot )
}

// LegacyUsed is how many two-part credentials were used in the last
// LegacyWindowDays days (spec INST-16).
func ( manager *Manager ) LegacyUsed() ( count int ) {
	cutoff := legacyClock().UTC().AddDate( 0 , 0 , -LegacyWindowDays ).Format( legacyDay )
	manager.mu.Lock()
	defer manager.mu.Unlock()
	for _ , day := range manager.legacyUses {
		if day >= cutoff { count++ }
	}
	return
}

// Acquire borrows an active instance's database. release gives it back and
// must be called exactly once (extra calls do nothing). An instance that is
// unknown or archived is ErrUnknown, one being restored ErrOffline.
func ( manager *Manager ) Acquire( iid string ) ( store *db.Store , release func() , err error ) {
	release = func() {}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		err = ErrUnknown
		return
	}
	instance , ok := manager.registry[ iid ]
	switch {
	case ok == false:
		err = ErrUnknown
	case instance.Status == StatusOffline:
		err = ErrOffline
	case instance.Active() == false:
		err = ErrUnknown
	}
	if err != nil { return }
	// The registry's own string: iid is the caller's, and is kept below.
	iid = instance.IID
	open , ok := manager.open[ iid ]
	if ok == false {
		manager.evictLocked()
		path := DatabasePath( manager.appDir , iid )
		if exists( path ) == false {
			// The registry says active but the file is gone: refuse, never
			// create an empty database in its place.
			err = fmt.Errorf( "instances: the database of instance %s is missing at %s" , iid , path )
			return
		}
		opened , open_err := db.OpenPath( path , Root( manager.secretKey , iid ) , manager.encrypt )
		if open_err != nil {
			err = open_err
			return
		}
		opened.SetScope( iid )
		opened.SetLegacy( manager.legacyOn && iid == manager.legacyIID )
		open = &openStore{ store: opened }
		manager.open[ iid ] = open
	}
	open.refs++
	open.used = time.Now()
	store = open.store
	var once sync.Once
	release = func() { once.Do( func() { manager.release( iid , open ) } ) }
	return
}

func ( manager *Manager ) release( iid string , open *openStore ) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	open.refs--
	open.used = time.Now()
	instance , ok := manager.registry[ iid ]
	if open.refs == 0 && ( ok == false || instance.Active() == false || manager.closed ) {
		manager.closeLocked( iid , open )
	}
}

// evictLocked closes the longest-idle database nothing holds, when the pool
// is full. With every one in use it opens past the cap rather than wait: a
// request is never refused for it.
func ( manager *Manager ) evictLocked() {
	if len( manager.open ) < manager.maxOpen { return }
	victim := ""
	var oldest time.Time
	for iid , open := range manager.open {
		if open.refs > 0 { continue }
		if victim == "" || open.used.Before( oldest ) {
			victim , oldest = iid , open.used
		}
	}
	if victim != "" { manager.closeLocked( victim , manager.open[ victim ] ) }
}

func ( manager *Manager ) closeLocked( iid string , open *openStore ) {
	if close_err := open.store.Close(); close_err != nil {
		log.Printf( "[instances] closing %s: %v" , iid , close_err )
	}
	delete( manager.open , iid )
}

// cleanName trims a name and checks its length in characters.
func cleanName( name string ) ( cleaned string , err error ) {
	cleaned = strings.TrimSpace( name )
	if cleaned == "" || utf8.RuneCountInString( cleaned ) > nameMax {
		err = ErrBadName
	}
	return
}

// Create makes an instance: its directory, its database with its owner seat,
// and its registry row, in that order, so a row never names an instance that
// is not there (spec INST-35). The caller hands out the first instance
// admin's way in.
func ( manager *Manager ) Create( name string ) ( instance Instance , err error ) {
	cleaned , err := cleanName( name )
	if err != nil { return }
	iid := ""
	for iid == "" || iid == ControlScope {
		candidate := NewIID()
		if _ , taken := manager.Get( candidate ); taken == false { iid = candidate }
	}
	path := DatabasePath( manager.appDir , iid )
	if err = os.MkdirAll( filepath.Dir( path ) , 0o700 ); err != nil { return }
	store , err := db.OpenPath( path , Root( manager.secretKey , iid ) , manager.encrypt )
	if err != nil { return }
	store.SetScope( iid )
	_ , err = models.EnsureSeat( store )
	store.Close()
	if err != nil {
		os.RemoveAll( Dir( manager.appDir , iid ) )
		return
	}
	instance = Instance{ IID: iid , Name: cleaned , Status: StatusActive , CreatedAt: time.Now().UTC() }
	if err = manager.put( instance ); err != nil {
		os.RemoveAll( Dir( manager.appDir , iid ) )
		instance = Instance{}
	}
	return
}

// put writes a registry row and then swaps it into memory.
func ( manager *Manager ) put( instance Instance ) ( err error ) {
	if err = manager.control.Put( db.BucketInstances , []byte( instance.IID ) , &instance ); err != nil { return }
	manager.mu.Lock()
	manager.registry[ instance.IID ] = instance
	if open , ok := manager.open[ instance.IID ]; ok && open.refs == 0 && instance.Active() == false {
		manager.closeLocked( instance.IID , open )
	}
	manager.mu.Unlock()
	return
}

// change reads a row, lets mutate change it, and writes it back. A missing
// row is ErrUnknown.
func ( manager *Manager ) change( iid string , mutate func( instance *Instance ) error ) ( instance Instance , err error ) {
	err = manager.control.UpdateValue( db.BucketInstances , []byte( iid ) , func() any { return &Instance{} } , func( item any ) error {
		return mutate( item.( *Instance ) )
	} )
	if errors.Is( err , db.ErrNotFound ) { err = ErrUnknown }
	if err != nil { return }
	if err = manager.control.Get( db.BucketInstances , []byte( iid ) , &instance ); err != nil { return }
	manager.mu.Lock()
	manager.registry[ iid ] = instance
	if open , ok := manager.open[ iid ]; ok && open.refs == 0 && instance.Active() == false {
		manager.closeLocked( iid , open )
	}
	manager.mu.Unlock()
	return
}

// Rename gives an instance a new name.
func ( manager *Manager ) Rename( iid string , name string ) ( err error ) {
	cleaned , err := cleanName( name )
	if err != nil { return }
	_ , err = manager.change( iid , func( instance *Instance ) error {
		if instance.Status == StatusPurged { return ErrPurged }
		instance.Name = cleaned
		return nil
	} )
	return
}

// Archive shuts an instance: every credential in it stops at once, because
// the registry no longer calls it active, and its jobs stop. Its files stay
// until PurgeArchived.
func ( manager *Manager ) Archive( iid string ) ( err error ) {
	_ , err = manager.change( iid , func( instance *Instance ) error {
		switch instance.Status {
		case StatusPurged:
			return ErrPurged
		case StatusArchived:
			return nil
		}
		now := time.Now().UTC()
		instance.Status , instance.ArchivedAt = StatusArchived , &now
		return nil
	} )
	return
}

// Restore brings an archived instance back, unchanged.
func ( manager *Manager ) Restore( iid string ) ( err error ) {
	_ , err = manager.change( iid , func( instance *Instance ) error {
		switch instance.Status {
		case StatusPurged:
			return ErrPurged
		case StatusArchived:
		default:
			return ErrNotArchived
		}
		instance.Status , instance.ArchivedAt = StatusActive , nil
		return nil
	} )
	return
}

// SetOffline takes an active instance offline for a restore, or brings it
// back (spec INST-38).
func ( manager *Manager ) SetOffline( iid string , offline bool ) ( err error ) {
	_ , err = manager.change( iid , func( instance *Instance ) error {
		switch {
		case offline && instance.Status == StatusActive:
			instance.Status = StatusOffline
		case offline == false && instance.Status == StatusOffline:
			instance.Status = StatusActive
		case instance.Status == StatusPurged:
			return ErrPurged
		}
		return nil
	} )
	return
}

// TakeOffline takes an active instance offline for a restore (spec INST-38)
// and waits, up to wait, for every borrowed copy of its database to be given
// back and closed. From then on nothing opens it: Acquire answers ErrOffline.
// back brings it online again and must be called exactly once. When the
// database is still borrowed at the end of wait, the instance is brought
// back at once and err is ErrBusy.
func ( manager *Manager ) TakeOffline( iid string , wait time.Duration ) ( back func() error , err error ) {
	back = func() error { return nil }
	_ , err = manager.change( iid , func( instance *Instance ) error {
		switch instance.Status {
		case StatusActive:
			instance.Status = StatusOffline
			return nil
		case StatusPurged:
			return ErrPurged
		case StatusOffline:
			return ErrOffline
		}
		return ErrNotActive
	} )
	if err != nil { return }
	online := func() error { return manager.SetOffline( iid , false ) }
	deadline := time.Now().Add( wait )
	for {
		manager.mu.Lock()
		open , held := manager.open[ iid ]
		if held && open.refs == 0 {
			manager.closeLocked( iid , open )
			held = false
		}
		manager.mu.Unlock()
		if held == false { break }
		if time.Now().After( deadline ) {
			err = errors.Join( ErrBusy , online() )
			return
		}
		time.Sleep( 20 * time.Millisecond )
	}
	var once sync.Once
	back = func() ( back_err error ) {
		once.Do( func() { back_err = online() } )
		return
	}
	return
}

// SetLimits replaces an instance's own limits.
func ( manager *Manager ) SetLimits( iid string , limits Limits ) ( err error ) {
	if limits.MaxAccounts < 0 || limits.StorageBytes < 0 || limits.RequestsPerMinute < 0 {
		err = errors.New( "instances: limits are 0 or more" )
		return
	}
	_ , err = manager.change( iid , func( instance *Instance ) error {
		instance.Limits = limits
		return nil
	} )
	return
}

// SetAuthOverrides replaces an instance's own auth overrides.
func ( manager *Manager ) SetAuthOverrides( iid string , overrides AuthOverrides ) ( err error ) {
	_ , err = manager.change( iid , func( instance *Instance ) error {
		instance.AuthOverrides = overrides
		return nil
	} )
	return
}

// Each runs visit once for every active instance, with its database,
// borrowing and returning each in turn (spec INST-9). A panic or an error in
// one is caught and reported, and the others still run.
func ( manager *Manager ) Each( visit func( instance Instance , store *db.Store ) error ) ( failures map[string]error ) {
	failures = map[string]error{}
	for _ , instance := range manager.Active() {
		if visit_err := manager.visit( instance , visit ); visit_err != nil {
			failures[ instance.IID ] = visit_err
		}
	}
	return
}

func ( manager *Manager ) visit( instance Instance , visit func( instance Instance , store *db.Store ) error ) ( err error ) {
	store , release , err := manager.Acquire( instance.IID )
	if err != nil { return }
	defer release()
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf( "panic: %v" , recovered )
		}
	}()
	err = visit( instance , store )
	return
}

// PurgeArchived deletes the files of every instance archived for longer than
// after, and marks it purged. Its row stays.
func ( manager *Manager ) PurgeArchived( now time.Time , after time.Duration ) ( purged []string , err error ) {
	for _ , instance := range manager.List() {
		if instance.Status != StatusArchived || instance.ArchivedAt == nil || now.Sub( *instance.ArchivedAt ) < after { continue }
		manager.mu.Lock()
		open , held := manager.open[ instance.IID ]
		busy := held && open.refs > 0
		if held && busy == false { manager.closeLocked( instance.IID , open ) }
		manager.mu.Unlock()
		if busy { continue }
		if remove_err := os.RemoveAll( Dir( manager.appDir , instance.IID ) ); remove_err != nil {
			err = errors.Join( err , remove_err )
			continue
		}
		if _ , change_err := manager.change( instance.IID , func( row *Instance ) error {
			row.Status = StatusPurged
			return nil
		} ); change_err != nil {
			err = errors.Join( err , change_err )
			continue
		}
		purged = append( purged , instance.IID )
	}
	return
}

// Close closes every open database and control.db. Databases still borrowed
// close when they are given back.
func ( manager *Manager ) Close() ( err error ) {
	manager.mu.Lock()
	manager.closed = true
	for iid , open := range manager.open {
		if open.refs == 0 { manager.closeLocked( iid , open ) }
	}
	manager.mu.Unlock()
	err = manager.control.Close()
	return
}

func exists( path string ) ( result bool ) {
	info , err := os.Stat( path )
	result = err == nil && info.Size() > 0
	return
}

// EachScope is Each with control.db first, as scope "c": for work every
// database needs, such as housekeeping and webhook delivery (spec INST-9).
// failures is keyed by scope.
func ( manager *Manager ) EachScope( visit func( scope string , store *db.Store ) error ) ( failures map[string]error ) {
	failures = map[string]error{}
	control_err := func() ( err error ) {
		defer func() {
			if recovered := recover(); recovered != nil { err = fmt.Errorf( "panic: %v" , recovered ) }
		}()
		err = visit( ControlScope , manager.Control() )
		return
	}()
	if control_err != nil { failures[ ControlScope ] = control_err }
	for iid , visit_err := range manager.Each( func( instance Instance , store *db.Store ) error { return visit( instance.IID , store ) } ) {
		failures[ iid ] = visit_err
	}
	return
}

// Snapshot writes a consistent copy of an instance's database to path, for a
// backup. An instance that is not active is copied as a file while the pool
// is held, so nothing opens it meanwhile. A purged one is ErrPurged.
func ( manager *Manager ) Snapshot( iid string , path string ) ( err error ) {
	instance , ok := manager.Get( iid )
	switch {
	case ok == false:
		err = ErrUnknown
		return
	case instance.Status == StatusPurged:
		err = ErrPurged
		return
	case instance.Active():
		store , release , acquire_err := manager.Acquire( iid )
		if acquire_err != nil {
			err = acquire_err
			return
		}
		defer release()
		err = store.Snapshot( path )
		return
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if open , held := manager.open[ iid ]; held {
		err = open.store.Snapshot( path )
		return
	}
	err = db.CopyFile( DatabasePath( manager.appDir , iid ) , path )
	return
}
