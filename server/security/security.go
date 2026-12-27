// Package security is the only place that decides who a request belongs to
// and whether it is allowed to change anything. Route handlers read the
// answer; they never re-derive it. One implementation means one place to get
// right, and one place to look when auditing.
//
// There are two ways to prove who you are, and they meet here rather than
// anywhere downstream: a session cookie (a browser) or an API key in an
// Authorization header (a script, a cron job, another service). Everything
// past this package sees one Actor and one effective role, so a route does not
// know or care which door the request came through.
package security

import (
	base64 "encoding/base64"
	hex "encoding/hex"
	errors "errors"
	strconv "strconv"
	strings "strings"
	sync "sync"
	time "time"

	fiber "github.com/gofiber/fiber/v3"

	apidoc "ipb/server/apidoc"
	config "ipb/server/config"
	db "ipb/server/db"
	encryption "ipb/server/encryption"
	instances "ipb/server/instances"
	logs "ipb/server/logs"
	models "ipb/server/models"
)

// Typed, unexported keys so nothing else in the process can overwrite what we
// stashed on the request by accident.
type contextKey string

const (
	keyActor contextKey = "current_actor"
	// keyBinding is the scope and database a request is bound to: the one
	// database its handlers may read (spec INST-7).
	keyBinding contextKey = "binding"
	// keyOffline marks a request whose credential names an instance being
	// restored (spec INST-38).
	keyOffline contextKey = "instance_offline"
)

// binding is what a request is bound to. releases give back the instance
// databases it borrowed, when the request is done.
type binding struct {
	scope    string
	store    *db.Store
	releases []func()
}

// Auth method names, as reported by /api/me. Worth exposing so a client can
// tell a browser session from a key without guessing.
const (
	MethodSession = "session"
	MethodAPIKey  = "api_key"
)

// Actor is who a request belongs to, plus how they proved it.
//
// Role is the *effective* role, not the account's: a user-scoped API key held
// by an admin authenticates as a user. Every permission check reads this
// field, so the narrowing cannot be forgotten at a call site.
type Actor struct {
	User    *models.User
	Session *models.Session
	APIKey  *models.APIKey
	Role    string
}

func ( actor *Actor ) IsAdmin() ( result bool ) {
	result = models.IsAdminRole( actor.Role )
	return
}

// ViaAPIKey distinguishes the two doors. It decides the CSRF question below,
// and it is what an endpoint reads if it genuinely must be browser-only.
func ( actor *Actor ) ViaAPIKey() ( result bool ) {
	result = actor.APIKey != nil
	return
}

// KeyID is the id of the API key this request came with, or "" for a browser
// session. A login link or invite link a key makes records it, so revoking the
// key voids them (see models.VoidLinksMintedByKeyTx).
func ( actor *Actor ) KeyID() ( result string ) {
	if actor.APIKey != nil { result = actor.APIKey.ID }
	return
}

// LineageKey is the key whatever this request makes is answerable to: the
// calling key, or for a browser session that a key's login link opened, that
// key (models.Session.MintedByKey). Every key, login link and invite link a
// request makes records it, so revoking the key -- or its expiry, for a key --
// ends what it made through a session too. KeyID stays the calling key alone,
// for what only a key does to itself (rotating).
func ( actor *Actor ) LineageKey() ( result string ) {
	result = actor.KeyID()
	if result == "" && actor.Session != nil { result = actor.Session.MintedByKey }
	return
}

// KeyBorn is true for a browser session a key's login link opened. It may do
// what any session does, except what would hand out a way in that nothing ties
// to the key: a password, a PIN, two-factor, or a fresh secret for another key.
// Those need a session the person signed in to themselves.
func ( actor *Actor ) KeyBorn() ( result bool ) {
	result = actor.KeyID() == "" && actor.Session != nil && actor.Session.MintedByKey != ""
	return
}

func ( actor *Actor ) Method() ( result string ) {
	result = MethodSession
	if actor.ViaAPIKey() {
		result = MethodAPIKey
	}
	return
}

type Guard struct {
	// Instances is control.db and every instance's database. A request gets
	// exactly one of them, the one its credential names (Bind).
	Instances *instances.Manager
	// Settings is the running configuration. Cookie lifetime and the
	// Secure flag, and whether API keys are believed, can change while the
	// server runs, so they are read from it per request.
	Settings *config.Holder
	// budgets count each instance's requests this minute, for its
	// requests_per_minute (spec INST-32).
	budgets_lock sync.Mutex
	budgets      map[string]*budget
}

// budget is one instance's count for the minute that began at start.
type budget struct {
	start time.Time
	count int
}

func New( manager *instances.Manager , settings *config.Holder ) ( guard *Guard ) {
	guard = &Guard{ Instances: manager , Settings: settings }
	return
}

// ScopeOf is the scope a credential names: "c" for control, an instance id,
// or "" for a two-part credential from before instances. ok is false for
// anything else, which resolves nowhere.
//
// scope is a copy. A credential from a header or cookie is only a window onto
// the request's own memory, which the next request on the connection writes
// over, while the scope is kept for longer, such as by the pool of open
// databases.
func ScopeOf( credential string ) ( scope string , ok bool ) {
	parts := strings.Split( credential , "." )
	switch len( parts ) {
	case 2:
		ok = true
	case 3:
		scope = strings.Clone( parts[ 0 ] )
		ok = scope == instances.ControlScope || instances.ValidIID( scope )
	}
	return
}

// open borrows the database of a scope: control.db, an active instance, or,
// for a two-part credential, the one instance those still resolve in. An
// unknown scope, an archived instance, and legacy credentials turned off are
// all instances.ErrUnknown, which every caller answers exactly like a wrong
// secret (spec INST-15).
func ( guard *Guard ) open( scope string ) ( store *db.Store , release func() , err error ) {
	release = func() {}
	switch scope {
	case instances.ControlScope:
		store = guard.Instances.Control()
	case "":
		iid , on := guard.Instances.Legacy()
		if on == false {
			err = instances.ErrUnknown
			return
		}
		store , release , err = guard.Instances.Acquire( iid )
	default:
		store , release , err = guard.Instances.Acquire( scope )
	}
	return
}

// Bind ties the request to the database a credential names, for a public
// route that is handed a credential in its body -- a login link, an invite
// link, a two-factor challenge -- before it reads anything (spec INST-7). A
// request already bound stays bound to what it was: the credential must then
// name the same scope. err is instances.ErrUnknown or ErrOffline for a scope
// that does not resolve; the route answers as it would for a bad credential.
func ( guard *Guard ) Bind( c fiber.Ctx , credential string ) ( store *db.Store , err error ) {
	scope , ok := ScopeOf( strings.Trim( strings.TrimSpace( credential ) , "/" ) )
	if ok == false {
		err = instances.ErrUnknown
		return
	}
	store , err = guard.BindScope( c , scope )
	return
}

// BindScope is Bind for a scope already known, such as the instance hint a
// sign-in page set.
//
// A sign-in route may be reached by a browser already signed in somewhere
// else: the request is then bound to that session's scope. Binding to another
// scope moves the request there and forgets the actor, so nothing after it
// reads one database with the other's account. The session it leaves is
// ended by Guard.DestroyCookieSession, in its own database.
func ( guard *Guard ) BindScope( c fiber.Ctx , scope string ) ( store *db.Store , err error ) {
	if scope == "" { scope = guard.legacyScope() }
	if bound := bindingFrom( c ); bound != nil && bound.store != nil && bound.scope == scope && scope != "" {
		store = bound.store
		return
	}
	if scope == "" {
		err = instances.ErrUnknown
		return
	}
	opened , release , err := guard.open( scope )
	if err != nil { return }
	if bound := bindingFrom( c ); bound != nil && bound.scope != scope {
		c.Locals( keyActor , nil )
	}
	guard.bind( c , scope , opened , release )
	store = opened
	return
}

// DestroyCookieSession deletes the session a stored cookie value names, in
// the database it lives in, whatever the request is bound to now.
func ( guard *Guard ) DestroyCookieSession( raw string ) {
	store , _ , _ , credential , release := guard.LoadCookieSession( raw )
	defer release()
	if store != nil { models.DestroySession( store , credential ) }
}

// HintCookie is the cookie /i/{scope} sets: which scope the password form
// on the sign-in page is for (spec INST-18). Not a secret.
const HintCookie = "instance_hint"

// SetHint remembers scope for the sign-in page, or forgets it when scope is
// not shaped like one.
func ( guard *Guard ) SetHint( c fiber.Ctx , scope string ) {
	cookie := &fiber.Cookie{
		Name:     HintCookie,
		Value:    scope,
		Path:     "/",
		HTTPOnly: true,
		Secure:   guard.cfg().SecureCookies,
		SameSite: fiber.CookieSameSiteStrictMode,
		MaxAge:   int( ( 30 * 24 * time.Hour ).Seconds() ),
	}
	if scope != instances.ControlScope && instances.ValidIID( scope ) == false {
		cookie.Value , cookie.MaxAge = "" , -1
	}
	c.Cookie( cookie )
}

// HintScope is the scope the password form is for: the instance_hint cookie,
// or with none, the only instance when there is exactly one (INST-19). ""
// means none: it answers like an unknown scope.
func ( guard *Guard ) HintScope( c fiber.Ctx ) ( scope string ) {
	scope = strings.Clone( c.Cookies( HintCookie ) )
	if scope == instances.ControlScope || instances.ValidIID( scope ) { return }
	scope = ""
	if only , ok := guard.Instances.Only(); ok { scope = only }
	return
}

// FakeSalt is the stand-in salt for a scope that does not resolve, so the
// sign-in page cannot tell a real instance from a made-up one (INST-19). It
// is stable per scope, and shaped like models.InstallSalt's.
func ( guard *Guard ) FakeSalt( scope string ) ( salt string ) {
	mac := encryption.HMACSHA256Hex( encryption.SubKey( guard.cfg().SecretKey , "fake-salt" ) , scope )
	raw , _ := hex.DecodeString( mac )
	salt = base64.RawURLEncoding.EncodeToString( raw[ :16 ] )
	return
}

// AccountKey names an account for a guess limiter: account ids repeat across
// instances, so the scope goes with them (INST-10).
func AccountKey( c fiber.Ctx , user_id uint64 ) ( key models.ScopedID ) {
	key = models.ScopedID{ Scope: ScopeFrom( c ) , ID: user_id }
	return
}

// NameKey is AccountKey for a username.
func NameKey( c fiber.Ctx , name string ) ( key string ) {
	key = ScopeFrom( c ) + "|" + name
	return
}

// NoteLegacy counts a credential that just resolved, if it is a two-part one
// from before instances, for the Instances screen (spec INST-16). kind is
// "session", "key" or "link". Call it only once the credential was accepted.
func ( guard *Guard ) NoteLegacy( kind string , credential string ) {
	parts := strings.Split( strings.Trim( strings.TrimSpace( credential ) , "/" ) , "." )
	if len( parts ) != 2 || parts[ 0 ] == "" { return }
	guard.Instances.NoteLegacyUse( kind , parts[ 0 ] )
}

func ( guard *Guard ) legacyScope() ( scope string ) {
	scope , _ = guard.Instances.Legacy()
	return
}

func ( guard *Guard ) bind( c fiber.Ctx , scope string , store *db.Store , release func() ) {
	bound := bindingFrom( c )
	if bound == nil {
		bound = &binding{}
		c.Locals( keyBinding , bound )
	}
	bound.scope , bound.store = scope , store
	bound.releases = append( bound.releases , release )
}

func bindingFrom( c fiber.Ctx ) ( bound *binding ) {
	bound , _ = c.Locals( keyBinding ).( *binding )
	return
}

// StoreFrom is the one database this request may read: its own instance's,
// or control.db for the owner's own screens. Asking for it on a request bound
// to none is a programming error and panics, which the recover middleware
// answers with a 500: it never falls back to any database (spec INST-7).
func StoreFrom( c fiber.Ctx ) ( store *db.Store ) {
	if bound := bindingFrom( c ); bound != nil { store = bound.store }
	if store == nil { panic( "security.StoreFrom: this request is bound to no database (sign-in routes must call Guard.Bind first)" ) }
	return
}

// BoundStore is StoreFrom without the panic: nil when the request is bound to
// nothing, for code that works either way (the activity log, /api/me).
func BoundStore( c fiber.Ctx ) ( store *db.Store ) {
	if bound := bindingFrom( c ); bound != nil { store = bound.store }
	return
}

// ScopeFrom is the request's scope: "c", an instance id, or "" when it is
// bound to nothing.
func ScopeFrom( c fiber.Ctx ) ( scope string ) {
	if bound := bindingFrom( c ); bound != nil { scope = bound.scope }
	return
}

// InControl is true for a request bound to control.db.
func InControl( c fiber.Ctx ) ( result bool ) {
	result = ScopeFrom( c ) == instances.ControlScope
	return
}

// Instance is the registry row of the request's instance, ok false in
// control or unbound.
func ( guard *Guard ) Instance( c fiber.Ctx ) ( instance instances.Instance , ok bool ) {
	scope := ScopeFrom( c )
	if scope == "" || scope == instances.ControlScope { return }
	instance , ok = guard.Instances.Get( scope )
	return
}

// release gives back every database the request borrowed.
func release( c fiber.Ctx ) {
	bound := bindingFrom( c )
	if bound == nil { return }
	for _ , give_back := range bound.releases { give_back() }
	bound.releases = nil
}

func ( guard *Guard ) cfg() ( cfg *config.Config ) {
	cfg = guard.Settings.Get()
	return
}

// SetSessionCookie stores the session credential encrypted with the server
// key. The server already checks the credential against the database, so the
// encryption is not what makes the session unforgeable -- it means the cookie
// is opaque to anyone reading it out of a browser profile or a proxy log, and
// that a tampered cookie fails to decrypt instead of reaching the lookup.
func ( guard *Guard ) SetSessionCookie( c fiber.Ctx , credential string ) ( err error ) {
	sealed , err := encryption.ChaChaEncryptString( encryption.SubKey( guard.cfg().SecretKey , encryption.PurposeCookie ) , credential )
	if err != nil { return }
	guard.writeSessionCookie( c , sealed , guard.cfg().SessionTTL )
	return
}

// writeSessionCookie is the one place the cookie's attributes are spelled, so
// the copy sent when a session extends cannot drift from the one sent at
// sign-in. A later cookie of the same name on this response replaces it, so
// logging out or switching account on a request that extended still wins.
func ( guard *Guard ) writeSessionCookie( c fiber.Ctx , sealed string , lifetime time.Duration ) {
	c.Cookie( &fiber.Cookie{
		Name:     guard.cfg().SessionCookieName(),
		Value:    sealed,
		Path:     "/",
		MaxAge:   int( lifetime.Seconds() ),
		Secure:   guard.cfg().SecureCookies,
		HTTPOnly: true,
		SameSite: "Strict",
	} )
}

func ( guard *Guard ) ClearSessionCookie( c fiber.Ctx ) {
	// Overwrite before clearing: some browsers hold on to a cookie whose
	// attributes do not match exactly, and an empty value is harmless either way.
	c.Cookie( &fiber.Cookie{
		Name:     guard.cfg().SessionCookieName(),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Secure:   guard.cfg().SecureCookies,
		HTTPOnly: true,
		SameSite: "Strict",
	} )
	c.ClearCookie( guard.cfg().SessionCookieName() )
	// A cookie from before the __Host- prefix goes too.
	if guard.cfg().SecureCookies { c.ClearCookie( guard.cfg().CookieName ) }
}

// DecryptCookie turns the stored cookie back into a session credential.
// Exposed because logging out has to destroy the server-side record, not just
// drop the cookie -- otherwise a copy of the cookie taken earlier still works.
func ( guard *Guard ) DecryptCookie( raw string ) ( credential string , err error ) {
	credential , err = encryption.ChaChaDecryptBase64String( encryption.SubKey( guard.cfg().SecretKey , encryption.PurposeCookie ) , raw )
	return
}

// LoadUser runs on every request. It resolves the caller at most once and
// stashes the result, so a handler and a middleware asking "who is this" do
// not cost two database reads. It never rejects anything -- that is
// RequireLogin's job -- because plenty of routes are fine for anonymous
// visitors.
//
// An Authorization: Bearer header decides it: the request is that key or no
// one, and the cookie is not read. Otherwise the cookie. The CSRF rule below
// stays sound: a header is never ambient -- a page on another site cannot add
// one without a CORS preflight this server does not answer -- and a request
// that skips the token check by carrying a key needed that key to begin with.
func ( guard *Guard ) LoadUser( c fiber.Ctx ) ( err error ) {
	defer release( c )
	var actor *Actor
	// A request that names a key in its Authorization header acts as that key
	// and nothing else, even from a browser that is signed in: a script using
	// a narrow key must not quietly run as the full account whose cookie
	// happens to be in the jar. A bad key is no one, not the cookie.
	if hasBearer( c ) {
		actor = guard.resolveAPIKey( c )
	} else {
		actor = guard.resolveSession( c )
	}
	if actor != nil {
		c.Locals( keyActor , actor )
	}
	// A credential for an instance being restored is answered 503 without
	// its secret being checked: only someone who already holds the instance
	// id learns that a restore is running (spec INST-38). The page itself
	// still loads, so it can say so.
	if offline , _ := c.Locals( keyOffline ).( bool ); offline && actor == nil && apiPath( c.Path() ) {
		c.Set( fiber.HeaderRetryAfter , "30" )
		err = c.Status( fiber.StatusServiceUnavailable ).JSON( apidoc.ErrorBody( fiber.StatusServiceUnavailable , "this instance is being restored" , apidoc.CodeInstanceOffline ) )
		return
	}
	// An instance past its requests_per_minute waits, so one busy instance
	// cannot starve the others (spec INST-32).
	if wait := guard.overBudget( c ); wait > 0 {
		c.Set( fiber.HeaderRetryAfter , strconv.Itoa( wait ) )
		err = c.Status( fiber.StatusTooManyRequests ).JSON( apidoc.ErrorBody( fiber.StatusTooManyRequests , "too many requests" , apidoc.CodeRateLimited ) )
		return
	}
	// Control reaches only the owner's own screens (spec INST-8).
	if InControl( c ) && ControlAllowed( c.Method() , c.Path() ) == false {
		err = c.Status( fiber.StatusNotFound ).JSON( apidoc.ErrorBody( fiber.StatusNotFound , "not_found" , apidoc.CodeNotFound ) )
		return
	}
	err = c.Next()
	return
}

// apiPath is a path the API answers, rather than the page.
func apiPath( path string ) ( result bool ) {
	result = path == "/api" || strings.HasPrefix( path , "/api/" ) || path == "/mcp" || strings.HasPrefix( path , "/mcp/" )
	return
}

// noteOffline marks the request when open refused its scope because the
// instance is being restored.
func noteOffline( c fiber.Ctx , open_err error ) {
	if errors.Is( open_err , instances.ErrOffline ) { c.Locals( keyOffline , true ) }
}

// overBudget counts a request against its instance's requests_per_minute
// and answers how many seconds to wait when it is over, or 0. Control, and a
// request bound to no instance, have no budget.
func ( guard *Guard ) overBudget( c fiber.Ctx ) ( wait int ) {
	instance , ok := guard.Instance( c )
	if ok == false { return }
	limit := instance.Effective( guard.Settings.Get().Instances ).RequestsPerMinute
	if limit == 0 { return }
	now := time.Now()
	guard.budgets_lock.Lock()
	defer guard.budgets_lock.Unlock()
	if guard.budgets == nil { guard.budgets = map[string]*budget{} }
	current := guard.budgets[ instance.IID ]
	if current == nil || now.Sub( current.start ) >= time.Minute {
		current = &budget{ start: now }
		guard.budgets[ instance.IID ] = current
	}
	current.count += 1
	if current.count > limit {
		wait = int( time.Minute - now.Sub( current.start ) ) / int( time.Second ) + 1
	}
	return
}

// controlPrefixes are the API paths a control credential reaches: the
// caller's own account, sessions, keys and two-factor; the owner's screens;
// and what any page needs (spec INST-8). Every other /api path, and /mcp,
// answers 404 to control. Deny by default: an app route is unreachable from
// control until it is added here.
var controlPrefixes = []string{
	"/api/account/",
	"/api/bulk/account/",
	"/api/keys",
	"/api/owner/",
	"/api/login",
	"/api/join/",
}

var controlPaths = map[string]bool{
	"/api/me":       true,
	"/api/logout":   true,
	"/api/language": true,
	"/api/health":   true,
	"/api/ready":    true,
	"/api/api.json": true,
	"/api/api.md":   true,
	"/api/mcp.json": true,
	"/api/mcp.md":   true,
	"/api/logs/events": true,
	// Live reload of the frontend's own files (server/livereload): no data.
	"/api/live": true,
}

// ControlAllowed says whether a control credential may call method path.
// Pages and static files are always fine: they hold no data.
func ControlAllowed( method string , path string ) ( ok bool ) {
	if strings.HasPrefix( path , "/api/" ) == false && path != "/api" && path != "/mcp" && path != "/metrics" {
		ok = true
		return
	}
	if controlPaths[ path ] {
		ok = true
		return
	}
	for _ , prefix := range controlPrefixes {
		if strings.HasPrefix( path , prefix ) {
			ok = true
			return
		}
	}
	return
}

func ( guard *Guard ) resolveSession( c fiber.Ctx ) ( actor *Actor ) {
	raw := c.Cookies( guard.cfg().SessionCookieName() )
	if raw == "" { return }

	credential , decrypt_err := encryption.ChaChaDecryptBase64String( encryption.SubKey( guard.cfg().SecretKey , encryption.PurposeCookie ) , raw )
	if decrypt_err != nil { return }

	scope , ok := ScopeOf( credential )
	if ok == false { return }
	store , give_back , open_err := guard.open( scope )
	if open_err != nil {
		noteOffline( c , open_err )
		return
	}
	session , user := models.LoadSession( store , credential )
	if user == nil {
		give_back()
		return
	}
	if scope == "" {
		scope = guard.legacyScope()
		guard.NoteLegacy( "session" , credential )
	}
	guard.bind( c , scope , store , give_back )

	// The browser drops the cookie at its own expiry, so extending only the
	// record would still sign this person out when that arrived.
	if models.TouchSession( store , session , guard.cfg().SessionTTL , guard.cfg().SessionMaxAge ) {
		guard.writeSessionCookie( c , raw , time.Until( session.ExpiresAt ) )
	}
	actor = &Actor{ User: user , Session: session , Role: user.Role }
	// A view link's session is the account seen read-only (models.ViewLink).
	if session.ViewLinkID != "" { actor.Role = models.RoleViewer }
	return
}

// LoadCookieSession is the session a stored cookie value names, with the
// database it lives in, for code that is not a request through LoadUser:
// a stream re-checking who is still watching, or signing in on a browser
// that already holds a session (AUTH-10). release must be called.
func ( guard *Guard ) LoadCookieSession( raw string ) ( store *db.Store , session *models.Session , user *models.User , credential string , release func() ) {
	release = func() {}
	credential , decrypt_err := guard.DecryptCookie( raw )
	if decrypt_err != nil { return }
	scope , ok := ScopeOf( credential )
	if ok == false { return }
	opened , give_back , open_err := guard.open( scope )
	if open_err != nil { return }
	session , user = models.LoadSession( opened , credential )
	store , release = opened , give_back
	return
}

// StillSignedIn is whether the session a stored cookie value names is still
// good: for a stream, which middleware checks only when it connects. It does
// not count as activity: an open page re-checking is not the person being
// there.
func ( guard *Guard ) StillSignedIn( raw string ) ( ok bool ) {
	_ , session , user , _ , release := guard.LoadCookieSession( raw )
	defer release()
	ok = session != nil && user != nil && user.Disabled() == false
	return
}

// hasBearer is true when the request carries any Authorization header. Any
// at all is an attempt at a key, and one that does not hold a good key is
// nobody (resolveAPIKey): it never falls back to the cookie. Splitting only on
// a space let "Bearer<TAB>key" fall back and run as the signed-in account
// (S16).
func hasBearer( c fiber.Ctx ) ( result bool ) {
	result = strings.TrimSpace( c.Get( fiber.HeaderAuthorization ) ) != ""
	return
}

// resolveAPIKey reads "Authorization: Bearer <id>.<secret>".
//
// One header and one scheme, deliberately: a second accepted spelling (an
// X-API-Key, a query parameter) is a second code path to audit, and a
// credential in a query string ends up in access logs and browser history.
//
// APIKeysEnabled is checked here rather than only on the routes that mint
// keys, so turning the feature off actually closes the door: the header stops
// being believed at all, and existing keys stop authenticating.
func ( guard *Guard ) resolveAPIKey( c fiber.Ctx ) ( actor *Actor ) {
	if guard.cfg().APIKeysEnabled == false { return }

	// The scheme and the key, split on any whitespace, and nothing else.
	parts := strings.Fields( c.Get( fiber.HeaderAuthorization ) )
	if len( parts ) != 2 || strings.EqualFold( parts[ 0 ] , "bearer" ) == false { return }
	credential := parts[ 1 ]

	scope , ok := ScopeOf( credential )
	if ok == false { return }
	store , give_back , open_err := guard.open( scope )
	if open_err != nil {
		noteOffline( c , open_err )
		return
	}
	key , user := models.LoadAPIKey( store , credential )
	if user == nil {
		give_back()
		return
	}
	// A service account is ProjectPortal's. While auth.portal is off its keys
	// are not believed; they stay, so switching it back on lets the portal in
	// again with the same key.
	if user.IsService() && guard.cfg().PortalEnabled == false {
		give_back()
		return
	}
	if scope == "" { scope = guard.legacyScope() }
	// An instance the owner switched keys off for believes none (INST-32).
	if instance , found := guard.Instances.Get( scope ); found && instance.AuthOverrides.APIKeysOff {
		give_back()
		return
	}
	guard.bind( c , scope , store , give_back )
	guard.NoteLegacy( "key" , credential )

	actor = &Actor{
		User:   user,
		APIKey: key,
		// The ceiling, applied per request. See models.NarrowRole: the stored
		// role is what was asked for, this is what is granted.
		Role: models.NarrowRole( user.Role , key.Role ),
	}
	return
}

// RequireLogin, RequireAdmin, RequireSession and RequireAPIKey are middleware rather than
// helpers called at the top of each handler, so a new protected route is
// protected by where it is registered -- forgetting the check is not something
// you can do silently.
func ( guard *Guard ) RequireLogin( c fiber.Ctx ) ( err error ) {
	if ActorFrom( c ) == nil {
		err = c.Status( fiber.StatusUnauthorized ).JSON( apidoc.ErrorBody( fiber.StatusUnauthorized , "not authenticated" , apidoc.CodeNotAuthenticated ) )
		return
	}
	err = c.Next()
	return
}

func ( guard *Guard ) RequireAdmin( c fiber.Ctx ) ( err error ) {
	actor := ActorFrom( c )
	if actor == nil {
		err = c.Status( fiber.StatusUnauthorized ).JSON( apidoc.ErrorBody( fiber.StatusUnauthorized , "not authenticated" , apidoc.CodeNotAuthenticated ) )
		return
	}
	if actor.IsAdmin() == false {
		err = c.Status( fiber.StatusForbidden ).JSON( apidoc.ErrorBody( fiber.StatusForbidden , "forbidden" , apidoc.CodeNotAdmin ) )
		return
	}
	err = c.Next()
	return
}

// RequireSession refuses a request that authenticated with an API key, even a
// correctly scoped one. It guards what a key must not reach (see routes.go):
// managing your own API keys (making, renaming, expiring, revoking, and the
// Sign-in links and Make keys switches), your own password, PIN and
// two-factor, other people's files, and the owner's screens.
//
// Accounts and ways in are not on that list. An admin key may create and
// delete accounts, change roles and expiry, and hand out login links and
// invite links. A key makes its own account a login link only once that
// account switched it on for the key, from a session (models.APIKey.MaySignIn),
// and then one that works once, for at most 15 minutes.
//
// A key may make keys only one way, with lineage. The owner switches
// MayMintKeys on, from a session, on one of the owner's own admin-role keys;
// that key may then make keys for other accounts
// (POST /api/admin/users/{user_id}/keys), never the owner's, each capped at
// its account's role and recording the key that made it
// (models.APIKey.MintedByKey). A minted key never gets MayMintKeys or
// MaySignIn, so it cannot mint or turn into a session in turn. Every other
// door to minting stays browser-only.
//
// What keeps revoking a leaked key meaningful is that everything it made
// records it. Revoking or deleting the key voids its login links still
// usable, ends every session one of them signed in, switches off its invite
// links, and revokes every key it minted, down the whole chain
// (models.VoidLinksMintedByKeyTx). Disabling or demoting the key's account
// does the same for all its keys. What it does not undo is anything those
// did meanwhile, or the accounts made through an invite link it handed out:
// those show in the activity log and the user list.
func ( guard *Guard ) RequireSession( c fiber.Ctx ) ( err error ) {
	actor := ActorFrom( c )
	if actor == nil {
		err = c.Status( fiber.StatusUnauthorized ).JSON( apidoc.ErrorBody( fiber.StatusUnauthorized , "not authenticated" , apidoc.CodeNotAuthenticated ) )
		return
	}
	if actor.ViaAPIKey() {
		err = c.Status( fiber.StatusForbidden ).JSON( apidoc.ErrorBody( fiber.StatusForbidden , "this endpoint requires a signed-in session, not an API key" , apidoc.CodeSessionOnly ) )
		return
	}
	err = c.Next()
	return
}

// ViewerMayCall is what a viewer may send besides reads (portal contract v2,
// role viewer): signing out, ending its own sessions (one, several at once, or
// all the others), and cancelling its own login link. Everything else that is not GET, HEAD or OPTIONS answers 403 view_only
// (ViewOnly). path may be a real path or a route's template; both match.
func ViewerMayCall( method string , path string ) ( ok bool ) {
	switch {
	case method == fiber.MethodGet || method == fiber.MethodHead || method == fiber.MethodOptions:
		ok = true
	case method != fiber.MethodPost:
	case path == "/api/logout" || path == "/api/account/login-link/cancel":
		ok = true
	case path == "/api/account/sessions/revoke-others":
		ok = true
	// Ending several of its own sessions at once is the same thing, in bulk.
	case path == "/api/bulk/account/sessions/revoke":
		ok = true
	// A key rotating its own secret takes the old one away: a viewer key
	// keeps itself current like any other (portal contract v3).
	case path == "/api/keys/self/rotate":
		ok = true
	// A viewer key may make a viewer agent key (no stronger than itself), and
	// revoke itself, which only takes power away.
	case path == "/api/keys/self/mint" || path == "/api/keys/self/revoke":
		ok = true
	case strings.HasPrefix( path , "/api/account/sessions/" ) && strings.HasSuffix( path , "/revoke" ):
		ok = true
	}
	return
}

// Viewing is true for a session a view link made: the account seen
// read-only by someone holding the link (models.ViewLink).
func ( actor *Actor ) Viewing() ( result bool ) {
	result = actor.Session != nil && actor.Session.ViewLinkID != ""
	return
}

// viewLinkHidden is what a view link's session may not even read: the
// account's sign-in settings. Someone looking at what Alice sees has no
// business with her devices, keys or links.
var viewLinkHidden = []string{
	"/api/account/sessions", "/api/bulk/account/sessions", "/api/account/login-link", "/api/account/view-links",
	"/api/account/two-factor", "/api/account/password", "/api/account/pin", "/api/keys", "/api/bulk/keys",
}

// ViewLinkMayCall is what a view link's session may send: reads, except of
// the account's sign-in settings, and signing out. Everything else answers
// 403 view_only, before the viewer rule is asked (ViewOnly).
func ViewLinkMayCall( method string , path string ) ( ok bool ) {
	if method == fiber.MethodPost && ( path == "/api/logout" || path == "/api/view" ) {
		ok = true
		return
	}
	if method != fiber.MethodGet && method != fiber.MethodHead && method != fiber.MethodOptions { return }
	for _ , hidden := range viewLinkHidden {
		if path == hidden || strings.HasPrefix( path , hidden + "/" ) { return }
	}
	ok = true
	return
}

// signingIn is true for the public sign-in routes. A viewer's browser posting
// to one is not acting as the viewer, it is becoming someone (possibly
// someone else), so the view-only rule does not apply there.
func signingIn( path string ) ( result bool ) {
	result = path == "/api/login" || strings.HasPrefix( path , "/api/login/" ) || strings.HasPrefix( path , "/api/join/" ) || path == "/api/view"
	return
}

// ViewOnly is the viewer role's one guard, in front of every route: a
// viewer's session or key may read, and may send only what ViewerMayCall
// lets through. Anything else answers 403 {"error":"view_only","code":"view_only"}, whatever
// the route, so a route an app adds later is covered without remembering to.
// /mcp is let through and holds each tool to the same rule (server/mcp).
func ( guard *Guard ) ViewOnly( c fiber.Ctx ) ( err error ) {
	actor := ActorFrom( c )
	path := c.Path()
	if actor != nil && actor.Viewing() && ViewLinkMayCall( c.Method() , path ) == false && signingIn( path ) == false {
		err = c.Status( fiber.StatusForbidden ).JSON( apidoc.ErrorBody( fiber.StatusForbidden , "a view link shows the account read-only, without its sign-in settings" , apidoc.CodeViewOnly ) )
		return
	}
	if actor == nil || actor.Role != models.RoleViewer || path == "/mcp" || signingIn( path ) || ViewerMayCall( c.Method() , path ) {
		err = c.Next()
		return
	}
	err = c.Status( fiber.StatusForbidden ).JSON( apidoc.ErrorBody( fiber.StatusForbidden , "view_only" , apidoc.CodeViewOnly ) )
	return
}

// RequireAPIKey is RequireSession's mirror: it refuses a browser session and
// lets only a key through. It guards /mcp, which is for agents and scripts.
// Taking only a header credential there means no ambient cookie can ride
// along on a request some other page caused, so the endpoint needs no CSRF
// token and the no-credentials rule for keys covers everything it can do.
func ( guard *Guard ) RequireAPIKey( c fiber.Ctx ) ( err error ) {
	actor := ActorFrom( c )
	if actor == nil {
		c.Set( fiber.HeaderWWWAuthenticate , "Bearer" )
		err = c.Status( fiber.StatusUnauthorized ).JSON( apidoc.ErrorBody( fiber.StatusUnauthorized , "not authenticated" , apidoc.CodeNotAuthenticated ) )
		return
	}
	if actor.ViaAPIKey() == false {
		err = c.Status( fiber.StatusForbidden ).JSON( apidoc.ErrorBody( fiber.StatusForbidden , "this endpoint requires an API key, not a signed-in session" , apidoc.CodeForbidden ) )
		return
	}
	err = c.Next()
	return
}

// RequireOwner lets through only the owner, signed in from a browser. It
// guards the activity log (routes/logs.go), which shows what every account
// did -- including the other admins, which is exactly why they cannot read
// it. Everyone else, any API key included, gets the 404 an unknown route
// gets: the Logs screen is not something to advertise.
//
// A session, not a key: the log holds every account's IP addresses and
// activity, and a key is a credential that lives in files. An app that wants
// the log readable by a script should add a narrow export, knowingly.
func ( guard *Guard ) RequireOwner( c fiber.Ctx ) ( err error ) {
	if IsOwner( c ) == false {
		err = c.Status( fiber.StatusNotFound ).JSON( apidoc.ErrorBody( fiber.StatusNotFound , "not_found" , apidoc.CodeNotFound ) )
		return
	}
	err = c.Next()
	return
}

// RequireInstanceAdmin lets through an instance admin or the owner, signed
// in from a browser: the powers that stay inside one instance (spec INST-29).
// Everyone else, any API key included, gets the 404 an unknown route gets,
// as with RequireOwner.
func ( guard *Guard ) RequireInstanceAdmin( c fiber.Ctx ) ( err error ) {
	if IsInstanceAdmin( c ) == false {
		err = c.Status( fiber.StatusNotFound ).JSON( apidoc.ErrorBody( fiber.StatusNotFound , "not_found" , apidoc.CodeNotFound ) )
		return
	}
	err = c.Next()
	return
}

// IsInstanceAdmin is true for an instance admin's own session, or the
// owner's (IsOwner).
func IsInstanceAdmin( c fiber.Ctx ) ( result bool ) {
	actor := ActorFrom( c )
	if actor == nil || actor.ViaAPIKey() { return }
	if actor.User.IsInstanceAdmin() && actor.User.Disabled() == false && InControl( c ) == false {
		result = true
		return
	}
	result = IsOwner( c )
	return
}

// RequireControl lets through only a request in control scope. It goes on
// the owner's Instances screen, so nothing inside an instance, its seat
// included, learns that another exists: they get the 404 an unknown route
// gets (spec INST-22, INST-28).
func ( guard *Guard ) RequireControl( c fiber.Ctx ) ( err error ) {
	if InControl( c ) == false {
		err = c.Status( fiber.StatusNotFound ).JSON( apidoc.ErrorBody( fiber.StatusNotFound , "not_found" , apidoc.CodeNotFound ) )
		return
	}
	err = c.Next()
	return
}

// RequireOwnerOrControlKey is RequireOwner for the Instances routes a control
// key may also call: listing, creating and renaming instances, and appointing
// their instance admins (spec INST-33).
// It lets through the owner's own session, or an admin-role API key of a
// service account in control, which is how ProjectPortal holds one. Every
// other Instances route stays the owner's session's alone. Anyone else gets
// the 404 an unknown route gets. It runs after RequireAdmin and
// RequireControl.
func ( guard *Guard ) RequireOwnerOrControlKey( c fiber.Ctx ) ( err error ) {
	if IsOwner( c ) == false && IsControlKey( c ) == false {
		err = c.Status( fiber.StatusNotFound ).JSON( apidoc.ErrorBody( fiber.StatusNotFound , "not_found" , apidoc.CodeNotFound ) )
		return
	}
	err = c.Next()
	return
}

// IsControlKey is true for an admin-role API key of a service account, in
// control: the key ProjectPortal holds for the whole container (INST-33).
func IsControlKey( c fiber.Ctx ) ( result bool ) {
	actor := ActorFrom( c )
	if actor == nil || actor.APIKey == nil || InControl( c ) == false { return }
	result = actor.User.IsService() && actor.APIKey.Role == models.RoleAdmin
	return
}

// IsOwner is true for the owner's own session: in control, or as the seat
// in an instance. Container-level figures and powers go only to it (spec
// INST-28).
func IsOwner( c fiber.Ctx ) ( result bool ) {
	actor := ActorFrom( c )
	if actor == nil || actor.ViaAPIKey() || actor.IsAdmin() == false { return }
	store := BoundStore( c )
	if store == nil { return }
	owner_id , err := models.OwnerID( store )
	result = err == nil && owner_id != 0 && actor.User.ID == owner_id
	return
}

// StillReadsLogs is RequireInstanceAdmin for the Logs screen's stream, which
// is only checked by middleware when it connects. credential is the session
// it connected with: the owner's, or an instance admin's inside their
// instance. It does not count as activity: an open page re-checking is not
// the person being there.
func ( guard *Guard ) StillReadsLogs( credential string ) ( ok bool ) {
	scope , valid := ScopeOf( credential )
	if valid == false { return }
	store , give_back , err := guard.open( scope )
	if err != nil { return }
	defer give_back()
	_ , user := models.LoadSession( store , credential )
	if user == nil || user.IsAdmin() == false || user.Disabled() { return }
	if user.IsInstanceAdmin() && scope != instances.ControlScope {
		ok = true
		return
	}
	owner_id , err := models.OwnerID( store )
	ok = err == nil && owner_id != 0 && user.ID == owner_id
	return
}

// StillUser re-checks an open stream from its stored cookie value: the session
// still exists, in the scope the stream is for, and is still this person's.
func ( guard *Guard ) StillUser( raw string , scope string , user_id uint64 ) ( ok bool ) {
	store , session , user , _ , release := guard.LoadCookieSession( raw )
	defer release()
	ok = session != nil && user != nil && user.Disabled() == false && store.Scope() == scope && user.ID == user_id
	return
}

// LogActor is who an activity-log entry belongs to: the account, the role it
// acted with, and which door it came through (a key by its public id only).
func LogActor( actor *Actor ) ( result *logs.Actor ) {
	if actor == nil || actor.User == nil {
		result = logs.Anonymous()
		return
	}
	result = &logs.Actor{
		UserID: actor.User.ID,
		Name:   actor.User.DisplayName,
		Role:   actor.Role,
		Method: actor.Method(),
	}
	if actor.APIKey != nil {
		result.KeyID = actor.APIKey.ID
		result.KeyName = actor.APIKey.Name
	}
	return
}

func ActorFrom( c fiber.Ctx ) ( actor *Actor ) {
	actor , _ = c.Locals( keyActor ).( *Actor )
	return
}

// UserFrom, SessionFrom, and APIKeyFrom are the narrow reads a handler
// usually wants. UserFrom is the account; ActorFrom is the account plus how
// it authenticated and what it may do, which is what a permission decision
// needs.
func UserFrom( c fiber.Ctx ) ( user *models.User ) {
	if actor := ActorFrom( c ); actor != nil {
		user = actor.User
	}
	return
}

func SessionFrom( c fiber.Ctx ) ( session *models.Session ) {
	if actor := ActorFrom( c ); actor != nil {
		session = actor.Session
	}
	return
}

func APIKeyFrom( c fiber.Ctx ) ( key *models.APIKey ) {
	if actor := ActorFrom( c ); actor != nil {
		key = actor.APIKey
	}
	return
}

// CheckCSRF guards state-changing requests. SameSite=Strict already blocks
// the common cross-site POST, but it is a browser-side promise: older
// browsers, odd cross-scheme cases, and non-browser clients do not all honour
// it. A per-session token echoed back in the JSON body costs nothing and does
// not depend on the browser behaving.
//
// A request authenticated by an API key is exempt, and that is not a hole.
// CSRF exists because a cookie is *ambient* -- the browser attaches it to a
// request some other site caused. Nothing attaches an Authorization header on
// its own; a forged cross-site request from an attacker's page carries no key,
// so there is nothing to forge with. Requiring a token here would instead mean
// every script had to fetch one first, for no gain.
func ( guard *Guard ) CheckCSRF( c fiber.Ctx , submitted string ) ( ok bool ) {
	actor := ActorFrom( c )
	if actor == nil { return }
	if actor.ViaAPIKey() {
		ok = true
		return
	}
	if actor.Session == nil || submitted == "" { return }
	ok = encryption.ConstantTimeEqual( actor.Session.CSRFToken , submitted )
	return
}
