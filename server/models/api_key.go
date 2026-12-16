package models

import (
	errors "errors"
	sort "sort"
	strings "strings"
	time "time"

	db "ipb/server/db"
	encryption "ipb/server/encryption"
)

// APIKey is the non-browser way in. It exists so that a script, a cron job, a
// CI pipeline, or another service can call the same API a signed-in person
// calls, without inventing a second permission model for them.
//
// A key carries a role from the same set users do -- admin, user or viewer -- so
// whatever an admin may do in the UI an admin-scoped key may do over HTTP,
// and a user-scoped key is limited to exactly what a non-admin account is.
// There is no separate scope language to keep in step with the role checks.
//
// # A key can never outrank its owner
//
// The role here is a *request*, and it is bounded twice. IssueAPIKey refuses
// to mint an admin key for a non-admin account, and NarrowRole re-applies the
// ceiling on every request. The second check is what covers an account that
// is demoted after the key was minted: the stored role still says admin, and
// the effective role does not.
//
// # Same "<id>.<secret>" shape as sessions, and the same hash
//
// The id is the bolt key, so authenticating a key is one O(1) fetch and one
// hash comparison -- see references/architecture.md on why a salted hash
// cannot be looked up. sha256 rather than bcrypt because this runs on every
// request against a 256-bit random secret, exactly like a session; bcrypt
// here would be a latency tax that buys nothing.
type APIKey struct {
	ID         string     `json:"id"`
	UserID     uint64     `json:"user_id"`
	Name       string     `json:"name"`
	Role       string     `json:"role"`
	SecretHash string     `json:"secret_hash"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	// CreatedBy is the admin who minted this key as its owner, through
	// IssueAPIKeyFor. Zero means the owner made it, or it came from a shell,
	// and rows from before this field read as zero too. It is what lets the
	// person a key acts as see that someone else made it.
	CreatedBy uint64 `json:"created_by,omitempty"`
	// MaySignIn lets this key ask for a login link for its own account
	// (POST /api/account/login-link). Off by default: the link becomes an
	// ordinary browser session, so a key that may make one is as good as a
	// session to whoever holds it. Only the key's own account turns it on,
	// and only from a browser session (SetAPIKeySignIn). The links it makes
	// work once and for at most KeyLoginLinkTTL.
	MaySignIn bool `json:"may_sign_in,omitempty"`
	// MayMintKeys lets this key make keys for other accounts
	// (POST /api/admin/users/{user_id}/keys), the way an outside admin hub
	// such as ProjectPortal hands its people keys. Only the owner turns it
	// on, from a browser session, on one of the owner's own admin-role keys
	// (SetAPIKeyMinting). A minted key never gets it.
	MayMintKeys bool `json:"may_mint_keys,omitempty"`
	// MintedByKey is the key that made this one (MintAPIKey), empty for a key
	// a person or a shell made. Revoking or deleting that key revokes this
	// one too, and every key this one made, down the chain
	// (VoidLinksMintedByKeyTx).
	MintedByKey string `json:"minted_by_key,omitempty"`
	// AgentKey marks a key another key made for itself (MintAgentKey): the
	// short-lived key an agent on MCP asks for, so it can call the HTTP API
	// directly. It always has MintedByKey, and never makes agent keys itself.
	AgentKey bool `json:"agent_key,omitempty"`
	// Set by DeleteAPIKey. A deleted key is dead and out of every listing,
	// but RestoreAPIKey can bring it back for RestoreWindow.
	SoftDelete
}

var (
	ErrAPIKeyLimit    = errors.New( "this account already holds the maximum number of live API keys" )
	ErrAPIKeyRole     = errors.New( "an API key cannot be given a role its owner does not have" )
	ErrAPIKeyDisabled = errors.New( "cannot issue an API key for a disabled account" )
	ErrAPIKeyDead     = errors.New( "only a live API key can have its expiry changed" )
	// ErrParentKeyDead is making a key through a key (MintedByKey) that no
	// longer works: what it would make would already be dead.
	ErrParentKeyDead  = errors.New( "the API key this request answers to no longer works" )
	ErrAPIKeyNotYours = errors.New( "only the account a key acts as may let it make sign-in links" )
	ErrAPIKeyMinted   = errors.New( "a minted key can never make sign-in links" )
	ErrAPIKeyMintsNot = errors.New( "a minted key can never mint keys" )
	ErrAPIKeyNotAdmin = errors.New( "only an admin key can mint keys" )
	ErrAgentKeyMints  = errors.New( "an agent key cannot make agent keys" )
	ErrAgentKeyLimit  = errors.New( "this key already has the maximum number of live agent keys -- revoke one or let it expire" )
)

const (
	// APIKeyMaxPerUser bounds how many live keys one account can hold. Any
	// signed-in user can mint keys, so without a cap a single account can
	// grow the bucket without limit. 25 is far past what a person needs and
	// low enough to stay a bound; revoking or deleting one frees a slot.
	APIKeyMaxPerUser = 25

	// apiKeyMaxRowsPerUser bounds the rows one account keeps, dead keys
	// included. The live cap alone does not bound anything: mint, revoke,
	// repeat, and the retained history grows by one row each time, and every
	// listing and quota check decrypts all of it. When an account reaches
	// this, issuing a key drops its oldest dead rows to make room.
	apiKeyMaxRowsPerUser = 100

	// apiKeyTouchInterval is how stale LastUsedAt is allowed to get.
	//
	// "When was this key last used" is the question an operator asks before
	// revoking something, so it is worth recording -- but bolt has a single
	// writer, and a write per authenticated request would put every handler
	// that needs the database behind it. Writing at most once per interval
	// keeps the answer useful (to within 15 minutes) and the cost negligible.
	apiKeyTouchInterval = 15 * time.Minute

	// apiKeyRetention is how long a dead key's row is kept before the purge
	// loop drops it. A revoked key that vanished immediately would make the
	// listing lie about what existed last week, which is the wrong trade for
	// a record this small; keeping it forever is the other wrong trade.
	apiKeyRetention = 30 * 24 * time.Hour

	// APIKeyMaxDays bounds an explicit expiry. Zero still means "never
	// expires", asked for deliberately; this only stops a typo from producing
	// a date so far out that it is the same thing by accident.
	APIKeyMaxDays = 3650

	// AgentKeyMaxPerParent bounds the live agent keys one key holds, so an
	// agent stuck in a loop cannot fill the account's 25 with them.
	AgentKeyMaxPerParent = 5

	// AgentKeyDefaultTTL and AgentKeyMaxTTL bound an agent key's life: an
	// hour unless asked, a day at most. Short is the point: it is a key for
	// one job, not a standing integration.
	AgentKeyDefaultTTL = time.Hour
	AgentKeyMaxTTL     = 24 * time.Hour
)

// APIKeyTTLFromDays turns a requested lifetime in days into a duration, and
// lives here rather than in a handler so that the HTTP API, the control
// socket, and the CLI cannot end up disagreeing about what "0 days" means.
//
// nil means "use the configured default", 0 means "never expires", and a
// number means that many days. ok is false for a value that is out of range.
func APIKeyTTLFromDays( days *int , fallback time.Duration ) ( ttl time.Duration , ok bool ) {
	if days == nil {
		ttl , ok = fallback , true
		return
	}
	if *days < 0 || *days > APIKeyMaxDays { return }
	ok = true
	if *days > 0 {
		ttl = time.Duration( *days ) * 24 * time.Hour
	}
	return
}

func ( key *APIKey ) Revoked() ( result bool ) {
	result = key.RevokedAt != nil
	return
}

func ( key *APIKey ) Expired() ( result bool ) {
	result = key.ExpiresAt != nil && time.Now().UTC().After( *key.ExpiresAt )
	return
}

// Live means the key would authenticate right now, as far as the key itself
// is concerned. Whether its owner is still enabled is a separate question,
// asked in LoadAPIKey.
func ( key *APIKey ) Live() ( result bool ) {
	result = key.Revoked() == false && key.Expired() == false && key.Deleted() == false
	return
}

// ValidAPIKeyName bounds the label a key is given. It is free text a user
// controls, same as a display name, and it exists only so a list of keys is
// readable -- "deploy bot", "grafana", "my laptop".
func ValidAPIKeyName( name string ) ( result bool ) {
	trimmed := strings.TrimSpace( name )
	result = len( trimmed ) >= 1 && len( trimmed ) <= 80
	return
}

// NarrowRole is the permission ceiling, applied on every request that
// authenticates with a key: the effective role is the *lower* of the account's
// role and the key's, ranked viewer < user < admin (LowerRole).
//
// Storing the key's role and then re-deriving the effective one, rather than
// trusting what was stored, is what makes demotion work. If an admin mints an
// admin key and later becomes an ordinary user, the row still says admin --
// and every request it authenticates is treated as a user.
func NarrowRole( account_role string , key_role string ) ( result string ) {
	result = LowerRole( account_role , key_role )
	return
}

// IssueAPIKey returns the raw credential exactly once. It is never stored and
// cannot be recovered -- if it is lost, revoke or delete the key and mint
// another.
//
// ttl of zero means the key never expires. That is a deliberate option rather
// than an oversight: a CI job nobody will remember to re-key is worse served
// by a credential that dies silently at 3am. It has to be asked for
// explicitly; the default comes from configuration.
func IssueAPIKey( store *db.Store , user_id uint64 , name string , role string , ttl time.Duration ) ( credential string , key *APIKey , err error ) {
	credential , key , err = issueAPIKey( store , user_id , name , role , ttl , 0 , "" , false , false )
	return
}

// IssueAPIKeyFor is an admin minting a key that acts as someone else, so it
// follows the ladder deleting an account does, for the same reason -- acting
// as an account is as much power over it as removing it:
//
//   - nobody mints for the owner (ErrOwnerProtected) -- a shell still can,
//     through IssueAPIKey;
//   - only the owner mints for another admin (ErrOwnerRequired).
//
// Your own account is simply your own key. The rules are checked inside the
// issuing transaction, so ownership cannot move between the check and the key.
//
// lineage_key is the key the asking session answers to (security.Actor's
// LineageKey): empty for a session someone signed in to themselves, the key
// for one a key's login link opened. The new key records it as MintedByKey,
// so revoking that key revokes this one, and it cannot outlive that key's
// expiry -- a key that signs a browser in must not leave a key behind.
func IssueAPIKeyFor( store *db.Store , actor_id uint64 , lineage_key string , user_id uint64 , name string , role string , ttl time.Duration ) ( credential string , key *APIKey , err error ) {
	created_by := actor_id
	if created_by == user_id { created_by = 0 }
	credential , key , err = issueAPIKey( store , user_id , name , role , ttl , created_by , lineage_key , false , false )
	return
}

// MintAPIKey is a key making a key for an account (portal contract v2,
// capability key_minting). minted_by_key is the calling key, which must have
// MayMintKeys (the route checks it), or empty for an admin's browser session
// on the same route; actor_id is its account. On top of
// IssueAPIKeyFor's ladder:
//
//   - the owner's account never gets one this way (ErrOwnerProtected);
//   - the role is capped at the account's own role, not refused;
//   - the new key records minted_by_key, so revoking or deleting that key
//     revokes this one, and whatever it made in turn (VoidLinksMintedByKeyTx);
//   - it never gets MayMintKeys or MaySignIn, now or later.
func MintAPIKey( store *db.Store , actor_id uint64 , minted_by_key string , user_id uint64 , name string , role string , ttl time.Duration ) ( credential string , key *APIKey , err error ) {
	created_by := actor_id
	if created_by == user_id { created_by = 0 }
	credential , key , err = issueAPIKey( store , user_id , name , role , ttl , created_by , minted_by_key , true , false )
	return
}

// MintAgentKey is a key making a short-lived key for itself, for an agent on
// MCP to call the HTTP API with (spec KEY-31). parent is the calling key; the
// new key acts as the same account, records parent as MintedByKey (so it dies
// with it, and never outlives it), and is marked AgentKey. The role is the
// caller's to choose and check against the parent's effective role; the
// account's ceiling still applies here as for every key.
//
//   - an agent key cannot make one (ErrAgentKeyMints);
//   - a key holds at most AgentKeyMaxPerParent live ones (ErrAgentKeyLimit);
//   - it never gets MayMintKeys or MaySignIn: those refuse a key with
//     MintedByKey.
func MintAgentKey( store *db.Store , parent *APIKey , name string , role string , ttl time.Duration ) ( credential string , key *APIKey , err error ) {
	credential , key , err = issueAPIKey( store , parent.UserID , name , role , ttl , 0 , parent.ID , false , true )
	return
}

// keyBornSessionDead is true for a session a key's login link opened
// (Session.MintedByKey) once that key no longer works. Revoking or deleting
// the key already deletes such sessions (VoidLinksMintedByKeyTx); this is the
// same for its expiry, which nothing runs at, so a key that expires cannot
// leave a browser signed in behind it.
func keyBornSessionDead( store *db.Store , session *Session ) ( dead bool ) {
	if session.MintedByKey == "" { return }
	key := &APIKey{}
	dead = store.Get( db.BucketAPIKeys , []byte( session.MintedByKey ) , key ) != nil || key.Live() == false
	return
}

// capAtParentTx keeps a key made by another key (MintedByKey) from outliving
// it: its expiry is brought forward to the parent's when the parent's comes
// first, or when it would never expire and the parent will. Revoking the parent
// already ends it (VoidLinksMintedByKeyTx); this is the same promise for the
// parent's expiry, so a 30-day key cannot leave a 365-day one behind. A parent
// that is gone or no longer live is ErrParentKeyDead.
func capAtParentTx( tx *db.Tx , key *APIKey ) ( err error ) {
	if key.MintedByKey == "" { return }
	parent := &APIKey{}
	if err = tx.Get( db.BucketAPIKeys , []byte( key.MintedByKey ) , parent ); err != nil {
		if errors.Is( err , db.ErrNotFound ) { err = ErrParentKeyDead }
		return
	}
	if parent.Live() == false {
		err = ErrParentKeyDead
		return
	}
	if parent.ExpiresAt == nil { return }
	if key.ExpiresAt == nil || key.ExpiresAt.After( *parent.ExpiresAt ) {
		capped := *parent.ExpiresAt
		key.ExpiresAt = &capped
	}
	return
}

// issueAPIKey is both of the above. A created_by of zero means the key is its
// owner's own, or came from a shell, and no ladder applies.
//
// mint makes it MintAPIKey: the owner is refused outright and the role is
// capped at the account's rather than refused. agent makes it MintAgentKey.
func issueAPIKey( store *db.Store , user_id uint64 , name string , role string , ttl time.Duration , created_by uint64 , minted_by_key string , mint bool , agent bool ) ( credential string , key *APIKey , err error ) {
	// The owner is loaded inside the transaction below rather than taking the
	// caller's word for the role. Every route into this function -- the HTTP
	// API, the control socket, the CLI -- then gets the same ceiling without
	// each having to remember it.
	if ValidRole( role ) == false {
		role = RoleUser
	}

	key_id := encryption.GenerateURLToken( 12 )
	secret := encryption.GenerateURLToken( 32 )
	now := time.Now().UTC()
	key = &APIKey{
		ID:         key_id,
		UserID:     user_id,
		Name:       strings.TrimSpace( name ),
		Role:       role,
		SecretHash: encryption.Sha256Hex( secret ),
		CreatedAt:  now,
		CreatedBy:  created_by,
		MintedByKey: minted_by_key,
		AgentKey:   agent,
	}
	if ttl > 0 {
		expires := now.Add( ttl )
		key.ExpiresAt = &expires
	}

	// The owner check, the quota check, and the insert share one transaction.
	// Counted in one transaction and inserted in another, sixteen concurrent
	// requests can all see 24 live keys and all insert, which is how a "max
	// 25" turns into 40.
	err = store.Write( func( tx *db.Tx ) ( tx_err error ) {
		owner := &User{}
		if tx_err = tx.Get( db.BucketUsers , encryption.Uint64ToBytes( user_id ) , owner ); tx_err != nil { return }
		if tx_err = capAtParentTx( tx , key ); tx_err != nil { return }
		if agent {
			if tx_err = agentKeyAllowedTx( tx , minted_by_key ); tx_err != nil { return }
		}
		if mint {
			if tx_err = refuseOwnerTx( tx , user_id ); tx_err != nil { return }
			key.Role = LowerRole( key.Role , owner.Role )
		}
		if tx_err = mayActOnTx( tx , created_by , owner ); tx_err != nil { return }
		if owner.Disabled() {
			tx_err = ErrAPIKeyDisabled
			return
		}
		if RoleRank( key.Role ) > RoleRank( owner.Role ) {
			tx_err = ErrAPIKeyRole
			return
		}

		owned := []*APIKey{}
		tx_err = tx.ForEach( db.BucketAPIKeys ,
			func() any { return &APIKey{} } ,
			func( key []byte , item any ) bool {
				if stored := item.( *APIKey ); stored.UserID == user_id {
					owned = append( owned , stored )
				}
				return true
			} )
		if tx_err != nil { return }

		live := 0
		dead := []*APIKey{}
		for _ , stored := range owned {
			if stored.Live() {
				live += 1
			} else {
				dead = append( dead , stored )
			}
		}
		if live >= APIKeyMaxPerUser {
			tx_err = ErrAPIKeyLimit
			return
		}
		// Oldest dead rows first. Live keys are capped well below the row
		// limit, so there is always a dead row to drop when the limit is hit.
		sort.Slice( dead , func( i int , j int ) bool { return dead[ i ].CreatedAt.Before( dead[ j ].CreatedAt ) } )
		for excess := len( owned ) + 1 - apiKeyMaxRowsPerUser; excess > 0 && len( dead ) > 0; excess -= 1 {
			if tx_err = tx.Delete( db.BucketAPIKeys , []byte( dead[ 0 ].ID ) ); tx_err != nil { return }
			dead = dead[ 1: ]
		}

		tx_err = tx.Put( db.BucketAPIKeys , []byte( key_id ) , key )
		return
	} )
	if err != nil {
		key = nil
		return
	}
	credential = joinCredential( store , key_id , secret )
	return
}

// agentKeyAllowedTx is MintAgentKey's own rules, inside the issuing
// transaction so that five concurrent calls cannot all see four live agent
// keys and all make a fifth.
func agentKeyAllowedTx( tx *db.Tx , parent_id string ) ( err error ) {
	parent := &APIKey{}
	if err = tx.Get( db.BucketAPIKeys , []byte( parent_id ) , parent ); err != nil {
		if errors.Is( err , db.ErrNotFound ) { err = ErrParentKeyDead }
		return
	}
	if parent.AgentKey {
		err = ErrAgentKeyMints
		return
	}
	live := 0
	err = tx.ForEach( db.BucketAPIKeys ,
		func() any { return &APIKey{} } ,
		func( id []byte , item any ) bool {
			if stored := item.( *APIKey ); stored.AgentKey && stored.MintedByKey == parent_id && stored.Live() {
				live += 1
			}
			return true
		} )
	if err == nil && live >= AgentKeyMaxPerParent { err = ErrAgentKeyLimit }
	return
}

// LoadAPIKey returns nil (with no error) for anything that is not a usable
// key -- wrong shape, unknown id, bad secret, expired, revoked, or belonging
// to a disabled account. Callers only ever need "is this request
// authenticated", and folding every failure into one answer avoids leaking
// which check failed.
//
// Note what is *not* here: a disabled account does not have its keys revoked,
// the way it has its sessions destroyed. A session is a browser artifact and
// destroying it costs nothing; a key is a configured integration, and tearing
// every integration's credential down because someone was disabled for an
// afternoon is a footgun with no security gain -- the check below already
// refuses the request either way.
func LoadAPIKey( store *db.Store , credential string ) ( key *APIKey , user *User ) {
	key_id , secret , ok := splitCredential( store , credential )
	if ok == false { return }

	found := &APIKey{}
	if err := store.Get( db.BucketAPIKeys , []byte( key_id ) , found ); err != nil { return }

	if encryption.ConstantTimeEqual( found.SecretHash , encryption.Sha256Hex( secret ) ) == false { return }
	if found.Live() == false { return }

	loaded_user , err := GetUser( store , found.UserID )
	if err != nil || loaded_user.Disabled() { return }

	touchAPIKey( store , found )
	key , user = found , loaded_user
	return
}

// touchAPIKey records use at most once per apiKeyTouchInterval. Failures are
// ignored on purpose: this is bookkeeping, and a request that authenticated
// correctly should not fail because a timestamp could not be written.
func touchAPIKey( store *db.Store , key *APIKey ) {
	now := time.Now().UTC()
	if key.LastUsedAt != nil && now.Sub( *key.LastUsedAt ) < apiKeyTouchInterval {
		return
	}
	store.UpdateValue( db.BucketAPIKeys , []byte( key.ID ) ,
		func() any { return &APIKey{} } ,
		func( item any ) ( mutate_err error ) {
			item.( *APIKey ).LastUsedAt = &now
			return
		} )
	key.LastUsedAt = &now
	return
}

func GetAPIKey( store *db.Store , key_id string ) ( key *APIKey , err error ) {
	key = &APIKey{}
	err = store.Get( db.BucketAPIKeys , []byte( key_id ) , key )
	if err != nil { key = nil }
	return
}

// sortAPIKeys puts keys newest first, like every other list of things someone
// made. A key's bucket key is a random token, so
// the bucket order means nothing and would change a page's rows between calls.
func sortAPIKeys( keys []*APIKey ) {
	sort.SliceStable( keys , func( i int , j int ) bool { return keys[ i ].CreatedAt.After( keys[ j ].CreatedAt ) } )
}

// ListAPIKeys returns every key in the database, newest first, leaving out
// deleted ones. Only the admin endpoint and the CLI use it; a user asking for
// "my keys" goes through ListAPIKeysForUser.
func ListAPIKeys( store *db.Store ) ( keys []*APIKey , err error ) {
	keys = []*APIKey{}
	err = store.ForEach( db.BucketAPIKeys ,
		func() any { return &APIKey{} } ,
		func( key []byte , item any ) bool {
			if stored := item.( *APIKey ); stored.Deleted() == false {
				keys = append( keys , stored )
			}
			return true
		} )
	sortAPIKeys( keys )
	return
}

// voidWhatKeysMadeTx is VoidLinksMintedByKeyTx for every API key an account
// holds, live or not, inside the caller's transaction. Disabling an account,
// or taking its admin role away, calls it: a login link its key made, and a
// browser that link signed in, carry the right the account had then, so
// they end with that right instead of outliving it.
func voidWhatKeysMadeTx( tx *db.Tx , user_id uint64 ) ( err error ) {
	key_ids := []string{}
	err = tx.ForEach( db.BucketAPIKeys ,
		func() any { return &APIKey{} } ,
		func( key []byte , item any ) bool {
			if item.( *APIKey ).UserID == user_id { key_ids = append( key_ids , string( key ) ) }
			return true
		} )
	if err != nil { return }
	for _ , key_id := range key_ids {
		if _ , err = VoidLinksMintedByKeyTx( tx , key_id ); err != nil { return }
	}
	return
}

func ListAPIKeysForUser( store *db.Store , user_id uint64 ) ( keys []*APIKey , err error ) {
	keys = []*APIKey{}
	err = store.ForEach( db.BucketAPIKeys ,
		func() any { return &APIKey{} } ,
		func( key []byte , item any ) bool {
			stored := item.( *APIKey )
			if stored.UserID == user_id && stored.Deleted() == false {
				keys = append( keys , stored )
			}
			return true
		} )
	sortAPIKeys( keys )
	return
}

func CountLiveAPIKeysForUser( store *db.Store , user_id uint64 ) ( count int , err error ) {
	err = store.ForEach( db.BucketAPIKeys ,
		func() any { return &APIKey{} } ,
		func( key []byte , item any ) bool {
			stored := item.( *APIKey )
			if stored.UserID == user_id && stored.Live() {
				count += 1
			}
			return true
		} )
	return
}

// RevokeAPIKey marks a key dead. It is idempotent -- revoking twice keeps the
// first timestamp -- and it goes through UpdateValue so that two concurrent
// revocations cannot have one overwrite the other with a stale copy of the row.
//
// The row is marked rather than deleted so that a listing can still show the
// key existed and when it died. The `purge` job removes it later.
//
// In the same transaction it voids the login links and invite links the key
// made that could still be used (VoidLinksMintedByKeyTx), so a leaked key
// cannot leave a way in behind it.
func RevokeAPIKey( store *db.Store , key_id string ) ( err error ) {
	err = RevokeAPIKeyAs( store , key_id , 0 )
	return
}

// RevokeAPIKeyAs is RevokeAPIKey for an account acting through the web, held
// to mayActOnTx for the key's account: only the owner revokes another admin's
// key, and nobody else revokes the owner's.
func RevokeAPIKeyAs( store *db.Store , key_id string , actor_id uint64 ) ( err error ) {
	err = store.Write( func( tx *db.Tx ) ( tx_err error ) {
		key := &APIKey{}
		if tx_err = tx.Get( db.BucketAPIKeys , []byte( key_id ) , key ); tx_err != nil { return }
		if tx_err = mayActOnIDTx( tx , actor_id , key.UserID ); tx_err != nil { return }
		if key.RevokedAt == nil {
			now := time.Now().UTC()
			key.RevokedAt = &now
			if tx_err = tx.Put( db.BucketAPIKeys , []byte( key_id ) , key ); tx_err != nil { return }
		}
		_ , tx_err = VoidLinksMintedByKeyTx( tx , key_id )
		return
	} )
	return
}

// RenameAPIKey changes a key's label, which is all a name is: nothing about what
// the key may do hangs off it, so a dead key can be renamed too. db.ErrNotFound
// when there is no such key or it is deleted.
//
// expect, when not nil, is the name the caller believes is stored, as in
// RenameUser: a *RenameConflictError if it is not, which keeps an undo from
// overwriting a rename made somewhere else.
//
// actor_id is who is asking (0 for none, as from a shell). A name is what the
// owner goes by when deciding which key to revoke, so renaming someone else's
// key follows the same ladder as everything else done to it (S14): nobody
// renames the owner's keys, and only the owner renames another admin's.
func RenameAPIKey( store *db.Store , key_id string , actor_id uint64 , name string , expect *string ) ( err error ) {
	err = store.Write( func( tx *db.Tx ) ( tx_err error ) {
		key := &APIKey{}
		if tx_err = tx.Get( db.BucketAPIKeys , []byte( key_id ) , key ); tx_err != nil { return }
		if key.Deleted() {
			tx_err = db.ErrNotFound
			return
		}
		if tx_err = mayActOnIDTx( tx , actor_id , key.UserID ); tx_err != nil { return }
		if expect != nil && key.Name != strings.TrimSpace( *expect ) {
			tx_err = &RenameConflictError{ Current: key.Name }
			return
		}
		key.Name = strings.TrimSpace( name )
		tx_err = tx.Put( db.BucketAPIKeys , []byte( key_id ) , key )
		return
	} )
	return
}

// KeyLoginLinkTTL is the longest a login link made by an API key works for.
// Such a link always works once, whatever the request asked.
const KeyLoginLinkTTL = 15 * time.Minute

// SetAPIKeySignIn turns MaySignIn on or off. Only the account the key acts as
// may change it, not an admin, not even the owner: it decides whether that
// key is as good as a browser session to that account, which is the account's
// own call. A dead key stays as it is (ErrAPIKeyDead) when turning it on;
// turning it off always works, and voids any link the key made that is still
// unused. Browsers those links already signed in stay signed in: turning the
// switch off is "no more links", and revoking the key is "sign them out too".
// db.ErrNotFound when there is no such key or it is deleted.
func SetAPIKeySignIn( store *db.Store , key_id string , user_id uint64 , on bool ) ( key *APIKey , err error ) {
	err = store.Write( func( tx *db.Tx ) ( tx_err error ) {
		stored := &APIKey{}
		if tx_err = tx.Get( db.BucketAPIKeys , []byte( key_id ) , stored ); tx_err != nil { return }
		if stored.Deleted() {
			tx_err = db.ErrNotFound
			return
		}
		if stored.UserID != user_id {
			tx_err = ErrAPIKeyNotYours
			return
		}
		if on && stored.MintedByKey != "" {
			tx_err = ErrAPIKeyMinted
			return
		}
		account := &User{}
		if tx_err = tx.Get( db.BucketUsers , encryption.Uint64ToBytes( stored.UserID ) , account ); tx_err != nil { return }
		if on && account.IsService() {
			tx_err = ErrServiceAccount
			return
		}
		if on && stored.Live() == false {
			tx_err = ErrAPIKeyDead
			return
		}
		stored.MaySignIn = on
		if tx_err = tx.Put( db.BucketAPIKeys , []byte( key_id ) , stored ); tx_err != nil { return }
		if on == false {
			_ , tx_err = tx.DeleteWhere( db.BucketLoginTokens ,
				func() any { return &LoginToken{} } ,
				func( _ []byte , item any ) bool {
					token := item.( *LoginToken )
					return token.MintedByKey == key_id && token.Usable()
				} )
			if tx_err != nil { return }
		}
		key = stored
		return
	} )
	return
}

// SetAPIKeyMinting turns MayMintKeys on or off. Only the owner, on one of the
// owner's own keys (ErrAPIKeyNotYours for anyone else's, ErrOwnerRequired for
// anyone but the owner), and only on an admin-role key a person made
// (ErrAPIKeyNotAdmin, ErrAPIKeyMintsNot). Turning it on needs a live key
// (ErrAPIKeyDead); off always works and leaves the keys it made alone --
// revoking it is what ends those. db.ErrNotFound when there is no such key.
func SetAPIKeyMinting( store *db.Store , key_id string , actor_id uint64 , on bool ) ( key *APIKey , err error ) {
	err = store.Write( func( tx *db.Tx ) ( tx_err error ) {
		stored := &APIKey{}
		if tx_err = tx.Get( db.BucketAPIKeys , []byte( key_id ) , stored ); tx_err != nil { return }
		if stored.Deleted() {
			tx_err = db.ErrNotFound
			return
		}
		// The owner's own keys, or a service account's (ProjectPortal's,
		// whose keys only the owner runs).
		account := &User{}
		if tx_err = tx.Get( db.BucketUsers , encryption.Uint64ToBytes( stored.UserID ) , account ); tx_err != nil { return }
		if stored.UserID != actor_id && account.IsService() == false {
			tx_err = ErrAPIKeyNotYours
			return
		}
		owner_id , tx_err := ownerIDTx( tx )
		if tx_err != nil { return }
		// Inside an instance, an instance admin may do it to their own keys
		// too (spec INST-29); a service account's stay the owner's.
		own_instance_admin := stored.UserID == actor_id && account.IsInstanceAdmin() && account.Disabled() == false
		if actor_id != owner_id && own_instance_admin == false {
			tx_err = ErrOwnerRequired
			return
		}
		if on && stored.MintedByKey != "" {
			tx_err = ErrAPIKeyMintsNot
			return
		}
		if on && stored.Role != RoleAdmin {
			tx_err = ErrAPIKeyNotAdmin
			return
		}
		if on && stored.Live() == false {
			tx_err = ErrAPIKeyDead
			return
		}
		stored.MayMintKeys = on
		if tx_err = tx.Put( db.BucketAPIKeys , []byte( key_id ) , stored ); tx_err != nil { return }
		key = stored
		return
	} )
	return
}

// revokeKeysMintedByTx revokes every key key_id made, and through
// VoidLinksMintedByKeyTx whatever those made in turn, down the whole chain.
// A key is always made after the key that made it, so the chain has no loop.
func revokeKeysMintedByTx( tx *db.Tx , key_id string ) ( revoked int , err error ) {
	children := []*APIKey{}
	err = tx.ForEach( db.BucketAPIKeys ,
		func() any { return &APIKey{} } ,
		func( _ []byte , item any ) bool {
			if stored := item.( *APIKey ); stored.MintedByKey == key_id && stored.ID != key_id {
				children = append( children , stored )
			}
			return true
		} )
	if err != nil { return }
	now := time.Now().UTC()
	for _ , child := range children {
		if child.RevokedAt == nil {
			child.RevokedAt = &now
			child.MaySignIn , child.MayMintKeys = false , false
			if err = tx.Put( db.BucketAPIKeys , []byte( child.ID ) , child ); err != nil { return }
			revoked += 1
		}
		var below int
		if below , err = VoidLinksMintedByKeyTx( tx , child.ID ); err != nil { return }
		revoked += below
	}
	return
}

// SetAPIKeyExpiry gives a live key a new expiry, counted from now; a ttl of zero
// means it never expires, as when issuing one.
//
// A dead key stays dead (ErrAPIKeyDead). Reviving an expired key here would turn
// an edit into a way round the expiry, and a revoked one would break the promise
// that revoking is final: a new key is the way back. db.ErrNotFound when there
// is no such key or it is deleted.
//
// actor_id is who is asking. Keeping someone else's key alive is as much power
// over that account as minting one for it, so it follows the same ladder as
// IssueAPIKeyFor: nobody touches the owner's keys, and only the owner touches
// another admin's. Otherwise an admin holding a stolen key could keep it going.
func SetAPIKeyExpiry( store *db.Store , key_id string , actor_id uint64 , ttl time.Duration ) ( key *APIKey , err error ) {
	err = store.Write( func( tx *db.Tx ) ( tx_err error ) {
		stored := &APIKey{}
		if tx_err = tx.Get( db.BucketAPIKeys , []byte( key_id ) , stored ); tx_err != nil { return }
		if stored.Deleted() {
			tx_err = db.ErrNotFound
			return
		}
		if stored.Live() == false {
			tx_err = ErrAPIKeyDead
			return
		}
		if tx_err = mayActOnIDTx( tx , actor_id , stored.UserID ); tx_err != nil { return }
		stored.ExpiresAt = nil
		if ttl > 0 {
			expires := time.Now().UTC().Add( ttl )
			stored.ExpiresAt = &expires
		}
		if tx_err = capAtParentTx( tx , stored ); tx_err != nil { return }
		if tx_err = tx.Put( db.BucketAPIKeys , []byte( key_id ) , stored ); tx_err != nil { return }
		key = stored
		return
	} )
	return
}

// DeleteAPIKey takes a key off every listing and stops it working, now.
// db.ErrNotFound when there is no such key or it is already deleted.
//
// Unlike revoking, this can be undone: the row is only marked, and
// RestoreAPIKey brings it back -- working again -- for RestoreWindow, after
// which the purge removes it. Revoke is the one-way switch for a key that
// may have leaked; delete is tidying up, and tidying up the wrong row is the
// mistake an undo exists for. The routes decide who may ask, and actor_id is
// held to mayActOnTx for the key's account: only the owner deletes another
// admin's key, and nobody else deletes the owner's.
//
// Like revoking, it voids the links the key made (VoidLinksMintedByKeyTx);
// restoring the key does not bring them back.
func DeleteAPIKey( store *db.Store , key_id string , actor_id uint64 ) ( err error ) {
	err = store.Write( func( tx *db.Tx ) ( tx_err error ) {
		key := &APIKey{}
		if tx_err = tx.Get( db.BucketAPIKeys , []byte( key_id ) , key ); tx_err != nil { return }
		if tx_err = mayActOnIDTx( tx , actor_id , key.UserID ); tx_err != nil { return }
		if key.markDeleted( actor_id ) == false {
			tx_err = db.ErrNotFound
			return
		}
		if tx_err = tx.Put( db.BucketAPIKeys , []byte( key_id ) , key ); tx_err != nil { return }
		_ , tx_err = VoidLinksMintedByKeyTx( tx , key_id )
		return
	} )
	return
}

// RestoreAPIKey undoes DeleteAPIKey. ErrRestoreGone, ErrRestoreForbidden or
// ErrRestoreExpired when it may not happen, and ErrAPIKeyLimit when bringing
// it back would put its owner over the live key cap -- the same cap
// IssueAPIKey keeps, checked in the same transaction for the same reason.
func RestoreAPIKey( store *db.Store , key_id string , actor_id uint64 , actor_is_admin bool ) ( key *APIKey , err error ) {
	err = store.Write( func( tx *db.Tx ) ( tx_err error ) {
		found := &APIKey{}
		if tx_err = tx.Get( db.BucketAPIKeys , []byte( key_id ) , found ); tx_err != nil {
			if errors.Is( tx_err , db.ErrNotFound ) { tx_err = ErrRestoreGone }
			return
		}
		// Bringing a key back is as much power over its account as minting
		// one, so the rule is the key's account's, not the deleter's.
		if tx_err = mayActOnIDTx( tx , actor_id , found.UserID ); tx_err != nil { return }
		owner_id , tx_err := ownerIDTx( tx )
		if tx_err != nil { return }
		if tx_err = found.unmarkDeleted( actor_id , actor_is_admin , owner_id ); tx_err != nil { return }
		if found.Live() {
			live := 0
			tx_err = tx.ForEach( db.BucketAPIKeys ,
				func() any { return &APIKey{} } ,
				func( key []byte , item any ) bool {
					if stored := item.( *APIKey ); stored.UserID == found.UserID && stored.Live() {
						live += 1
					}
					return true
				} )
			if tx_err != nil { return }
			if live >= APIKeyMaxPerUser {
				tx_err = ErrAPIKeyLimit
				return
			}
		}
		tx_err = tx.Put( db.BucketAPIKeys , []byte( key_id ) , found )
		key = found
		return
	} )
	if err != nil { key = nil }
	return
}

// PurgeAPIKey removes a key's row outright, with no way back. Only the CLI
// uses it (directly or through the control socket): an operator at a shell
// has no Undo button, so a soft delete there would only leave the row lying
// around.
//
// Get and delete share one transaction so a missing key is reported as
// db.ErrNotFound rather than silently succeeding, which bolt's Delete would.
func PurgeAPIKey( store *db.Store , key_id string ) ( err error ) {
	err = store.Write( func( tx *db.Tx ) ( tx_err error ) {
		if tx_err = tx.Get( db.BucketAPIKeys , []byte( key_id ) , &APIKey{} ); tx_err != nil { return }
		tx_err = tx.Delete( db.BucketAPIKeys , []byte( key_id ) )
		return
	} )
	return
}

// PurgeDeadAPIKeys drops rows for keys that have been revoked or expired for
// longer than apiKeyRetention, and deleted ones past RestoreWindow. Dead keys are already refused by LoadAPIKey, so
// this is only housekeeping -- one transaction, for the same reason as
// PurgeExpiredSessions.
func PurgeDeadAPIKeys( store *db.Store ) ( removed int , err error ) {
	cutoff := time.Now().UTC().Add( -apiKeyRetention )
	removed , err = store.DeleteWhere( db.BucketAPIKeys ,
		func() any { return &APIKey{} } ,
		func( key []byte , item any ) bool {
			stored := item.( *APIKey )
			if stored.RevokedAt != nil && stored.RevokedAt.Before( cutoff ) {
				return true
			}
			if stored.deletedLongAgo() {
				return true
			}
			return stored.ExpiresAt != nil && stored.ExpiresAt.Before( cutoff )
		} )
	return
}

// ErrAPIKeyRotateDead is the refusal for rotating a key that no longer works.
var ErrAPIKeyRotateDead = errors.New( "only a live API key can be rotated" )

// RotateAPIKey gives a key a new secret and answers its new credential. The
// old secret stops working at once. Everything else stays -- id, name, role,
// grants, lineage, and expires_at, which rotation never extends -- so the keys
// and links it made keep working, and a leaked key that rotates itself still
// dies on schedule. ErrAPIKeyRotateDead for a key that is not live.
func RotateAPIKey( store *db.Store , key_id string ) ( credential string , key *APIKey , err error ) {
	secret := encryption.GenerateURLToken( 32 )
	err = store.Write( func( tx *db.Tx ) ( tx_err error ) {
		stored := &APIKey{}
		if tx_err = tx.Get( db.BucketAPIKeys , []byte( key_id ) , stored ); tx_err != nil { return }
		if stored.Deleted() || stored.Live() == false {
			tx_err = ErrAPIKeyRotateDead
			return
		}
		stored.SecretHash = encryption.Sha256Hex( secret )
		if tx_err = tx.Put( db.BucketAPIKeys , []byte( key_id ) , stored ); tx_err != nil { return }
		key = stored
		return
	} )
	if err == nil { credential = joinCredential( store , key_id , secret ) }
	return
}
