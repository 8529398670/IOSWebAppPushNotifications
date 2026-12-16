// Package models holds one file per stored record type. There is no ORM and
// no query builder -- each file is a small set of plain functions over the db
// store, which is enough for a bolt key/value file and keeps the storage
// layer readable end to end.
package models

import (
	strings "strings"
	time "time"

	db "ipb/server/db"
	encryption "ipb/server/encryption"
)

// An account's kind. A person signs in; a service account (ProjectPortal's
// own, see portal.go) only ever has API keys. Rows written before kinds
// existed have none, and read as a person (User.KindOrPerson).
const (
	KindPerson  = "person"
	KindService = "service"
	// KindOwner is the owner seat: the owner's account inside one instance
	// (spec INST-21). It is that instance's meta owner, holds sessions and
	// keys but never a password, PIN, two-factor or a login link it asked
	// for itself, and nothing in the instance acts on it.
	KindOwner = "owner"
)

const (
	// RoleInstanceAdmin runs one instance under the owner: everything an
	// admin does, plus acting on admins, which inside an instance otherwise
	// only the owner seat may (spec INST-26). Only the owner grants it, and
	// no API key carries it: a key of such an account is an admin key.
	RoleInstanceAdmin = "instance_admin"
	RoleAdmin  = "admin"
	RoleUser   = "user"
	// RoleViewer may read everything a user may, and change nothing: the
	// server answers 403 view_only to anything but a read (see
	// security.ViewOnly). Ranked viewer < user < admin.
	RoleViewer = "viewer"
)

// RoleRank orders the roles, viewer < user < admin < instance_admin. An
// unknown role ranks lowest, below a viewer, so a bad row never grants
// anything.
func RoleRank( role string ) ( rank int ) {
	switch role {
	case RoleViewer:
		rank = 1
	case RoleUser:
		rank = 2
	case RoleAdmin:
		rank = 3
	case RoleInstanceAdmin:
		rank = 4
	}
	return
}

// IsAdminRole is true for admin and every role above it.
func IsAdminRole( role string ) ( result bool ) {
	result = RoleRank( role ) >= RoleRank( RoleAdmin )
	return
}

// LowerRole is the lower of two roles: what a key may do, given its own role
// and its account's.
func LowerRole( a string , b string ) ( result string ) {
	result = a
	if RoleRank( b ) < RoleRank( a ) { result = b }
	if RoleRank( result ) == 0 { result = RoleViewer }
	return
}

// User: links are the way in. A password is optional and off by default (see
// password.go): an account gets one only by signing in with a link first, so
// there is no signup, and the owner decides whether passwords work at all. See
// references/architecture.md.
type User struct {
	ID          uint64     `json:"id"`
	DisplayName string     `json:"display_name"`
	Role        string     `json:"role"`
	CreatedAt   time.Time  `json:"created_at"`
	DisabledAt  *time.Time `json:"disabled_at,omitempty"`
	// ExpiresAt is when the account stops working, nil for never. Once it
	// passes the account counts as disabled everywhere (Disabled), and the
	// housekeeping job disables it for real and revokes its access
	// (ExpireAccounts). Set by an admin (SetUserExpiry), never on the owner.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	// Kind is KindPerson or KindService; empty is a person.
	Kind string `json:"kind,omitempty"`
	// SignsInOwner is a service account the owner lets make one-time login
	// links for the owner (portal contract owner_sign_in, see portal.go).
	// Only the owner turns it on or off.
	SignsInOwner bool `json:"signs_in_owner,omitempty"`
	// MadeByControl marks the service account a control key made inside a
	// new instance (portal contract instance_admin_sign_in, spec INST-26,
	// INST-33). It alone, besides the seat, may reissue an instance admin's
	// login link. Set only by ConnectPortalFromControl, never by a route.
	MadeByControl bool `json:"made_by_control,omitempty"`
	// PinHash is the optional PIN asked for when someone signs back in
	// through an invite link. It is not a password: nothing else checks it.
	// See pin.go.
	PinHash string `json:"pin_hash,omitempty"`
	// What password sign-in needs: a unique name to look the account up by,
	// since display names are not unique, and a bcrypt hash of what the
	// browser derived from the password. See password.go.
	Username     string `json:"username,omitempty"`
	PasswordHash string `json:"password_hash,omitempty"`
	// PasswordBlocked is the owner's per-account block. It stops the password
	// working and keeps the hash, so unblocking restores it.
	PasswordBlocked bool `json:"password_blocked,omitempty"`
	// TOTP secrets are encrypted here as well as with the record, because
	// server.encrypt_at_rest can be off and a secret cannot be hashed. See
	// two_factor.go.
	TOTPSecret     string   `json:"totp_secret,omitempty"`
	TOTPPending    string   `json:"totp_pending,omitempty"`
	TOTPLastStep   uint64   `json:"totp_last_step,omitempty"`
	RecoveryHashes []string `json:"recovery_hashes,omitempty"`
	// Shortcuts are the keyboard shortcuts this person changed, by action
	// name. See shortcuts.go.
	Shortcuts map[string]string `json:"shortcuts,omitempty"`
	// Themes is this person's own list on the Appearance screen; nil follows
	// the app's defaults. ThemeID is the one they use. See themes.go.
	// ThemesBuiltIns is which built-in themes that list has seen (themes.go).
	Themes         []Theme `json:"themes,omitempty"`
	ThemesBuiltIns int     `json:"themes_builtins,omitempty"`
	ThemeID        string  `json:"theme_id,omitempty"`
}

// Disabled is true for an account switched off, and for one whose expiry
// has passed: sign-in, its sessions and its keys all stop at once, before the
// housekeeping job gets round to it.
func ( user *User ) Disabled() ( result bool ) {
	result = user.DisabledAt != nil || user.Expired()
	return
}

// Expired is true once ExpiresAt has passed.
func ( user *User ) Expired() ( result bool ) {
	result = user.ExpiresAt != nil && time.Now().UTC().After( *user.ExpiresAt )
	return
}

// KindOrPerson is the account's kind, a person when none was written.
func ( user *User ) KindOrPerson() ( kind string ) {
	kind = user.Kind
	if kind == "" { kind = KindPerson }
	return
}

// IsService is true for a service account: keys only, never signed into.
func ( user *User ) IsService() ( result bool ) {
	result = user.Kind == KindService
	return
}

// IsAdmin is true for an admin or an instance admin: anyone with admin
// powers.
func ( user *User ) IsAdmin() ( result bool ) {
	result = IsAdminRole( user.Role )
	return
}

// IsInstanceAdmin is true for an instance admin.
func ( user *User ) IsInstanceAdmin() ( result bool ) {
	result = user.Role == RoleInstanceAdmin
	return
}

// IsSeat is true for the owner seat of an instance (KindOwner).
func ( user *User ) IsSeat() ( result bool ) {
	result = user.Kind == KindOwner
	return
}

// ValidRole is a role an API key, an invite link or a new account may
// carry: admin, user or viewer. instance_admin is granted only through
// SetUserRole, by the owner (ValidAccountRole).
func ValidRole( role string ) ( result bool ) {
	result = role == RoleAdmin || role == RoleUser || role == RoleViewer
	return
}

// ValidAccountRole is a role an existing account may be given:
// ValidRole, or instance_admin.
func ValidAccountRole( role string ) ( result bool ) {
	result = ValidRole( role ) || role == RoleInstanceAdmin
	return
}

// ValidDisplayName bounds the one piece of free text a user controls. The cap
// is about keeping the database and the UI sane; escaping for display is the
// frontend's job (see static/js/dom.js, which never uses innerHTML for
// user-supplied values).
func ValidDisplayName( display_name string ) ( result bool ) {
	trimmed := strings.TrimSpace( display_name )
	result = len( trimmed ) >= 1 && len( trimmed ) <= 80
	return
}

// CreateUser stores a new account. The first admin ever created -- by the
// first-run bootstrap or `manage bootstrap-admin` -- also becomes the owner,
// in the same transaction, so there is no moment where admins exist and no
// owner does. See owner.go.
//
// Ids come from the bucket's sequence and are never reused, so a deleted
// account's id can never come back as a different person.
func CreateUser( store *db.Store , display_name string , role string ) ( user *User , err error ) {
	err = store.Write( func( tx *db.Tx ) ( tx_err error ) {
		user , tx_err = createUserTx( tx , display_name , role )
		return
	} )
	if err != nil { user = nil }
	return
}

// createUserTx is CreateUser inside the caller's transaction, for an account
// that has to be created together with something else -- joining through an
// invite link creates the account, takes a place on the link, and starts the
// session all at once.
func createUserTx( tx *db.Tx , display_name string , role string ) ( user *User , err error ) {
	next_id , err := tx.NextSequence( db.BucketUsers )
	if err != nil { return }
	user = &User{
		ID:          next_id,
		DisplayName: strings.TrimSpace( display_name ),
		Role:        role,
		CreatedAt:   time.Now().UTC(),
	}
	if err = tx.Put( db.BucketUsers , encryption.Uint64ToBytes( user.ID ) , user ); err != nil { return }
	if role != RoleAdmin || ownerAdoptable( tx.Store() ) == false { return }
	owner_id , err := ownerIDTx( tx )
	if err != nil || owner_id != 0 { return }
	err = setOwnerTx( tx , user.ID )
	return
}

func GetUser( store *db.Store , user_id uint64 ) ( user *User , err error ) {
	user = &User{}
	err = store.Get( db.BucketUsers , encryption.Uint64ToBytes( user_id ) , user )
	if err != nil { user = nil }
	return
}

func ListUsers( store *db.Store ) ( users []*User , err error ) {
	users = []*User{}
	err = store.ForEach( db.BucketUsers ,
		func() any { return &User{} } ,
		func( key []byte , item any ) bool {
			users = append( users , item.( *User ) )
			return true
		} )
	return
}

func SaveUser( store *db.Store , user *User ) ( err error ) {
	err = store.Put( db.BucketUsers , encryption.Uint64ToBytes( user.ID ) , user )
	return
}

// RenameUser and SetUserDisabled both edit a record that already exists, so
// the read and the write land in one transaction rather than GetUser followed
// by SaveUser. That is what stops two concurrent admin requests from each
// reading the old row and the slower one silently discarding the other's
// change.
//
// expect, when not nil, is the name the caller believes is stored, checked in
// the same transaction: a *RenameConflictError if it is not. It is what makes
// an undo of a rename safe -- putting the old name back must not overwrite
// one somebody chose in another tab since.
func RenameUser( store *db.Store , user_id uint64 , display_name string , expect *string ) ( err error ) {
	err = store.UpdateValue( db.BucketUsers , encryption.Uint64ToBytes( user_id ) ,
		func() any { return &User{} } ,
		func( item any ) ( mutate_err error ) {
			user := item.( *User )
			if expect != nil && user.DisplayName != strings.TrimSpace( *expect ) {
				mutate_err = &RenameConflictError{ Current: user.DisplayName }
				return
			}
			user.DisplayName = strings.TrimSpace( display_name )
			return
		} )
	return
}

// RenameUserAs is RenameUser for one account acting on another, under the
// same rule as every other change to someone else's account (mayActOnTx):
// any admin may rename an ordinary user, and only the owner -- or inside an
// instance, an instance admin -- an admin (ErrOwnerRequired), because a name
// is how people tell who they are dealing with. Nobody renames the owner
// (ErrOwnerProtected). Your own name goes through RenameUser, from the
// Account screen.
func RenameUserAs( store *db.Store , user_id uint64 , actor_id uint64 , display_name string , expect *string ) ( err error ) {
	err = store.Write( func( tx *db.Tx ) ( tx_err error ) {
		key := encryption.Uint64ToBytes( user_id )
		user := &User{}
		if tx_err = tx.Get( db.BucketUsers , key , user ); tx_err != nil { return }
		if tx_err = mayActOnTx( tx , actor_id , user ); tx_err != nil { return }
		if expect != nil && user.DisplayName != strings.TrimSpace( *expect ) {
			tx_err = &RenameConflictError{ Current: user.DisplayName }
			return
		}
		user.DisplayName = strings.TrimSpace( display_name )
		tx_err = tx.Put( db.BucketUsers , key , user )
		return
	} )
	return
}

// SetUserRole makes an account an admin or an ordinary user, and says whether
// that changed anything. The rules follow deleting: nobody changes their own
// role (ErrRoleSelf), the owner is always an admin (ErrOwnerProtected, transfer
// ownership first), and only the owner takes an admin's rights away
// (ErrOwnerRequired). Any admin may make one, as any admin can create one.
//
// Becoming an admin ends the account's sessions and live login links in the
// same transaction. Whoever holds an invite link can sign in as an account that
// joined through it, so a session already open may not be the person being
// promoted. An admin cannot sign in through an invite link, so a new login link
// is the way back in.
//
// Losing admin rights ends nothing of the account's own: the role is read on
// every request, so it applies at once, and API keys narrow to it (see
// NarrowRole). Invite links the account made stop working while it is not an
// admin (see inviteLinkUsable). What its API keys made as an admin does end:
// their unused login links, and the browsers those signed in
// (voidWhatKeysMadeTx). A link an admin's key made outlived the demotion.
func SetUserRole( store *db.Store , user_id uint64 , actor_id uint64 , role string ) ( changed bool , err error ) {
	err = store.Write( func( tx *db.Tx ) ( tx_err error ) {
		key := encryption.Uint64ToBytes( user_id )
		user := &User{}
		if tx_err = tx.Get( db.BucketUsers , key , user ); tx_err != nil { return }
		if user_id == actor_id {
			tx_err = ErrRoleSelf
			return
		}
		if tx_err = refuseOwnerTx( tx , user_id ); tx_err != nil { return }
		if user.Role == role { return }
		if tx_err = mayActOnTx( tx , actor_id , user ); tx_err != nil { return }
		// Granting instance_admin is the owner's alone, and only inside an
		// instance (spec INST-27).
		if role == RoleInstanceAdmin {
			if tx.Store().Scope() == ControlScope {
				tx_err = ErrNoInstanceAdminHere
				return
			}
			owner_id , owner_err := ownerIDTx( tx )
			if owner_err != nil {
				tx_err = owner_err
				return
			}
			if actor_id != 0 && actor_id != owner_id {
				tx_err = ErrOwnerRequired
				return
			}
		}
		// A service account is an admin, always (portal.go).
		if user.IsService() {
			tx_err = ErrServiceAccount
			return
		}
		user.Role = role
		if tx_err = tx.Put( db.BucketUsers , key , user ); tx_err != nil { return }
		changed = true
		if user.IsAdmin() == false {
			tx_err = voidWhatKeysMadeTx( tx , user_id )
			return
		}
		if _ , tx_err = destroySessionsForUser( tx , user_id ); tx_err != nil { return }
		if _ , tx_err = deletePendingLoginTokens( tx , user_id ); tx_err != nil { return }
		tx_err = deleteChallengesForUser( tx , user_id )
		return
	} )
	if err != nil { changed = false }
	return
}

// RenameConflictError is RenameUser's answer when the name was not what the
// caller expected: someone changed it since. Current is the name it has now.
type RenameConflictError struct {
	Current string
}

func ( conflict *RenameConflictError ) Error() ( result string ) {
	result = "the name was changed somewhere else in the meantime"
	return
}

// SetUserDisabled disables or re-enables an account. Disabling also deletes
// every session the account holds and every login link it has not used yet,
// in the same transaction as the change itself: a session or a link that
// survived would come back to life the moment the account was re-enabled.
// API keys are deliberately left alone -- see LoadAPIKey -- and use
// RevokeAllCredentials when they should die too. What the keys made is not:
// their unused login links, and every browser one of those signed in, in any
// account, end here too (voidWhatKeysMadeTx). They used to stay.
//
// The owner cannot be disabled by any route, the CLI included: the owner is
// always an enabled admin (see owner.go). Transfer ownership first.
func SetUserDisabled( store *db.Store , user_id uint64 , disabled bool ) ( err error ) {
	err = SetUserDisabledAs( store , user_id , 0 , disabled )
	return
}

// SetUserDisabledAs is SetUserDisabled for an admin acting through the web,
// held to mayActOnTx both ways: only the owner switches another admin off, or
// back on.
func SetUserDisabledAs( store *db.Store , user_id uint64 , actor_id uint64 , disabled bool ) ( err error ) {
	err = store.Write( func( tx *db.Tx ) ( tx_err error ) {
		key := encryption.Uint64ToBytes( user_id )
		user := &User{}
		if tx_err = tx.Get( db.BucketUsers , key , user ); tx_err != nil { return }
		if tx_err = mayActOnTx( tx , actor_id , user ); tx_err != nil { return }
		if disabled {
			if tx_err = refuseOwnerTx( tx , user_id ); tx_err != nil { return }
			now := time.Now().UTC()
			user.DisabledAt = &now
		} else {
			user.DisabledAt = nil
		}
		if tx_err = tx.Put( db.BucketUsers , key , user ); tx_err != nil { return }
		if disabled == false { return }
		if _ , tx_err = destroySessionsForUser( tx , user_id ); tx_err != nil { return }
		if _ , tx_err = deletePendingLoginTokens( tx , user_id ); tx_err != nil { return }
		if tx_err = voidWhatKeysMadeTx( tx , user_id ); tx_err != nil { return }
		tx_err = deleteChallengesForUser( tx , user_id )
		return
	} )
	return
}

// AnyAdminExists decides whether the server prints a first-run login link on
// boot. Once one admin exists, that bootstrap path stays closed.
func AnyAdminExists( store *db.Store ) ( result bool , err error ) {
	err = store.ForEach( db.BucketUsers ,
		func() any { return &User{} } ,
		func( key []byte , item any ) bool {
			user := item.( *User )
			if user.IsAdmin() && user.Disabled() == false {
				result = true
				return false
			}
			return true
		} )
	return
}
